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
    /// Sockets kept for those that could not leave them, and whether one of them is to break before anything else.
    left: u8 = 0,
    break_left: bool = false,
    /// A client connection is proved on the current socket.
    proved_here: bool = false,
    /// Every client connection is asked for a sign of life (`quic`'s `expectAnswer`); and whether one still owes it.
    ask: bool = false,
    waiting: bool = false,
    /// Before the move: who may not move is closed, and has not had a turn since when the move looks at it.
    close_first: bool = false,
    /// The address of the current socket, after the move.
    here: quic.Address = undefined,
    /// Descriptors of the process, counted on the worker's thread before it does anything more: a socket that goes
    /// when a proof arrives is still there then, however fast the proof is.
    open: usize = 0,
    done: std.atomic.Value(u32) = .init(0),

    fn run(t: *Group.Task, w: *Group.Worker) void {
        const m: *Mover = @fieldParentPtr("task", t);
        if (m.forbid) for (w.entries) |slot| if (slot) |entry| {
            w.e.get(entry.h).?.peer_no_migration = true;
        };
        if (m.break_left) for (&w.left) |*slot| if (slot.*) |*p| {
            @import("test_world.zig").breakIt(&p.socket) catch {};
        };
        if (m.close_first) for (w.entries) |slot| if (slot) |entry| {
            const c = w.e.get(entry.h).?;
            if (c.peer_no_migration) c.close(0, "");
        };
        if (m.to) |to| m.moved = w.move(to);
        m.open = app.descriptors();
        m.two = w.prior != null;
        m.left = w.left_n;
        const here = w.socket.address();
        m.here = here;
        m.proved_here = for (w.entries) |slot| {
            const entry = slot orelse continue;
            if (entry.client and !entry.done and entry.home.eql(&here) and w.e.get(entry.h).?.state == .confirmed) break true;
        } else false;
        m.bound = @import("test_world.zig").onPrior(w);
        m.waiting = false;
        for (w.entries) |slot| if (slot) |entry| {
            if (!entry.client or entry.done) continue;
            const c = w.e.get(entry.h).?;
            if (m.ask) {
                c.expectAnswer(w.now, 0);
                w.e.wake(entry.h);
            }
            m.waiting = m.waiting or c.answer_by != null;
        };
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
    return beginWith(p, job, octets, 0);
}

/// As `begin`, with so many `Options.kept_sockets` at the client.
fn beginWith(p: *Pair, job: *Job, octets: u64, kept_sockets: u8) !void {
    try p.init(.{ .client_address = ip4(1), .kept_sockets = kept_sockets });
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
pub fn deaf(address: quic.Address) !udpio.Socket {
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
    try testing.expectEqual(open + 2, m.open);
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

// ── moves in a row, and on sockets given up ─────────────────────────────────

/// A server and a client that this thread drives by turns.
const Hand = struct {
    server: *Group,
    client: *Group,

    fn both(x: Hand, n: usize) !void {
        for (0..n) |_| {
            _ = try x.server.turn(0);
            _ = try x.client.turn(0);
            try io.sleep(.fromMilliseconds(1), .awake);
        }
    }

    const Seen = struct { from: u16, dcid: [8]u8 };

    /// What waits at the server's socket, by port and connection ID, the first datagram of each message.
    fn waiting(x: Hand, out: []Seen) ![]Seen {
        const S = struct {
            var datagrams: [16]udpio.Datagram = undefined;
            var controls: [16]udpio.Batch.Control = undefined;
            var buffer: [16 << 16]u8 = undefined;
        };
        var n: usize = 0;
        while (true) {
            const got = try x.server.workers[0].socket.tryReceive(.init(&S.datagrams, &S.controls, &S.buffer));
            if (got.len == 0) return out[0..n];
            for (got) |d| if (d.data.len > 9 and d.data[0] & 0x80 == 0 and n < out.len) {
                out[n] = .{ .from = d.from.getPort(), .dcid = d.data[1..9].* };
                n += 1;
            };
        }
    }
};

test "a batch the full socket did not take does not leave from another address when that socket goes" {
    try skipIfNoSecond();
    var apps: [2]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var server: Group = undefined;
    try app.make(&server, testing.allocator, apps[0..1], .{ .address = ip4(1), .endpoint = app.endpoint(true), .close_ns = 0 });
    defer server.deinit();
    var job: Job = .{ .remote = server.address(), .octets = 100, .stay = true };
    var client: Group = undefined;
    try app.make(&client, testing.allocator, apps[1..2], .{ .address = ip4(1), .endpoint = app.endpoint(false), .close_ns = 0 });
    defer client.deinit();
    const x: Hand = .{ .server = &server, .client = &client };
    try testing.expect(client.post(0, &job.task));
    try x.both(300);
    try testing.expectEqual(Job.State.settled, job.state.load(.acquire));
    try testing.expectEqual(@as(usize, 8), server.workers[0].cfg.cid_len);

    const w = &client.workers[0];
    var seen: [64]Hand.Seen = undefined;
    // To B, which is asked about; the server stands still.
    try testing.expectEqual(@as(u32, 1), (try w.move(.{ .address = ip4(2) })).moved);
    const b = w.socket.address().getPort();
    _ = try client.turn(0);
    try io.sleep(.fromMilliseconds(5), .awake);
    const first = try x.waiting(&seen);
    try testing.expect(first.len != 0 and first[0].from == b);
    const old = first[0].dcid;
    // The next challenge finds B full.
    w.socket.again_faults = 1;
    for (0..3000) |_| {
        if (w.kept != null) break;
        _ = try client.turn(0);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(w.kept != null);
    _ = try w.move(.{ .address = ip4(3) });
    const c = w.socket.address().getPort();
    _ = try client.turn(0);
    try io.sleep(.fromMilliseconds(5), .awake);
    var linked: usize = 0;
    for (try x.waiting(&seen)) |s| {
        linked += @intFromBool(s.from == c and std.mem.eql(u8, &s.dcid, &old));
    }
    try testing.expectEqual(@as(usize, 0), linked);
}

/// One more connection of `p`'s client, from the socket it is on now, that stays open; when it returns the connection is
/// proved there, so that this socket is the one a next move keeps.
fn another(p: *Pair, job: *Job) !void {
    job.* = .{ .remote = p.server.address(), .octets = 1000, .stay = true };
    try testing.expect(p.client.post(0, &job.task));
    try p.wait(job, settled);
    var look: Mover = .{};
    for (0..2000) |_| {
        try look.post(&p.client, 0);
        if (look.proved_here) return;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.TestNeverProved;
}

/// Until the client's worker has only the one socket again; `left`: how many it keeps for those that cannot leave.
fn alone(p: *Pair) !void {
    var look: Mover = .{};
    for (0..2000) |_| {
        try look.post(&p.client, 0);
        if (!look.two and look.left == 0) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.TestSocketsStay;
}

/// Every client connection is asked for a sign of life, and each gives one: an acknowledgement of something sent after
/// this call comes back by the socket the connection is at. One whose socket carried nothing would be over in three
/// probe timeouts, which whoever calls this sees by its `closed`.
fn answers(p: *Pair) !void {
    var m: Mover = .{ .ask = true };
    try m.post(&p.client, 0);
    for (0..2000) |_| {
        if (!m.waiting) return;
        try io.sleep(.fromMilliseconds(5), .awake);
        m = .{};
        try m.post(&p.client, 0);
    }
    return error.TestNeverAnswered;
}

test "kept sockets: a connection that may not move goes on at its socket through a second and a third move, and the socket goes with it" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var job: Job = undefined;
    try beginWith(p, &job, 24_000_000, 2);
    defer p.deinit();
    const open = app.descriptors();

    var m: Mover = .{ .to = .{ .address = ip4(2) }, .forbid = true };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try m.moved);
    // One that is proved on the new socket: the next move gives up the one before, where the first is.
    var second: Job = undefined;
    try another(p, &second);
    job.stayed = null;
    m = .{ .to = .{ .address = ip4(3) } };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try m.moved);
    try testing.expectEqual(@as(?root.StayError, error.Disabled), job.stayed);
    try testing.expectEqual(@as(u8, 1), m.left);
    // Three sockets and the epoll instance, where there was one socket.
    try testing.expectEqual(open + 3, m.open);
    try p.wait(&second, proofSeen);
    job.stayed = null;
    m = .{ .to = .{ .address = ip4(4) } };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try m.moved);
    try testing.expectEqual(@as(?root.StayError, error.Disabled), job.stayed);
    try testing.expectEqual(@as(u8, 1), m.left);
    // What was still to come when the socket would have gone comes through it, and so does an answer asked for now
    // (on a fast machine all of it may be there already).
    try answers(p);
    try testing.expect(job.closed == null);
    try end(p, &job);
    try end(p, &second);
    try app.quiet(&p.client);
    try alone(p);
    try testing.expectEqual(open + 1, app.descriptors());
}

test "kept sockets: when all are in use, who cannot leave the next socket given up is closed, and those that were kept go on" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var first: Job = undefined;
    try beginWith(p, &first, 1000, 1);
    defer p.deinit();
    try p.wait(&first, settled);

    var m: Mover = .{ .to = .{ .address = ip4(2) }, .forbid = true };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try m.moved);
    var second: Job = undefined;
    try another(p, &second);
    // Neither may move: the first one's socket is kept, and the second stays where the worker was.
    m = .{ .to = .{ .address = ip4(3) }, .forbid = true };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .stayed = 2 }, try m.moved);
    try testing.expectEqual(@as(u8, 1), m.left);
    var third: Job = undefined;
    try another(p, &third);
    // The second one's socket goes now, and there is no place for it.
    m = .{ .to = .{ .address = ip4(4) } };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 2 }, try m.moved);
    try testing.expectEqual(@as(u8, 1), m.left);
    try p.wait(&second, over);
    try testing.expectEqual(@as(?std.meta.Tag(quic.connection.Closed), .local), second.closed);
    // It is open still, and its server answers through the socket that was kept.
    try answers(p);
    try testing.expect(settled(&first) and first.closed == null);
    try end(p, &first);
    try end(p, &third);
    try alone(p);
}

test "kept sockets: a connection that is over already gets no socket kept for its close" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var first: Job = undefined;
    try beginWith(p, &first, 1000, 1);
    defer p.deinit();
    try p.wait(&first, settled);
    var m: Mover = .{ .to = .{ .address = ip4(2) }, .forbid = true };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try m.moved);
    var second: Job = undefined;
    try another(p, &second);
    // The first one's socket goes now. It may not move and cannot return, but it has only its close to say.
    m = .{ .to = .{ .address = ip4(3) }, .close_first = true };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try m.moved);
    try testing.expectEqual(@as(u8, 0), m.left);
    try p.wait(&first, over);
    try testing.expectEqual(@as(?std.meta.Tag(quic.connection.Closed), .local), first.closed);
    try end(p, &second);
    try alone(p);
}

test "kept sockets: at a worker that takes clients nothing begins at a kept socket, and it goes with the last that was kept there" {
    try skipIfNoSecond();
    var apps: [3]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var o: root.Options = .{ .address = ip4(1), .endpoint = app.endpoint(true), .close_ns = 0, .kept_sockets = 1 };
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
    const groups = [_]*Group{ &middle, &far, &near };
    for (groups) |g| try g.start();
    const listens = middle.address();

    // A socket for what the worker begins itself, beside the one it listens on.
    var m: Mover = .{ .to = .{ .address = ip4(2) } };
    try m.post(&middle, 0);
    const second = m.here;
    try testing.expect(!second.eql(&listens));
    // A client it takes while that socket is the current one, and a connection it begins from there.
    var in: Job = .{ .remote = listens, .octets = 100, .stay = true };
    try testing.expect(near.post(0, &in.task));
    var out: Job = .{ .remote = far.address(), .octets = 100, .stay = true };
    try testing.expect(middle.post(0, &out.task));
    for ([_]*Job{ &in, &out }) |j| try app.until(&groups, j, settled);
    // Its server forbids moving: at the next move the socket is kept for it.
    m = .{ .to = .{ .address = ip4(3) }, .forbid = true };
    try m.post(&middle, 0);
    try testing.expectEqual(root.Moved{ .stayed = 2 }, try m.moved);
    try testing.expectEqual(@as(u8, 1), m.left);

    // A first packet that comes to that socket is refused, whatever the App would say to it.
    var late: Job = .{ .remote = second, .octets = 100 };
    try testing.expect(near.post(0, &late.task));
    try app.until(&groups, &late, over);
    try testing.expectEqual(@as(?std.meta.Tag(quic.connection.Closed), .peer), late.closed);
    try testing.expectEqual(@as(u64, 0), late.back);

    // The one that was kept there goes, and the socket with it: the client that was taken while the socket was the
    // current one is not there, and does not hold it.
    out.leave.store(true, .release);
    out.link.wake();
    try app.until(&groups, &out, over);
    for (0..2000) |_| {
        m = .{};
        try m.post(&middle, 0);
        if (m.left == 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    } else return error.TestSocketStillKept;
    in.want.store(1, .release);
    in.link.wake();
    try app.until(&groups, &in, struct {
        fn done(x: *Job) bool {
            return x.seen.load(.acquire) == 1;
        }
    }.done);
}

test "kept sockets: one that breaks is given up, and who was there is closed" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var first: Job = undefined;
    try beginWith(p, &first, 1000, 2);
    defer p.deinit();
    try p.wait(&first, settled);
    const open = app.descriptors();

    var m: Mover = .{ .to = .{ .address = ip4(2) }, .forbid = true };
    try m.post(&p.client, 0);
    var second: Job = undefined;
    try another(p, &second);
    m = .{ .to = .{ .address = ip4(3) } };
    try m.post(&p.client, 0);
    try testing.expectEqual(@as(u8, 1), m.left);
    m = .{ .break_left = true };
    try m.post(&p.client, 0);
    // The server says something there, so that the worker looks.
    try p.wait(&first, over);
    try testing.expectEqual(@as(?std.meta.Tag(quic.connection.Closed), .local), first.closed);
    try end(p, &second);
    try alone(p);
    try testing.expectEqual(open + 1, app.descriptors());
    try testing.expect(p.client.stats(0).receive_errors != 0);
}

test "a connection that cannot leave the socket given up says so from there" {
    try skipIfNoSecond();
    var apps: [2]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var server: Group = undefined;
    try app.make(&server, testing.allocator, apps[0..1], .{ .address = ip4(1), .endpoint = app.endpoint(true), .close_ns = 0 });
    defer server.deinit();
    var job: Job = .{ .remote = server.address(), .octets = 100, .stay = true };
    var client: Group = undefined;
    try app.make(&client, testing.allocator, apps[1..2], .{ .address = ip4(1), .endpoint = app.endpoint(false), .close_ns = 0 });
    defer client.deinit();
    const x: Hand = .{ .server = &server, .client = &client };
    // On B from the start, for A has nobody: then to C, before its handshake is confirmed by B's server.
    const w = &client.workers[0];
    try testing.expect(client.post(0, &job.task));
    try x.both(300);
    _ = try w.move(.{ .address = ip4(2) });
    try x.both(300);
    try testing.expect(w.prior == null);
    var other: Job = .{ .remote = server.address(), .octets = 100, .stay = true };
    try testing.expect(client.post(0, &other.task));
    try x.both(300);
    const b = w.socket.address().getPort();
    // As if this one had stayed on B, and the first were proved on the next socket.
    w.e.get(w.entries[other.link.slot].?.h).?.peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(3) });
    try x.both(300);
    try testing.expect(w.prior != null);
    var seen: [64]Hand.Seen = undefined;
    _ = try x.waiting(&seen);
    _ = try w.move(.{ .address = null });
    _ = try client.turn(0);
    _ = try client.turn(0);
    try io.sleep(.fromMilliseconds(5), .awake);
    var from_b: usize = 0;
    for (try x.waiting(&seen)) |s| {
        from_b += @intFromBool(s.from == b);
    }
    try testing.expect(from_b != 0);
}

/// Turns of all groups until `done(ctx)`, or false after `most` rounds.
fn turnUntil(groups: []const *Group, most: usize, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !bool {
    for (0..most) |_| {
        if (done(ctx)) return true;
        for (groups) |g| _ = try g.turn(0);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return done(ctx);
}

fn never(_: void) bool {
    return false;
}

test "a worker that takes clients, on wildcards: a handshake under way stays, and a new connection works" {
    var apps: [2]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var o: root.Options = .{ .address = .{ .ip4 = .unspecified(0) }, .endpoint = app.endpoint(true), .close_ns = 0 };
    var middle: Group = undefined;
    try app.make(&middle, testing.allocator, apps[0..1], o);
    defer middle.deinit();
    o.address = ip4(1);
    var far: Group = undefined;
    try app.make(&far, testing.allocator, apps[1..2], o);
    defer far.deinit();
    const groups = [_]*Group{ &middle, &far };
    var early: Job = .{ .remote = far.address(), .octets = 100_000, .stay = true };
    var late: Job = .{ .remote = far.address(), .octets = 100_000, .stay = true };
    try testing.expect(middle.post(0, &early.task));
    // Its first flight is out, and the answer waits.
    _ = try middle.turn(0);
    _ = try middle.turn(0);
    _ = try far.turn(0);
    _ = try far.turn(0);
    const w = &middle.workers[0];
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try w.move(.{ .address = null }));
    try testing.expectEqual(@as(?root.StayError, error.HandshakeNotConfirmed), early.stayed);
    try testing.expect(middle.post(0, &late.task));
    for ([_]*Job{ &early, &late }) |j| try testing.expect(try turnUntil(&groups, 5000, j, settled));
    const c = w.e.get(w.entries[early.link.slot].?.h).?;
    try testing.expectEqual(@as(u64, 0), c.stats.paths_followed + c.stats.dropped_address);
    // And the one that stayed moves with the next.
    try testing.expectEqual(root.Moved{ .moved = 2 }, try w.move(.{ .address = null }));
    try testing.expect(try turnUntil(&groups, 5000, &early, proofSeen));
    try testing.expect(try turnUntil(&groups, 5000, &late, proofSeen));
    try testing.expectEqual(@as(u32, 2), early.proofs.load(.acquire) + late.proofs.load(.acquire));
}

test "at a worker that takes clients a failed second move leaves the connection on the listener, as the App is told" {
    try skipIfNoSecond();
    var dead = try deaf(ip4(3));
    defer dead.close(io);
    var apps: [2]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    const o: root.Options = .{ .address = ip4(1), .endpoint = app.endpoint(true), .close_ns = 0 };
    var middle: Group = undefined;
    try app.make(&middle, testing.allocator, apps[0..1], o);
    defer middle.deinit();
    var far: Group = undefined;
    try app.make(&far, testing.allocator, apps[1..2], o);
    defer far.deinit();
    const groups = [_]*Group{ &middle, &far };
    var job: Job = .{ .remote = far.address(), .octets = 100, .stay = true };
    try testing.expect(middle.post(0, &job.task));
    try testing.expect(try turnUntil(&groups, 5000, &job, settled));
    _ = try turnUntil(&groups, 200, {}, never);
    const w = &middle.workers[0];
    const a = w.socket.address();
    _ = try w.move(.{ .address = ip4(2) });
    const b = w.socket.address();
    try testing.expect(try turnUntil(&groups, 5000, &job, proofSeen));
    _ = try turnUntil(&groups, 200, {}, never);
    _ = try w.move(.{ .socket = dead.net.handle });
    try testing.expect(try turnUntil(&groups, 10_000, &job, struct {
        fn f(j: *Job) bool {
            return j.failures.load(.acquire) != 0;
        }
    }.f));
    _ = try turnUntil(&groups, 1000, {}, never);
    const far_entry = for (far.workers[0].entries) |slot| {
        if (slot) |x| break x;
    } else return error.Gone;
    // B went with the second move: the connection is on the listener, the App knows, and the peer hears it there.
    const remote = far.workers[0].e.get(far_entry.h).?.path.remote.getPort();
    try testing.expect(b.getPort() != a.getPort());
    try testing.expect(job.migrated.?.eql(&a));
    try testing.expectEqual(a.getPort(), remote);
}

test "a connection that fails to leave a socket already closed is told, not left without one" {
    try skipIfNoSecond();
    var dead = try deaf(ip4(3));
    defer dead.close(io);
    var apps: [2]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var server: Group = undefined;
    try app.make(&server, testing.allocator, apps[0..1], .{ .address = ip4(1), .endpoint = app.endpoint(true), .close_ns = 0 });
    defer server.deinit();
    var jobs: [2]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = server.address(), .octets = 100, .stay = true };
    var client: Group = undefined;
    try app.make(&client, testing.allocator, apps[1..2], .{ .address = ip4(1), .endpoint = app.endpoint(false), .close_ns = 0 });
    defer client.deinit();
    const groups = [_]*Group{ &server, &client };
    for (&jobs) |*j| try testing.expect(client.post(0, &j.task));
    for (&jobs) |*j| try testing.expect(try turnUntil(&groups, 5000, j, settled));
    _ = try turnUntil(&groups, 200, {}, never);
    const w = &client.workers[0];
    // The first one stays on A, as if it had no connection ID; the second is proved on B.
    const first = w.e.get(w.entries[jobs[0].link.slot].?.h).?;
    first.peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(2) });
    try testing.expect(try turnUntil(&groups, 5000, &jobs[1], proofSeen));
    first.peer_no_migration = false;
    _ = try turnUntil(&groups, 200, {}, never);
    // A goes, both try C, and nobody hears them.
    try testing.expectEqual(root.Moved{ .moved = 2 }, try w.move(.{ .socket = dead.net.handle }));
    _ = try turnUntil(&groups, 8000, &jobs[0], proofSeen);
    try testing.expect(jobs[0].failures.load(.acquire) != 0);
    _ = try turnUntil(&groups, 500, {}, never);
    if (jobs[0].state.load(.acquire) == .over) return;
    const label = first.path.local;
    const has = label.eql(&w.socket.address()) or (w.prior != null and label.eql(&w.prior.?.socket.address()));
    try testing.expect(has);
}
