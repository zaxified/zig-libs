// SPDX-License-Identifier: MIT

//! Three groups that one thread drives, so that a test stands between two turns: what tests of a worker with two
//! sockets, and of its end, are made of.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const testkit = @import("testkit");
const root = @import("root.zig");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Job = app.Job;
const Worker = Group.Worker;
const Address = quic.Address;
const io = app.io;

pub fn ip4(last: u8) Address {
    return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, last }, .port = 0 } };
}

pub fn at(a: Address, port: u16) Address {
    var x = a;
    x.setPort(port);
    return x;
}

pub const every4: Address = .{ .ip4 = .unspecified(0) };
pub const every6: Address = .{ .ip6 = .unspecified(0) };

pub fn bound(a: Address, o: udpio.Options) !udpio.Socket {
    return udpio.Socket.bind(io, a, o) catch testkit.loopbackSkip("no such loopback here", .{});
}

/// `middle` is the worker that is looked at: it has connections it began at `far`, and if it takes clients one of
/// `near`.
pub const World = struct {
    apps: [3]Peer = undefined,
    far: Group = undefined,
    middle: Group = undefined,
    near: Group = undefined,
    out: [3]Job = undefined,
    in: Job = undefined,

    pub const Shape = struct {
        takes: bool = false,
        /// Where `middle` is bound, and where `near` asks for it.
        at: Address = ip4(1),
        asked: Address = ip4(1),
        far: Address = ip4(1),
        near: Address = every4,
        out: usize = 1,
        in: bool = false,
        cid_len: u8 = 8,
        /// `Options.kept_sockets` of `middle`.
        kept_sockets: u8 = 0,
        /// `Options.icmp` of `middle`.
        icmp: bool = false,
    };

    /// In place; the connections are made, and all is quiet.
    pub fn init(x: *World, s: Shape) !void {
        testkit.crashTraces();
        for ([_]Address{ ip4(2), ip4(3), s.far, s.at, s.near }) |a| {
            var probe = try bound(a, .{});
            probe.close(io);
        }
        for (&x.apps) |*a| try a.init();
        var o: root.Options = .{ .address = s.far, .endpoint = app.endpoint(true), .close_ns = 0 };
        try app.make(&x.far, testing.allocator, x.apps[0..1], o);
        errdefer x.far.deinit();
        o.address = s.at;
        o.endpoint = app.endpoint(s.takes);
        o.endpoint.cid_len = s.cid_len;
        o.kept_sockets = s.kept_sockets;
        o.icmp = s.icmp;
        try app.make(&x.middle, testing.allocator, x.apps[1..2], o);
        errdefer x.middle.deinit();
        o.kept_sockets = 0;
        o.icmp = false;
        o.address = s.near;
        o.endpoint = app.endpoint(false);
        try app.make(&x.near, testing.allocator, x.apps[2..3], o);
        errdefer x.near.deinit();
        for (x.out[0..s.out]) |*j| try x.begin(&x.middle, j, x.far.address());
        if (s.in) try x.begin(&x.near, &x.in, at(s.asked, x.middle.address().getPort()));
        try x.quiet();
    }

    pub fn deinit(x: *World) void {
        x.near.deinit();
        x.middle.deinit();
        x.far.deinit();
    }

    /// One more connection of `g`'s, to `to`.
    pub fn post(_: *World, g: *Group, j: *Job, to: Address) !void {
        j.* = .{ .remote = to, .octets = 100, .stay = true };
        try testing.expect(g.post(0, &j.task));
    }

    /// `post`, and its first transfer is done.
    pub fn begin(x: *World, g: *Group, j: *Job, to: Address) !void {
        try x.post(g, j, to);
        try x.until(j, finished);
        try testing.expectEqual(Job.State.settled, j.state.load(.acquire));
    }

    fn finished(j: *Job) bool {
        return switch (j.state.load(.acquire)) {
            .waiting, .open => false,
            .settled, .over, .wrong, .refused => true,
        };
    }

    pub fn worker(x: *World) *Worker {
        return &x.middle.workers[0];
    }

    pub fn round(x: *World) !void {
        for ([_]*Group{ &x.middle, &x.far, &x.near }) |g| _ = try g.turn(0);
        try io.sleep(.fromMilliseconds(1), .awake);
    }

    pub fn until(x: *World, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
        for (0..10_000) |_| {
            if (done(ctx)) return;
            try x.round();
        }
        return error.Stuck;
    }

    /// Until nobody has sent anything for longer than an ACK is held back.
    pub fn quiet(x: *World) !void {
        var before: u64 = 0;
        var still: usize = 0;
        for (0..10_000) |_| {
            try x.round();
            var now: u64 = 0;
            for ([_]*Group{ &x.middle, &x.far, &x.near }) |g| now += g.stats(0).sends;
            still = if (now == before) still + 1 else 0;
            before = now;
            if (still == 60) return;
        }
        return error.Stuck;
    }

    /// `f` runs on `middle`'s worker, after what arrives and before the turns of its connections, in each turn until
    /// it says true.
    pub fn between(x: *World, comptime f: fn (*World) anyerror!bool) !void {
        const Task = struct {
            task: Group.Task = .{ .func = run },
            x: *World,
            said: anyerror!bool = false,

            fn run(t: *Group.Task, _: *Worker) void {
                const b: *@This() = @fieldParentPtr("task", t);
                b.said = f(b.x);
            }
        };
        var b: Task = .{ .x = x };
        for (0..10_000) |_| {
            try testing.expect(x.middle.post(0, &b.task));
            try x.round();
            if (try b.said) return;
        }
        return error.Stuck;
    }

    /// Something to send on `j`'s connection of `g`.
    pub fn say(_: *World, g: *Group, j: *const Job) !void {
        const w = &g.workers[0];
        const c = connection(w, j);
        const id = try c.openStream(.uni);
        try testing.expectEqual(@as(usize, 5), try c.write(id, "hello"));
        try c.finish(id);
        w.e.wake(entryOf(w, j).h);
    }

    /// Whether what is sent on `j`'s connection of `g` is answered.
    pub fn carries(x: *World, g: *Group, j: *const Job) !bool {
        const w = &g.workers[0];
        const h = entryOf(w, j).h;
        const before = live(w, h).stats.packets_received;
        try x.say(g, j);
        for (0..2000) |_| {
            // It can end in any round, and then its memory is another connection's: asked for by its handle each time.
            const c = w.e.get(h) orelse return false;
            // The word that it is over is no answer.
            if (c.stats.packets_received != before) return !c.isOver();
            try x.round();
        }
        return false;
    }

    /// `middle` has a batch of `j`'s connection that its socket, `s`, did not take, and will not `more` times.
    pub fn fill(x: *World, j: *const Job, s: *udpio.Socket, more: u8) !void {
        try x.say(&x.middle, j);
        s.again_faults = more + 1;
        for (0..100) |_| {
            _ = try x.middle.turn(0);
            if (x.worker().kept != null) return testing.expectEqual(more, s.again_faults);
        }
        return error.Stuck;
    }

    /// `middle`'s side of `in`.
    pub fn taken(x: *World) *quic.Connection {
        const w = x.worker();
        for (w.entries) |slot| if (slot) |e| if (!e.client) return live(w, e.h);
        unreachable;
    }
};

pub fn entryOf(w: *Worker, j: *const Job) @typeInfo(@TypeOf(w.entries[0])).optional.child {
    // Said in every mode: `.?` on what is not there is undefined in ReleaseFast, and ends as a signal without a word.
    return w.entries[j.link.slot] orelse @panic("the job has no entry at this worker");
}

pub fn connection(w: *Worker, j: *const Job) *quic.Connection {
    return live(w, entryOf(w, j).h);
}

/// The connection of an entry, which has one as long as it is there.
pub fn live(w: *Worker, h: quic.endpoint.Handle) *quic.Connection {
    return w.e.get(h) orelse @panic("an entry without a connection");
}

pub fn over(j: *Job) bool {
    return j.state.load(.acquire) == .over;
}

pub fn proved(j: *Job) bool {
    return j.proofs.load(.acquire) != 0;
}

pub fn failed(j: *Job) bool {
    return j.failures.load(.acquire) != 0;
}

/// No move under way, and none that left a second socket behind.
pub fn alone(w: *Worker) bool {
    return w.prior == null;
}

/// Client connections proved only on the socket before.
pub fn onPrior(w: *const Worker) u32 {
    const p = if (w.prior) |*x| x else return 0;
    var n: u32 = 0;
    for (w.entries) |slot| if (slot) |e| {
        n += @intFromBool(e.client and e.home.eql(&p.socket.address()));
    };
    return n;
}

/// Receives on it fail with an error no UDP socket has.
pub fn breakIt(s: *const udpio.Socket) !void {
    const bad: linux.fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(bad);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(bad, s.net.handle)));
}

/// A datagram as the socket would have given it, the next that `w`, whose group is driven, looks at.
pub fn arrives(w: *Worker, from: Address, data: []u8, drops: ?u32) void {
    w.slots[0] = .{ .from = from, .data = data, .meta = .{ .drops = drops }, .truncated = false, .control_truncated = false };
    w.got = w.slots[0..1];
}
