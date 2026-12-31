// SPDX-License-Identifier: MIT

//! A walk of random moves, with what has to hold after each turn. `QUICIO_WALK_SEED` and `QUICIO_WALKS` choose others,
//! at about a second each.

const std = @import("std");
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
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

fn atOpen(w: *Worker, a: *const Address) bool {
    const sockets = [2]?struct { Address, bool }{
        .{ w.socket.address(), w.wildcard },
        if (w.prior) |p| .{ p.socket.address(), p.wildcard } else null,
    };
    for (sockets) |s| if (s) |y| {
        if (if (y[1]) y[0].getPort() == a.getPort() else y[0].eql(a)) return true;
    };
    for (w.left) |slot| if (slot) |p| {
        const label = p.socket.address();
        if (if (p.wildcard) label.getPort() == a.getPort() else label.eql(a)) return true;
    };
    return false;
}

/// Whether somebody is at this one of the sockets that were kept, or was proved there.
fn inUse(w: *Worker, p: anytype) bool {
    const label = p.socket.address();
    for (w.entries) |slot| if (slot) |e| {
        const local = world.live(w, e.h).path.local;
        if ((e.client and e.home.eql(&label)) or (if (p.wildcard) label.getPort() == local.getPort() else label.eql(&local))) return true;
    };
    return false;
}

/// After each turn.
pub fn whole(x: *World) !void {
    const w = x.worker();
    var live: u32 = 0;
    for (w.entries) |slot| if (slot) |e| {
        live += 1;
        const c = world.live(w, e.h);
        if (!e.done and !c.isOver() and !atOpen(w, &c.path.local)) return error.NoSocket;
    };
    // It is there for somebody.
    if (w.prior != null and !w.cfg.server) try testing.expect(world.onPrior(w) != 0);
    // So is each that was kept, and no more of them than the options allow.
    var kept: u8 = 0;
    for (w.left) |slot| if (slot) |p| {
        kept += 1;
        if (!inUse(w, &p)) return error.KeptForNobody;
    };
    try testing.expectEqual(kept, w.left_n);
    try testing.expect(kept <= w.shared.kept_sockets);
    try testing.expectEqual(live, w.live);
    try testing.expectEqual(@as(u64, 0), w.counts.kernel_drops);
}

fn walk(seed: u64) !void {
    errdefer std.debug.print("seed {d}\n", .{seed});
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const open = app.descriptors();
    {
        const takes = r.boolean();
        const six = r.boolean();
        const start: Address = if (six) every6 else if (r.boolean()) every4 else ip4(1);
        // In one walk of four nothing that comes to this one is heard, and what goes there has to come back.
        const silent = seed % 4 == 3;
        var own: [2]udpio.Socket = .{ if (silent) try deaf(ip4(5)) else try bound(ip4(5), .{}), try bound(if (six) every6 else every4, .{ .ip6_only = if (six) false else null }) };
        defer for (&own) |*s| s.close(io);
        var x: World = .{};
        // In two walks of six one socket is kept for those that cannot leave it, in two of them two.
        try x.init(.{ .takes = takes, .at = start, .out = 2, .in = takes, .kept_sockets = @intCast((seed / 2) % 3) });
        defer x.deinit();
        const w = x.worker();
        var more: [6]app.Job = undefined;
        var n: usize = 0;
        var broken = false;
        var said = false;
        for (0..12) |_| {
            switch (r.uintLessThan(u8, 10)) {
                0, 1, 2 => {
                    const to: ?Address = if (r.uintLessThan(u8, 3) == 0) null else ip4(r.intRangeAtMost(u8, 1, 3));
                    _ = try w.move(.{ .address = to });
                },
                3 => _ = w.move(.{ .socket = own[r.uintLessThan(usize, 2)].net.handle }) catch |err| try testing.expectEqual(error.InvalidSocket, err),
                4 => if (n < more.len) {
                    try x.post(&x.middle, &more[n], x.far.address());
                    n += 1;
                },
                5, 6 => if (takes and n < more.len) {
                    const a = w.socket.address();
                    const wild = switch (a) {
                        inline else => |y| std.mem.allEqual(u8, &y.bytes, 0),
                    };
                    const v4 = std.Io.net.Ip4Address.fromAny(a);
                    try x.post(&x.near, &more[n], if (wild or v4 == null) at(ip4(1), a.getPort()) else .{ .ip4 = v4.? });
                    n += 1;
                },
                7 => for (w.entries) |slot| if (slot) |e| {
                    if (e.client and r.boolean()) world.live(w, e.h).peer_no_migration = r.boolean();
                },
                8 => if (w.prior != null and r.uintLessThan(u8, 3) == 0) {
                    const s = if (takes) &w.socket else &w.prior.?.socket;
                    if ((if (takes) w.owned else w.prior.?.owned)) {
                        try world.breakIt(s);
                        broken = true;
                    }
                } else if (seed % 2 == 0) for (&w.left) |*slot| if (slot.*) |*p| {
                    // One that was kept breaks too: who is there goes on elsewhere or ends.
                    if (p.owned) {
                        try world.breakIt(&p.socket);
                        broken = true;
                    }
                    break;
                },
                9 => if (!said) {
                    said = true;
                    for (&x.out) |*j| if (j.state.load(.acquire) == .settled and !connection(w, j).isOver()) try x.say(&x.middle, j);
                },
                else => unreachable,
            }
            const turns = r.uintLessThan(u8, 12);
            for (0..turns) |_| {
                for ([_]*Group{ &x.middle, &x.far, &x.near }) |g| _ = try g.turn(0);
                try whole(&x);
                try io.sleep(.fromMicroseconds(200), .awake);
            }
        }
        for (0..@as(usize, if (silent) 1500 else 60)) |_| {
            try x.round();
            try whole(&x);
        }
        // Who is not over is heard by its peer.
        for (x.out[0..2]) |*j| if (j.state.load(.acquire) == .settled and !connection(w, j).isOver()) {
            if (!try x.carries(&x.middle, j)) return error.Mute;
        };
        if (takes and x.in.state.load(.acquire) == .settled) if (!try x.carries(&x.near, &x.in)) return error.MuteIn;
        for (more[0..n]) |*j| if (j.state.load(.acquire) == .settled) {
            const mine = for (w.entries) |slot| {
                if (slot) |e| if (e.client and e.conn.job == j) break true;
            } else false;
            const g = if (mine) &x.middle else &x.near;
            if (connection(&g.workers[0], j).isOver()) continue;
            if (mine) {
                if (!try x.carries(g, j)) return error.MuteMore;
            } else if (!broken and !try x.carries(g, j)) return error.MuteNear;
        };
        x.middle.stop(.{});
        const left = for (0..3000) |_| {
            if (try x.middle.turn(0) == .left) break true;
            _ = try x.far.turn(0);
            _ = try x.near.turn(0);
            try io.sleep(.fromMicroseconds(100), .awake);
        } else false;
        try testing.expect(left);
        const p = &x.apps[1];
        try testing.expectEqual(p.opened.load(.acquire), p.gone_count.load(.acquire));
    }
    try testing.expectEqual(open, app.descriptors());
}

test "a walk of random moves: every connection is at a socket that is there, and those that are left carry" {
    const first = try app.size("QUICIO_WALK_SEED", 0);
    const n = try app.size("QUICIO_WALKS", 8);
    for (first..first + n) |seed| try walk(seed);
}
