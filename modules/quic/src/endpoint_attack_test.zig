// SPDX-License-Identifier: MIT

//! Attack scripts against an endpoint: what the attacker can do, the bound that holds against it, and
//! somebody honest who notices nothing. Each goes red when its bound is taken out.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const keyedhash = @import("keyedhash");
const quic = @import("root.zig");
const packet = @import("packet.zig");
const connection = @import("connection.zig");
const endpoint = @import("endpoint.zig");
const routes = @import("endpoint_routes.zig");
const token = @import("token.zig");
const duo = @import("sim/duo.zig");
const town = @import("sim/town.zig");
const api = @import("sim/api.zig");
const Rig = @import("endpoint_rules_test.zig").Rig;
const Address = quic.Address;
const End = town.End;
const ms = town.ms;
const second = 1000 * ms;

const base: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 };

fn stats() bool {
    return testkit.getEnv("QUIC_SIM_STATS") != null;
}

fn at(k: u32) Address {
    return .{ .ip4 = .{ .bytes = .{ 100 + @as(u8, @truncate(k >> 24)), @truncate(k >> 16), @truncate(k >> 8), @truncate(k) }, .port = 4433 } };
}

test "attack: a flood of Initials from everywhere, at four workers and aimed at one" {
    const retry_from: endpoint.Load = .{ .handshakes = 20, .octets = 1 << 20 };
    const drop_from: endpoint.Load = .{ .handshakes = 40, .octets = 2 << 20 };
    for ([_]bool{ false, true }) |aimed| {
        var c = base;
        c.retry_from = retry_from;
        c.drop_from = drop_from;
        c.max_waiting = 8;
        c.trials_per_second = 1000;
        var r: Rig = try .init(.{ .server = c, .workers = 4, .clients = 2 });
        defer r.deinit();
        const t = r.t;
        // Somebody who was here before, and works all through it.
        const old = try t.connect(0, .{ .rounds = 20, .pause = 50 * ms, .octets = 20_000 });
        try t.run(200 * ms);
        const sent = try r.initial(.{});
        const one: [1200]u8 = sent[0..1200].*;
        const start = t.now;
        const from = t.server();
        const before = blk: {
            var n: u64 = 0;
            for (t.hosts[0].workers) |*w| n += w.e.stats().handed_over;
            break :blk n;
        };
        var most: u64 = 0;
        var in_use: usize = 0;
        var honest: ?u32 = null;
        var k: u32 = 0;
        var octets: [2]usize = .{ 0, 0 };
        while (t.now < start + 2 * second) {
            for (0..20) |_| {
                k += 1;
                var x = one;
                // The first octet is the client's own: here it always names one worker.
                if (aimed) x[6] = from.cfg.cid_mask ^ 2 else std.mem.writeInt(u32, x[6..10], k, .big);
                // Made with a valid tag for the first name only; the others are junk, and dearer than
                // nothing: a chunk and a set of keys.
                if (k % 4 != 0) x = one;
                octets[0] += x.len;
                try t.throw(t.now, at(k), t.hosts[0].address, .not_ect, &x);
            }
            if (honest == null and t.now >= start + second) honest = try t.connect(1, .{});
            const nothing = t.into_nothing;
            try t.run(2 * ms);
            octets[1] += t.into_nothing - nothing;
            for (t.hosts[0].workers) |*w| {
                const s = w.e.stats();
                try testing.expect(s.half_open.handshakes <= retry_from.handshakes + 1);
                most = @max(most, s.half_open.octets);
                in_use = @max(in_use, w.e.inUse());
            }
        }
        var over: u64 = 0;
        var retries: u64 = 0;
        var trials: u64 = 0;
        var nobody: u64 = 0;
        for (t.hosts[0].workers) |*w| {
            const s = w.e.stats();
            over += s.handed_over;
            retries += s.retries;
            trials += s.trials;
            nobody += s.dropped_handed;
            // A tenth of a second's worth at once, and then so many in each of the two seconds.
            try testing.expect(s.trials <= 100 + 2 * 1000 + 10);
        }
        if (stats()) std.debug.print("flood{s}: {d} datagrams, {d} retries, {d} octets half open at most, {d} in use, {d} in {d} out\n", .{ if (aimed) ", aimed" else "", k, retries, most, in_use, octets[0], octets[1] });
        try testing.expect(k > 15_000 and retries > 10_000);
        // What names one worker and is junk goes there, as fast as it may be tried. It takes no place there:
        // that worker has no more half-open connections and clients that wait than the others, above.
        if (aimed) try testing.expect(trials > 1000);
        try testing.expectEqual(over - before, nobody);
        // By no more than the one that came in last, and the honest one, who comes with the token of a Retry.
        // Without AES instructions a handshake holds 102 KB, not 34.
        const each: u64 = if (@sizeOf(@import("quic-crypto").PacketKey) > 1024) 104 * 1024 else 36 * 1024;
        try testing.expect(most <= retry_from.octets + 2 * each);
        try testing.expect(in_use <= retry_from.octets + 256 * 1024);
        // Nobody is flooded through us: under a quarter of what came.
        try testing.expect(octets[1] * 4 < octets[0]);
        try testing.expectEqual(End.done, t.ends.items[honest.?]);
        try t.run(second);
        try testing.expectEqual(End.done, t.ends.items[old]);
        // It is over: the memory comes back when their time is up.
        try t.run(60 * second);
        for (t.hosts[0].workers) |*w| {
            try testing.expectEqual(@as(u32, 0), w.e.stats().half_open.handshakes);
            try testing.expectEqual(@as(usize, 0), w.e.inUse());
            try testing.expectEqual(@as(usize, 0), w.e.routes.len);
        }
    }
}

test "attack: clients with an address of their own stop at the second limit" {
    var c = base;
    c.retry_from = .{ .handshakes = 5, .octets = 1 << 30 };
    c.drop_from = .{ .handshakes = 15, .octets = 1 << 30 };
    // They all come from one host here: the limit of all is what is looked at, not the share of one
    // (`endpoint_hosts_test.zig` has that).
    c.handshakes_per_address = .{ .handshakes = 0, .octets = 0 };
    var r: Rig = try .init(.{ .server = c });
    defer r.deinit();
    const e = r.server();
    var retried: usize = 0;
    for (0..30) |_| {
        const n = try r.t.connect(0, .{});
        var o = r.hit(e, r.t.hosts[1].address, (try r.transmit(n)).?) orelse continue;
        if (o == .reply) {
            // It does what is asked, and nothing after that.
            retried += 1;
            r.clientOf(n).receive(r.t.now, .{ .local = r.t.hosts[1].address, .remote = r.t.hosts[0].address, .bytes = r.reply[0..o.reply.len] });
            o = r.hit(e, r.t.hosts[1].address, (try r.transmit(n)).?).?;
        }
        _ = try e.accept(r.t.now, o.incoming, .{ .tls = &r.t.tls });
    }
    try testing.expectEqual([3]u64{ 15, 10, 15 }, [3]u64{ e.stats().half_open.handshakes, retried, e.stats().dropped_full });
    // Clients that wait count as well.
    var q: Rig = try .init(.{ .server = c });
    defer q.deinit();
    q.t.server().cfg.drop_from.handshakes = 6;
    const sent = try q.initial(.{});
    for (0..5) |i| if (i == 3) {
        q.t.server().cfg.drop_from.handshakes = 3;
    } else try testing.expectEqual(i < 3, q.hit(q.server(), at(@intCast(i)), q.copy(sent)) != null);
}

/// Two endpoints whose answers go to each other: how many until both are silent.
fn bounce(a: *Rig, first: []const u8) !usize {
    const e = [2]*endpoint.Endpoint{ a.t.hosts[0].workers[0].e, a.t.hosts[0].workers[1].e };
    var buf: [2048]u8 = undefined;
    @memcpy(buf[0..first.len], first);
    var len = first.len;
    var n: usize = 0;
    while (n < 1000) : (n += 1) {
        const x = a.hit(e[n % 2], at(@intCast(n % 2)), buf[0..len]) orelse return n;
        if (x != .reply) return n;
        if (x.reply.len >= len) return error.LongerThanItsCause;
        len = x.reply.len;
        @memcpy(buf[0..len], a.reply[0..len]);
    }
    return n;
}

test "attack: two endpoints made to answer each other fall silent" {
    var c = base;
    // The rate must not be what ends it.
    c.answers_per_second = 1_000_000_000;
    var r: Rig = try .init(.{ .server = c, .workers = 2 });
    defer r.deinit();
    var prng: std.Random.DefaultPrng = .init(7);
    const random = prng.random();
    var most = [2]usize{ 0, 0 };
    var x: [1500]u8 = undefined;
    for (0..4000) |i| {
        random.bytes(&x);
        const long = i % 2 == 0;
        if (long) {
            x[0] |= 0x80;
            x[5] %= 21;
            x[6 + x[5]] %= 21;
        } else x[0] = x[0] & 0x7f | 0x40;
        const len = if (long) 1200 + random.uintAtMost(usize, 300) else 22 + random.uintAtMost(usize, 200);
        const n = try bounce(&r, x[0..len]);
        most[i % 2] = @max(most[i % 2], n);
    }
    if (stats()) std.debug.print("bounced: {d} times after a long header, {d} after a short one\n", .{ most[0], most[1] });
    // Neither a Version Negotiation nor a reset is ever answered.
    try testing.expectEqual([2]usize{ 1, 1 }, most);
}

test "attack: guessed connection IDs, reset tokens and Retry tokens" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const s = r.server();
    const c = r.t.hosts[1].workers[0].e;
    const n = try r.t.connect(0, .{ .rounds = 3, .pause = 500 * ms, .octets = 3000 });
    try r.t.run(200 * ms);
    var prng: std.Random.DefaultPrng = .init(11);
    const random = prng.random();
    const h = for (s.slots) |*x| {
        if (x.c) |y| break y;
    } else unreachable;
    const seen = h.stats.datagrams_received;
    const rows = [2]usize{ s.routes.len, c.routes.len };
    var x: [1300]u8 = undefined;
    for (0..30_000) |i| {
        random.bytes(&x);
        x[0] = x[0] & 0x7f | 0x40;
        // Half of them from the right address, which can be forged.
        const len = 21 + random.uintAtMost(usize, 100);
        _ = r.hit(s, if (i % 2 == 0) r.t.hosts[1].address else at(@intCast(i)), x[0..len]);
        _ = r.hit(c, if (i % 2 == 0) r.t.hosts[0].address else at(@intCast(i)), x[0..len]);
    }
    try testing.expectEqual(seen, h.stats.datagrams_received);
    try testing.expectEqual(rows, [2]usize{ s.routes.len, c.routes.len });
    // The answers are resets, as many as are allowed: ten.
    try testing.expectEqual(@as(u64, 10), s.stats().resets);
    // A reset token that is right but for one bit, from the right address.
    const mine = r.clientOf(n);
    const right = mine.remote_ids.slots[mine.remote_ids.current].token.?;
    for (0..128) |bit| {
        random.bytes(&x);
        x[0] = 0x41;
        x[44..60].* = right;
        x[44 + bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        _ = r.hit(c, r.t.hosts[0].address, x[0..60]);
        try testing.expect(!mine.isOver());
    }
    // Somebody who sees the connection ID can only make the connection drop what does not authenticate.
    for (0..1000) |_| {
        random.bytes(&x);
        x[0] = 0x41;
        @memcpy(x[1..9], h.local_ids.slots[0].cid.slice());
        try testing.expect(r.hit(s, r.t.hosts[1].address, x[0..100]) == null);
    }
    try testing.expect(!h.isOver());
    // Tokens: nothing guessed ever counts as proof.
    const sent = try r.initial(.{});
    const p = (try packet.parse(sent, .{ .short_dcid_len = 8 })).initial;
    var before: [1400]u8 = undefined;
    for ([_]usize{ token.retry_len, token.new_token_len, 1, 200 }) |len| for (0..50) |_| {
        const w = try packet.writeLong(&before, .{
            .version = .v1,
            .type = .initial,
            .dcid = p.dcid,
            .scid = p.scid,
            .token = blk: {
                random.bytes(x[0..len]);
                // The kinds that there are, first.
                x[0] = random.intRangeAtMost(u8, 0, 3);
                break :blk x[0..len];
            },
            .pn = 0,
            .pn_len = 1,
        });
        try packet.setLength(&before, w, 1200 - w.len);
        r.t.now += 20 * ms;
        const o = r.hit(s, at(77), before[0..1200]) orelse return error.Silent;
        switch (o) {
            .incoming => |id| {
                try testing.expect(s.incoming(id).?.validated == .no);
                s.ignore(id);
            },
            // One that says it is of a Retry and is not.
            .reply => |y| try testing.expect(len == token.retry_len and y.len < 200),
            .other_worker => unreachable,
        }
    };
    try r.t.run(5 * second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
}

test "attack: first connection IDs chosen to collide do not" {
    var r: Rig = try .init(.{ .server = blk: {
        var c = base;
        c.max_waiting = 2000;
        c.max_connections = 3000;
        c.retry_from.handshakes = 3000;
        break :blk c;
    } });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    // The same but for a few bits, all from one address, as somebody would who looks for a pattern.
    // The rows go to places that depend on a key drawn at the start.
    routes.test_steps = 0;
    keyedhash.test_compares = 0;
    var n: usize = 0;
    while (n < 1500) : (n += 1) {
        const x = r.copy(sent);
        std.mem.writeInt(u64, x[6..14], @as(u64, n) << @intCast(n % 40), .little);
        const o = r.hit(e, at(1), x) orelse continue;
        try testing.expect(o == .incoming);
    }
    const waiting = e.stats().waiting;
    try testing.expect(waiting > 1000);
    if (stats()) std.debug.print("{d} chosen names: {d} steps, {d} compares\n", .{ waiting, routes.test_steps, keyedhash.test_compares });
    // Two or three searches for each of 1500, through a table less than a tenth full.
    try testing.expect(routes.test_steps > 1500 and routes.test_steps < 10_000);
    try testing.expect(keyedhash.test_compares < 1500);
    // Another endpoint has another key: what collides here does not there.
    var q: Rig = try .init(.{ .seed = 2 });
    defer q.deinit();
    var same: usize = 0;
    for (0..1000) |i| {
        var name: [8]u8 = undefined;
        std.mem.writeInt(u64, &name, i, .little);
        same += @intFromBool(e.routes.ofFirst(&name, &at(1)) == q.server().routes.ofFirst(&name, &at(1)));
    }
    try testing.expect(same < 3);
}

test "attack: a client that names our connection ID of another one gets nowhere" {
    var r: Rig = try .init(.{ .clients = 2 });
    defer r.deinit();
    const e = r.server();
    const n = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const c = for (e.slots) |*x| {
        if (x.c) |y| break y;
    } else unreachable;
    // Its first Destination Connection ID is one of ours, so it goes to that connection, which drops it.
    const x = try r.initial(.{});
    @memcpy(x[6..14], c.local_cid.slice());
    const dropped = c.stats.dropped_address;
    try testing.expect(r.hit(e, r.t.hosts[2].address, x) == null);
    try testing.expectEqual(dropped + 1, c.stats.dropped_address);
    try testing.expectEqual(@as(u32, 1), e.stats().connections);
    try testing.expect(!c.isOver() and !r.clientOf(n).isOver());
}

test "attack: connection IDs retired as fast as they come cost as many frames, and no memory" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const n = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const c = for (e.slots) |*x| {
        if (x.c) |y| break y;
    } else unreachable;
    const rows = e.routes.len;
    const live = e.inUse();
    const first = c.local_ids.next;
    var frames: usize = 0;
    for (0..200) |_| {
        var made: [2048]u8 = undefined;
        // Every one but that the packet is addressed to.
        const mine = r.clientOf(n);
        const used = c.local_ids.find(mine.remote_ids.cid().slice()).?;
        var list: [4]@import("frame.zig").Frame = undefined;
        var k: usize = 0;
        for (&c.local_ids.slots) |*s| if (s.state == .active and s.seq != used) {
            list[k] = .{ .retire_connection_id = s.seq };
            k += 1;
        };
        frames += k;
        const calls = e.count.calls;
        try testing.expect(r.hit(e, r.t.hosts[1].address, try duo.Duo.forgeOf(mine, r.t.now, &made, list[0..k], .{})) == null);
        try testing.expect(e.count.calls <= calls + 1);
        try testing.expectEqual(rows, e.routes.len);
    }
    try testing.expectEqual(@as(usize, 600), frames);
    try testing.expectEqual(@as(u62, 600), c.local_ids.next - first);
    try testing.expect(!c.isOver());
    try testing.expect(e.inUse() <= live + 4096);
    // All it has got is four, whatever it was told before.
    try testing.expectEqual(@as(usize, 5), e.routes.len);
}

/// The client of `n` sends more than any window on three streams.
fn upload(r: *Rig, n: u32) !void {
    const bytes: [100_000]u8 = @splat('u');
    for (0..3) |_| {
        const id = try r.clientOf(n).openStream(.uni);
        _ = try r.clientOf(n).write(id, &bytes);
    }
}

/// What both ends of one connection have to say, without the applications of the town: what the server receives stays unread.
fn carry(r: *Rig, n: u32, h: endpoint.Handle) !void {
    const e = r.server();
    var out: [1500]u8 = undefined;
    for (0..60) |_| {
        r.t.now += 2 * ms;
        // Everybody who asked for a turn has it: that is when the endpoint looks at what it holds.
        while (e.next(r.t.now)) |_| {}
        const c = r.clientOf(n);
        c.handleTimeout(r.t.now);
        while (try r.transmit(n)) |bytes| _ = r.hit(e, r.t.hosts[1].address, bytes);
        const s = e.get(h) orelse return;
        s.handleTimeout(r.t.now);
        while (s.transmit(r.t.now, &out, 1)) |x| c.receive(r.t.now, .{ .local = c.path.local, .remote = c.path.remote, .bytes = out[0..x.len] });
    }
}

test "attack: peers that send what nobody reads and close do not have a live connection closed for it" {
    var c = base;
    c.ceiling = .{ .octets = 2 << 20 };
    var r: Rig = try .init(.{ .server = c });
    defer r.deinit();
    const e = r.server();
    const peers = 24;
    var clients: [peers]u32 = undefined;
    var handles: [peers]endpoint.Handle = undefined;
    // All first, so that each is told a window while memory is free.
    for (&clients, &handles, 0..) |*n, *h, k| {
        n.* = try r.t.connect(0, .{ .stay = true });
        try r.t.run(100 * ms);
        h.* = .{ .index = @intCast(k), .generation = e.slots[k].generation };
    }
    try r.t.run(second);
    // The honest one: an upload that is read later.
    try upload(&r, clients[0]);
    try carry(&r, clients[0], handles[0]);
    const unread = e.get(handles[0]).?.streams.unread();
    try testing.expect(unread >= 150_000);
    for (clients[1..], handles[1..]) |n, h| {
        try upload(&r, n);
        try carry(&r, n, h);
        r.clientOf(n).close(0, "");
        try carry(&r, n, h);
        // Its owner hears of it, and is done.
        const s = e.get(h).?;
        while (s.event()) |ev| if (ev == .closed) break;
        s.close(0, "");
    }
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    try testing.expect(!e.get(handles[0]).?.isOver());
    try testing.expectEqual(unread, e.get(handles[0]).?.streams.unread());
}
