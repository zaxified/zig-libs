// SPDX-License-Identifier: MIT

//! `connection_paths.zig` step by step: a peer whose address changes, one that only looks, one that
//! copies the packets of another. Beside `connection_unit_test.zig`, whose tools it uses.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const duo = @import("sim/duo.zig");
const netmod = @import("sim/net.zig");
const real = @import("sim/real.zig");
const rigmod = @import("sim/rig.zig");
const frame = @import("frame.zig");
const connection = @import("connection.zig");
const paths = @import("connection_paths.zig");
const mtu = @import("connection_mtu.zig");
const ids = @import("connection_ids.zig");
const outbound = @import("connection_send.zig");
const proof = @import("sim/proof.zig");
const inbound = @import("connection_receive.zig");
const transport_params = @import("transport_params.zig");
const unit = @import("connection_unit_test.zig");
const Bench = unit.Bench;
const Connection = connection.Connection;
const Duo = duo.Duo;
const Address = quic.Address;
const ms = duo.ms;
const plain = unit.plain;
const request = unit.request;

const home = netmod.client_local[0];

/// The client's address with another port.
fn port(n: u16) Address {
    var a = home;
    a.setPort(a.getPort() + n);
    return a;
}

/// Another host.
fn host(n: u8) Address {
    var a = home;
    a.ip4.bytes[3] = 150 + n;
    return a;
}

fn at(c: *const Connection, a: Address) bool {
    return c.path.remote.eql(&a);
}

/// A packet of the client from `a`, with these frames.
fn say(d: *Duo, a: Address, frames: []const frame.Frame, pad_to: usize) !void {
    d.arrive(a, try d.forge(0, frames, .{ .pad_to = pad_to }));
}

fn change(d: *Duo) !void {
    const r = &d.client().remote_ids;
    const before = r.slots[r.current].seq;
    try testing.expect(r.use(r.spare().?) and r.giveUp(before));
}

/// Everything that came on a stream until now; how many octets.
fn read(c: *Connection, id: quic.StreamId) !usize {
    var n: usize = 0;
    while (true) {
        const x = try c.peek(id);
        if (x.bytes.len == 0) return n;
        n += x.bytes.len;
        c.consume(id, x.bytes.len);
    }
}

/// Every timer of the server until its validation is over, whatever it sends goes nowhere. How often it asked.
fn silence(d: *Duo) !u8 {
    const s = d.server();
    var asked: u8 = 0;
    for (0..200) |_| {
        _ = try d.send(1);
        asked = @max(asked, s.path.asked);
        d.lose(0);
        if (s.validation.ends_at == null) return asked;
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
    }
    return error.ValidationDoesNotEnd;
}

/// Nothing of a second path is left.
fn expectOnePath(c: *const Connection) !void {
    try testing.expect(c.side_paths == null and c.recovery.other == null);
    try testing.expect(c.validation.ends_at == null and !c.path.ask);
}

test "paths: a new port in the middle of a request: the server follows, proves it and goes on" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    unit.drain(s);
    const window = s.recovery.current.congestion.window();
    const id = s.remote_ids.current;
    const rtt = s.recovery.current.rtt;
    d.outside = port(1);
    _ = try request(d, 3000);
    _ = try d.send(0);
    try d.deliver(1);
    // At once, with what the path had, but not trusted yet.
    try testing.expect(at(s, port(1)) and !s.path.validated and s.notice() == null);
    try testing.expectEqual(port(1), s.peer().?);
    try testing.expect(s.side_paths != null and s.recovery.other == null);
    try testing.expectEqual(rtt.smoothed, s.recovery.current.rtt.smoothed);
    try d.settle();
    // The path before was asked too.
    try testing.expectEqual(@as(usize, 1), d.strays);
    try testing.expect(s.path.validated);
    try expectOnePath(s);
    try testing.expectEqual(port(1), s.notice().?.path_changed);
    try testing.expect(s.notice() == null);
    try testing.expect(s.recovery.current.congestion.window() >= window and s.remote_ids.current == id);
    try testing.expectEqual(@as(u64, 1), s.stats.paths_followed);
    try testing.expectEqual(@as(u64, 1), s.stats.paths_validated);
    try testing.expectEqual(@as(u64, 0), s.stats.glitches + d.client().stats.glitches);
    const stream = (try s.acceptStream(.bidi)).?;
    try testing.expectEqual(@as(usize, 3000), try read(s, stream));
    // And back again, which is an address like any other.
    d.outside = home;
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, home) and s.path.validated and s.stats.paths_validated == 2);
}

test "paths: a new host begins with a window and a round trip of its own" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    s.recovery.current.rtt.smoothed = 7 * ms;
    d.outside = host(0);
    d.client().ping_owed = true;
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(at(s, host(0)) and s.recovery.other != null);
    try testing.expect(s.recovery.current.rtt.smoothed != 7 * ms and s.recovery.other.?.rtt.smoothed == 7 * ms);
    try d.settle();
    try testing.expect(s.path.validated);
    try expectOnePath(s);
}

test "paths: another connection ID of ours is answered with another one of the peer" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const before = s.remote_ids.slots[s.remote_ids.current].seq;
    d.outside = host(0);
    try change(d);
    d.client().ping_owed = true;
    _ = try d.send(0);
    try d.deliver(1);
    const now = s.remote_ids.slots[s.remote_ids.current].seq;
    try testing.expect(at(s, host(0)) and now != before);
    // The one before stays while the path before may be needed.
    try testing.expect(s.remote_ids.cidOf(before) != null);
    try d.settle();
    try testing.expect(s.remote_ids.cidOf(before) == null and s.path.validated);
    try expectOnePath(s);
    // The client gives a new one for it, so the next move finds one.
    try d.wait(100 * ms);
    try testing.expect(s.remote_ids.spare() != null);
}

test "paths: without a spare connection ID of the peer nobody moves, and the connection goes on" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    for (&s.remote_ids.slots, 0..) |*x, i| if (i != s.remote_ids.current) {
        x.used = false;
    };
    try change(d);
    d.outside = host(0);
    d.client().ping_owed = true;
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(at(s, home) and s.path.validated and s.stats.paths_refused == 1);
    try expectOnePath(s);
    // The packet itself was processed. The client is where it was once more: as if nothing had been.
    d.outside = home;
    _ = try request(d, 100);
    try d.settle();
    try testing.expect(s.state == .confirmed and (try s.acceptStream(.bidi)) != null);
    // With the same one of ours it is followed: a NAT cannot be told to wait.
    d.outside = host(1);
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, host(1)) and s.path.validated);
}

test "paths: a peer whose own connection ID is empty is followed always" {
    for ([_]bool{ false, true }) |other_id| {
        var b: Bench = try .connected(.{ .world = undefined, .client_cid_len = 0 }, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        d.outside = host(0);
        if (other_id) try change(d);
        d.client().ping_owed = true;
        try d.settle();
        try testing.expect(at(s, host(0)) and s.path.validated and s.stats.paths_refused == 0);
        try expectOnePath(s);
        try testing.expectEqual(@as(usize, 0), s.remote_ids.cid().len);
        _ = try request(d, 100);
        try d.settle();
        try testing.expect((try s.acceptStream(.bidi)) != null);
    }
}

test "paths: the peer at its old address again wins against a copy of its packet" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    s.recovery.current.rtt.smoothed = 7 * ms;
    const window = s.recovery.current.congestion.window();
    try say(d, host(0), &.{.ping}, 0);
    try testing.expect(at(s, host(0)) and s.recovery.current.congestion.window() != 0);
    // It is asked at the old address too, and its answer comes with a packet that is no probe.
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(d.strays > 0);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(at(s, home) and s.path.validated);
    try testing.expectEqual(window, s.recovery.current.congestion.window());
    try testing.expectEqual(@as(u64, 7 * ms), s.recovery.current.rtt.smoothed);
    try expectOnePath(s);
    // Nobody was told of an address that was never proved.
    try testing.expect(s.stats.paths_validated == 0);
}

test "paths: who does not answer is asked again, and then the path before is taken again" {
    // Three times where the round trip is known, twice where it is not.
    for ([_]Address{ port(1), host(0) }, [_]u8{ 3, 2 }, [_]u64{ 3 * 999 * ms, 3 * (999 + 25) * ms }) |a, times, long| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const id = s.remote_ids.current;
        try say(d, a, &.{.ping}, 1200);
        const began = d.now;
        try testing.expectEqual(times, try silence(d));
        // Once at the old address.
        try testing.expectEqual(@as(u8, 1), s.path.asked);
        // RFC 9000 §8.2.4: three probe timeouts, and no less than of a path nobody has measured.
        try testing.expectEqual(long, d.now - began);
        try testing.expect(at(s, home) and s.path.validated and s.remote_ids.current == id);
        try testing.expect(s.stats.paths_failed == 1 and s.state == .confirmed);
        try expectOnePath(s);
        _ = try request(d, 5000);
        try d.settle();
        try testing.expectEqual(@as(usize, 5000), try read(s, (try s.acceptStream(.bidi)).?));
        // If it speaks from there again, it is followed again.
        d.outside = a;
        d.client().ping_owed = true;
        try d.settle();
        try testing.expect(at(s, a) and s.path.validated);
    }
}

test "paths: an idle timeout that only the slow path given up held off ends the connection with that path" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    s.idle_timeout = 1000 * ms;
    // The client speaks from another host: three probe timeouts of a path nobody has measured to prove it.
    try say(d, host(0), &.{.ping}, 1200);
    const began = d.now;
    const first = s.recovery.spaces[2].next;
    _ = try d.send(1);
    const last = s.recovery.spaces[2].next - 1;
    d.lose(0);
    try testing.expectEqual(@as(?u64, began + 3 * (999 + 25) * ms), s.validation.ends_at);
    while (s.nextTimeout().? < began + 2000 * ms) {
        d.now = s.nextTimeout().?;
        s.handleTimeout(d.now);
        _ = try d.send(1);
        d.lose(0);
    }
    // Two seconds later the questions are acknowledged from there, and not answered: a round trip of two
    // seconds, so three probe timeouts of that path are 18 s and the idle timeout of one second waits for them.
    d.now = began + 2000 * ms;
    try say(d, host(0), &.{.{ .ack = .{ .largest = @intCast(last), .delay = 0, .first_range = @intCast(last - first) } }}, 0);
    try testing.expect(s.recovery.probeTimeout() > 6000 * ms);
    try testing.expect(s.state == .confirmed and s.nextTimeout().? <= s.validation.ends_at.?);

    // The proof fails and the path before is taken again, where three probe timeouts are short: the second
    // of silence is over by then, and the connection with it, in the same call.
    for (0..20) |_| {
        if (s.validation.ends_at == null) break;
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        _ = try d.send(1);
        d.lose(0);
    }
    try testing.expectEqual(began + 3 * (999 + 25) * ms, d.now);
    try testing.expectEqual(@as(u64, 1), s.stats.paths_failed);
    try testing.expect(s.isOver() and s.closed == .idle_timeout);
    if (s.nextTimeout()) |t| try testing.expect(t > d.now);
}

test "paths: what went to an address that is given up goes to the one before at once" {
    for ([_]Address{ port(1), host(0) }) |a| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const id = try request(d, 10);
        try d.settle();
        try say(d, a, &.{.ping}, 1200);
        try testing.expect(at(s, a));
        // A file, as much of it as three times what came from there, and none of it arrives.
        const chunk: [2000]u8 = @splat('a');
        try testing.expectEqual(chunk.len, try s.write(id, &chunk));
        _ = try d.send(1);
        d.lose(0);
        try testing.expect(!s.streams.wantsWrite());
        // One packet of the client from where it was, and all of it is on its way, before any answer.
        try say(d, home, &.{.ping}, 0);
        try testing.expect(at(s, home) and s.streams.wantsWrite());
        _ = try d.send(1);
        try d.deliver(0);
        try testing.expectEqual(chunk.len, try read(d.client(), id));
        try testing.expect(s.stats.packets_lost == 0);
    }
}

test "paths: who sends copies from a new address each time gets no more time by it" {
    for ([_]bool{ false, true }) |ports| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const from = d.now;
        // Nothing the server sends arrives. After twice the time of one proof it is back, whatever came until then.
        var n: u16 = 0;
        while (s.stats.paths_failed == 0) : (n += 1) {
            try say(d, if (ports) port(1 + n) else host(@intCast(n)), &.{.ping}, 0);
            try testing.expect(!at(s, home) and s.path.remote.eql(&(if (ports) port(1 + n) else host(@intCast(n)))));
            _ = try d.send(1);
            d.lose(0);
            d.now = @min(d.now + 400 * ms, s.validation.ends_at.?);
            s.handleTimeout(d.now);
        }
        try testing.expect(at(s, home) and d.now - from <= 2 * 3 * (999 + 25) * ms and n >= 14);
        // And the next one has all of its time.
        try say(d, port(100), &.{.ping}, 0);
        try testing.expect(s.validation.ends_at.? >= d.now + 2990 * ms);
        d.outside = port(100);
        try d.wait(500 * ms);
        try testing.expect(s.stats.paths_validated == 1 and at(s, port(100)));
    }
}

test "paths: a second change just before the end of the first proof leaves time to ask twice" {
    for ([_]Address{ port(1), host(1) }, [_]Address{ port(2), host(2) }) |first, second| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        try say(d, first, &.{.ping}, 60);
        const last = s.validation.ends_at.? - ms;
        while (d.now < last) {
            _ = try d.send(1);
            d.lose(0);
            d.now = @min(last, @max(d.now, s.nextTimeout().?));
            s.handleTimeout(d.now);
        }
        try testing.expect(at(s, first));
        // The last thing the client says. The first question is lost, and only the second one arrives.
        d.outside = second;
        try say(d, second, &.{.ping}, 60);
        for (1..3) |k| {
            while (true) {
                _ = try d.send(1);
                if (s.path.asked == k) break;
                d.lose(0);
                d.now = @max(d.now, s.nextTimeout().?);
                s.handleTimeout(d.now);
                try testing.expect(at(s, second));
            }
            if (k == 1) d.lose(0);
        }
        try d.deliver(0);
        try d.settle();
        try testing.expect(at(s, second) and s.path.validated and s.stats.paths_failed == 0);
    }
}

test "paths: a late answer from the path before does not put it to the proof again" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    unit.drain(s);
    try say(d, host(0), &.{.ping}, 1200);
    const side = s.side_paths.?;
    const p = &side.slots[side.fallback.?].?;
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(p.asked == 1);
    const answer = paths.challenge(s, p.first_asked);
    // The peer at its old address says something else first.
    try say(d, home, &.{.ping}, 0);
    try testing.expect(at(s, home) and s.path.validated);
    try expectOnePath(s);
    try say(d, home, &.{.{ .path_response = answer }}, 0);
    try expectOnePath(s);
    // And then is silent for long: an address that was proved, and no other to go to, is not lost by it.
    const from = d.now;
    while (d.now - from < 8000 * ms) {
        _ = try d.send(1);
        d.lose(0);
        d.now = @min(from + 8000 * ms, @max(d.now, s.nextTimeout() orelse from + 8000 * ms));
        s.handleTimeout(d.now);
    }
    try testing.expect(!s.isOver() and at(s, home) and s.stats.paths_validated == 0 and s.stats.glitches == 0 and s.notice() == null);
}

test "paths: an address that only probed, with the connection ID in use, does not keep it from being changed" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const question: frame.Frame = .{ .path_challenge = @splat(7) };
    try say(d, port(9), &.{question}, 1200);
    try d.settle();
    const first = s.remote_ids.slots[s.remote_ids.current].seq;
    const i = for (&s.side_paths.?.slots, 0..) |*slot, i| {
        if (slot.*) |*p| if (p.remote.eql(&port(9))) break i;
    } else return error.NotKnown;
    try testing.expectEqual(first, s.side_paths.?.slots[i].?.theirs);
    for (0..20) |k| {
        try change(d);
        try say(d, host(@intCast(k)), &.{.ping}, 1200);
        try testing.expect(at(s, host(@intCast(k))));
        _ = try silence(d);
        try testing.expect(at(s, home));
        d.client().ping_owed = true;
        try d.wait(100 * ms);
        // It is there all the time, and what is said to it carries one that is in use.
        try testing.expectEqual(s.remote_ids.slots[s.remote_ids.current].seq, s.side_paths.?.slots[i].?.theirs);
        try expectSideIds(s);
    }
    try testing.expect(s.remote_ids.slots[s.remote_ids.current].seq != first);
    try say(d, port(9), &.{question}, 1200);
    try testing.expectEqual(port(9), s.transmit(d.now, &d.out, 10).?.remote);
    try testing.expectEqual(@as(u64, 0), s.stats.paths_refused);
}

test "paths: a hundred moves that fail, each with a connection ID of its own, and then one that does not" {
    // With as many connection IDs as we take, and with two.
    for ([_]u62{ ids.max_remote, 2 }) |given| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        d.client().peer_active_cids = given;
        for (0..100) |i| {
            try change(d);
            const a = host(@intCast(i));
            const taken = s.remote_ids.spare().?;
            try say(d, a, &.{.ping}, 1200);
            try testing.expect(at(s, a) and s.remote_ids.slots[s.remote_ids.current].seq == taken);
            _ = try silence(d);
            try testing.expect(at(s, home) and s.path.validated);
            // Never one that went to that address.
            try testing.expect(s.remote_ids.cidOf(taken) == null);
            d.client().ping_owed = true;
            try d.wait(100 * ms);
            try testing.expect(s.state == .confirmed and d.client().state == .confirmed);
            try testing.expect(s.remote_ids.gone_count < ids.max_gone - 2);
        }
        try change(d);
        d.outside = host(101);
        d.client().ping_owed = true;
        try d.settle();
        try testing.expect(at(s, host(101)) and s.path.validated);
        try testing.expectEqual(@as(u64, 0), s.stats.paths_refused + s.stats.glitches + d.client().stats.glitches);
        try testing.expectEqual(@as(u64, 100), s.stats.paths_failed);
        try expectSideIds(s);
    }
}

test "paths: a peer that acknowledges no retirement is not followed any more, and nothing else happens to it" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    // It gives connection IDs, one after the other, says it has moved each time, and nothing we say arrives.
    const r = &d.client().remote_ids;
    const here = r.slots[r.current].seq;
    const there = r.spare().?;
    var next: u62 = ids.max_remote;
    for (0..40) |i| {
        for (&s.remote_ids.slots) |*x| if (!x.used) {
            try testing.expect(r.use(here));
            try give(d, next, 0);
            next += 1;
            break;
        };
        try testing.expect(r.use(there));
        try say(d, host(@intCast(i)), &.{.ping}, 1200);
        if (s.validation.ends_at != null) _ = try silence(d);
        try testing.expect(!s.isOver() and at(s, home));
    }
    try testing.expectEqual(@as(usize, ids.max_retiring - 1), retiring(s));
    try testing.expectEqual(@as(u64, ids.max_retiring - 1), s.stats.paths_followed);
    try testing.expectEqual(@as(u64, 41 - ids.max_retiring), s.stats.paths_refused);
}

/// The peer gives a connection ID, and retires those below `under`.
fn give(d: *Duo, sequence: u62, under: u62) !void {
    const cid: [8]u8 = @splat(@intCast(100 + sequence));
    try say(d, home, &.{.{ .new_connection_id = .{ .sequence = sequence, .retire_prior_to = under, .cid = &cid, .reset_token = @splat(@intCast(100 + sequence)) } }}, 0);
}

fn retiring(c: *const Connection) usize {
    var n: usize = 0;
    for (&c.remote_ids.retiring) |*x| n += @intFromBool(x.state != .free);
    return n;
}

test "paths: with half of the retirements not acknowledged the peer may retire everything it has given" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    unit.drain(s);
    const r = &d.client().remote_ids;
    const here = r.slots[r.current].seq;
    const there = r.spare().?;
    var next: u62 = ids.max_remote;
    for (0..ids.max_retiring - ids.max_remote) |i| {
        try testing.expect(r.use(there));
        try say(d, host(@intCast(i)), &.{.ping}, 1200);
        try testing.expect(at(s, host(@intCast(i))));
        _ = try silence(d);
        try testing.expect(r.use(here));
        // All places are taken again.
        try give(d, next, 0);
        next += 1;
    }
    try testing.expectEqual(@as(usize, ids.max_retiring - ids.max_remote), retiring(s));
    for (&s.remote_ids.slots) |*x| try testing.expect(x.used);
    // The path in use has kept its connection ID, though the list of those given up is half full.
    try testing.expectEqual(@as(u62, 0), s.remote_ids.slots[s.remote_ids.current].seq);
    try give(d, next, next);
    try testing.expect(!s.isOver() and at(s, home));
    try testing.expectEqual(next, s.remote_ids.slots[s.remote_ids.current].seq);
    try testing.expectEqual(@as(usize, ids.max_retiring), retiring(s));
    try expectOnePath(s);
}

test "paths: a spoofed address gets no more than three times what came from it" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try request(d, 10);
    try d.settle();
    // The server has much to say.
    const chunk: [4096]u8 = @splat('a');
    for (0..10) |_| _ = try s.write(id, &chunk);
    for ([_]usize{ 30, 45, 71, 400, 1200 }, 0..) |size, i| {
        const victim = host(@intCast(i));
        const bytes = try d.forge(0, &.{.ping}, .{ .pad_to = size });
        const paid = bytes.len;
        d.arrive(victim, bytes);
        try testing.expect(at(s, victim));
        var got: usize = 0;
        for (0..60) |_| {
            _ = try d.send(1);
            for (d.queue[0].items) |x| {
                if (x.outside.eql(&victim)) got += x.bytes.len;
            }
            d.lose(0);
            if (s.validation.ends_at == null) break;
            d.now = @max(d.now, s.nextTimeout().?);
            s.handleTimeout(d.now);
        }
        try testing.expect(s.validation.ends_at == null and at(s, home));
        try testing.expect(got <= 3 * paid);
        // Something may go to who has paid for a challenge.
        try testing.expect((got > 0) == (3 * paid >= 72));
    }
}

test "paths: an address that has not paid for a full datagram is proved by a small one, its size after" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    d.outside = host(0);
    d.client().ping_owed = true;
    _ = try d.send(0);
    try testing.expect(d.queue[1].items[0].bytes.len < 100);
    try d.deliver(1);
    try testing.expect(s.path.budget() < 300);
    _ = try d.send(1);
    for (d.queue[0].items) |x| if (x.outside.eql(&host(0))) try testing.expect(x.bytes.len < 300);
    try d.deliver(0);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.path.validated and s.validation.ends_at != null and s.stats.paths_validated == 0);
    _ = try d.send(1);
    try testing.expectEqual(@as(usize, 1200), d.queue[0].items[0].bytes.len);
    try d.deliver(0);
    try d.settle();
    try testing.expect(s.stats.paths_validated == 1);
    try expectOnePath(s);
}

test "paths: once an address is proved, what comes from it and goes to it is counted as unproved no more" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    d.outside = host(0);
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, host(0)) and s.path.validated);
    const received = s.stats.unproved_octets_received;
    const sent = s.stats.unproved_octets_sent;
    try testing.expect(received != 0 and sent != 0);
    _ = try request(d, 3000);
    try d.settle();
    try testing.expectEqual(received, s.stats.unproved_octets_received);
    try testing.expectEqual(sent, s.stats.unproved_octets_sent);
}

test "paths: what is kept of a small allowance pays for the questions to come, and no more" {
    var server = plain;
    server.unproved_factor = 1;
    var b: Bench = try .connected(plain, server);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try request(d, 10);
    try d.settle();
    const chunk: [4096]u8 = @splat('a');
    for (0..4) |_| _ = try s.write(id, &chunk);
    try say(d, host(1), &.{.ping}, 1200);
    _ = try d.send(1);
    try testing.expect(s.path.asked == 1);
    // Two more questions may follow on a path nobody has measured: their octets stay, and everything else is data.
    const each = paths.askReserve(s);
    try testing.expect(each < paths.challenge_size);
    try testing.expectEqual(2 * each - s.path.overhead, s.path.budget());
}

test "paths: data leaves room for the challenges that may have to be repeated" {
    // So many are sent there: three where the round trip is known, two where it is not.
    for ([_]Address{ port(1), host(1) }, [_]usize{ 3, 2 }) |a, last| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const id = try request(d, 10);
        try d.settle();
        const chunk: [4096]u8 = @splat('a');
        for (0..4) |_| _ = try s.write(id, &chunk);
        // Its client waits in silence at the new address, and what goes there is lost, but for the last challenge.
        d.outside = a;
        try say(d, a, &.{.ping}, 460);
        for (1..last + 1) |k| {
            for (0..20) |_| {
                _ = try d.send(1);
                if (s.path.asked == k) break;
                d.lose(0);
                d.now = @max(d.now, s.nextTimeout().?);
                s.handleTimeout(d.now);
            }
            try testing.expect(at(s, a) and s.path.asked == k and s.path.sent <= 3 * 460);
            if (k != last) d.lose(0);
        }
        try d.deliver(0);
        try d.settle();
        try testing.expect(at(s, a) and s.path.validated and s.stats.paths_failed == 0);
    }
}

test "paths: a challenge to the address before, sent late, does not take a number of the one in use" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    d.outside = port(1);
    try say(d, port(1), &.{.ping}, 1200);
    // The address before has nothing left of what it may get, so its challenge waits.
    const side = s.side_paths.?;
    const p = &side.slots[side.fallback.?].?;
    p.ask = false;
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(s.path.asked == 1 and p.asked == 0);
    p.ask = true;
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(s.path.asked == 1 and p.asked == 1);
    // The second one arrives, and its answer is known.
    while (s.path.asked == 1) {
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        _ = try d.send(1);
    }
    try d.deliver(0);
    try d.settle();
    try testing.expect(at(s, port(1)) and s.path.validated and s.stats.paths_validated == 1);
    try testing.expectEqual(@as(u64, 0), s.stats.glitches);
    try expectOnePath(s);
}

test "paths: session tickets do not take the place of the challenge" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    // New tickets, or old ones that were lost: more than an address that is not proved may get.
    const tickets: [900]u8 = @splat(4);
    _ = try s.crypto.out.write(s.pool, &tickets, tickets.len);
    try say(d, port(1), &.{.ping}, 60);
    _ = try d.send(1);
    try testing.expect(s.path.asked == 1 and s.path.sent <= 180);
    // And there is enough for a second one.
    d.lose(0);
    while (s.path.asked != 2) {
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        _ = try d.send(1);
        try testing.expect(s.validation.ends_at != null);
        d.lose(0);
        if (s.path.budget() < paths.challenge_size) break;
    }
    try testing.expectEqual(@as(u8, 2), s.path.asked);
}

test "paths: a proof that comes by a third address lets the probe timeout run again" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try request(d, 10);
    try d.settle();
    const chunk: [4096]u8 = @splat('a');
    for (0..4) |_| _ = try s.write(id, &chunk);
    try say(d, host(1), &.{.ping}, 460);
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(s.path.asked == 1 and s.recovery.current.in_flight != 0);
    // Older than what comes after it, so it moves nobody.
    const answer = try testing.allocator.dupe(u8, try d.forge(0, &.{.{ .path_response = paths.challenge(s, s.path.first_asked) }}, .{}));
    defer testing.allocator.free(answer);
    try say(d, host(1), &.{.ping}, 0);
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(s.recovery.amplification_blocked);
    d.arrive(host(2), answer);
    try testing.expect(at(s, host(1)) and s.path.validated);
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(!s.recovery.amplification_blocked and s.recovery.timer != null);
}

test "paths: where the connection began a challenge needs no room for a full datagram" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try begunUnproved(d);
    try testing.expect(s.path.began and s.path.ask);
    s.path.sent = 3 * s.path.received - 500;
    _ = try d.send(1);
    try testing.expect(s.path.asked == 1 and s.path.budget() < 500);
    // And its client, who waits in silence, answers.
    try d.deliver(0);
    try d.settle();
    try testing.expect(at(s, home) and s.path.validated);
}

test "paths: a probe is answered where it came from, and moves nobody" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try say(d, host(0), &.{.{ .path_challenge = @splat(7) }}, 1200);
    try testing.expect(at(s, home) and s.path.answer == null and s.stats.paths_followed == 0);
    const t = s.transmit(d.now, &d.out, 10).?;
    try testing.expectEqual(host(0), t.remote);
    try testing.expectEqual(@as(usize, 1200), t.len);
    // Nobody waits for an ACK of it, and there is no second one.
    try testing.expect(s.transmit(d.now, &d.out, 10) == null and s.recovery.current.in_flight == 0);
    // The client sees the answer to a question it never asked: that is one glitch, and no more.
    d.hit(0, d.out[0..t.len]);
    try testing.expectEqual(@as(u64, 1), d.client().stats.glitches);
    // A short one gets three times its size at most.
    try say(d, host(0), &.{.{ .path_challenge = @splat(8) }}, 0);
    try say(d, host(1), &.{.{ .path_challenge = @splat(9) }}, 0);
    var small: usize = 0;
    while (s.transmit(d.now, &d.out, 10)) |x| {
        if (x.remote.eql(&host(1))) small = x.len;
    }
    try testing.expect(small >= 72 and small < 3 * 60);
    // Then it moves there, and what is known of it holds.
    d.outside = host(0);
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, host(0)) and s.path.validated);
    try expectOnePath(s);
}

test "paths: so many addresses at once, and not one more" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const before = s.remote_ids;
    for (0..40) |i| {
        try say(d, host(@intCast(i)), &.{.{ .path_challenge = @splat(@intCast(i)) }}, 200);
        var n: usize = 0;
        for (&s.side_paths.?.slots) |*x| n += @intFromBool(x.* != null);
        try testing.expect(n == @min(i + 1, paths.max_paths - 1));
        if (i % 3 == 0) _ = s.transmit(d.now, &d.out, 1);
    }
    // The same one of ours each time: so the peer's did not go either.
    try testing.expectEqual(before.current, s.remote_ids.current);
    try testing.expectEqual(before.retired_below, s.remote_ids.retired_below);
    // With another one of ours each address takes one of the peer's, and gives it back when it goes.
    try change(d);
    for (0..40) |i| {
        try say(d, host(@intCast(i)), &.{.{ .path_challenge = @splat(@intCast(i)) }}, 200);
        try testing.expect(!s.isOver());
        try d.settle();
    }
    try testing.expect(s.state == .confirmed and d.client().state == .confirmed);
}

test "paths: a peer that jumps from address to address is followed so often in a round trip, then not, then again" {
    for ([_]bool{ false, true }) |ports| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        s.recovery.current.rtt.smoothed = 50 * ms;
        for (1..31) |i| try say(d, if (ports) port(@intCast(i)) else host(@intCast(i)), &.{.ping}, 100);
        try testing.expectEqual(@as(u64, paths.free_moves), s.stats.paths_followed);
        try testing.expectEqual(@as(u64, 30 - paths.free_moves), s.stats.paths_refused);
        try testing.expect(at(s, if (ports) port(paths.free_moves) else host(paths.free_moves)));
        // Nothing is known of the round trip to another host.
        d.now += s.recovery.current.rtt.smoothed;
        const last = if (ports) port(60) else host(60);
        try say(d, last, &.{.ping}, 100);
        try testing.expect(at(s, last));
        // The address that was proved is the one to go back to, however many came after it.
        try say(d, home, &.{.ping}, 0);
        try testing.expect(at(s, home) and s.path.validated);
        try expectOnePath(s);
    }
}

test "paths: thousands of ports, in one round trip and in many: what is kept for them does not grow" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    var count: rigmod.Counting = .{ .child = testing.allocator };
    defer count.deinit();
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .allocators = .{ null, count.allocator() } });
    defer d.deinit();
    try d.connect();
    const s = d.server();
    const id = try request(d, 10);
    try d.settle();
    // A window full of data is under way.
    const chunk: [4096]u8 = @splat('a');
    for (0..10) |_| _ = try s.write(id, &chunk);
    _ = try d.send(1);
    d.lose(0);
    const window = s.recovery.current.congestion.window();
    const most = 2 * window + (paths.free_moves + 1) * s.max_datagram;
    const active = s.recovery.active;
    var in_flight = s.recovery.current.in_flight;
    var held: usize = 0;
    try testing.expect(in_flight > window / 4);

    // All at once: eight are followed, and the others leave nothing behind.
    var a = home;
    for (0..1000) |i| {
        a.setPort(@intCast(2000 + i));
        try say(d, a, &.{.ping}, 40);
        if (i == paths.free_moves) held = count.live;
    }
    try testing.expectEqual(held, count.live);
    try testing.expect(s.stats.paths_followed == paths.free_moves and s.stats.paths_refused == 1000 - paths.free_moves);
    try testing.expectEqual(in_flight, s.recovery.current.in_flight);

    // Eight in each round trip, for 250 of them.
    s.recovery.current.rtt.smoothed = ms;
    var home_got: usize = 0;
    for (0..2000) |i| {
        if (i % paths.free_moves == 0) d.now += ms;
        a.setPort(@intCast(4000 + i));
        const size = 40 + i % 200;
        try say(d, a, &.{.ping}, size);
        try testing.expect(at(s, a) and !s.path.validated);
        // The limit begins anew with each: nothing is left of what came from the port before.
        try testing.expect(s.path.received == size and s.path.sent == 0);
        // Now and then without an answer in between.
        if (i % 3 != 0) {
            _ = try d.send(1);
            var got: usize = 0;
            for (d.queue[0].items) |x| {
                if (x.outside.eql(&a)) got += x.bytes.len else {
                    try testing.expectEqual(home, x.outside);
                    home_got += 1;
                }
            }
            d.lose(0);
            try testing.expect(got <= 3 * size and got == s.path.sent);
        }
        // One address to go back to, one proof, and nobody walks over what is under way.
        const side = s.side_paths.?;
        var known: usize = 0;
        for (&side.slots) |*slot| known += @intFromBool(slot.* != null);
        try testing.expect(known == 1 and side.slots[side.fallback.?].?.remote.eql(&home));
        try testing.expect(s.path.asked <= 1 and s.recovery.other == null and s.recovery.active == active);
        // Challenges go beside the window, but not for ever: nobody has acknowledged one.
        try testing.expect(s.recovery.current.in_flight >= in_flight and s.recovery.current.in_flight <= most);
        in_flight = s.recovery.current.in_flight;
        if (i == 999) held = count.live;
    }
    try testing.expectEqual(held, count.live);
    try testing.expectEqual(@as(usize, 1), home_got);
    try testing.expect(s.stats.paths_refused == 1000 - paths.free_moves);
    // The last one has not been asked: too much is under way. Its client is there and says nothing. What is under way
    // is given up for lost, the challenge goes out, and the address is proved.
    try testing.expect(s.path.ask and s.path.asked == 0 and in_flight > 2 * window);
    // And one more, whose packet is the smallest there is: it pays for a challenge and not for an ACK before it.
    d.now += ms;
    a.setPort(9000);
    try say(d, a, &.{.ping}, 0);
    _ = try d.send(1);
    try testing.expect(at(s, a) and s.path.received < 34 and s.path.sent == 0 and s.path.ask);
    d.outside = a;
    const began = d.now;
    while (s.path.asked == 0) {
        d.lose(0);
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        _ = try d.send(1);
    }
    try testing.expect(s.path.sent <= 3 * s.path.received and d.now - began < 1000 * ms);
    try d.deliver(0);
    try d.settle();
    try testing.expect(at(s, a) and s.path.validated and s.stats.paths_failed == 0);
    try expectOnePath(s);
}

test "paths: a copy from another port, before the packet or after it, does not keep the peer from its own" {
    const Answer = enum { probes_only, with_an_ack, nothing };
    for ([_]bool{ true, false }) |first| for (std.enums.values(Answer)) |answer| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const began = d.now;
        d.client().ping_owed = true;
        _ = try d.send(0);
        try testing.expectEqual(@as(usize, 1), d.queue[1].items.len);
        const copy = try testing.allocator.dupe(u8, d.queue[1].items[0].bytes);
        defer testing.allocator.free(copy);
        if (first) d.arrive(port(1), copy);
        try d.deliver(1);
        if (!first) {
            // It was read already: it moves nobody and costs nothing.
            d.arrive(port(1), copy);
            try testing.expect(at(s, home) and s.path.validated and s.stats.paths_followed == 0);
            try expectOnePath(s);
            continue;
        }
        // The packet itself is the duplicate now, and does not bring the path back.
        try testing.expect(at(s, port(1)) and !s.path.validated and s.stats.packets_received != 0);
        switch (answer) {
            .with_an_ack => {
                // It is asked at its own port too; the answer acknowledges, so it is no probe.
                _ = try d.send(1);
                try d.deliver(0);
                _ = try d.send(0);
                try d.deliver(1);
                try testing.expect(d.now == began);
            },
            .probes_only, .nothing => {
                _ = try d.send(1);
                if (answer == .probes_only) {
                    const side = s.side_paths.?;
                    const p = &side.slots[side.fallback.?].?;
                    try testing.expect(p.remote.eql(&home) and p.asked == 1);
                    try say(d, home, &.{.{ .path_response = paths.challenge(s, p.first_asked) }}, 0);
                    // It is there, but says no more than that.
                    try testing.expect(at(s, port(1)));
                }
                d.lose(0);
                _ = try silence(d);
                try testing.expectEqual(@as(u64, 3 * 999 * ms), d.now - began);
            },
        }
        try testing.expect(at(s, home) and s.path.validated);
        try expectOnePath(s);
        _ = try request(d, 5000);
        try d.settle();
        try testing.expectEqual(@as(usize, 5000), try read(s, (try s.acceptStream(.bidi)).?));
    };
}

test "paths: an old packet moves nobody" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    d.client().ping_owed = true;
    _ = try d.send(0);
    const late = d.queue[1].items[0].bytes;
    d.queue[1].clearRetainingCapacity();
    defer testing.allocator.free(late);
    d.outside = port(1);
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, port(1)) and s.path.validated);
    d.arrive(home, late);
    try testing.expect(at(s, port(1)));
    try expectOnePath(s);
    // What was read once is not read again, from wherever.
    d.client().ping_owed = true;
    _ = try d.send(0);
    const copy = try testing.allocator.dupe(u8, d.queue[1].items[0].bytes);
    defer testing.allocator.free(copy);
    try d.deliver(1);
    const got = s.stats.packets_received;
    d.arrive(host(0), copy);
    try testing.expect(at(s, port(1)) and s.stats.packets_received == got);
    try testing.expectEqual(null, s.side_paths);
}

test "paths: without migration another host is not followed and hears nothing, another port is" {
    for ([_]bool{ false, true }) |migration| {
        var with = plain;
        with.config.migration = migration;
        var b: Bench = try .connected(plain, with);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        try testing.expectEqual(!migration, d.client().peer_no_migration);
        const got = s.stats.datagrams_received;
        d.arrive(host(0), try d.forge(0, &.{.ping}, .{ .pad_to = 1200 }));
        try testing.expectEqual(migration, at(s, host(0)));
        if (migration) continue;
        try testing.expect(at(s, home) and s.path.validated and s.side_paths == null and s.stats.dropped_address == 1);
        try testing.expectEqual(got, s.stats.datagrams_received);
        try testing.expectEqual(@as(usize, 0), try d.send(1));
        // Nor is a question answered there.
        d.arrive(host(0), try d.forge(0, &.{.{ .path_challenge = @splat(7) }}, .{ .pad_to = 1200 }));
        try testing.expect(s.side_paths == null and try d.send(1) == 0 and s.stats.dropped_address == 2);
        // A NAT that forgot.
        d.outside = port(1);
        d.client().ping_owed = true;
        try d.wait(1000 * ms);
        try testing.expect(at(s, port(1)) and s.path.validated and s.stats.paths_validated == 1);
        // And its host is the one that counts from there on.
        d.arrive(host(0), try d.forge(0, &.{.ping}, .{ .pad_to = 1200 }));
        try testing.expect(at(s, port(1)) and !s.isOver());
    }
}

test "paths: the address a client is counted against is the first it proved, from the end of the handshake on" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try testing.expect(s.provedAddress() == null);
    try d.connect();
    try testing.expectEqual(home, s.provedAddress().?);
    d.outside = port(1);
    try say(d, port(1), &.{.ping}, 1200);
    try testing.expectEqual(home, s.provedAddress().?);
    try d.wait(3000 * ms);
    try testing.expect(at(s, port(1)) and s.path.validated);
    try testing.expectEqual(home, s.provedAddress().?);
}

/// A server whose client ended the handshake from another port than it began at, and has proved neither.
fn unprovedAnywhere(timeout_ms: u32) !Bench {
    var server = plain;
    server.config.handshake_timeout_ms = timeout_ms;
    var b = try heard(server);
    errdefer b.deinit();
    const d = b.d;
    const s = d.server();
    d.outside = port(1);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.state == .confirmed and at(s, port(1)) and !s.path.validated and s.provedAddress() == null);
    return b;
}

/// A second in which nothing that the server sends arrives.
fn deafSecond(d: *Duo) !void {
    const s = d.server();
    const end = d.now + 1000 * ms;
    while (!s.isOver()) {
        _ = try d.send(1);
        d.lose(0);
        const t = s.nextTimeout() orelse end;
        if (t > end) break;
        d.now = @max(d.now, t);
        s.handleTimeout(d.now);
    }
    if (!s.isOver()) d.now = end;
}

test "paths: a client that proves none of its addresses has as long as for the handshake, wherever it goes" {
    for ([_]u32{ 10_000, 25_000, 0 }) |timeout_ms| {
        errdefer std.debug.print("timeout {d}\n", .{timeout_ms});
        var b = try unprovedAnywhere(timeout_ms);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const start = d.now;
        // It speaks from its two ports in turn, so each begins its time anew, and answers no question.
        for (0..60) |i| {
            try deafSecond(d);
            if (s.isOver()) break;
            try say(d, if (i % 2 == 0) home else port(1), &.{.ping}, 0);
        }
        try testing.expect(s.provedAddress() == null);
        if (timeout_ms == 0) {
            try testing.expect(!s.isOver() and d.now - start == 60_000 * ms);
            continue;
        }
        try testing.expect(s.isOver() and s.closed == .path_lost);
        try testing.expectEqual(@as(u64, timeout_ms) * ms, d.now - start);
    }
}

test "paths: a path lost for want of any proof is counted as a failed one" {
    // Less than the three probe timeouts a validation takes: only the time for the first proof ends it.
    var b = try unprovedAnywhere(2000);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try testing.expectEqual(@as(u64, 0), s.stats.paths_failed);
    try deafSecond(d);
    try deafSecond(d);
    try deafSecond(d);
    try testing.expect(s.isOver() and s.closed == .path_lost);
    try testing.expectEqual(@as(u64, 1), s.stats.paths_failed);
}

test "paths: no address is told as proved before the handshake is over, though one has been proved" {
    // A client knows its server's address from the start, and says so only then too.
    var first: Bench = try .init(plain, null);
    defer first.deinit();
    try testing.expect(first.d.client().provedAddress() == null);
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    try early(d, home, .handshake);
    const s = d.server();
    try testing.expect(s.state == .handshaking and s.path.validated);
    try testing.expect(s.provedAddress() == null);
    try d.connect();
    try testing.expectEqual(home, s.provedAddress().?);
}

test "paths: the answer to a question asked at the address left behind proves that address" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try begunUnproved(d);
    // It moves on before it has proved anything. Where it began is kept and asked there too.
    try say(d, port(1), &.{.ping}, 1200);
    const side = s.side_paths.?;
    const p = &side.slots[side.fallback.?].?;
    _ = try d.send(1);
    d.lose(0);
    try testing.expect(p.remote.eql(&home) and p.asked == 1 and s.provedAddress() == null);
    // That answer arrives, whatever way it takes (RFC 9000 §8.2.3); the new address stays unproved.
    try say(d, port(1), &.{.{ .path_response = paths.challenge(s, p.first_asked) }}, 0);
    try testing.expect(at(s, port(1)) and !s.path.validated);
    try testing.expectEqual(home, s.provedAddress().?);
    // So no time runs out on it any more.
    try testing.expect(s.prove_by == null);
}

test "paths: one answer of such a client is enough, and what it does later has its own rules" {
    var b = try unprovedAnywhere(10_000);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    for (0..4) |i| {
        try deafSecond(d);
        try say(d, if (i % 2 == 0) home else port(1), &.{.ping}, 0);
    }
    try testing.expect(at(s, port(1)) and s.provedAddress() == null);
    // Now it hears the question.
    try d.settle();
    try testing.expectEqual(port(1), s.provedAddress().?);
    for (0..40) |i| {
        try deafSecond(d);
        try say(d, if (i % 2 == 0) home else port(1), &.{.ping}, 0);
    }
    try testing.expect(!s.isOver());
    try testing.expectEqual(port(1), s.provedAddress().?);
}

test "paths: noise from anywhere costs a counter" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const bytes = try d.forge(0, &.{.ping}, .{});
    bytes[bytes.len - 1] ^= 1;
    d.arrive(host(0), bytes);
    try testing.expect(at(s, home) and s.stats.dropped_address == 1);
    try testing.expect(s.side_paths == null and s.transmit(d.now, &d.out, 1) == null);
}

test "paths: no memory for a second path, no move, and nothing is lost" {
    var tight: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var b: Bench = undefined;
    b.w = try .create(testing.allocator);
    defer b.w.destroy();
    b.d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(b.d);
    const d = b.d;
    try d.init(testing.allocator, .{ .client = .{ .world = b.w }, .allocators = .{ null, tight.allocator() } });
    defer d.deinit();
    try d.connect();
    const s = d.server();
    tight.fail_index = tight.alloc_index;
    try say(d, host(0), &.{.ping}, 0);
    try say(d, host(0), &.{.{ .path_challenge = @splat(7) }}, 0);
    try testing.expect(at(s, home) and s.stats.paths_refused == 1 and !s.isOver());
    try expectOnePath(s);
    tight.fail_index = std.math.maxInt(usize);
    d.outside = host(0);
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, host(0)) and s.path.validated);
}

test "paths: connection IDs that the peer retires during the proof" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try change(d);
    try say(d, host(0), &.{.ping}, 0);
    const side = s.side_paths.?;
    const old = side.slots[side.fallback.?].?.theirs;
    const now = s.remote_ids.slots[s.remote_ids.current].seq;
    try testing.expect(old != now);
    var last: u62 = 0;
    for (&s.remote_ids.slots) |*x| if (x.used) {
        last = @max(last, x.seq);
    };
    // Everything until now goes.
    try say(d, host(0), &.{.{ .new_connection_id = .{ .sequence = last + 1, .retire_prior_to = last + 1, .cid = "freshone", .reset_token = @splat(3) } }}, 0);
    try testing.expect(!s.isOver());
    try testing.expectEqual(last + 1, s.remote_ids.slots[s.remote_ids.current].seq);
    // There was one only, for the path in use: the path before is not to be addressed any more.
    try expectSideIds(s);
    try say(d, host(0), &.{.{ .new_connection_id = .{ .sequence = last + 2, .retire_prior_to = 0, .cid = "freshtwo", .reset_token = @splat(4) } }}, 0);
    try testing.expect(!s.isOver());
    try expectSideIds(s);
}

/// Every address the server may write to has a connection ID of the peer.
fn expectSideIds(s: *const Connection) !void {
    const side = s.side_paths orelse return testing.expect(s.recovery.other == null);
    for (&side.slots) |*slot| if (slot.*) |*p| try testing.expect(s.remote_ids.cidOf(p.theirs) != null);
    if (side.fallback) |i| try testing.expect(side.slots[i] != null) else try testing.expect(s.recovery.other == null);
}

test "paths: a stateless reset counts from the address in use and from the one before" {
    for ([_]struct { from: Address, ends: bool }{ .{ .from = home, .ends = true }, .{ .from = host(0), .ends = true }, .{ .from = host(1), .ends = false } }) |x| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        try change(d);
        try say(d, host(0), &.{.ping}, 0);
        var reset: [40]u8 = @splat(0x47);
        reset[24..40].* = s.remote_ids.slots[s.remote_ids.current].token.?;
        d.arrive(x.from, &reset);
        try testing.expectEqual(x.ends, s.isOver());
        if (x.ends) try testing.expect(s.closed == .stateless_reset);
    }
}

// ── during the handshake ────────────────────────────────────────────────────

/// The client has heard the server, and what it says next is up to the test.
fn heard(server: ?@TypeOf(plain)) !Bench {
    var b: Bench = try .init(plain, server);
    errdefer b.deinit();
    const d = b.d;
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(d.client().state == .connected and d.server().state == .handshaking);
    return b;
}

fn early(d: *Duo, a: Address, level: quic.connection.Level) !void {
    d.arrive(a, try d.forge(0, &.{.ping}, .{ .level = level, .pad_to = if (level == .initial) 1200 else 0 }));
}

test "paths: a Handshake packet proves the host the Initial packets went to, and no other" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    // Copied by somebody, and faster than the packet itself.
    try early(d, host(0), .handshake);
    try testing.expect(at(s, host(0)) and !s.path.validated);
    try testing.expect(s.path.budget() < 200 and !s.side_paths.?.slots[s.side_paths.?.fallback.?].?.validated);
    // The next one of the client is not copied.
    try early(d, home, .handshake);
    try testing.expect(at(s, home) and s.path.validated);
    // Proved is proved: the address is the one to return to, and free of the limit then.
    try early(d, host(1), .handshake);
    try testing.expect(at(s, host(1)) and !s.path.validated);
    try silenceHandshake(d);
    try early(d, home, .handshake);
    try testing.expect(at(s, home) and s.path.validated and s.path.budget() == std.math.maxInt(u64));
    try d.connect();
    try expectOnePath(s);
}

/// Whatever the server has for the address it is at goes nowhere, and is no more than it may be.
fn silenceHandshake(d: *Duo) !void {
    const s = d.server();
    for (0..20) |_| {
        _ = try d.send(1);
        d.lose(0);
        const t = s.nextTimeout() orelse break;
        if (t > d.now + 3000 * ms) break;
        d.now = @max(d.now, t);
        s.handleTimeout(d.now);
    }
    try testing.expect(s.path.sent <= 3 * s.path.received);
}

test "paths: another port of a host that has proved itself has the limit of any address, in the handshake too" {
    for ([_]bool{ false, true }) |first| {
        var b = try heard(null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        // From the port the Initial packets went to, or the first already from another one.
        if (first) try early(d, home, .handshake);
        try early(d, port(1), .handshake);
        try testing.expect(at(s, port(1)) and !s.path.validated);
        try testing.expect(s.path.budget() <= 3 * s.path.received);
        try silenceHandshake(d);
        try testing.expectEqual(first, s.side_paths.?.slots[s.side_paths.?.fallback.?].?.validated);
        // By way of another host, which is not.
        try early(d, host(0), .handshake);
        try testing.expect(at(s, host(0)));
        try early(d, port(2), .handshake);
        try testing.expect(at(s, port(2)) and s.path.budget() <= 3 * s.path.received);
        d.outside = port(2);
        _ = try d.send(0);
        try d.deliver(1);
        // Over: now it is asked like anybody.
        try testing.expect(s.state == .confirmed and !s.path.validated);
        try testing.expect(s.path.budget() < 10_000 and s.validation.ends_at != null);
        try d.connect();
        try testing.expect(at(s, port(2)) and s.path.validated);
        try expectOnePath(s);
    }
}

/// The ClientHello comes from the first port, and before the server has said a word the client is at `port(1)`: everything the
/// server says of the handshake goes there, and is on its way.
fn movedInHello(d: *Duo) !void {
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    try early(d, port(1), .initial);
    d.outside = port(1);
    _ = try d.send(1);
    try testing.expect(at(s, port(1)) and s.state == .handshaking);
    for (d.queue[0].items) |x| try testing.expect(x.outside.eql(&port(1)));
}

// Found by the fuzz test (seed 1035055), when its account of the limit no longer asked the server what is proved.
test "paths: a Handshake packet does not prove the first port when Initial packets went to another one too" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try movedInHello(d);
    // Only there the client reads them. What it says next comes from the first port: somebody sends it on from there.
    try d.deliver(0);
    try testing.expect(d.client().state == .connected);
    _ = try d.send(0);
    for (d.queue[1].items) |*x| x.outside = home;
    try d.deliver(1);
    try testing.expect(s.state == .confirmed and at(s, home) and !s.path.validated);
    const id = try s.openStream(.uni);
    const chunk: [8000]u8 = @splat('a');
    for (0..4) |_| _ = try s.write(id, &chunk);
    const sent = s.path.sent;
    try testing.expect(sent <= 3 * s.path.received);
    // Whatever timers do, and nobody there answers.
    _ = try silence(d);
    try testing.expect(s.stats.octets_sent <= 3 * s.stats.octets_received);
    try testing.expect(s.isOver() and s.stats.paths_validated == 0);
}

test "paths: a client whose port changes in the handshake, and changes back, is asked once and waits for nothing" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try movedInHello(d);
    try d.deliver(0);
    d.outside = home;
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.state == .confirmed and at(s, home) and !s.path.validated);
    unit.drain(s);
    const id = try s.openStream(.uni);
    const chunk: [8000]u8 = @splat('a');
    _ = try s.write(id, &chunk);
    // At this very moment: the question is in the first datagram, and its answer frees the rest. No timer is needed.
    const now = d.now;
    try d.settle();
    try testing.expect(d.now == now and s.path.validated and s.stats.paths_validated == 1 and s.notice() == null);
    try testing.expectEqual(chunk.len, try read(d.client(), (try d.client().acceptStream(.uni)).?));
}

test "paths: when Initial packets went to two hosts, a Handshake packet proves none" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try early(d, host(0), .initial);
    try testing.expect(at(s, host(0)));
    // The server's Initial goes there too, when it is repeated.
    for (0..6) |_| {
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        _ = try d.send(1);
        d.lose(0);
        if (s.hello_moved) break;
    }
    try testing.expect(s.hello_moved);
    try early(d, home, .handshake);
    try testing.expect(at(s, home) and !s.path.validated);
    try early(d, port(1), .handshake);
    try testing.expect(at(s, port(1)) and !s.path.validated);
    d.outside = port(1);
    try d.connect();
    try testing.expect(s.path.validated);
}

/// The handshake is over, at the address where it began, and has proved none: two hosts have read our Initial packets.
fn begunUnproved(d: *Duo) !void {
    const s = d.server();
    try early(d, host(0), .initial);
    for (0..6) |_| {
        if (s.hello_moved) break;
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        _ = try d.send(1);
        d.lose(0);
    }
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.hello_moved and s.state == .confirmed and at(s, home) and !s.path.validated);
}

test "paths: the address where the connection began is no other one, though it is proved only after the handshake" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try begunUnproved(d);
    unit.drain(s);
    try d.wait(200 * ms);
    try testing.expect(at(s, home) and s.path.validated and s.stats.paths_validated == 1);
    try testing.expect(s.notice() == null);
    // The next one is, and that one again when it comes after another.
    for ([_]Address{ port(1), home }) |a| {
        d.outside = a;
        d.client().ping_owed = true;
        try d.settle();
        try testing.expectEqual(a, s.notice().?.path_changed);
        try testing.expect(s.notice() == null);
    }
}

test "paths: an address is told when it is proved, also if the peer had moved on before anybody asked" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    unit.drain(s);
    d.outside = port(1);
    d.client().ping_owed = true;
    try d.settle();
    try testing.expect(at(s, port(1)) and s.path.validated);
    try say(d, host(2), &.{.ping}, 60);
    try testing.expect(at(s, host(2)) and s.notice() == null);
    _ = try silence(d);
    try testing.expectEqual(port(1), s.notice().?.path_changed);
    try testing.expect(s.notice() == null);
}

test "paths: no memory while the questions to two addresses go out" {
    var went_on: usize = 0;
    var k: usize = 0;
    while (true) : (k += 1) {
        if (k == 100) return error.StillNoMemory;
        var tight: std.testing.FailingAllocator = .init(testing.allocator, .{});
        var b: Bench = undefined;
        b.w = try .create(testing.allocator);
        defer b.w.destroy();
        b.d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(b.d);
        const d = b.d;
        try d.init(testing.allocator, .{ .client = .{ .world = b.w }, .allocators = .{ null, tight.allocator() } });
        defer d.deinit();
        try d.connect();
        const s = d.server();
        d.outside = host(0);
        try say(d, host(0), &.{.ping}, 1200);
        try testing.expect(s.path.ask and s.side_paths.?.slots[s.side_paths.?.fallback.?].?.ask);
        tight.fail_index = tight.alloc_index + k;
        try testing.expect(s.transmit(d.now, &d.out, 0) == null);
        _ = try d.send(1);
        tight.fail_index = std.math.maxInt(usize);
        // Over with a word, or as if nothing had been.
        if (s.isOver()) try testing.expectEqual(@as(?quic.TransportError, .internal_error), d.fault(1)) else {
            went_on += 1;
            try testing.expect(s.path.asked == 1);
            d.client().ping_owed = true;
            try d.settle();
            try testing.expect(at(s, host(0)) and s.path.validated);
            try expectOnePath(s);
        }
        if (!tight.has_induced_failure) break;
    }
    try testing.expect(went_on != 0);
}

test "paths: without any address that was proved it is over when the last one does not answer" {
    for ([_]bool{ false, true }) |moves| {
        var b = try heard(null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        try begunUnproved(d);
        if (moves) {
            try say(d, port(1), &.{.ping}, 0);
            try testing.expect(at(s, port(1)));
            for (0..200) |_| {
                if (s.stats.paths_failed != 0) break;
                _ = try d.send(1);
                d.lose(0);
                d.now = @max(d.now, s.nextTimeout().?);
                s.handleTimeout(d.now);
            }
            // Back to where it began, which has to answer now.
            try testing.expect(at(s, home) and s.stats.paths_failed == 1 and s.state == .confirmed);
            try testing.expect(s.validation.ends_at != null);
        }
        const from = d.now;
        while (!s.isOver()) {
            try testing.expect(d.now - from < 4000 * ms);
            _ = try d.send(1);
            d.lose(0);
            d.now = @max(d.now, s.nextTimeout().?);
            s.handleTimeout(d.now);
        }
        while (s.event()) |x| switch (x) {
            .closed => |why| {
                try testing.expect(why == .path_lost);
                break;
            },
            else => {},
        } else return error.SaysNothing;
        // It is not said to anybody: there is nobody.
        try testing.expect(s.transmit(d.now, &d.out, 4) == null and s.side_paths == null);
    }
}

test "paths: Initial packets move the path until the first Handshake packet, and then no more" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try early(d, port(1), .initial);
    try testing.expect(at(s, port(1)) and s.stats.paths_followed == 1);
    try early(d, home, .initial);
    try testing.expect(at(s, home));
    try early(d, home, .handshake);
    try testing.expect(!s.keys.has(.read, .initial));
    try early(d, port(2), .initial);
    try testing.expect(at(s, home) and s.stats.paths_followed == 1);
}

test "paths: a new port when only the server knows that the handshake is over" {
    var b = try heard(null);
    defer b.deinit();
    const d = b.d;
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(d.server().state == .confirmed and d.client().state == .connected);
    // HANDSHAKE_DONE is lost, and the server has no Handshake keys any more. The client's probe carries a
    // packet that it can read.
    _ = try d.send(1);
    d.lose(0);
    d.outside = port(1);
    try d.wait(5000 * ms);
    try testing.expect(d.client().state == .confirmed and at(d.server(), port(1)) and d.server().path.validated);
}

// ── moving by our own will ──────────────────────────────────────────────────

/// The sequence number of the peer's connection ID that `c` sends to.
fn inUse(c: *const Connection) u62 {
    return c.remote_ids.slots[c.remote_ids.current].seq;
}

/// What came of `migrate`, past whatever else the connection says.
fn outcome(c: *Connection) ?@FieldType(connection.Notice, "migrated") {
    while (c.notice()) |n| if (n == .migrated) return n.migrated;
    return null;
}

test "migrate: the client takes a new address at once, with connection IDs that are new on both sides" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    c.recovery.current.rtt.smoothed = 7 * ms;
    const theirs = inUse(c);
    const ours = inUse(s);
    d.outside = host(0);
    try c.migrate(d.now, host(0));
    // §9.5 and §9.4: another ID, and nothing known of the path.
    try testing.expect(inUse(c) != theirs and c.recovery.current.rtt.smoothed != 7 * ms);
    try testing.expect(c.path.local.eql(&host(0)) and !c.path.validated and c.validation.ends_at != null);
    try testing.expect(c.notice() == null);
    // The first datagram says where it comes from, and moves the server.
    const t = c.transmit(d.now, &d.out, 1).?;
    try testing.expect(t.local.eql(&host(0)) and t.len >= paths.full_size);
    d.arrive(d.outside, d.out[0..t.len]);
    try testing.expect(at(s, host(0)) and inUse(s) != ours);
    _ = try request(d, 3000);
    try d.settle();
    const got = outcome(c).?;
    try testing.expect(got.proved and got.local.eql(&host(0)));
    try testing.expect(c.path.validated and s.path.validated);
    try expectOnePath(c);
    try expectOnePath(s);
    try testing.expect(c.remote_ids.cidOf(theirs) == null);
    try testing.expectEqual(@as(u64, 1), c.stats.paths_followed);
    try testing.expectEqual(@as(u64, 1), c.stats.paths_validated);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
    const stream = (try s.acceptStream(.bidi)).?;
    try testing.expectEqual(@as(usize, 3000), try read(s, stream));
}

test "migrate: a socket whose address the client does not know keeps its label" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    d.outside = port(1);
    const theirs = inUse(c);
    try c.migrate(d.now, c.path.local);
    try testing.expect(inUse(c) != theirs);
    _ = try request(d, 100);
    try d.settle();
    try testing.expect(outcome(c).?.proved and at(d.server(), port(1)));
    try testing.expectEqual(@as(u64, 1), c.stats.paths_validated);
}

test "migrate: when nobody answers at the new path, the old one is taken again and what was sent is sent again" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    const before = c.path.local;
    const theirs = inUse(c);
    const window = c.recovery.current.congestion.window();
    try c.migrate(d.now, host(0));
    _ = try request(d, 3000);
    for (0..200) |_| {
        _ = try d.send(0);
        d.lose(1);
        if (c.validation.ends_at == null) break;
        d.now = @max(d.now, c.nextTimeout().?);
        c.handleTimeout(d.now);
    } else return error.ValidationDoesNotEnd;
    const got = outcome(c).?;
    try testing.expect(!got.proved and got.local.eql(&before) and c.path.local.eql(&before));
    try testing.expectEqual(theirs, inUse(c));
    try testing.expectEqual(window, c.recovery.current.congestion.window());
    try testing.expectEqual(@as(u64, 1), c.stats.paths_failed);
    try expectOnePath(c);
    try d.wait(2000 * ms);
    try testing.expect(c.state == .confirmed and s.state == .confirmed);
    const stream = (try s.acceptStream(.bidi)).?;
    try testing.expectEqual(@as(usize, 3000), try read(s, stream));
}

test "migrate: again before the proof keeps the proved path to return to, until no connection ID is left" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    var n: u8 = 0;
    const last = while (n < 16) : (n += 1) {
        c.migrate(d.now, host(n)) catch |err| {
            try testing.expectEqual(error.NoConnectionId, err);
            break host(n - 1);
        };
        const fallback = c.side_paths.?.slots[c.side_paths.?.fallback.?].?;
        try testing.expect(fallback.local.eql(&home));
    } else return error.NeverOutOfIds;
    try testing.expectEqual(@as(u8, ids.max_remote - 1), n);
    try testing.expect(c.path.local.eql(&last));
    d.outside = last;
    try d.settle();
    try testing.expect(outcome(c).?.proved);
    try expectOnePath(c);
    // The server has given new ones for those retired.
    try d.wait(100 * ms);
    try c.migrate(d.now, home);
}

test "migrate: an attempt is given up at once, and the path before is in use as it was" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try testing.expect(!c.abandonMigration(d.now));
    const theirs = inUse(c);
    try c.migrate(d.now, host(0));
    const attempt = inUse(c);
    try testing.expect(c.abandonMigration(d.now));
    try testing.expect(c.path.local.eql(&home));
    try testing.expectEqual(theirs, inUse(c));
    try testing.expect(c.remote_ids.cidOf(attempt) == null);
    try testing.expect(outcome(c) == null);
    try expectOnePath(c);
    // The next attempt takes another ID, and ends as any.
    try d.wait(100 * ms);
    try c.migrate(d.now, host(1));
    try testing.expect(inUse(c) != attempt);
    d.outside = host(1);
    try d.settle();
    try testing.expect(outcome(c).?.proved);
}

test "migrate: what is refused, and that nothing changes then" {
    {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        try testing.expectError(error.HandshakeNotConfirmed, b.d.client().migrate(b.d.now, host(0)));
    }
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const c = b.d.client();
    unit.drain(c);
    try testing.expectError(error.NotClient, b.d.server().migrate(b.d.now, host(0)));
    const id = inUse(c);

    c.peer_no_migration = true;
    try testing.expectError(error.Disabled, c.migrate(b.d.now, host(0)));
    c.peer_no_migration = false;

    const gpa = c.gpa;
    c.gpa = testing.failing_allocator;
    try testing.expectError(error.OutOfMemory, c.migrate(b.d.now, host(0)));
    c.gpa = gpa;

    var spare: [ids.max_remote]bool = undefined;
    for (&c.remote_ids.slots, 0..) |*x, i| {
        spare[i] = x.used;
        x.used = i == c.remote_ids.current;
    }
    try testing.expectError(error.NoConnectionId, c.migrate(b.d.now, host(0)));
    for (&c.remote_ids.slots, 0..) |*x, i| x.used = spare[i];

    try testing.expect(c.path.local.eql(&home) and inUse(c) == id and c.notice() == null);
    try expectOnePath(c);
    c.close(0, "");
    try testing.expectError(error.Closed, c.migrate(b.d.now, host(0)));
}

test "migrate: the server's disable_active_migration is remembered" {
    for ([_]bool{ false, true }) |said| {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const c = b.d.client();
        const them = b.d.server().local_cid;
        c.remote_ids.slots[0].cid = them;
        const p: transport_params.Parameters = .{ .initial_source_connection_id = them, .original_destination_connection_id = c.original_dcid, .disable_active_migration = said };
        var buf: [512]u8 = undefined;
        const n = try transport_params.write(&buf, &p, .server, null);
        const sink: inbound.Sink = .{ .c = c };
        sink.peerParameters(buf[0..n]);
        try testing.expectEqual(said, c.peer_no_migration);
    }
}

test "migrate: a connection that has been idle longer than a proof takes moves all the same" {
    for ([_]u64{ 0, 2000, 5000, 20_000 }) |idle| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        unit.drain(c);
        // Nothing to send, nothing comes, no timer is due: the connection's clock stands still.
        d.now += idle * ms;
        try c.migrate(d.now, host(0));
        d.outside = host(0);
        // As `Endpoint.next` does it: what is due first, then the turn.
        if (c.nextTimeout()) |t| if (t <= d.now) c.handleTimeout(d.now);
        try d.settle();
        try testing.expect(outcome(c).?.proved);
    }
}

test "migrate: a PATH_CHALLENGE is answered on the path it came on (RFC 9000 8.2.2)" {
    // A socket for each path, then one socket on a wildcard, whose label never changes. And the question to the
    // old address read before the one to the new, then after it, when the path is proved and the old one gone.
    for ([_]Address{ host(0), home }) |label| for ([_]bool{ true, false }) |old_first| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        unit.drain(c);
        try c.migrate(d.now, label);
        const first = c.transmit(d.now, &d.out, 1).?;
        d.arrive(host(0), d.out[0..first.len]);
        try testing.expect(at(s, host(0)));
        var bufs: [2][2048]u8 = undefined;
        var got: [2]?[]u8 = .{ null, null };
        while (s.transmit(d.now, &d.out, 1)) |x| {
            const i: usize = if (x.remote.eql(&home)) 0 else 1;
            if (got[i] != null) continue;
            @memcpy(bufs[i][0..x.len], d.out[0..x.len]);
            got[i] = bufs[i][0..x.len];
        }
        const at_old: connection.Datagram = .{ .local = home, .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = got[0].? };
        const at_new: connection.Datagram = .{ .local = label, .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = got[1].? };
        if (old_first) {
            // It has an answer of its own, which leaves from where it was asked.
            c.receive(d.now, at_old);
            const kept = c.side_paths.?.slots[c.side_paths.?.fallback.?].?;
            try testing.expect(kept.answer != null and c.path.answer == null);
            const old = c.transmit(d.now, &d.out, 1).?;
            try testing.expect(old.local.eql(&home));
            d.arrive(home, d.out[0..old.len]);
            c.receive(d.now, at_new);
            try testing.expect(c.path.answer != null);
        } else {
            c.receive(d.now, at_new);
            const for_new = c.path.answer.?;
            c.receive(d.now, at_old);
            try testing.expectEqualSlices(u8, &for_new, &c.path.answer.?);
        }
        // The server takes the answer of the new path at once.
        d.outside = host(0);
        try d.settle();
        try testing.expect(c.path.validated and s.path.validated);
    };
}

/// NEW_CONNECTION_ID `first` to `last` of the server, everything below 4 retired (RFC 9000 §5.1.2).
fn replaceIds(d: *Duo, first: u8, last: u8) !void {
    const n = d.server().local_ids.len;
    var frames: [4]frame.Frame = undefined;
    var cids: [4][20]u8 = undefined;
    var k: usize = 0;
    var seq = first;
    while (seq <= last) : (seq += 1) {
        cids[k] = @splat(0xa0 + seq);
        frames[k] = .{ .new_connection_id = .{ .sequence = seq, .retire_prior_to = 4, .cid = cids[k][0..n], .reset_token = @splat(seq) } };
        k += 1;
    }
    try d.attack(1, frames[0..k], .{});
}

/// Every timer of the client until its proof is over, whatever it sends is lost.
fn deadEnd(d: *Duo) !void {
    const c = d.client();
    for (0..200) |_| {
        _ = try d.send(0);
        d.lose(1);
        if (c.isOver() or c.validation.ends_at == null) return;
        d.now = @max(d.now, c.nextTimeout().?);
        c.handleTimeout(d.now);
    }
    return error.ValidationDoesNotEnd;
}

test "migrate: the server replaces all its connection IDs during the proof: the path before gets a new one" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    try replaceIds(d, 4, 7);
    try deadEnd(d);
    try testing.expect(!c.isOver() and c.path.local.eql(&home));
    const got = outcome(c).?;
    try testing.expect(!got.proved and got.local.eql(&home));
    try expectOnePath(c);
}

test "migrate: no connection ID is left for the path before and the new one is dead: the end, said in full" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    try replaceIds(d, 4, 4);
    try testing.expect(c.side_paths != null and !c.isOver());
    // No unused one: it cannot move on either, and nothing changes.
    try testing.expectError(error.NoConnectionId, c.migrate(d.now, host(1)));
    try deadEnd(d);
    try testing.expect(c.isOver() and c.closed == .path_lost);
    const got = outcome(c).?;
    try testing.expect(!got.proved and got.local.eql(&home));
}

test "migrate: a second one after that does not return to the path that was never proved" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    try replaceIds(d, 4, 4);
    try replaceIds(d, 5, 6);
    try c.migrate(d.now, host(1));
    try deadEnd(d);
    try testing.expect(!c.isOver() and c.path.local.eql(&home));
    try testing.expect(!outcome(c).?.proved);
    try testing.expect(outcome(c) == null);
    try expectOnePath(c);
}

test "migrate: an attempt given up takes back nothing that went the old way before it" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    _ = try request(d, 100);
    _ = try d.send(0);
    try testing.expect(!c.streams.wantsWrite());
    try c.migrate(d.now, host(0));
    try testing.expect(c.abandonMigration(d.now));
    // It may still arrive: it is not sent a second time.
    try testing.expect(!c.streams.wantsWrite());
}

test "migrate: again before the proof, nothing of the path in between is kept for the next" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    // As if an acknowledgement had come that way already, and data were under way there.
    c.recovery.current.rtt.smoothed = 7 * ms;
    _ = try request(d, 3000);
    _ = try d.send(0);
    try testing.expect(c.recovery.current.in_flight > 3000);
    try c.migrate(d.now, host(1));
    // RFC 9000 §9.4: round trip and window of a new path, which has nothing under way.
    try testing.expect(c.recovery.current.rtt.smoothed != 7 * ms);
    try testing.expectEqual(@as(u64, 0), c.recovery.current.in_flight);
}

test "migrate: the first datagram of a move acknowledges again what was acknowledged the old way" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    const id = try request(d, 10);
    try d.settle();
    _ = try s.write(id, "answer");
    _ = try d.send(1);
    try d.deliver(0);
    d.now += 30 * ms;
    if (c.nextTimeout()) |t| if (t <= d.now) c.handleTimeout(d.now);
    _ = try d.send(0);
    d.lose(1);
    const lost = s.recovery.spaces[2].next - 1;
    try testing.expect(s.recovery.largestAcked(.application).? < lost);
    try c.migrate(d.now, host(0));
    d.outside = host(0);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expectEqual(lost, s.recovery.largestAcked(.application).?);
}

test "migrate: an outcome not taken is gone with the next move, and a failed one is not told as proved" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    d.outside = host(0);
    try c.migrate(d.now, host(0));
    try d.settle();
    // Proved, and nobody has asked. Told now it would say that of the next address.
    try c.migrate(d.now, host(1));
    try testing.expect(outcome(c) == null);
    try deadEnd(d);
    const got = outcome(c).?;
    try testing.expect(!got.proved and got.local.eql(&host(0)));
}

test "migrate: a move begins with datagrams of the smallest size" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    mtu.use(c, 1452);
    const seen = c.paths_changed;
    try c.migrate(d.now, host(0));
    // RFC 9000 §14 and §9.4: nothing is known of the new path. And an endpoint's tables are to look again.
    try testing.expectEqual(@as(u16, 1200), c.max_datagram);
    try testing.expect(c.paths_changed != seen);
}

test "migrate: a server gives nothing up" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try say(d, host(0), &.{.ping}, 1200);
    try testing.expect(!s.abandonMigration(d.now));
    try testing.expect(at(s, host(0)) and s.side_paths != null and s.validation.ends_at != null);
}

test "migrate: without a connection ID left for it the path before is not taken again" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    try replaceIds(d, 4, 4);
    const id = inUse(c);
    // RFC 9000 §9.5: not with the one of the new path, and the old one is retired.
    try testing.expect(!c.abandonMigration(d.now));
    try testing.expect(c.path.local.eql(&host(0)) and inUse(c) == id and c.side_paths != null);
}

/// One new connection ID of the server, nothing retired.
fn oneMoreId(d: *Duo, seq: u8) !void {
    var cid: [20]u8 = @splat(0xc0 + seq);
    try d.attack(1, &.{.{ .new_connection_id = .{ .sequence = seq, .retire_prior_to = 0, .cid = cid[0..d.server().local_ids.len], .reset_token = @splat(seq) } }}, .{});
}

/// The sequence number of the connection ID kept for the path to return to.
fn keptId(c: *const Connection) u62 {
    const side = c.side_paths.?;
    return side.slots[side.fallback.?].?.theirs;
}

test "migrate: a connection ID that comes later goes to the path before, and to no other" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    // All that there was is retired, and one is left: it is for the path in use.
    try replaceIds(d, 4, 4);
    try testing.expect(c.remote_ids.cidOf(keptId(c)) == null);
    const seen = c.paths_changed;
    try oneMoreId(d, 5);
    // The next one is the path's that waits, and a reset may come with its token from now on.
    try testing.expectEqual(@as(u62, 5), keptId(c));
    try testing.expect(c.paths_changed != seen);
    // So it is not there for a third address (RFC 9000 §9.5).
    try testing.expectError(error.NoConnectionId, c.migrate(d.now, host(1)));
    try testing.expect(c.abandonMigration(d.now));
    try testing.expectEqual(@as(u62, 5), inUse(c));
}

test "migrate: an ID that could not be taken when it came is taken at the return" {
    for ([_]bool{ true, false }) |by_will| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        unit.drain(c);
        try c.migrate(d.now, host(0));
        try replaceIds(d, 4, 4);
        // So many retirements are unacknowledged that no further ID may be taken into use.
        const kept = c.remote_ids.retiring;
        for (&c.remote_ids.retiring, 0..) |*x, i| {
            if (x.state == .free) x.* = .{ .state = .sent, .seq = 1000 + @as(u62, @intCast(i)) };
        }
        try oneMoreId(d, 5);
        try testing.expect(c.remote_ids.spare() == null and c.remote_ids.cidOf(keptId(c)) == null);
        // Their acknowledgements come.
        c.remote_ids.retiring = kept;
        if (by_will) {
            try testing.expect(c.abandonMigration(d.now));
        } else {
            try deadEnd(d);
        }
        try testing.expect(!c.isOver() and c.path.local.eql(&home));
        try testing.expectEqual(@as(u62, 5), inUse(c));
    }
}

/// A packet of the server under the client's connection ID number `seq`.
fn sayUnder(d: *Duo, seq: u62, frames: []const frame.Frame) !connection.Datagram {
    const r = &d.server().remote_ids;
    const now = r.slots[r.current].seq;
    try testing.expect(r.use(seq));
    const bytes = try d.forge(1, frames, .{ .pad_to = 100 });
    try testing.expect(r.use(now));
    return .{ .local = home, .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = bytes };
}

test "migrate: with one socket, what still comes on the old path leaves it told from the new one" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    const old = inUse(s);
    try c.migrate(d.now, c.path.local);
    const side = c.side_paths.?;
    const p = &side.slots[side.fallback.?].?;
    try testing.expectEqual(old, p.ours.?);
    // Something newer that was on its way the old way, and then the question to that path (RFC 9000 §9.3.3).
    c.receive(d.now, try sayUnder(d, old, &.{.ping}));
    c.receive(d.now, try sayUnder(d, old, &.{.{ .path_challenge = @splat(7) }}));
    // The answer is the old path's, so it goes with that path's connection ID (§9.5).
    try testing.expect(p.answer != null and c.path.answer == null);
}

test "migrate: a client without a connection ID is asked at two sockets and at one" {
    for ([_]Address{ host(0), home }) |label| {
        var b: Bench = try .connected(.{ .world = undefined, .client_cid_len = 0 }, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        unit.drain(c);
        // Something of the server has come on the path, under the only ID there is.
        _ = try request(d, 10);
        try d.settle();
        try c.migrate(d.now, label);
        const side = c.side_paths.?;
        const p = &side.slots[side.fallback.?].?;
        // The question to the path before comes to its socket, if that is another one.
        const bytes = try d.forge(1, &.{.{ .path_challenge = @splat(7) }}, .{ .pad_to = 100 });
        c.receive(d.now, .{ .local = home, .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = bytes });
        if (label.eql(&home)) {
            // Nothing tells the two apart, and one socket serves both.
            try testing.expect(c.path.answer != null and p.answer == null);
        } else {
            // RFC 9000 §8.2.2: answered where it was asked.
            try testing.expect(p.answer != null and c.path.answer == null);
        }
    }
}

test "paths: a server answers where it was asked, under whichever of its connection IDs" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const r = &d.client().remote_ids;
    const old = r.slots[r.current].seq;
    // The client moves with another ID of ours, and its new address is being proved.
    try testing.expect(r.use(r.spare().?));
    try say(d, host(0), &.{.ping}, 1200);
    try testing.expect(at(s, host(0)) and s.side_paths != null);
    // A question from there under the ID of before (RFC 9000 §8.2.2): its answer goes there.
    try testing.expect(r.use(old));
    try say(d, host(0), &.{.{ .path_challenge = @splat(7) }}, 1200);
    const side = s.side_paths.?;
    try testing.expect(s.path.answer != null and side.slots[side.fallback.?].?.answer == null);
}

test "conn: the spin bit is another one for another connection ID of the peer (RFC 9000 17.4)" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    var ones: usize = 0;
    var id: [8]u8 = @splat(0);
    for (0..64) |i| {
        id[0] = @intCast(i);
        ones += @intFromBool(outbound.spinOf(c, &id));
    }
    try testing.expect(ones > 8 and ones < 56);
    // And it is what goes out: the one bit of the first octet that nothing protects.
    _ = try request(d, 10);
    const t = c.transmit(d.now, &d.out, 1).?;
    try testing.expectEqual(outbound.spinOf(c, c.remote_ids.cid().slice()), d.out[0..t.len][0] & 0x20 != 0);
}

/// Two connections over a network that delays, reorders and loses, datagrams routed by `Transmit.local`; it
/// also notes which address each connection ID was seen from.
const Wire = struct {
    const Flying = struct { at: u64, to: u1, local: Address, remote: Address, bytes: []u8, ecn: quic.Ecn };
    d: *Duo,
    rng: std.Random,
    flying: std.ArrayList(Flying) = .empty,
    alive: [4]bool,
    loss: u8,
    /// Which address a connection ID was used from, by either end.
    seen: [2]std.AutoHashMapUnmanaged([20]u8, Address) = @splat(.empty),
    linked: [2]usize = .{ 0, 0 },
    out: [65536]u8 = undefined,

    fn index(a: Address) usize {
        if (a.eql(&home)) return 0;
        return 1 + @as(usize, a.ip4.bytes[3] - 150);
    }

    fn pump(w: *Wire, from: u1) !void {
        const c = w.d.ends[from].c;
        const gpa = testing.allocator;
        while (try proof.transmit(c, w.d.now, &w.out, 8)) |t| {
            var pos: usize = 0;
            while (pos < t.len) : (pos += t.segment_size) {
                const part = w.out[pos..@min(t.len, pos + t.segment_size)];
                const mine = if (from == 0) t.local else t.remote;
                if (part[0] & 0x80 == 0) {
                    const n = w.d.ends[from ^ 1].c.local_ids.len;
                    var key: [20]u8 = @splat(0);
                    @memcpy(key[0..n], part[1..][0..n]);
                    const e = try w.seen[from].getOrPut(gpa, key);
                    if (!e.found_existing) e.value_ptr.* = mine else if (!e.value_ptr.eql(&mine)) w.linked[from] += 1;
                }
                if (!w.alive[index(mine)] or w.rng.uintLessThan(u8, 100) < w.loss) continue;
                const delay = (10 + w.rng.uintLessThan(u64, 50)) * ms;
                try w.flying.append(gpa, .{ .at = w.d.now + delay, .to = from ^ 1, .local = if (from == 0) netmod.server_addr else mine, .remote = if (from == 0) mine else netmod.server_addr, .bytes = try gpa.dupe(u8, part), .ecn = t.ecn });
            }
        }
    }

    fn step(w: *Wire, end: u64) !void {
        try w.pump(0);
        try w.pump(1);
        var next = end;
        var which: ?usize = null;
        for (w.flying.items, 0..) |*f, i| if (f.at < next) {
            next = f.at;
            which = i;
        };
        for (&w.d.ends) |*e| if (e.c.nextTimeout()) |t| if (@max(t, w.d.now) < next) {
            next = @max(t, w.d.now);
            which = null;
        };
        w.d.now = @max(w.d.now, next);
        if (which) |i| {
            const f = w.flying.swapRemove(i);
            defer testing.allocator.free(f.bytes);
            w.d.ends[f.to].receive(w.d.now, .{ .local = f.local, .remote = f.remote, .ecn = f.ecn, .bytes = f.bytes });
        } else for (&w.d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= w.d.now) e.c.handleTimeout(w.d.now);
    }

    fn deinit(w: *Wire) void {
        for (w.flying.items) |f| testing.allocator.free(f.bytes);
        w.flying.deinit(testing.allocator);
        for (&w.seen) |*m| m.deinit(testing.allocator);
    }
};

test "migrate: a client that moves again and again, over a network that loses and reorders" {
    var bad: usize = 0;
    var proved: usize = 0;
    var failed: usize = 0;
    var superseded: usize = 0;
    for (0..16) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const rng = prng.random();
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        unit.drain(c);
        unit.drain(s);
        const w = try testing.allocator.create(Wire);
        defer testing.allocator.destroy(w);
        w.* = .{ .d = d, .rng = rng, .alive = @splat(true), .loss = @intCast(seed % 3 * 5) };
        defer w.deinit();
        const total = 150_000;
        const id = try c.openStream(.bidi);
        var sent = [2]usize{ 0, 0 };
        var got = [2]usize{ 0, 0 };
        var stream: ?quic.StreamId = null;
        var open = false;
        var home_of: usize = 0;
        const start = d.now;
        var move_at = d.now + 100 * ms;
        var moves: usize = 0;
        var wrong: ?[]const u8 = null;
        const chunk: [1000]u8 = @splat('x');
        while (d.now - start < 90_000 * ms) {
            if (sent[0] < total) sent[0] += c.write(id, chunk[0..@min(chunk.len, total - sent[0])]) catch 0;
            if (stream == null) stream = try s.acceptStream(.bidi);
            if (stream) |x| {
                got[0] += read(s, x) catch 0;
                if (sent[1] < total) sent[1] += s.write(x, chunk[0..@min(chunk.len, total - sent[1])]) catch 0;
            }
            got[1] += read(c, id) catch 0;
            while (c.notice()) |n| if (n == .migrated) {
                if (!open) wrong = "a notice too many";
                open = false;
                if (n.migrated.proved) {
                    proved += 1;
                    home_of = Wire.index(n.migrated.local);
                } else {
                    failed += 1;
                    if (Wire.index(n.migrated.local) != home_of) wrong = "back to another path";
                }
            };
            while (c.event()) |_| {}
            while (s.notice()) |_| {}
            while (s.event()) |_| {}
            if (c.isOver() or s.isOver()) {
                wrong = if (c.isOver()) @tagName(c.closed) else @tagName(s.closed);
                break;
            }
            if (d.now >= move_at and moves < 12) {
                const to = rng.uintLessThan(u8, 3);
                w.alive[1 + @as(usize, to)] = 1 + @as(usize, to) == home_of or rng.uintLessThan(u8, 10) < 7;
                if (c.migrate(d.now, host(to))) {
                    superseded += @intFromBool(open);
                    open = true;
                    moves += 1;
                } else |err| if (err != error.NoConnectionId) return err;
                move_at = d.now + rng.uintLessThan(u64, if (seed % 2 == 0) 600 else 5000) * ms;
            }
            if (got[0] == total and got[1] == total and moves == 12 and !open) break;
            try w.step(d.now + 20 * ms);
        }
        if (open) wrong = "no notice";
        if (got[0] != total or got[1] != total) wrong = wrong orelse "not everything arrived";
        if (c.stats.glitches + s.stats.glitches > 200) wrong = wrong orelse "glitches";
        if (wrong != null or w.linked[0] + w.linked[1] != 0) {
            bad += 1;
            std.debug.print("seed {d}: {s}, linked {any}\n", .{ seed, wrong orelse "ok", w.linked });
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
    // Every way a move can end was taken.
    try testing.expect(proved > 0 and failed > 0 and superseded > 0);
}

// ── looking before moving ───────────────────────────────────────────────────

/// A network with no loss for every local address of the client.
fn ways(d: *Duo, prng: *std.Random.DefaultPrng) !*Wire {
    const w = try testing.allocator.create(Wire);
    w.* = .{ .d = d, .rng = prng.random(), .alive = @splat(true), .loss = 0 };
    return w;
}

fn close(w: *Wire) void {
    w.deinit();
    testing.allocator.destroy(w);
}

fn run(w: *Wire, ns: u64) !void {
    const end = w.d.now + ns;
    while (w.d.now < end) try w.step(end);
}

/// What the client said of its moves and looks until now.
const Said = struct {
    migrated: ?@FieldType(connection.Notice, "migrated") = null,
    probed: ?@FieldType(connection.Notice, "probed") = null,
    moves: u8 = 0,
    looks: u8 = 0,

    fn hear(x: *Said, c: *Connection) void {
        while (c.notice()) |n| switch (n) {
            .migrated => |m| {
                x.migrated = m;
                x.moves += 1;
            },
            .probed => |p| {
                x.probed = p;
                x.looks += 1;
            },
            else => {},
        };
    }
};

/// The look of `c`: its path, which no packet with data goes to.
fn look(c: *const Connection) *const paths.Path {
    const s = c.side_paths.?;
    return &s.slots[s.probe.?].?;
}

test "probe: the server answers at another local address, and nothing of the path in use changes" {
    var prng: std.Random.DefaultPrng = .init(1);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    const theirs = inUse(c);
    const ours = inUse(s);
    const window = c.recovery.current.congestion.window();

    try c.probe(d.now, host(0));
    try testing.expect(inUse(c) == theirs and c.path.local.eql(&home) and c.path.validated and c.notice() == null);
    try testing.expect(look(c).theirs != theirs and c.validation.ends_at == null);
    // The question leaves from there, alone in a datagram of full size, under an ID that nothing else went to.
    const t = c.transmit(d.now, &d.out, 1).?;
    try testing.expect(t.local.eql(&host(0)) and t.len >= paths.full_size);
    const n = s.local_ids.len;
    try testing.expectEqualSlices(u8, c.remote_ids.cidOf(look(c).theirs).?.slice(), d.out[1..][0..n]);
    try testing.expect(!std.mem.eql(u8, c.remote_ids.cid().slice(), d.out[1..][0..n]));
    d.arrive(host(0), d.out[0..t.len]);
    // The server answers there and stays where it is.
    try testing.expect(at(s, home) and inUse(s) == ours);

    // A request goes the way everything goes meanwhile.
    _ = try request(d, 3000);
    var said: Said = .{};
    try run(w, 500 * ms);
    said.hear(c);
    try testing.expect(said.looks == 1 and said.moves == 0);
    try testing.expect(said.probed.?.proved and said.probed.?.local.eql(&host(0)));
    try testing.expect(c.path.local.eql(&home) and inUse(c) == theirs and at(s, home) and inUse(s) == ours);
    try testing.expectEqual(window, c.recovery.current.congestion.window());
    try testing.expectEqual(@as(u64, 0), c.stats.paths_followed + s.stats.paths_followed);
    const stream = (try s.acceptStream(.bidi)).?;
    try testing.expectEqual(@as(usize, 3000), try read(s, stream));
    // What was proved is kept, with its ID, and no timer runs for it.
    try testing.expect(look(c).validated and !look(c).ask and c.probing.ends_at == null);
    try testing.expectEqual(@as(usize, 0), w.linked[0] + w.linked[1]);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
}

test "probe: a move to where the server answered is proved at once, with the connection ID of the look" {
    var prng: std.Random.DefaultPrng = .init(2);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    try run(w, 500 * ms);
    var said: Said = .{};
    said.hear(c);
    try testing.expect(said.probed.?.proved);
    const id = look(c).theirs;
    const before = inUse(c);

    try c.migrate(d.now, host(0));
    said.hear(c);
    // No question, no wait, and nothing to go back to.
    try testing.expect(said.moves == 1 and said.migrated.?.proved and said.migrated.?.local.eql(&host(0)));
    try testing.expect(inUse(c) == id and c.path.local.eql(&host(0)) and c.path.validated);
    try expectOnePath(c);
    try testing.expect(c.remote_ids.cidOf(before) == null);
    // §9.4: congestion and round trip begin anew all the same.
    try testing.expectEqual(@as(u64, 1), c.stats.paths_followed);
    // The server hears of it though the client has nothing to say: the ID given up is told from the new address.
    try run(w, 500 * ms);
    try testing.expect(at(s, host(0)) and s.path.validated);
    _ = try request(d, 3000);
    try run(w, 500 * ms);
    const stream = (try s.acceptStream(.bidi)).?;
    try testing.expectEqual(@as(usize, 3000), try read(s, stream));
    said.hear(c);
    try testing.expect(said.moves == 1 and said.looks == 1);
    try testing.expectEqual(@as(usize, 0), w.linked[0] + w.linked[1]);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
}

test "probe: when nobody answers there, it asks three times, says so, and gives the connection ID up" {
    var prng: std.Random.DefaultPrng = .init(3);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    w.alive[Wire.index(host(0))] = false;
    const start = d.now;
    try c.probe(d.now, host(0));
    const id = look(c).theirs;
    var asked: u8 = 0;
    var said: Said = .{};
    while (c.probing.ends_at != null and d.now - start < 10_000 * ms) {
        asked = @max(asked, look(c).asked);
        // Nothing is told before the end.
        said.hear(c);
        try testing.expectEqual(@as(u8, 0), said.looks);
        try w.step(d.now + 20 * ms);
    }
    said.hear(c);
    try testing.expectEqual(@as(u8, paths.max_challenges), asked);
    try testing.expect(said.looks == 1 and !said.probed.?.proved and said.probed.?.local.eql(&host(0)));
    const took = d.now - start;
    try testing.expect(took >= 2900 * ms and took <= 3300 * ms);
    try expectOnePath(c);
    try testing.expect(c.remote_ids.cidOf(id) == null);
    try testing.expectEqual(@as(u64, 0), c.stats.paths_failed);
    // The connection is where it was, and goes on.
    _ = try request(d, 3000);
    try run(w, 500 * ms);
    try testing.expect(c.state == .confirmed and c.path.local.eql(&home) and at(s, home));
    const stream = (try s.acceptStream(.bidi)).?;
    try testing.expectEqual(@as(usize, 3000), try read(s, stream));
    // The server has given another ID for the one given up, so the next look has one.
    try c.probe(d.now, host(1));
    try testing.expect(look(c).theirs != id);
}

test "probe: a move to where it still asks is a move like any other, and the answers to the look are no noise" {
    var prng: std.Random.DefaultPrng = .init(4);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    const id = look(c).theirs;
    // The question is on its way.
    try w.pump(0);
    try testing.expectEqual(@as(u8, 1), look(c).asked);
    try c.migrate(d.now, host(0));
    try testing.expect(inUse(c) == id and c.validation.ends_at != null and !c.path.validated);
    try testing.expect(c.side_paths.?.probe == null and c.side_paths.?.fallback != null and c.probing.ends_at == null);
    _ = try request(d, 3000);
    try run(w, 1000 * ms);
    var said: Said = .{};
    said.hear(c);
    try testing.expect(said.moves == 1 and said.migrated.?.proved and said.looks == 0);
    try expectOnePath(c);
    try testing.expect(at(s, host(0)));
    try testing.expectEqual(@as(usize, 0), w.linked[0] + w.linked[1]);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
}

test "probe: the same label while it asks changes nothing, another label gives the look before up" {
    // The answer to the look that is given up comes after that of the next one, or before it.
    for ([_]u64{ 1, 5, 20, 45 }) |pause| try anotherLabel(pause);
}

fn anotherLabel(pause: u64) !void {
    var prng: std.Random.DefaultPrng = .init(pause);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    try w.pump(0);
    const first = look(c).*;
    const ends = c.probing.ends_at.?;
    d.now += pause * ms;
    try c.probe(d.now, host(0));
    try testing.expect(look(c).asked == 1 and look(c).theirs == first.theirs and look(c).first_asked == first.first_asked);
    try testing.expectEqual(ends, c.probing.ends_at.?);

    try c.probe(d.now, host(1));
    try testing.expect(look(c).local.eql(&host(1)) and look(c).theirs != first.theirs and look(c).asked == 0);
    try testing.expect(c.remote_ids.cidOf(first.theirs) == null and c.notice() == null);
    try run(w, 500 * ms);
    var said: Said = .{};
    said.hear(c);
    // One outcome, of the look that is: the answer to the one before says nothing, and is no noise.
    try testing.expect(said.looks == 1 and said.probed.?.proved and said.probed.?.local.eql(&host(1)));
    try testing.expectEqual(@as(usize, 0), w.linked[0] + w.linked[1]);
    errdefer std.debug.print("pause {d} ms: glitches of the client {d}, of the server {d}\n", .{ pause, c.stats.glitches, s.stats.glitches });
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);

    // Asked again where it was proved: the same ID, a new answer.
    const id = look(c).theirs;
    try c.probe(d.now, host(1));
    try testing.expect(look(c).theirs == id and !look(c).validated and c.probing.ends_at != null);
    try testing.expect(c.remote_ids.cidOf(id) != null);
    try run(w, 500 * ms);
    said.hear(c);
    try testing.expect(said.looks == 2 and said.probed.?.proved);
    // The ID is the server's still: nothing was given up for the second question.
    try testing.expect(c.remote_ids.cidOf(id) != null);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
}

test "probe: a move elsewhere that is proved ends a look that still asks, and says so" {
    var prng: std.Random.DefaultPrng = .init(6);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    w.alive[Wire.index(host(0))] = false;
    try c.probe(d.now, host(0));
    const id = look(c).theirs;
    // Its question leaves, and is lost.
    try w.pump(0);
    d.now += 5 * ms;
    try c.migrate(d.now, host(1));
    // Both are under way, each with an ID of its own, and the way back is kept.
    try testing.expect(look(c).theirs == id and inUse(c) != id and c.side_paths.?.fallback != null);
    // The timer of the look runs beside that of the move: its next question is due first.
    try testing.expect(c.probing.again_at.? < c.validation.ends_at.? and c.validation.again_at == null);
    try testing.expectEqual(c.probing.again_at.?, paths.deadline(c).?);
    _ = try request(d, 3000);
    try run(w, 1000 * ms);
    var said: Said = .{};
    said.hear(c);
    try testing.expect(said.moves == 1 and said.migrated.?.proved and said.migrated.?.local.eql(&host(1)));
    try testing.expect(said.looks == 1 and !said.probed.?.proved and said.probed.?.local.eql(&host(0)));
    try expectOnePath(c);
    try testing.expect(c.probing.ends_at == null and c.remote_ids.cidOf(id) == null);
    try testing.expect(at(s, host(1)));
}

test "probe: what the server asks at the label of a look is answered from there, and the path in use hears nothing of it" {
    var prng: std.Random.DefaultPrng = .init(7);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    try run(w, 500 * ms);
    unit.drain(c);
    const ours = c.path.ours;
    const bytes = try d.forge(1, &.{.{ .path_challenge = @splat(7) }}, .{ .pad_to = 100 });
    c.receive(d.now, .{ .local = host(0), .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = bytes });
    try testing.expect(look(c).answer != null and c.path.answer == null);
    try testing.expectEqual(ours, c.path.ours);
    const t = c.transmit(d.now, &d.out, 1).?;
    try testing.expect(t.local.eql(&host(0)) and look(c).answer == null);
    // The same question at the path in use is that path's.
    const again = try d.forge(1, &.{.{ .path_challenge = @splat(8) }}, .{ .pad_to = 100 });
    c.receive(d.now, .{ .local = home, .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = again });
    try testing.expect(c.path.answer != null and look(c).answer == null);
    _ = c.transmit(d.now, &d.out, 1).?;
    try testing.expect(c.path.answer == null);
    // And one at a label that is neither's is not the look's.
    const third = try d.forge(1, &.{.{ .path_challenge = @splat(9) }}, .{ .pad_to = 100 });
    c.receive(d.now, .{ .local = host(1), .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = third });
    try testing.expect(c.path.answer != null and look(c).answer == null);
}

test "probe: the label the connection moved from is refused while the move is open: it returns there by itself" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.migrate(d.now, host(0));
    try testing.expectError(error.SamePath, c.probe(d.now, home));
    try testing.expectError(error.SamePath, c.probe(d.now, host(0)));
    try testing.expect(c.side_paths.?.probe == null and c.probing.ends_at == null and c.notice() == null);
    // Any other label is one to look at, and when the move is given up the look is not at the path in use.
    try c.probe(d.now, host(1));
    try testing.expect(c.abandonMigration(d.now));
    try testing.expect(c.path.local.eql(&home) and look(c).local.eql(&host(1)) and c.probing.ends_at != null);
}

test "probe: a move to where it asked, and on before the proof, gives up the connection ID of the look" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    try c.probe(d.now, host(0));
    const id = look(c).theirs;
    _ = c.transmit(d.now, &d.out, 1).?;
    try c.migrate(d.now, host(0));
    try testing.expectEqual(id, inUse(c));
    try c.migrate(d.now, host(1));
    // The path between is given up, and nothing is left of the look that could hold its ID.
    try testing.expect(inUse(c) != id and c.remote_ids.cidOf(id) == null);
    var kept: usize = 0;
    for (c.side_paths.?.slots) |slot| kept += @intFromBool(slot != null);
    try testing.expectEqual(@as(usize, 1), kept);
    try testing.expect(c.side_paths.?.probe == null and c.side_paths.?.slots[c.side_paths.?.fallback.?].?.local.eql(&home));
}

/// Everything the client has to send goes to the server, each datagram from the label it leaves.
fn toServer(d: *Duo) void {
    while (d.client().transmit(d.now, &d.out, 1)) |t| d.arrive(t.local, d.out[0..t.len]);
}

/// Everything the server has to send comes to the client, but what goes to `hold`: that is copied into `into`, and
/// its length returned.
fn toClient(d: *Duo, hold: ?Address, into: []u8) usize {
    var held: usize = 0;
    while (d.server().transmit(d.now, &d.out, 1)) |r| {
        if (hold != null and r.remote.eql(&hold.?)) {
            @memcpy(into[0..r.len], d.out[0..r.len]);
            held = r.len;
            continue;
        }
        d.client().receive(d.now, .{ .local = r.remote, .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = d.out[0..r.len] });
    }
    return held;
}

test "probe: the answer to a look that was given up and left nothing behind is no noise" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    oneSpare(c);
    try c.probe(d.now, host(0));
    toServer(d);
    // The question has arrived when the look is given up, for another one that cannot begin.
    try testing.expectError(error.NoConnectionId, c.probe(d.now, host(1)));
    try testing.expect(c.side_paths == null);
    var answer: [2048]u8 = undefined;
    const n = toClient(d, host(0), &answer);
    try testing.expect(n != 0);
    c.receive(d.now, .{ .local = host(0), .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = answer[0..n] });
    try testing.expectEqual(@as(u64, 0), c.stats.glitches);
}

test "probe: a look that was answered and is moved to pushes nothing out of what is remembered of the one before" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    try c.probe(d.now, host(0));
    toServer(d);
    // The answer to the first waits while another label is asked, answers, and is moved to.
    var answer: [2048]u8 = undefined;
    const n = toClient(d, host(0), &answer);
    try testing.expect(n != 0);
    try c.probe(d.now, host(1));
    toServer(d);
    _ = toClient(d, null, &answer);
    var said: Said = .{};
    said.hear(c);
    try testing.expect(said.looks == 1 and said.probed.?.proved and said.probed.?.local.eql(&host(1)));
    try c.migrate(d.now, host(1));
    try testing.expect(outcome(c).?.proved);
    c.receive(d.now, .{ .local = host(0), .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = answer[0..n] });
    try testing.expectEqual(@as(u64, 0), c.stats.glitches);
}

test "probe: an answer that comes when the next question is due leaves nothing to ask, and the time given counts from the call" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    // Long after the last thing that happened here.
    d.now += 5_000 * ms;
    try c.probe(d.now, host(0));
    try testing.expect(c.probing.ends_at.? > d.now + 2_900 * ms and c.probing.ends_at.? < d.now + 3_300 * ms);
    toServer(d);
    var answer: [2048]u8 = undefined;
    const n = toClient(d, host(0), &answer);
    try testing.expect(n != 0);
    d.now = c.probing.again_at.?;
    c.handleTimeout(d.now);
    try testing.expect(look(c).ask and c.probing.ends_at != null);
    c.receive(d.now, .{ .local = host(0), .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = answer[0..n] });
    try testing.expect(look(c).validated and !look(c).ask);
    while (c.transmit(d.now, &d.out, 1)) |t| try testing.expect(!t.local.eql(&host(0)));
    try testing.expectEqual(@as(u8, 0), look(c).asked);
}

test "probe: what is refused, and that nothing changes then" {
    {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        try testing.expectError(error.HandshakeNotConfirmed, b.d.client().probe(b.d.now, host(0)));
    }
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const c = b.d.client();
    unit.drain(c);
    try testing.expectError(error.NotClient, b.d.server().probe(b.d.now, host(0)));
    const id = inUse(c);
    // One socket for both has one way for both.
    try testing.expectError(error.SamePath, c.probe(b.d.now, home));

    c.peer_no_migration = true;
    try testing.expectError(error.Disabled, c.probe(b.d.now, host(0)));
    c.peer_no_migration = false;

    const gpa = c.gpa;
    c.gpa = testing.failing_allocator;
    try testing.expectError(error.OutOfMemory, c.probe(b.d.now, host(0)));
    c.gpa = gpa;

    var spare: [ids.max_remote]bool = undefined;
    for (&c.remote_ids.slots, 0..) |*x, i| {
        spare[i] = x.used;
        x.used = i == c.remote_ids.current;
    }
    try testing.expectError(error.NoConnectionId, c.probe(b.d.now, host(0)));
    for (&c.remote_ids.slots, 0..) |*x, i| x.used = spare[i];

    try testing.expect(c.path.local.eql(&home) and inUse(c) == id and c.notice() == null);
    try expectOnePath(c);
    try testing.expect(c.probing.ends_at == null and paths.deadline(c) == null);
    c.close(0, "");
    try testing.expectError(error.Closed, c.probe(b.d.now, host(0)));
}

test "probe: the server retires every connection ID and gives two: the way back has one first, the look the other" {
    for ([_]bool{ false, true }) |answered| {
        var prng: std.Random.DefaultPrng = .init(9);
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        unit.drain(c);
        unit.drain(s);
        const w = try ways(d, &prng);
        defer close(w);
        // The look is in the first slot, the way back in the next.
        try c.probe(d.now, host(0));
        if (answered) try run(w, 500 * ms) else try w.pump(0);
        try c.migrate(d.now, host(1));
        const side = c.side_paths.?;
        try testing.expect(side.probe.? < side.fallback.?);
        // One for the path in use, one more: it is the way back's, or a move that fails would be the end.
        try replaceIds(d, 4, 5);
        try testing.expect(c.remote_ids.cidOf(keptId(c)) != null and c.remote_ids.cidOf(look(c).theirs) == null);
        try testing.expect(keptId(c) != inUse(c));
        // The next one that comes is the look's, and what it asks leaves under it.
        try oneMoreId(d, 6);
        try testing.expectEqual(@as(u62, 6), look(c).theirs);
        try testing.expectEqual(answered, look(c).validated);
        try testing.expectEqual(!answered, c.probing.ends_at != null);
    }
}

test "probe: the answer to a datagram below the full size proves nothing, the next one of full size does" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    try c.probe(d.now, host(0));
    var answers: u8 = 0;
    const ours = c.path.ours;
    // The first time in the smallest datagram that may go there.
    const least = paths.askSize(c, look(c), c.remote_ids.cidOf(look(c).theirs).?.len);
    try testing.expectEqual(@as(usize, paths.challenge_size), least);
    for ([_]usize{ least, 2048 }, 1..) |room, nth| {
        const t = c.transmit(d.now, d.out[0..room], 1).?;
        try testing.expect(t.local.eql(&host(0)) and (t.len >= paths.full_size) == (room == 2048));
        try testing.expectEqual(nth, @as(usize, look(c).asked));
        // The next one after a probe timeout, then after two.
        try testing.expectEqual(d.now + nth * c.recovery.probeTimeout(), c.probing.again_at.?);
        d.arrive(host(0), d.out[0..t.len]);
        while (s.transmit(d.now, &d.out, 1)) |r| {
            if (!r.remote.eql(&host(0))) continue;
            answers += 1;
            c.receive(d.now, .{ .local = host(0), .remote = netmod.server_addr, .ecn = quic.Ecn.not_ect, .bytes = d.out[0..r.len] });
            // Which of the client's IDs the server uses there says nothing of the one it uses on the path in use.
            try testing.expectEqual(ours, c.path.ours);
        }
        var said: Said = .{};
        said.hear(c);
        if (room == least) {
            try testing.expect(said.looks == 0 and !look(c).validated and c.probing.ends_at != null);
            // The next question, when its time has come.
            d.now = c.probing.again_at.?;
            c.handleTimeout(d.now);
        } else try testing.expect(said.looks == 1 and said.probed.?.proved and look(c).validated);
    }
    try testing.expect(answers >= 2);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
}

test "probe: a move elsewhere that is proved ends a look that was answered, and nothing is told of it" {
    var prng: std.Random.DefaultPrng = .init(10);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    try run(w, 500 * ms);
    var said: Said = .{};
    said.hear(c);
    try testing.expect(said.looks == 1 and said.probed.?.proved);
    const id = look(c).theirs;
    try c.migrate(d.now, host(1));
    _ = try request(d, 3000);
    try run(w, 1000 * ms);
    said.hear(c);
    try testing.expect(said.moves == 1 and said.migrated.?.proved and said.looks == 1);
    try expectOnePath(c);
    try testing.expect(c.remote_ids.cidOf(id) == null);
    // The label is one like any other again.
    try c.migrate(d.now, host(0));
    try testing.expect(c.validation.ends_at != null and !c.path.validated);
}

/// All the unused connection IDs of the server but one are gone.
fn oneSpare(c: *Connection) void {
    var kept = false;
    for (&c.remote_ids.slots, 0..) |*x, i| {
        if (!x.used or i == c.remote_ids.current) continue;
        if (kept) x.used = false;
        kept = true;
    }
}

test "probe: with no connection ID left, a move or a look elsewhere gives up the look that holds one, and has one a round trip later" {
    for ([_]bool{ false, true }) |move| for ([_]bool{ false, true }) |answered| {
        var prng: std.Random.DefaultPrng = .init(11);
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        unit.drain(c);
        unit.drain(s);
        const w = try ways(d, &prng);
        defer close(w);
        oneSpare(c);
        try c.probe(d.now, host(0));
        if (answered) try run(w, 500 * ms) else try w.pump(0);
        var said: Said = .{};
        said.hear(c);
        const id = look(c).theirs;
        try testing.expect(c.remote_ids.spare() == null);

        const refused = if (move) c.migrate(d.now, host(1)) else c.probe(d.now, host(1));
        try testing.expectError(error.NoConnectionId, refused);
        try expectOnePath(c);
        try testing.expect(c.probing.ends_at == null and c.remote_ids.cidOf(id) == null and c.path.local.eql(&home));
        said.hear(c);
        // Who waited for an answer is told that none comes; who had one hears nothing more.
        try testing.expectEqual(@as(u8, 1), said.looks);
        try testing.expectEqual(answered, said.probed.?.proved);
        // The server gives another for the one given up.
        try run(w, 500 * ms);
        try testing.expect(c.remote_ids.spare() != null);
        if (move) try c.migrate(d.now, host(1)) else try c.probe(d.now, host(1));
        try testing.expectEqual(@as(u64, 0), c.stats.glitches + s.stats.glitches);
    };
}

test "probe: a look whose connection ID the server retires gets the next one, or waits, and its proof stays" {
    var prng: std.Random.DefaultPrng = .init(8);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    try run(w, 500 * ms);
    unit.drain(c);
    // One new ID, everything before it retired: the path in use has it, the look has none.
    try replaceIds(d, 4, 4);
    try testing.expect(c.remote_ids.cidOf(look(c).theirs) == null);
    try testing.expectError(error.NoConnectionId, c.migrate(d.now, host(0)));
    try testing.expectError(error.NoConnectionId, c.probe(d.now, host(0)));
    // It is not given up for itself.
    try testing.expect(c.path.local.eql(&home) and look(c).validated and look(c).local.eql(&host(0)));
    // Another one comes: it is the look's, and the move there has it.
    try oneMoreId(d, 5);
    try testing.expectEqual(@as(u62, 5), look(c).theirs);
    try c.migrate(d.now, host(0));
    try testing.expect(inUse(c) == 5 and c.path.local.eql(&host(0)));
    // What was proved is the way, whatever ID goes over it.
    try testing.expect(outcome(c).?.proved);
    try expectOnePath(c);
}

test "probe: a look whose connection ID the server retires with another one to spare has that one at once" {
    var prng: std.Random.DefaultPrng = .init(12);
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    unit.drain(c);
    unit.drain(s);
    const w = try ways(d, &prng);
    defer close(w);
    try c.probe(d.now, host(0));
    try run(w, 500 * ms);
    unit.drain(c);
    try replaceIds(d, 4, 5);
    try testing.expect(inUse(c) == 4 and look(c).theirs == 5 and look(c).validated);
    try c.migrate(d.now, host(0));
    try testing.expect(inUse(c) == 5 and outcome(c).?.proved);
}

/// What a client's packets said to ask for an acknowledgement, as its qlog sink was told.
const Asked = struct {
    immediate: usize = 0,
    pings: usize = 0,
    /// IMMEDIATE_ACK in a packet that asks the path too, and in one with a stream's octets.
    with_challenge: usize = 0,
    with_stream: usize = 0,

    fn take(ctx: ?*anyopaque, _: *const quic.qlog.Origin, ev: *const quic.qlog.Event) void {
        const x: *Asked = @ptrCast(@alignCast(ctx.?));
        if (ev.* != .packet_sent) return;
        var said = false;
        var challenge = false;
        var stream = false;
        for (ev.packet_sent.frames) |f| switch (f) {
            .immediate_ack => said = true,
            .ping => x.pings += 1,
            .path_challenge => challenge = true,
            .stream => stream = true,
            else => {},
        };
        if (!said) return;
        x.immediate += 1;
        x.with_challenge += @intFromBool(challenge);
        x.with_stream += @intFromBool(stream);
    }
};

test "migrate: the first packet from the new address says IMMEDIATE_ACK to a server that takes it, and PING to one that does not" {
    for ([_]bool{ true, false }) |takes| {
        errdefer std.debug.print("takes: {}\n", .{takes});
        var seen: Asked = .{};
        var client = plain;
        client.config.qlog = .{ .ctx = &seen, .event = Asked.take };
        var server = plain;
        if (!takes) server.config.ack_frequency.min_ack_delay_us = null;
        var b: Bench = try .connected(client, server);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        unit.drain(c);
        unit.drain(s);
        // The client never asked for anything: no packet of its own would say IMMEDIATE_ACK.
        try testing.expect(c.ack_ask.peer_takes == takes and !c.ack_ask.asked() and !c.immediate_owed);
        seen = .{};
        d.outside = host(0);
        try c.migrate(d.now, host(0));
        try testing.expectEqual(takes, c.immediate_owed);
        // The packet that asks the new path says it, where a PING would be.
        const t = c.transmit(d.now, &d.out, 1).?;
        try testing.expect(!c.immediate_owed);
        try testing.expectEqual(@as(usize, @intFromBool(takes)), seen.immediate);
        try testing.expectEqual(seen.immediate, seen.with_challenge);
        try testing.expectEqual(@as(usize, @intFromBool(!takes)), seen.pings);
        d.arrive(d.outside, d.out[0..t.len]);
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
        // Once: what follows from there says nothing of the kind.
        _ = try request(d, 3000);
        try d.settle();
        try testing.expect(outcome(c).?.proved and at(s, host(0)));
        try testing.expectEqual(@as(usize, @intFromBool(takes)), seen.immediate);
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
    }
}

test "migrate: where the first packets from the new address are full, the first with room says IMMEDIATE_ACK" {
    var seen: Asked = .{};
    var client = plain;
    client.config.qlog = .{ .ctx = &seen, .event = Asked.take };
    var b: Bench = try .connected(client, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    unit.drain(c);
    seen = .{};
    d.outside = host(0);
    try c.migrate(d.now, host(0));
    // A request waits: the packet that asks the path is filled with it, and so is the next.
    _ = try request(d, 3000);
    try testing.expect(try d.send(0) >= 3);
    try testing.expect(!c.immediate_owed);
    try testing.expectEqual(@as(usize, 1), seen.immediate);
    try testing.expectEqual(@as(usize, 0), seen.with_challenge);
    try testing.expectEqual(@as(usize, 1), seen.with_stream);
    try d.settle();
    try testing.expect(outcome(c).?.proved);
    try testing.expectEqual(@as(usize, 1), seen.immediate);
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
}

test "migrate: an end that asked how its packets are acknowledged asks again once the new path is proved" {
    // Who asks: nobody, the client that moves, the server that follows.
    for ([_]?u1{ null, 0, 1 }) |who| {
        errdefer std.debug.print("who: {?d}\n", .{who});
        var client = plain;
        var server = plain;
        if (who == 0) client.config.ack_frequency.ask_delay = true;
        if (who == 1) server.config.ack_frequency.ask_delay = true;
        var b: Bench = try .connected(client, server);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        try d.wait(100 * ms);
        unit.drain(c);
        unit.drain(s);
        const before = [2]u32{ c.ack_ask.next, s.ack_ask.next };
        try testing.expectEqual(who == 0, before[0] != 0);
        try testing.expectEqual(who == 1, before[1] != 0);
        d.outside = host(0);
        try c.migrate(d.now, host(0));
        _ = try request(d, 3000);
        try d.settle();
        try testing.expect(outcome(c).?.proved and s.path.validated);
        try d.wait(100 * ms);
        // A frame more from whoever asked before, and the other end has the newest; nothing from one that did not.
        try testing.expectEqual(who == 0, c.ack_ask.next > before[0]);
        try testing.expectEqual(who == 1, s.ack_ask.next > before[1]);
        try testing.expectEqual(@as(u64, c.ack_ask.next), s.ack_asked_end);
        try testing.expectEqual(@as(u64, s.ack_ask.next), c.ack_asked_end);
        for ([_]*Connection{ c, s }) |x| try testing.expect(!x.ack_ask.owed and !x.ack_ask.in_flight);
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
    }
}
