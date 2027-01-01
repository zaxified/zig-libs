// SPDX-License-Identifier: MIT

//! `recovery` on both ends of the simulated network (`sim/net.zig`): throughput at a bottleneck, how
//! long its queue gets, how two flows share it, an honest peer on a long lossy path, and the
//! attacks on ACKs with their bound switched off.
//!
//! No packet format: a datagram is a small header and an ACK frame. One octet on the simulated
//! wire stands for ten, so that a second of traffic stays small; rates are scaled alike.

const std = @import("std");
const testing = std.testing;
const netsim = @import("netsim");
const net = @import("sim/net.zig");
const recovery = @import("recovery.zig");
const congestion = @import("congestion.zig");
const check = @import("recovery_check.zig");
const frame = @import("frame.zig");
const ack_frequency = @import("connection_ack_frequency.zig");
const testkit = @import("testkit");
const Recovery = check.Recovery;
const ms = check.ms;

const scale = 10;
const mss = 1200;
const wire = mss / scale;
const sec = std.time.us_per_s;

const Header = extern struct { flow: u32, eliciting: u32, pn: u64 };

const End = struct {
    r: Recovery,
    l: check.Ledger,
    /// Bulk data to send, from `starts_us` on.
    sender: bool,
    starts_us: u64 = 0,
    probes: usize = 0,
    gen: u32 = 0,
    /// With `Setup.burst`: packets the application has handed over and that have not left.
    backlog: u32 = 0,
    acks_sent: usize = 0,
    /// What arrived, by number; and the record of what was sent, by number.
    got: std.DynamicBitSetUnmanaged = .{},
    ids: std.ArrayList(u64) = .empty,
    // Results.
    received: usize = 0,
    duplicates: usize = 0,
    too_old: usize = 0,
    longest_ack: usize = 0,
    table_peak: usize = 0,
    ring_peak: usize = 0,
    probe_events: usize = 0,
    /// What the sender itself learnt of its spurious losses: packets, and windows taken back.
    late: usize = 0,
    undone: usize = 0,
    /// Under BBR: ACK frames after `measure_from_us`, and those that came while the queue was judged classic.
    asked: usize = 0,
    judged: usize = 0,
    violation: bool = false,

    fn deinit(e: *End, gpa: std.mem.Allocator) void {
        e.r.deinit(gpa);
        e.l.deinit();
        e.got.deinit(gpa);
        e.ids.deinit(gpa);
    }
};

const Flow = struct {
    ends: [2]End,
    /// Keeps the window of the sender here, whatever the controller says.
    fixed_window: ?u64 = null,
    /// Octets received after `measure_from`.
    counted: u64 = 0,
};

const Setup = struct {
    algorithms: []const congestion.Algorithm = &.{.cubic},
    second_starts_us: u64 = 0,
    fixed_window: ?u64 = null,
    seconds: u64 = 20,
    measure_from_us: u64 = 0,
    seed: u64 = 1,
    /// `Options.undo_spurious` and `Options.adapt_reordering` of every end.
    undo: bool = true,
    adapt: bool = true,
    marks: congestion.Marks = .classic,
    /// `Config.ack_frequency.ask_packets` of the sender, 0 for none. What it would ask reaches the receiver
    /// with no frame and no delay, whenever the sender has something to send.
    ask_packets: u16 = 0,
    /// Not bulk data: the application of every sender hands over so many packets at once, at the start and
    /// then again after every such time, and says that it is out of data when they have left. Until
    /// `after_us` it sends bulk data, so that the controller knows the path when the bursts begin.
    burst: ?struct { packets: u32, every_us: u64, after_us: u64 = 0 } = null,
};

const World = struct {
    gpa: std.mem.Allocator,
    n: net.Net,
    flows: []Flow,
    s: Setup,
    queue_peak: usize = 0,
    queue_sum: u64 = 0,
    queue_seen: u64 = 0,
    /// With `Setup.burst`: what the queue had dropped when the first burst after the bulk data came.
    dropped_before_bursts: ?u64 = null,

    const timer_end: u64 = 9 << 56;
    const timer_burst: u64 = 10 << 56;
    const limit = 1 << 18;

    fn init(gpa: std.mem.Allocator, profile: *const net.Profile, s: Setup) !*World {
        const w = try gpa.create(World);
        w.* = .{ .gpa = gpa, .n = .init(gpa, profile, s.seed, null), .flows = try gpa.alloc(Flow, s.algorithms.len), .s = s };
        for (w.flows, s.algorithms, 0..) |*f, algorithm, i| {
            f.* = .{ .ends = undefined, .fixed_window = s.fixed_window };
            for (&f.ends, 0..) |*e, side| {
                e.* = .{
                    .r = .init(.{ .side = if (side == 0) .client else .server, .seed = @splat(@intCast(s.seed + i)), .algorithm = algorithm, .undo_spurious = s.undo, .adapt_reordering = s.adapt, .marks = s.marks }),
                    .l = .{ .gpa = gpa },
                    .sender = side == 0,
                    .starts_us = if (i == 0) 0 else s.second_starts_us,
                    .got = try .initEmpty(gpa, limit),
                };
                e.r.handshakeConfirmed(0);
            }
        }
        return w;
    }

    fn deinit(w: *World) void {
        for (w.flows) |*f| for (&f.ends) |*e| e.deinit(w.gpa);
        w.gpa.free(w.flows);
        w.n.deinit();
        w.gpa.destroy(w);
    }

    fn run(w: *World) !void {
        const r = try netsim.replay(w.gpa, .{
            .seed = w.s.seed,
            .scenario = net.Net.scenario,
            .protocol = .{ .ctx = w, .onStartFn = onStart, .onMessageFn = onMessage, .onTimerFn = onTimer, .resetFn = reset },
            .until = w.s.seconds * sec,
            .max_events_cap = 100_000_000,
        }, &.{}, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        for (w.flows) |*f| for (&f.ends) |*e| try check.invariants(&e.r, &e.l);
    }

    fn reset(_: *anyopaque) void {}

    fn onStart(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId) anyerror!void {
        const w: *World = @ptrCast(@alignCast(ctx));
        if (node == 0) for (w.flows, 0..) |*f, i| {
            if (w.s.burst) |b| {
                if (b.after_us == 0) f.ends[0].backlog = b.packets;
                try sim.setTimer(0, f.ends[0].starts_us + if (b.after_us == 0) b.every_us else b.after_us, timer_burst | @as(u64, i) << 32);
            }
            if (f.ends[0].starts_us == 0) try w.pump(sim, i, 0) else try sim.setTimer(0, f.ends[0].starts_us, timer_end | @as(u64, i) << 32);
        };
    }

    fn onTimer(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId, id: u64) anyerror!void {
        const w: *World = @ptrCast(@alignCast(ctx));
        const value = id & 0x00ff_ffff_ffff_ffff;
        if (id >> 56 == net.timer_flight >> 56) return net.Net.land(sim, node, value);
        if (id >> 56 == timer_burst >> 56) {
            const b = w.s.burst.?;
            if (w.dropped_before_bursts == null) {
                // What the queue is seen to hold counts from the first burst on.
                w.dropped_before_bursts = w.n.stats.drops(.queue);
                w.queue_peak = 0;
                w.queue_sum = 0;
                w.queue_seen = 0;
            }
            w.flows[@intCast(value >> 32)].ends[0].backlog += b.packets;
            try sim.setTimer(0, b.every_us, id);
            return w.pump(sim, @intCast(value >> 32), 0);
        }
        const flow: usize = @intCast(value >> 32);
        const e = &w.flows[flow].ends[@intCast(node)];
        if (@as(u32, @truncate(value)) != e.gen) return;
        try w.pump(sim, flow, @intCast(node));
    }

    fn onMessage(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId, _: netsim.NodeId, payload: []const u8) anyerror!void {
        const w: *World = @ptrCast(@alignCast(ctx));
        const a = w.n.arrive(node, payload) orelse return;
        const h = std.mem.bytesToValue(Header, a.bytes[0..@sizeOf(Header)]);
        const f = &w.flows[h.flow];
        const e = &f.ends[@intCast(node)];
        const now = sim.timeNow() * 1000;
        const pn: u62 = @intCast(h.pn);
        switch (e.r.packetReceived(now, .application, pn, h.eliciting != 0, a.ecn)) {
            .new => {
                e.received += 1;
                try testing.expect(!e.got.isSet(@intCast(pn)));
                e.got.set(@intCast(pn));
                if (sim.timeNow() >= w.s.measure_from_us and node == 1) f.counted += mss;
                const rest = a.bytes[@sizeOf(Header)..];
                if (rest.len > 0 and rest[0] != 0) {
                    if (sim.timeNow() >= w.s.measure_from_us) switch (e.r.path().congestion) {
                        .bbr => |*b| if (b.model) |m| {
                            e.asked += 1;
                            e.judged += @intFromBool(m.queue.classic);
                        },
                        else => {},
                    };
                    const parsed = try frame.parse(rest);
                    const out = try e.r.ackReceived(w.gpa, now, .application, &parsed.frame.ack, &e.l);
                    e.late += out.spurious;
                    e.undone += @intFromBool(out.undone);
                }
            },
            .duplicate => e.duplicates += 1,
            .too_old => e.too_old += 1,
            .discarded => unreachable,
        }
        try w.pump(sim, h.flow, @intCast(node));
    }

    fn pump(w: *World, sim: *netsim.Sim, flow: usize, side: u1) !void {
        const f = &w.flows[flow];
        const e = &f.ends[side];
        const now = sim.timeNow() * 1000;
        const due = try e.r.handleTimeout(now, &e.l);
        try check.timeoutHandled(&e.r, now);
        e.probes += due.probes[2];
        e.probe_events += @intFromBool(due.probes[2] != 0);
        if (e.sender and sim.timeNow() >= e.starts_us) {
            if (w.s.ask_packets != 0) {
                const p = e.r.path();
                const a = ack_frequency.wanted(w.s.ask_packets, p.congestion.window(), mss, p.reorder);
                const peer = &f.ends[1].r;
                peer.ackFrequency(now, a.packets, peer.received.max_delay, a.reordering);
            }
            while (true) {
                if (f.fixed_window) |n| {
                    e.r.path().congestion.cubic.window = n;
                    e.r.path().congestion.cubic.threshold = n;
                }
                const bursts = if (w.s.burst) |b| sim.timeNow() >= e.starts_us + b.after_us else false;
                if (bursts and e.backlog == 0 and e.probes == 0) {
                    e.r.outOfData(now);
                    break;
                }
                if (e.probes > 0) e.probes -= 1 else if (e.r.mayTransmit(now) != .octets) break;
                try w.send(sim, flow, side, true);
                e.backlog -|= 1;
            }
        }
        while (e.probes > 0) : (e.probes -= 1) try w.send(sim, flow, side, true);
        if (e.r.ackDue(.application)) {
            e.acks_sent += 1;
            // Now and then something to acknowledge, so that old ranges can be forgotten (§13.2.4).
            try w.send(sim, flow, side, e.acks_sent % 32 == 0);
        }
        e.table_peak = @max(e.table_peak, e.r.spaces[2].sent.len);
        e.ring_peak = @max(e.ring_peak, e.r.spaces[2].sent.ring.len);
        e.gen +%= 1;
        if (e.r.nextTimeout()) |t| {
            try sim.setTimer(side, std.math.divCeil(u64, t - now, 1000) catch unreachable, timer_end | @as(u64, flow) << 32 | e.gen);
        }
    }

    fn send(w: *World, sim: *netsim.Sim, flow: usize, side: u1, eliciting: bool) !void {
        const e = &w.flows[flow].ends[side];
        const now = sim.timeNow() * 1000;
        const pn = try e.r.nextPacketNumber(.application);
        var buf: [@sizeOf(Header) + 1200]u8 = @splat(0);
        buf[0..@sizeOf(Header)].* = std.mem.toBytes(Header{ .flow = @intCast(flow), .eliciting = @intFromBool(eliciting), .pn = pn });
        var len: usize = @sizeOf(Header);
        var acked: ?u62 = null;
        if (e.r.ackPending(.application)) if (e.r.writeAck(now, .application, buf[len..])) |a| {
            len += a.len;
            acked = a.largest;
            e.longest_ack = @max(e.longest_ack, a.len);
        };
        if (e.sender) len = @max(len, wire);
        const size: u16 = if (e.sender) mss else @intCast(len);
        const ecn = e.r.ecnToSend();
        while (e.ids.items.len <= pn) try e.ids.append(w.gpa, std.math.maxInt(u64));
        const record: check.Record = if (eliciting) try e.l.add() else .{ .id = std.math.maxInt(u64) };
        e.ids.items[@intCast(pn)] = record.id;
        try e.r.packetSent(w.gpa, now, .application, .{ .number = pn, .size = size, .ack_eliciting = eliciting, .ecn = ecn, .acked = acked, .record = record });
        const local = if (side == 0) net.client_local[0] else net.server_addr;
        const remote = if (side == 0) net.server_addr else w.n.public[0];
        try w.n.send(sim, side, local, remote, ecn, buf[0..len]);
        if (side == 0 and w.n.profile.up.rate != null) {
            // `send` has just taken out what is gone by now.
            const q = &w.n.queues[0];
            const waiting = q.left.items.len - q.head;
            w.queue_peak = @max(w.queue_peak, waiting);
            w.queue_sum += waiting;
            w.queue_seen += 1;
        }
    }

    /// Percent of the bottleneck that arrived as new packets.
    fn utilization(w: *const World, flow: usize) u64 {
        const span = w.s.seconds * sec - w.s.measure_from_us;
        return w.flows[flow].counted * 100 / (w.n.profile.up.rate.? * scale * span / sec);
    }

    /// Packets given up that had arrived all the same.
    fn spurious(w: *const World, flow: usize) usize {
        const f = &w.flows[flow];
        var n: usize = 0;
        for (f.ends[0].ids.items, 0..) |id, pn| {
            if (id == std.math.maxInt(u64)) continue;
            if (f.ends[0].l.fates.items[@intCast(id)] == .lost and f.ends[1].got.isSet(pn)) n += 1;
        }
        return n;
    }

    fn say(w: *const World, name: []const u8) void {
        if (testkit.getEnv("QUIC_RECOVERY_STATS") == null) return;
        std.debug.print("{s}: ", .{name});
        for (w.flows, 0..) |*f, i| {
            const a = &f.ends[0];
            const b = &f.ends[1];
            std.debug.print("[{t} {d} %, sent {d}, lost {d}, spurious {d} (seen {d}, undone {d}, threshold {d} and {d}/8), received {d}, dup {d}, too old {d}, ack {d} octets, table {d}/{d}, probes {d}, acks {d}] ", .{
                a.r.algorithm,            if (w.n.profile.up.rate != null) w.utilization(i) else 0, a.l.fates.items.len, a.l.count(.lost), w.spurious(i), a.late,       a.undone,    a.r.current.reorder,
                a.r.current.reorder_time, b.received,                                               b.duplicates,        b.too_old,        b.longest_ack, a.table_peak, a.ring_peak, a.probe_events,
                b.acks_sent,
            });
        }
        std.debug.print("queue peak {d}, mean {d}; dropped {d}, marked {d}\n", .{ w.queue_peak, w.queue_sum / @max(1, w.queue_seen), w.n.stats.drops(.queue), w.n.stats.marked });
    }
};

/// 10 Mbit/s and 40 ms: a bandwidth delay product of 42 packets.
fn link(l: net.Link) net.Profile {
    var up = l;
    up.delay_us = 20_000;
    up.rate = 1_250_000 / scale;
    return .{ .name = "bottleneck", .up = up, .down = .{ .delay_us = 20_000 } };
}

test "bottleneck: NewReno and CUBIC fill the link and leave the queue in peace" {
    const Case = struct { name: []const u8, l: net.Link, least: [2]u64 };
    for ([_]Case{
        .{ .name = "queue of one BDP", .l = .{ .queue_limit = 42 }, .least = .{ 90, 90 } },
        .{ .name = "queue of a quarter BDP", .l = .{ .queue_limit = 10 }, .least = .{ 70, 80 } },
        .{ .name = "one BDP, 0.1 % loss", .l = .{ .queue_limit = 42, .loss_pm = 1 }, .least = .{ 80, 85 } },
    }) |c| {
        for ([_]congestion.Algorithm{ .new_reno, .cubic }, c.least) |algorithm, least| {
            const profile = link(c.l);
            const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{algorithm}, .seconds = 30, .measure_from_us = 2 * sec });
            defer w.deinit();
            try w.run();
            w.say(c.name);
            try testing.expect(w.utilization(0) >= least);
            // Overflow is the signal, not the way of life: under 2 % of the packets.
            try testing.expect(w.n.stats.drops(.queue) * 50 < w.flows[0].ends[0].l.fates.items.len);
            try testing.expectEqual(@as(usize, 0), w.spurious(0));
        }
    }
}

test "bottleneck: packets that are only late cost no window once the path is known" {
    // One packet in a hundred is up to 8 ms late, which at 10 Mbit/s is up to 8 packets behind: more than the
    // packet threshold begins with, less than the time threshold of a 40 ms path waits.
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        var used: [2]u64 = undefined;
        var given_up: [2]usize = undefined;
        for ([_]bool{ false, true }, &used, &given_up) |on, *u, *g| {
            const profile = link(.{ .queue_limit = 42, .reorder_pm = 10, .reorder_us = 8_000 });
            const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{algorithm}, .seconds = 30, .measure_from_us = 2 * sec, .undo = on, .adapt = on });
            defer w.deinit();
            try w.run();
            w.say(if (on) "late packets, undo and a threshold that rises" else "late packets, the RFC's constants");
            u.* = w.utilization(0);
            g.* = w.spurious(0);
            const a = &w.flows[0].ends[0];
            // Every one of them is seen for what it was; and nothing but the queue's overflow is a true loss.
            try testing.expectEqual(w.spurious(0), a.late);
            if (on) {
                try testing.expect(a.undone * 10 >= a.late * 6);
                try testing.expect(a.r.current.reorder > 3 and a.r.current.reorder <= 12);
            } else {
                try testing.expectEqual(a.l.count(.lost), w.spurious(0));
            }
        }
        // Measured 2026-12-29: 35 and 37 % of the link with the RFC's constants, each late packet a reduction;
        // 99 and 100 % with the two answers, and a fifth to a third of the spurious losses. 2026-12-30, with a
        // clock that learns as well (an eighth of the round trip is 5 ms while the queue is short, so the
        // clock gave up the latest of them; it settles at 10/8): 4 of them where there were 19 and 13, against
        // 62 and 71.
        try testing.expect(used[0] <= 60);
        try testing.expect(used[1] >= 90);
        try testing.expect(given_up[1] * 5 <= given_up[0]);
    }
}

test "bottleneck: packets later than the clock waits are waited for once the path has shown how late they come" {
    // One packet in a hundred is up to 30 ms late: up to 25 packets behind at 10 Mbit/s, which the packet
    // threshold learns, and up to three quarters of the round trip of the empty link, which is past the 1/8
    // the clock begins with.
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        for ([_]bool{ false, true }) |on| {
            const profile = link(.{ .queue_limit = 42, .reorder_pm = 10, .reorder_us = 30_000 });
            const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{algorithm}, .seconds = 30, .measure_from_us = 2 * sec, .undo = on, .adapt = on });
            defer w.deinit();
            try w.run();
            w.say(if (on) "later packets, undo and thresholds that rise" else "later packets, the RFC's constants");
            const a = &w.flows[0].ends[0];
            const sent = a.l.fates.items.len;
            try testing.expectEqual(w.spurious(0), a.late);
            // Measured 2026-12-30: 26 and 29 % of the link with the RFC's constants, 78 and 90 packets given up
            // that had arrived, of 8,464 and 9,346 sent. With the two answers 99 % both, and 10 and 6 such packets
            // of 31,164 and 31,291: the clock waits 14/8 and 12/8 of the round trip. With the clock left at 9/8
            // and the rest as it is (NewReno; before this date) it was 98 %, and 213 of 30,807: each of them
            // given up, sent again, and its reduction taken back.
            if (on) {
                try testing.expect(w.utilization(0) >= 90);
                try testing.expect(w.spurious(0) * 1000 <= sent);
                try testing.expect(a.r.current.reorder_time > 9 and a.r.current.reorder_time <= 16);
                try testing.expect(a.r.current.reorder > 3 and a.r.current.reorder <= 40);
            } else {
                try testing.expect(w.utilization(0) <= 50);
                try testing.expectEqual(a.l.count(.lost), w.spurious(0));
            }
        }
    }
}

test "bottleneck: CE marks keep a queue short that nothing else bounds" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        const Case = struct { ecn: net.EcnPath, bounded: bool };
        for ([_]Case{ .{ .ecn = .keep, .bounded = true }, .{ .ecn = .erase, .bounded = false } }) |c| {
            const profile = link(.{ .queue_limit = 1_000_000, .mark_at = 20, .ecn = c.ecn });
            const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{algorithm}, .seconds = 30, .measure_from_us = 2 * sec });
            defer w.deinit();
            try w.run();
            w.say(if (c.bounded) "marks" else "marks erased");
            try testing.expect(w.utilization(0) >= 90);
            try testing.expectEqual(@as(u64, 0), w.n.stats.drops(.queue));
            const state = w.flows[0].ends[0].r.path().ecn.state;
            if (c.bounded) {
                try testing.expectEqual(.capable, state);
                // After slow start: the marking point and one round trip of growth.
                try testing.expect(w.queue_sum / w.queue_seen < 25);
                try testing.expect(w.queue_peak < 150);
                try testing.expect(w.n.stats.marked > 0);
            } else {
                // The peer counts none of the marks sent: validation fails and ECN is off.
                try testing.expectEqual(.failed, state);
                try testing.expect(w.queue_peak > 200);
            }
        }
    }
}

test "bottleneck: a peer asked for fewer acknowledgements, and the link is filled as before" {
    // `tens`: the rate of the link, in 10 Mbit/s. `of`: the acknowledgements that are left, in percent, at the most.
    // A window of 42 to 84 packets asks for 2 to 5 packets without an acknowledgement, a tenfold one for the
    // 10 that were allowed; at 1 % loss the window holds 12 packets and nothing is asked.
    const Case = struct { name: []const u8, l: net.Link, of: usize, tens: u64 = 1, seconds: u64 = 20, runs: usize = 2 };
    for ([_]Case{
        .{ .name = "ask, queue of one BDP", .l = .{ .queue_limit = 42 }, .of = 50 },
        .{ .name = "ask, queue of a quarter BDP", .l = .{ .queue_limit = 10 }, .of = 70 },
        .{ .name = "ask, one BDP, 0.1 % loss", .l = .{ .queue_limit = 42, .loss_pm = 1 }, .of = 70 },
        .{ .name = "ask, one BDP, 1 % loss", .l = .{ .queue_limit = 42, .loss_pm = 10 }, .of = 105 },
        .{ .name = "ask, marks", .l = .{ .queue_limit = 1_000_000, .mark_at = 20 }, .of = 65 },
        .{ .name = "ask, 100 Mbit/s, queue of a quarter BDP", .l = .{ .queue_limit = 104 }, .of = 25, .tens = 10, .seconds = 10, .runs = 1 },
    }) |c| {
        // Sums over the runs: one run of a deterministic flow says little, two points up or down.
        var used: [2]u64 = .{ 0, 0 };
        var acks: [2]usize = .{ 0, 0 };
        var lost: [2]usize = .{ 0, 0 };
        for ([_]u16{ 0, 10 }, 0..) |ask, i| {
            for (1..c.runs + 1) |seed| {
                var profile = link(c.l);
                profile.up.rate = profile.up.rate.? * c.tens;
                // Less than the time between two packets, so that none overtakes another.
                profile.up.jitter_us = 20 * seed;
                const w: *World = try .init(testing.allocator, &profile, .{ .seconds = c.seconds, .measure_from_us = 2 * sec, .ask_packets = ask, .seed = seed });
                defer w.deinit();
                try w.run();
                w.say(c.name);
                used[i] += w.utilization(0);
                acks[i] += w.flows[0].ends[1].acks_sent;
                lost[i] += w.flows[0].ends[0].l.count(.lost);
            }
        }
        const said = "{s}, {d} runs: {any} % of the link, {any} acknowledgements, {any} packets given up\n";
        if (testkit.getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print(said, .{ c.name, c.runs, used, acks, lost });
        errdefer std.debug.print(said, .{ c.name, c.runs, used, acks, lost });
        // Two points of the link a run, which is what one run differs from the next by.
        try testing.expect(used[1] + 2 * c.runs >= used[0]);
        try testing.expect(acks[1] * 100 <= acks[0] * c.of);
    }
}

test "bottleneck: two flows share within a factor of two, also when one comes later" {
    const Case = struct { a: congestion.Algorithm, b: congestion.Algorithm, late: u64 };
    for ([_]Case{
        .{ .a = .new_reno, .b = .new_reno, .late = 0 },
        .{ .a = .cubic, .b = .cubic, .late = 0 },
        .{ .a = .new_reno, .b = .new_reno, .late = 10 },
        .{ .a = .cubic, .b = .cubic, .late = 10 },
        .{ .a = .cubic, .b = .new_reno, .late = 0 },
    }) |c| {
        var shares: [2]u64 = .{ 0, 0 };
        // A single run can lock two deterministic flows into step.
        for (0..2) |i| {
            const profile = link(.{ .queue_limit = 42, .jitter_us = 200 * (i + 1) });
            const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{ c.a, c.b }, .second_starts_us = c.late * sec, .seconds = 45, .measure_from_us = 20 * sec, .seed = i + 1 });
            defer w.deinit();
            try w.run();
            w.say("two flows");
            const x = w.utilization(0);
            const y = w.utilization(1);
            try testing.expect(x + y >= 90);
            shares[0] += x;
            shares[1] += y;
        }
        try testing.expect(shares[0] <= 2 * shares[1] and shares[1] <= 2 * shares[0]);
    }
}

test "bottleneck: BBR fills the link, keeps the queue short however long it may get, and holds on where loss is not congestion" {
    // Measured 2026-12-30, BBR and beside it CUBIC on the same link, percent of the link and the mean length of
    // the queue in packets:
    //   queue of one BDP        98 % and 5      100 % and 31
    //   a quarter BDP           98 % and 1       95 % and 4     (219 and 41 packets dropped, of some 30,000)
    //   ten BDP                 98 % and 5      100 % and 350   (none and 87 dropped)
    //   CE marks from 20 on     98 % and 3       99 % and 11
    //   one BDP, 0.1 % lost     96 %             92 %
    //   one BDP, 1 % lost       82 %             27 %
    //   one BDP, 2 % lost       54 %             19 %
    //   one BDP, 5 % lost       33 %             10 %     (30 % until BBR's bucket was bound on 2026-12-31)
    // From 2 % on loss is what BBR takes for too much in flight, which is where it gives way.
    const Case = struct { name: []const u8, l: net.Link, least: u64, queue: u64 = 10, dropped_pm: u64 = 2 };
    for ([_]Case{
        .{ .name = "bbr, queue of one BDP", .l = .{ .queue_limit = 42 }, .least = 95 },
        .{ .name = "bbr, queue of a quarter BDP", .l = .{ .queue_limit = 10 }, .least = 95, .dropped_pm = 10 },
        .{ .name = "bbr, queue of ten BDP", .l = .{ .queue_limit = 420 }, .least = 95, .dropped_pm = 0 },
        .{ .name = "bbr, marks", .l = .{ .queue_limit = 1_000_000, .mark_at = 20 }, .least = 95, .dropped_pm = 0 },
        .{ .name = "bbr, one BDP, 0.1 % loss", .l = .{ .queue_limit = 42, .loss_pm = 1 }, .least = 92 },
        .{ .name = "bbr, one BDP, 1 % loss", .l = .{ .queue_limit = 42, .loss_pm = 10 }, .least = 75 },
        .{ .name = "bbr, one BDP, 2 % loss", .l = .{ .queue_limit = 42, .loss_pm = 20 }, .least = 45 },
        .{ .name = "bbr, one BDP, 5 % loss", .l = .{ .queue_limit = 42, .loss_pm = 50 }, .least = 22 },
    }) |c| {
        const profile = link(c.l);
        const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{.bbr}, .seconds = 30, .measure_from_us = 2 * sec });
        defer w.deinit();
        try w.run();
        w.say(c.name);
        try testing.expect(w.utilization(0) >= c.least);
        try testing.expect(w.queue_sum / w.queue_seen <= c.queue);
        try testing.expect(w.n.stats.drops(.queue) * 1000 <= w.flows[0].ends[0].l.fates.items.len * c.dropped_pm);
        try testing.expectEqual(@as(usize, 0), w.spurious(0));
        const m = w.flows[0].ends[0].r.path().congestion.bbr.model.?;
        errdefer std.debug.print("{s}: {d} % of the link, rate {d}, round trip {d} us, {t}\n", .{ c.name, w.utilization(0), m.max_bw, m.min_rtt / 1000, m.state });
        try testing.expect(m.full_bw_reached);
        // The model has the round trip of the link: 40 ms, and the time of one packet on it.
        try testing.expect(m.min_rtt >= 40 * ms and m.min_rtt < 45 * ms);
        // And its rate, where loss leaves the samples whole (at 1 % lost it has 92 % of it).
        if (c.l.loss_pm <= 1) try testing.expect(m.max_bw >= 1_250_000 * 95 / 100 and m.max_bw <= 1_250_000 * 102 / 100);
    }
}

test "bottleneck: where the queue marks whatever waits, BBR with marks the L4S way keeps the link and the queue short" {
    // A queue without end that marks from so many packets waiting on, as an L4S queue does from a millisecond
    // of waiting (at 10 Mbit/s a packet is 1.2 ms). Measured 2026-12-31, percent of the link, three seeds; the
    // two flows are two of the same kind:
    //   marks from     one flow, classic    one flow, L4S    two flows, classic    two flows, L4S
    //   1 packet       16 %                 95 %             9 and 9 %             30 to 33 % each
    //   2 packets      83 %                 97 to 98 %       19 and 19 %           39 to 42 % each
    //   5 packets      89 %                 98 %             44 and 44 %           43 to 45 % each
    //   20 packets     98 %                 98 %             52 and 46 %           48 to 50 % each
    //   1 Mbit/s, 1    63 %                 93 %
    //   1 Mbit/s, 2    85 %                 96 %
    // (classic at 10 Mbit/s: one seed.) The mean queue of one L4S flow is 1 to 2 packets up to a threshold of 5,
    // and 5 at 20. Classic answers each mark with 70 % of the window, and a queue of this kind marks the second
    // datagram of every two that leave together: what keeps the link is the share and the pacer's bucket of a
    // millisecond together (the share alone, with the bucket of ten datagrams: 26 % at one packet).
    // Two flows at a threshold of one or two packets still lose a fifth to two fifths of the link.
    const Case = struct { name: []const u8, p: net.Profile, flows: u8 = 1, least: u64, queue: u64 };
    for ([_]Case{
        .{ .name = "bbr, l4s, marks from 1", .p = link(.{ .queue_limit = 1_000_000, .mark_at = 1 }), .least = 90, .queue = 2 },
        .{ .name = "bbr, l4s, marks from 2", .p = link(.{ .queue_limit = 1_000_000, .mark_at = 2 }), .least = 94, .queue = 3 },
        .{ .name = "bbr, l4s, marks from 5", .p = link(.{ .queue_limit = 1_000_000, .mark_at = 5 }), .least = 94, .queue = 3 },
        .{ .name = "bbr, l4s, 1 Mbit/s, marks from 1", .p = slowLink(.{ .queue_limit = 1_000_000, .mark_at = 1 }), .least = 85, .queue = 3 },
        .{ .name = "bbr and bbr, l4s, marks from 5", .p = link(.{ .queue_limit = 1_000_000, .mark_at = 5 }), .flows = 2, .least = 38, .queue = 14 },
        .{ .name = "bbr and bbr, l4s, marks from 20", .p = link(.{ .queue_limit = 1_000_000, .mark_at = 20 }), .flows = 2, .least = 44, .queue = 26 },
    }) |c| for ([_]u64{ 1, 2 }) |seed| {
        const algorithms: []const congestion.Algorithm = if (c.flows == 1) &.{.bbr} else &.{ .bbr, .bbr };
        const w: *World = try .init(testing.allocator, &c.p, .{ .algorithms = algorithms, .seconds = 30, .measure_from_us = 5 * sec, .marks = .l4s, .seed = seed });
        defer w.deinit();
        try w.run();
        w.say(c.name);
        for (w.flows, 0..) |*f, i| {
            try testing.expect(w.utilization(i) >= c.least);
            const r = &f.ends[0].r;
            // The packets left as ECT(1), the path took them, and the model went by the share.
            try testing.expectEqual(.ect1, r.ecnToSend());
            const m = r.path().congestion.bbr.model.?;
            try testing.expect(m.by_share and m.mark_share < 1024);
            // (20 packets are 24 ms of this link, which is no L4S queue: two flows let most of them stand, and it is
            // judged classic for part of the time.)
            if (c.p.up.mark_at.? != 20) try testing.expect(m.mark_at == null and !m.queue.classic);
            try testing.expect(m.full_bw_reached);
            try testing.expectEqual(@as(usize, 0), w.spurious(i));
        }
        try testing.expect(w.queue_sum / w.queue_seen <= c.queue);
        try testing.expect(w.n.stats.marked > 0);
        try testing.expectEqual(@as(u64, 0), w.n.stats.drops(.queue));
    };
}

test "bottleneck: a classic ECN queue is told from one of the L4S kind, and the flow beside it keeps its share" {
    // RFC 9331 §4.3 (3). Measured 2027-01-01 (share of the other flow in percent: judged, not judged, and beside BBR
    // with classic marks; seed 2, the last 10 of 25 s):
    //                          10 Mbit/s, 40 ms     50 Mbit/s, 20 ms
    //   CoDel, CUBIC           36, 6, 31            40, 4, 41
    //   CoDel, NewReno         34, 7, 34            43, 4, 37
    //   CoDel, CUBIC 12 s late 39, 7, 30            44, 3, 44
    //   RED, CUBIC             35, 10, 32           38, 4, 34
    //   RED, NewReno           31, 12, 34           37, 4, 39
    // and where the queue is of the L4S kind (a step at a millisecond, two datagrams at least) the judgement was never
    // `classic`: 4 to 50 Mbit/s, 10 to 100 ms, one, two and four flows, 1 % loss, up to 3 ms of jitter. At 10 ms of
    // jitter it was, for what the path adds looks like waiting: the flow then has what classic marks give it.
    const Case = struct { name: []const u8, l: net.Link, other: ?congestion.Algorithm, late: u64 = 0, classic: bool };
    for ([_]Case{
        .{ .name = "l4s beside cubic, CoDel", .l = .{ .codel = .{} }, .other = .cubic, .classic = true },
        .{ .name = "l4s beside new_reno, RED", .l = .{ .red = .{} }, .other = .new_reno, .classic = true },
        .{ .name = "l4s beside a late cubic, CoDel", .l = .{ .codel = .{} }, .other = .cubic, .late = 12, .classic = true },
        .{ .name = "l4s alone, a step at two datagrams", .l = .{ .mark_at = 2 }, .other = null, .classic = false },
        .{ .name = "l4s beside l4s, a step at two datagrams", .l = .{ .mark_at = 2 }, .other = .bbr, .classic = false },
        .{ .name = "l4s alone, a step at two datagrams, 3 ms of jitter", .l = .{ .mark_at = 2, .jitter_us = 3_000 }, .other = null, .classic = false },
    }) |c| {
        var l = c.l;
        l.queue_limit = 1_000_000;
        const profile = link(l);
        const algorithms: []const congestion.Algorithm = if (c.other) |o| &.{ .bbr, o } else &.{.bbr};
        const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = algorithms, .seconds = 25, .second_starts_us = c.late * sec, .measure_from_us = 15 * sec, .marks = .l4s, .seed = 2 });
        defer w.deinit();
        try w.run();
        w.say(c.name);
        const e = &w.flows[0].ends[0];
        errdefer std.debug.print("{s}: judged classic for {d} of {d} ACK frames\n", .{ c.name, e.judged, e.asked });
        try testing.expect(e.asked > 1000);
        if (c.classic) {
            try testing.expectEqual(e.asked, e.judged);
            try testing.expect(w.utilization(1) >= 25);
            try testing.expect(w.utilization(0) + w.utilization(1) >= 90);
            // The answer changed, the codepoint did not (RFC 9331 §4.3).
            try testing.expectEqual(.ect1, e.r.ecnToSend());
        } else try testing.expectEqual(@as(usize, 0), e.judged);
    }
}

test "bottleneck: a classic ECN queue is told where this flow has a small part of the link, and no L4S queue taken for one" {
    // A flow's own rate says less the more others there are: two and a half packets at 1 Mbit/s are 24 ms, longer than
    // these queues are. Without an end to that allowance (`classic_queue.longest`) the first case was never judged
    // classic, and CUBIC had 18 % of the link. A minute each, so that the model's shortest round trip is renewed
    // several times; measured are the last 20 s. SPEC, *Which kind of queue it is*, has the whole table, with the
    // cases that are not told.
    const Case = struct { name: []const u8, l: net.Link, octets_per_second: u64, others: u8, least: u64, classic: bool };
    for ([_]Case{
        .{ .name = "beside cubic, RED, 2 Mbit/s", .l = .{ .red = .{} }, .octets_per_second = 250_000, .others = 1, .least = 30, .classic = true },
        .{ .name = "beside four cubic, CoDel, 4 Mbit/s", .l = .{ .codel = .{} }, .octets_per_second = 500_000, .others = 4, .least = 60, .classic = true },
        .{ .name = "beside eight cubic, CoDel, 10 Mbit/s", .l = .{ .codel = .{} }, .octets_per_second = 1_250_000, .others = 8, .least = 65, .classic = true },
        .{ .name = "beside seven l4s, a step at two datagrams, 2 Mbit/s", .l = .{ .mark_at = 2 }, .octets_per_second = 250_000, .others = 7, .least = 65, .classic = false },
    }) |c| {
        var l = c.l;
        l.queue_limit = 1_000_000;
        l.delay_us = 20_000;
        l.rate = c.octets_per_second / scale;
        const profile: net.Profile = .{ .name = "shared bottleneck", .up = l, .down = .{ .delay_us = 20_000 } };
        var algorithms: [9]congestion.Algorithm = @splat(if (c.classic) .cubic else .bbr);
        algorithms[0] = .bbr;
        const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = algorithms[0 .. 1 + c.others], .seconds = 60, .measure_from_us = 40 * sec, .marks = .l4s, .seed = 2 });
        defer w.deinit();
        try w.run();
        w.say(c.name);
        var others: u64 = 0;
        for (1..1 + c.others) |i| others += w.utilization(i);
        const e = &w.flows[0].ends[0];
        errdefer std.debug.print("{s}: judged classic for {d} of {d} ACK frames, {d} % left to the others\n", .{ c.name, e.judged, e.asked, others });
        try testing.expect(e.asked > 200);
        try testing.expectEqual(if (c.classic) e.asked else 0, e.judged);
        try testing.expect(others >= c.least);
        if (!c.classic) for (w.flows) |*f| try testing.expectEqual(@as(usize, 0), f.ends[0].judged);
    }
}

/// 1 Mbit/s and 40 ms: a bandwidth delay product of four packets.
fn slowLink(l: net.Link) net.Profile {
    var up = l;
    up.delay_us = 20_000;
    up.rate = 125_000 / scale;
    return .{ .name = "slow bottleneck", .up = up, .down = .{ .delay_us = 20_000 } };
}

test "bottleneck: on a slow link the bursts of an application leave BBR 20 ms of the link at a time and fit a queue of one product" {
    // Ten seconds of bulk data, in which the model finds the rate of the link (without them it never leaves
    // Startup on such bursts and paces at 2.77 times the link, whatever the bucket). Then 20 packets a second for
    // 20 seconds: they take the link a fifth of each, and the bucket of the pacer is full when the next ones come.
    // Measured 2026-12-31, the 400 packets of the bursts, six seeds:
    //                                      this bucket           a bucket of ten datagrams
    //   queue of one BDP (4 packets)       6 dropped (mean)      78 dropped (mean)
    //   queue of ten BDP                   6 packets at most     13 packets at most
    const Case = struct { name: []const u8, queue_limit: u32, dropped: u64, peak: usize };
    for ([_]Case{
        .{ .name = "bbr, 1 Mbit/s, bursts, queue of one BDP", .queue_limit = 4, .dropped = 25, .peak = 4 },
        .{ .name = "bbr, 1 Mbit/s, bursts, queue of ten BDP", .queue_limit = 42, .dropped = 0, .peak = 7 },
    }) |c| for ([_]u64{ 1, 2, 3 }) |seed| {
        const profile = slowLink(.{ .queue_limit = c.queue_limit });
        const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{.bbr}, .seconds = 30, .seed = seed, .measure_from_us = 10 * sec, .burst = .{ .packets = 20, .every_us = sec, .after_us = 10 * sec } });
        defer w.deinit();
        try w.run();
        w.say(c.name);
        const dropped = w.n.stats.drops(.queue) - w.dropped_before_bursts.?;
        const arrived = w.flows[0].counted / mss;
        if (testkit.getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print("  in the bursts: queue peak {d}, dropped {d}, arrived {d}\n", .{ w.queue_peak, dropped, arrived });
        const m = w.flows[0].ends[0].r.path().congestion.bbr.model.?;
        try testing.expect(m.full_bw_reached);
        // 20 ms of 1 Mbit/s are 2500 octets, a quarter more while the model probes for more: two datagrams,
        // which is BBR's send quantum here too (a millisecond of this link is a tenth of one).
        const burst = w.flows[0].ends[0].r.path().pacer.burst();
        try testing.expect(burst >= 2 * mss and burst < 3 * mss);
        try testing.expect(dropped <= c.dropped);
        try testing.expect(w.queue_peak <= c.peak);
        // No burst was held back for it: all 400 packets left (what arrived counts the end of the bulk data too).
        try testing.expect(arrived + dropped >= 400);
    };
}

test "bottleneck: on a slow link the bursts of an application leave CUBIC and NewReno a few datagrams at a time" {
    // The bursts of the test above. Measured 2027-01-01 at a queue of one BDP, the 400 packets, six seeds:
    //                 this bucket       a bucket of ten datagrams
    //   CUBIC         9 to 10 dropped   23 dropped
    //   NewReno       13 to 16          23
    // At a queue of ten BDP (42 packets) both buckets are the same: 0 and 1 dropped. The bulk data leave a window
    // of 24 to 48 packets there, and a window that large is a high rate once the queue is empty.
    const Case = struct { algorithm: congestion.Algorithm, dropped: u64 };
    for ([_]Case{
        .{ .algorithm = .cubic, .dropped = 13 },
        .{ .algorithm = .new_reno, .dropped = 19 },
    }) |c| for ([_]u64{ 1, 2, 3 }) |seed| {
        const profile = slowLink(.{ .queue_limit = 4 });
        const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{c.algorithm}, .seconds = 30, .seed = seed, .measure_from_us = 10 * sec, .burst = .{ .packets = 20, .every_us = sec, .after_us = 10 * sec } });
        defer w.deinit();
        try w.run();
        w.say(@tagName(c.algorithm));
        const dropped = w.n.stats.drops(.queue) - w.dropped_before_bursts.?;
        const arrived = w.flows[0].counted / mss;
        const p = w.flows[0].ends[0].r.path();
        if (testkit.getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print("  {t}, seed {d}: dropped {d}, arrived {d}, burst {d}, window {d}\n", .{ c.algorithm, seed, dropped, arrived, p.pacer.burst(), p.congestion.window() });
        try testing.expect(dropped <= c.dropped);
        try testing.expect(p.pacer.burst() >= 2 * mss and p.pacer.burst() < 4 * mss);
        try testing.expect(arrived + dropped >= 400);
    };
}

test "bottleneck: two BBR flows share evenly, also when one comes later; beside CUBIC neither starves" {
    // Measured 2026-12-31 (two runs each, a queue of one BDP unless said): BBR and BBR 53 and 46 %, 49 and 50 %;
    // the second one ten seconds late 55 and 43 %, 51 and 47 %; BBR and CUBIC 71 and 27 %, 70 and 29 %; CUBIC and
    // a BBR ten seconds late 30 and 69 %, 30 and 69 %; with a queue of ten BDP 56 and 43 %, 43 and 56 %; with a
    // quarter BDP 52 and 45 %, 63 and 35 %. BBR takes the larger share where the queue is about one BDP: CUBIC
    // backs off at each overflow, BBR at none of them. (Each flow has about 5 Mbit/s, where BBR's bucket is
    // just under ten datagrams; with ten for all, 2026-12-30, two BBR flows were within a point of each other.)
    const Case = struct { a: congestion.Algorithm, b: congestion.Algorithm, late: u64, queue: u32 = 42, within: u64 };
    for ([_]Case{
        .{ .a = .bbr, .b = .bbr, .late = 0, .within = 125 },
        .{ .a = .bbr, .b = .bbr, .late = 10, .within = 125 },
        .{ .a = .bbr, .b = .cubic, .late = 0, .within = 300 },
        .{ .a = .cubic, .b = .bbr, .late = 10, .within = 300 },
        .{ .a = .bbr, .b = .cubic, .late = 0, .queue = 420, .within = 150 },
        .{ .a = .bbr, .b = .cubic, .late = 0, .queue = 10, .within = 175 },
    }) |c| {
        var shares: [2]u64 = .{ 0, 0 };
        // A single run can lock two deterministic flows into step.
        for (0..2) |i| {
            const profile = link(.{ .queue_limit = c.queue, .jitter_us = 200 * (i + 1) });
            const w: *World = try .init(testing.allocator, &profile, .{ .algorithms = &.{ c.a, c.b }, .second_starts_us = c.late * sec, .seconds = 45, .measure_from_us = 20 * sec, .seed = i + 1 });
            defer w.deinit();
            try w.run();
            w.say("two flows, bbr");
            const x = w.utilization(0);
            const y = w.utilization(1);
            try testing.expect(x + y >= 90);
            shares[0] += x;
            shares[1] += y;
        }
        errdefer std.debug.print("{t} and {t}, {d} s apart, queue {d}: {any}\n", .{ c.a, c.b, c.late, c.queue, shares });
        // `within`: the larger share in percent of the smaller.
        try testing.expect(shares[0] * 100 <= shares[1] * c.within and shares[1] * 100 <= shares[0] * c.within);
    }
}

test "an honest peer: a 6 MiB window, 5 % loss both ways, reordering" {
    // 5243 packets in flight on 100 ms: 500 Mbit/s. No queue; the controller is held at the window,
    // which no real one would keep at such a loss, so that every bound sees the worst.
    // `spurious_pm`: with the packet threshold fixed at 3 (null: not run, it says nothing more), and with one that rises.
    // `seen_percent`: so many of them at least the sender itself recognises when their acknowledgement comes
    // (measured: all of them where nothing else is said; the bound leaves room for those under way at the end).
    const Case = struct { name: []const u8, up: net.Link, blackouts: []const net.Window = &.{}, spurious_pm: [2]?u64, seen_percent: u64 = 95 };
    const base: net.Link = .{ .delay_us = 50_000, .loss_pm = 50 };
    var jittery = base;
    jittery.reorder_pm = 20;
    jittery.reorder_us = 3_000;
    var wild = base;
    wild.reorder_pm = 50;
    wild.reorder_us = 60_000;
    for ([_]Case{
        .{ .name = "in order", .up = base, .spurious_pm = .{ null, 0 } },
        // Measured 2026-12-29: 17.4 per mille of what was sent with the threshold fixed, 5.3 with one that rises
        // (to its cap: 3 ms are 156 packets here).
        .{ .name = "2 % late by up to 3 ms", .up = jittery, .spurious_pm = .{ 25, 8 } },
        // 41.4: 60 ms are 3,100 packets here, so the packet threshold gives such a packet up at its cap of 128
        // whatever the clock would wait, and the clock learns only from the few that came less than 128 behind
        // (10/8 here). The sender itself sees 713 of the 4,117 (75 before 2026-12-30): those that come while
        // their number is within the window of bits (the last 449 to 512 numbers).
        .{ .name = "5 % late by up to 60 ms", .up = wild, .spurious_pm = .{ null, 60 }, .seen_percent = 15 },
    }) |c| for ([_]bool{ false, true }, c.spurious_pm) |adapt, bound| {
        const spurious_pm = bound orelse continue;
        const profile: net.Profile = .{ .name = c.name, .up = c.up, .down = .{ .delay_us = 50_000, .loss_pm = 50 }, .blackouts = c.blackouts };
        const w: *World = try .init(testing.allocator, &profile, .{ .fixed_window = 6 << 20, .seconds = 2, .adapt = adapt });
        defer w.deinit();
        try w.run();
        w.say(c.name);
        const a = &w.flows[0].ends[0];
        const b = &w.flows[0].ends[1];
        const sent = a.l.fates.items.len;
        // Progress: 95 % of what was sent arrives, and nearly a window each round trip leaves.
        try testing.expect(b.received > sent * 85 / 100 - 5300);
        try testing.expect(sent > 15 * 5000);
        // Nothing that was received stays unacknowledged except what overtaking explains.
        try testing.expect(w.spurious(0) * 1000 <= sent * spurious_pm);
        // The sender never counts a loss as spurious that was none.
        try testing.expect(a.late <= w.spurious(0));
        try testing.expect(a.late * 100 >= w.spurious(0) * c.seen_percent);
        try testing.expectEqual(@as(usize, 0), b.too_old);
        // The table holds the window and no more.
        try testing.expect(a.table_peak <= 5243 + 700);
        try testing.expect(a.ring_peak <= 8192);
    };
}
