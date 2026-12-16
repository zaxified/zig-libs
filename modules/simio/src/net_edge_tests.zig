// SPDX-License-Identifier: MIT

//! Tests written in the mutation triage of the simulated network, the `Io`
//! vtable and the watchdog (2026-12-16). Each states a rule of the SPEC, of
//! POSIX/Linux or of TCP/IP and checks it through the public `std.Io` API.
//!
//! Expected values come from arithmetic done by hand on the options a test
//! sets (latencies, timeouts, retransmission schedules), from POSIX/Linux
//! (errno mapping, SHUT_RD, close semantics, UDP/IPv6 payload limits) and from
//! the `std.Io` contract (cancelation). None of them was copied from output.

const std = @import("std");
const sched = @import("sched.zig");
const netmod = @import("net.zig");
const wd = @import("watchdog.zig");
const clock_lib = @import("clock");

const Io = std.Io;
const net = Io.net;
const Sim = sched.Sim;
const Host = sched.Host;
const testing = std.testing;

const ns_per_us = std.time.ns_per_us;
const ns_per_ms = std.time.ns_per_ms;
const ns_per_s = std.time.ns_per_s;

fn newSim(sim: *Sim, seed: u64) void {
    sim.init(testing.allocator, .{ .seed = seed, .stack_size = 512 * 1024 });
}

fn newSimNet(sim: *Sim, seed: u64, o: netmod.NetOptions) void {
    sim.init(testing.allocator, .{ .seed = seed, .stack_size = 512 * 1024, .net = o });
}

fn addr4(h: *const Host, port: u16) net.IpAddress {
    return .{ .ip4 = .{ .bytes = h.ip4, .port = port } };
}

fn addr6(h: *const Host, port: u16) net.IpAddress {
    return .{ .ip6 = .{ .bytes = h.ip6, .port = port } };
}

fn bindUdp(io: Io, port: u16) !net.Socket {
    return net.IpAddress.bind(&.{ .ip4 = .unspecified(port) }, io, .{ .mode = .dgram });
}

fn bindIcmp(io: Io, port: u16) !net.Socket {
    return net.IpAddress.bind(&.{ .ip4 = .unspecified(port) }, io, .{ .mode = .dgram, .protocol = .icmp });
}

fn listen4(io: Io, port: u16, opts: net.IpAddress.ListenOptions) !net.Server {
    return net.IpAddress.listen(&.{ .ip4 = .unspecified(port) }, io, opts);
}

fn within(ms: i64) Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
}

// ── datagrams over one link: one-shot faults, reorder, corruption ───────────

const Arrivals = struct {
    n: usize = 0,
    idx: [64]u8 = @splat(0),
    at: [64]u64 = @splat(0),
    len: [64]usize = @splat(0),
};

fn sink(io: Io, sim: *Sim, port: u16, out: *Arrivals) !void {
    const sock = try bindUdp(io, port);
    defer sock.close(io);
    var buf: [128]u8 = undefined;
    while (true) {
        const msg = sock.receiveTimeout(io, &buf, within(500)) catch |err| switch (err) {
            error.Timeout => return,
            else => return err,
        };
        if (out.n < out.idx.len) {
            out.idx[out.n] = if (msg.data.len > 0) msg.data[0] else 0xff;
            out.at[out.n] = sim.now;
            out.len[out.n] = msg.data.len;
        }
        out.n += 1;
    }
}

fn burst(io: Io, to: net.IpAddress, count: u8, size: usize) !void {
    const sock = try bindUdp(io, 0);
    defer sock.close(io);
    var buf: [128]u8 = @splat(0);
    for (0..count) |i| {
        buf[0] = @intCast(i);
        try sock.send(io, &to, buf[0..size]);
    }
}

const Setup = *const fn (sim: *Sim, a: *Host, b: *Host) void;

/// Host `a` sends `count` datagrams to `b` (or `b` to `a` with `reverse`).
fn datagramRun(seed: u64, cfg: netmod.LinkConfig, count: u8, size: usize, setup: ?Setup, reverse: bool) !Arrivals {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, cfg);
    if (setup) |f| f(&sim, a, b);
    var out: Arrivals = .{};
    const rx = if (reverse) a else b;
    const tx = if (reverse) b else a;
    try rx.spawn(sink, .{ rx.io(), &sim, 9, &out });
    try tx.spawn(burst, .{ tx.io(), addr4(rx, 9), count, size });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 0), a.failures);
    try testing.expectEqual(@as(usize, 0), b.failures);
    return out;
}

fn armDupOnce(sim: *Sim, a: *Host, b: *Host) void {
    sim.net.armDup(a.id, b.id);
}

fn armTwoDelays(sim: *Sim, a: *Host, b: *Host) void {
    sim.net.armDelay(a.id, b.id, 5 * ns_per_ms);
    sim.net.armDelay(a.id, b.id, 7 * ns_per_ms);
}

fn cutAt5ms(sim: *Sim, a: *Host, b: *Host) void {
    sim.scheduleFault(5 * ns_per_ms, .{ .link_down = .{ .from = a.id, .to = b.id } }) catch @panic("oom");
}

fn relinkAfterCut(sim: *Sim, a: *Host, b: *Host) void {
    // The pair is down and has a fault armed; linking it again starts it afresh.
    sim.setLinkUp(a, b, false) catch @panic("no link");
    sim.net.armDrop(a.id, b.id);
    sim.link(a, b, .{ .latency_ns = 3 * ns_per_ms }) catch @panic("oom");
}

fn cutNow(sim: *Sim, a: *Host, b: *Host) void {
    sim.setLinkUp(a, b, false) catch @panic("no link");
}

test "triage-net: an armed duplicate hits the next datagram only" {
    const out = try datagramRun(70, .{}, 2, 4, armDupOnce, false);
    try testing.expectEqual(@as(usize, 3), out.n);
    var zeros: usize = 0;
    var ones: usize = 0;
    for (out.idx[0..out.n]) |i| {
        if (i == 0) zeros += 1;
        if (i == 1) ones += 1;
    }
    try testing.expectEqual(@as(usize, 2), zeros);
    try testing.expectEqual(@as(usize, 1), ones);
}

test "triage-net: a duplicated datagram's copy trails the original by exactly 1 ns" {
    // Default link: 1 ms latency, no jitter. The original arrives at 1 ms; its copy 1 ns later.
    const out = try datagramRun(73, .{}, 1, 4, armDupOnce, false);
    try testing.expectEqual(@as(usize, 2), out.n);
    try testing.expectEqual(@as(u64, ns_per_ms), out.at[0]);
    try testing.expectEqual(@as(u64, ns_per_ms + 1), out.at[1]);
}

test "triage-net: armed delays add up and are spent by the first datagram" {
    // Link latency 1 ms (default). The first datagram is held 5 + 7 ms on top
    // and arrives at 13 ms; the second finds the delay spent and arrives at 1 ms.
    const out = try datagramRun(71, .{}, 2, 4, armTwoDelays, false);
    try testing.expectEqual(@as(usize, 2), out.n);
    try testing.expectEqual(@as(u8, 1), out.idx[0]);
    try testing.expectEqual(@as(u64, ns_per_ms), out.at[0]);
    try testing.expectEqual(@as(u8, 0), out.idx[1]);
    try testing.expectEqual(@as(u64, 13 * ns_per_ms), out.at[1]);
}

test "triage-net: a link that fails while a datagram is in flight drops it" {
    // Latency 10 ms; the link goes down at 5 ms. Without the fault it arrives at 10 ms.
    const cfg: netmod.LinkConfig = .{ .latency_ns = 10 * ns_per_ms };
    const cut = try datagramRun(72, cfg, 1, 4, cutAt5ms, false);
    try testing.expectEqual(@as(usize, 0), cut.n);
    const fine = try datagramRun(72, cfg, 1, 4, null, false);
    try testing.expectEqual(@as(usize, 1), fine.n);
    try testing.expectEqual(@as(u64, 10 * ns_per_ms), fine.at[0]);
}

test "triage-net: linking a pair again replaces its configuration and clears its state" {
    const out = try datagramRun(73, .{}, 1, 4, relinkAfterCut, false);
    try testing.expectEqual(@as(usize, 1), out.n);
    try testing.expectEqual(@as(u64, 3 * ns_per_ms), out.at[0]);
}

test "triage-net: setLinkUp(false) stops both directions of the link" {
    const fwd = try datagramRun(73, .{}, 1, 4, cutNow, false);
    try testing.expectEqual(@as(usize, 0), fwd.n);
    const rev = try datagramRun(73, .{}, 1, 4, cutNow, true);
    try testing.expectEqual(@as(usize, 0), rev.n);
}

test "triage-net: reorder holds a datagram back by 0..reorder_ns, inclusive" {
    // reorder_ns = 1 ns, every packet: each arrives at 1 ms or 1 ms + 1 ns.
    const out = try datagramRun(74, .{ .reorder_permille = 1000, .reorder_ns = 1 }, 40, 4, null, false);
    try testing.expectEqual(@as(usize, 40), out.n);
    var late: usize = 0;
    for (out.at[0..40]) |t| {
        try testing.expect(t == ns_per_ms or t == ns_per_ms + 1);
        if (t == ns_per_ms + 1) late += 1;
    }
    try testing.expect(late > 0 and late < 40);
}

const Flips = struct { n: usize = 0, empty: usize = 0, single_bit: usize = 0, max_byte: usize = 0 };

fn flipSink(io: Io, port: u16, out: *Flips) !void {
    const sock = try bindUdp(io, port);
    defer sock.close(io);
    var buf: [64]u8 = undefined;
    while (true) {
        const msg = sock.receiveTimeout(io, &buf, within(500)) catch |err| switch (err) {
            error.Timeout => return,
            else => return err,
        };
        out.n += 1;
        if (msg.data.len == 0) {
            out.empty += 1;
            continue;
        }
        var bits: u32 = 0;
        for (msg.data, 0..) |x, i| {
            bits += @popCount(x);
            if (x != 0) out.max_byte = @max(out.max_byte, i);
        }
        if (bits == 1) out.single_bit += 1;
    }
}

fn flipBurst(io: Io, to: net.IpAddress) !void {
    const sock = try bindUdp(io, 0);
    defer sock.close(io);
    const zeros: [16]u8 = @splat(0);
    for (0..100) |_| try sock.send(io, &to, &zeros);
    try sock.send(io, &to, "");
}

test "triage-net: corruption flips one bit anywhere in the payload; an empty datagram survives it" {
    var sim: Sim = undefined;
    newSim(&sim, 75);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{ .corrupt_permille = 1000 });
    var out: Flips = .{};
    try b.spawn(flipSink, .{ b.io(), 9, &out });
    try a.spawn(flipBurst, .{ a.io(), addr4(b, 9) });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 101), out.n);
    try testing.expectEqual(@as(usize, 1), out.empty);
    try testing.expectEqual(@as(usize, 100), out.single_bit);
    // 100 uniform draws over 128 bits: some land past byte 7 (a draw below 16 would stay in bytes 0..1).
    try testing.expect(out.max_byte >= 8);
}

// ── routing ─────────────────────────────────────────────────────────────────

fn fourHosts(sim: *Sim) ![4]*Host {
    return .{ try sim.addHost(.{}), try sim.addHost(.{}), try sim.addHost(.{}), try sim.addHost(.{}) };
}

/// Hosts 0..3 in a diamond 0-1-3 / 0-2-3 with equal latencies; one datagram
/// 0 -> 3; the one-shot drop is armed on the hop `via -> 3`.
fn diamondRun(via: usize) !Arrivals {
    var sim: Sim = undefined;
    newSim(&sim, 76);
    defer sim.deinit();
    const h = try fourHosts(&sim);
    try sim.link(h[0], h[1], .{});
    try sim.link(h[0], h[2], .{});
    try sim.link(h[1], h[3], .{});
    try sim.link(h[2], h[3], .{});
    sim.net.armDrop(h[via].id, h[3].id);
    var out: Arrivals = .{};
    try h[3].spawn(sink, .{ h[3].io(), &sim, 9, &out });
    try h[0].spawn(burst, .{ h[0].io(), addr4(h[3], 9), 1, 4 });
    _ = sim.run();
    return out;
}

test "triage-net: of two equal paths the one through the lower host id carries the packet" {
    // The path 0-1-3 is chosen (module doc: ties broken by host id): a drop
    // armed on 1 -> 3 eats the packet, one armed on 2 -> 3 does not touch it.
    const via1 = try diamondRun(1);
    try testing.expectEqual(@as(usize, 0), via1.n);
    const via2 = try diamondRun(2);
    try testing.expectEqual(@as(usize, 1), via2.n);
    try testing.expectEqual(@as(u64, 2 * ns_per_ms), via2.at[0]);
}

test "triage-net: the lowest-latency path wins, not the first or the last one found" {
    var sim: Sim = undefined;
    newSim(&sim, 77);
    defer sim.deinit();
    const h = try fourHosts(&sim);
    try sim.link(h[0], h[1], .{ .latency_ns = 10 * ns_per_ms });
    try sim.link(h[0], h[2], .{ .latency_ns = 1 * ns_per_ms });
    try sim.link(h[1], h[3], .{ .latency_ns = 1 * ns_per_ms });
    try sim.link(h[2], h[3], .{ .latency_ns = 50 * ns_per_ms });
    var out: Arrivals = .{};
    try h[3].spawn(sink, .{ h[3].io(), &sim, 9, &out });
    try h[0].spawn(burst, .{ h[0].io(), addr4(h[3], 9), 1, 4 });
    _ = sim.run();
    // 0-1-3 = 10 + 1 ms, against 0-2-3 = 1 + 50 ms.
    try testing.expectEqual(@as(usize, 1), out.n);
    try testing.expectEqual(@as(u64, 11 * ns_per_ms), out.at[0]);
}

const Accepted = struct { count: usize = 0, addrs: [8]net.IpAddress = undefined };

fn acceptMany(io: Io, port: u16, n: usize, out: *Accepted) !void {
    var l = try net.IpAddress.listen(&.{ .ip6 = .unspecified(port) }, io, .{});
    defer l.deinit(io);
    for (0..n) |_| {
        const s = try l.accept(io);
        out.addrs[out.count] = s.socket.address;
        out.count += 1;
        s.close(io);
    }
}

fn connectErr(io: Io, to: net.IpAddress, timeout: Io.Timeout) ?anyerror {
    if (to.connect(io, .{ .mode = .stream, .timeout = timeout })) |s| {
        s.close(io);
        return null;
    } else |err| return err;
}

fn unreachableViaDownHost(io: Io, to: net.IpAddress, out: *?anyerror) void {
    out.* = connectErr(io, to, within(3000));
}

test "triage-net: a path through a crashed host does not exist" {
    var sim: Sim = undefined;
    newSim(&sim, 78);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    const c = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try sim.link(b, c, .{});
    sim.crash(b);
    var acc: Accepted = .{};
    var err: ?anyerror = null;
    try c.spawn(acceptMany, .{ c.io(), 80, 1, &acc });
    try a.spawn(unreachableViaDownHost, .{ a.io(), addr6(c, 80), &err });
    _ = sim.runFor(20 * ns_per_s);
    try testing.expectEqual(@as(?anyerror, error.Timeout), err);
    try testing.expectEqual(@as(usize, 0), acc.count);
}

test "triage-net: hosts in another island are unreachable, not a crash in the router" {
    var sim: Sim = undefined;
    newSim(&sim, 79);
    defer sim.deinit();
    const h = try fourHosts(&sim);
    try sim.link(h[0], h[1], .{});
    try sim.link(h[2], h[3], .{});
    var err: ?anyerror = null;
    try h[0].spawn(unreachableViaDownHost, .{ h[0].io(), addr6(h[2], 80), &err });
    _ = sim.runFor(20 * ns_per_s);
    try testing.expectEqual(@as(?anyerror, error.Timeout), err);
}

// ── loopback and address forms ───────────────────────────────────────────────

const mapped127: [16]u8 = @as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xff, 127, 0, 0, 1 };
const not_mapped_a: [16]u8 = @as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xfe, 127, 0, 0, 1 };
const not_mapped_b: [16]u8 = @as([10]u8, @splat(0)) ++ [_]u8{ 0xfe, 0xff, 127, 0, 0, 1 };
const two6: [16]u8 = @as([15]u8, @splat(0)) ++ [_]u8{2};

const SelfOut = struct { errs: [4]?anyerror = @splat(null), negs: [3]?anyerror = @splat(null), other: ?anyerror = null };

fn selfClient(io: Io, b: *Host, out: *SelfOut) !void {
    const targets = [4]net.IpAddress{
        .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 80 } },
        .{ .ip6 = .loopback(80) },
        .{ .ip6 = .unspecified(80) },
        .{ .ip6 = .{ .bytes = mapped127, .port = 80 } },
    };
    for (targets, 0..) |t, i| out.errs[i] = connectErr(io, t, .none);
    const negs = [3][16]u8{ two6, not_mapped_a, not_mapped_b };
    for (negs, 0..) |bytes, i| out.negs[i] = connectErr(io, .{ .ip6 = .{ .bytes = bytes, .port = 80 } }, .none);
    out.other = connectErr(io, addr6(b, 81), .none);
}

test "triage-net: 0.0.0.0, ::1, :: and ::ffff:127.0.0.1 are this host; ::2 and look-alikes are nobody; a peer's IPv6 address is the peer" {
    var sim: Sim = undefined;
    newSim(&sim, 80);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var mine: Accepted = .{};
    var theirs: Accepted = .{};
    var out: SelfOut = .{};
    try a.spawn(acceptMany, .{ a.io(), 80, 4, &mine });
    try b.spawn(acceptMany, .{ b.io(), 81, 1, &theirs });
    try a.spawn(selfClient, .{ a.io(), b, &out });
    _ = sim.run();
    for (out.errs) |e| try testing.expectEqual(@as(?anyerror, null), e);
    for (out.negs) |e| try testing.expectEqual(@as(?anyerror, error.NetworkUnreachable), e);
    try testing.expectEqual(@as(?anyerror, null), out.other);
    try testing.expectEqual(@as(usize, 4), mine.count);
    try testing.expectEqual(@as(usize, 1), theirs.count);
    // Reaching ::1, the connection comes from ::1 (Linux picks the loopback address as the source).
    try testing.expect(mine.addrs[1] == .ip6);
    try testing.expectEqualSlices(u8, &(@as([15]u8, @splat(0)) ++ [_]u8{1}), &mine.addrs[1].ip6.bytes);
    // Reaching the peer's address, the connection comes from this host's own.
    try testing.expectEqualSlices(u8, &a.ip6, &theirs.addrs[0].ip6.bytes);
}

test "triage-net: a connection to the same host takes two loopback latencies to establish" {
    var sim: Sim = undefined;
    newSimNet(&sim, 81, .{ .loopback_latency_ns = 50 * ns_per_us });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var acc: Accepted = .{};
    var out: ConnectOutcome = .{};
    try a.spawn(acceptMany, .{ a.io(), 80, 1, &acc });
    try a.spawn(tryConnect, .{ a.io(), &sim, .{ .ip4 = .loopback(80) }, .none, &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), out.err);
    // SYN 50 us there, SYN-ACK 50 us back.
    try testing.expectEqual(@as(u64, 100 * ns_per_us), out.at_ns);
}

const ConnectOutcome = struct { err: ?anyerror = null, at_ns: u64 = 0 };

fn tryConnect(io: Io, sim: *Sim, to: net.IpAddress, timeout: Io.Timeout, out: *ConnectOutcome) void {
    out.err = connectErr(io, to, timeout);
    out.at_ns = sim.now;
}

// ── sockets, ports, options ──────────────────────────────────────────────────

fn socketRules(io: Io, a: *Host, b: *Host, out: *u32) !void {
    // Two sockets of one kind cannot share a port; different kinds can.
    const u1_ = try bindUdp(io, 5000);
    defer u1_.close(io);
    try testing.expectError(error.AddressInUse, bindUdp(io, 5000));
    const ic1 = try bindIcmp(io, 5000);
    defer ic1.close(io);
    try testing.expectError(error.AddressInUse, bindIcmp(io, 5000));
    var l1 = try listen4(io, 5000, .{});
    defer l1.deinit(io);
    try testing.expectError(error.AddressInUse, listen4(io, 5000, .{}));
    // Not this host's address.
    const theirs: net.IpAddress = .{ .ip4 = .{ .bytes = b.ip4, .port = 5001 } };
    try testing.expectError(error.AddressUnavailable, net.IpAddress.listen(&theirs, io, .{}));
    try testing.expectError(error.AddressUnavailable, net.IpAddress.bind(&theirs, io, .{ .mode = .dgram }));
    // Modes and protocols the simulation does not offer.
    try testing.expectError(error.SocketModeUnsupported, listen4(io, 5002, .{ .mode = .dgram }));
    try testing.expectError(error.ProtocolUnsupportedBySystem, listen4(io, 5002, .{ .protocol = .udp }));
    try testing.expectError(error.SocketModeUnsupported, net.IpAddress.bind(&.{ .ip4 = .unspecified(5002) }, io, .{ .mode = .stream }));
    try testing.expectError(error.SocketModeUnsupported, addr4(b, 80).connect(io, .{ .mode = .seqpacket }));
    _ = a;
    out.* += 1;
}

test "triage-net: port sharing, foreign addresses and unsupported modes are refused as POSIX refuses them" {
    var sim: Sim = undefined;
    newSim(&sim, 82);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var ran: u32 = 0;
    try a.spawn(socketRules, .{ a.io(), a, b, &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

fn portWrap(io: Io, out: *[3]u16) !void {
    for (out) |*p| {
        const s = try bindUdp(io, 0);
        p.* = s.address.getPort();
        // Left open: a closed socket would not change the next port, but keep the table honest.
    }
}

test "triage-net: ephemeral ports run up to 65535 and wrap to 49152" {
    var sim: Sim = undefined;
    newSim(&sim, 83);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    a.next_port = 65534;
    var ports: [3]u16 = undefined;
    try a.spawn(portWrap, .{ a.io(), &ports });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual([3]u16{ 65534, 65535, 49152 }, ports);
}

const PortOut = struct { first: u16 = 0, last: u16 = 0, exhausted: ?anyerror = null, again: u16 = 0, after_reuse: u16 = 0 };

fn exhaustPorts(io: Io, out: *PortOut) !void {
    const gpa = testing.allocator;
    const socks = try gpa.alloc(?net.Socket, 16384);
    defer gpa.free(socks);
    @memset(socks, null);
    defer for (socks) |s| if (s) |x| x.close(io);
    for (socks) |*s| s.* = try bindUdp(io, 0);
    out.first = socks[0].?.address.getPort();
    out.last = socks[16383].?.address.getPort();
    if (bindUdp(io, 0)) |extra| {
        extra.close(io);
    } else |err| out.exhausted = err;
    // Free the first port: the scan starts there.
    socks[0].?.close(io);
    socks[0] = null;
    const s1 = try bindUdp(io, 0);
    out.again = s1.address.getPort();
    s1.close(io);
    // Now the scan starts one past it and the only free port is the last one it tries.
    const s2 = try bindUdp(io, 0);
    out.after_reuse = s2.address.getPort();
    s2.close(io);
}

test "triage-net: the whole ephemeral range 49152..65535 is usable, then exhausted, then found again" {
    var sim: Sim = undefined;
    newSim(&sim, 84);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var out: PortOut = .{};
    try a.spawn(exhaustPorts, .{ a.io(), &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u16, 49152), out.first);
    try testing.expectEqual(@as(u16, 65535), out.last);
    try testing.expectEqual(@as(?anyerror, error.AddressInUse), out.exhausted);
    try testing.expectEqual(@as(u16, 49152), out.again);
    try testing.expectEqual(@as(u16, 49152), out.after_reuse);
}

// ── listeners ────────────────────────────────────────────────────────────────

const LstOut = struct { shut_err: ?anyerror = null, accepted: usize = 0, not_listener: ?anyerror = null };

fn acceptErr(io: Io, l: *net.Server) ?anyerror {
    if (l.accept(io)) |s| {
        s.close(io);
        return null;
    } else |e| return e;
}

fn lstServer(io: Io, out: *LstOut) !void {
    var udp: [5]net.Socket = undefined;
    var ls: [5]net.Server = undefined;
    for (0..5) |i| {
        const port: u16 = @intCast(10 + i);
        // A UDP socket on the port too, bound before or after the listener.
        if (i % 2 == 0) udp[i] = try bindUdp(io, port);
        ls[i] = try listen4(io, port, .{});
        if (i % 2 == 1) udp[i] = try bindUdp(io, port);
    }
    defer {
        for (0..5) |i| {
            udp[i].close(io);
            ls[i].deinit(io);
        }
    }
    var l9 = try listen4(io, 9, .{});
    defer l9.deinit(io);
    var blocked = io.async(acceptErr, .{ io, &l9 });
    try io.sleep(.fromMilliseconds(100), .awake);
    // shutdown() on a listener wakes a blocked accept and ends the listening.
    const st: net.Stream = .{ .socket = l9.socket };
    try st.shutdown(io, .both);
    out.shut_err = blocked.await(io);
    for (&ls) |*l| {
        const s = try l.accept(io);
        s.close(io);
        out.accepted += 1;
    }
}

const LstClient = struct { to_shut: ?anyerror = null, to_nothing: ?anyerror = null, others: [5]?anyerror = @splat(null) };

fn lstClient(io: Io, b: *Host, out: *LstClient) !void {
    try io.sleep(.fromMilliseconds(200), .awake);
    out.to_shut = connectErr(io, addr4(b, 9), .none);
    out.to_nothing = connectErr(io, addr4(b, 99), .none);
    for (&out.others, 0..) |*e, i| e.* = connectErr(io, addr4(b, @intCast(10 + i)), .none);
}

test "triage-net: only a listening, open listener of that port takes a SYN; shutdown wakes accept" {
    var sim: Sim = undefined;
    newSim(&sim, 85);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var sout: LstOut = .{};
    var cout: LstClient = .{};
    try b.spawn(lstServer, .{ b.io(), &sout });
    try a.spawn(lstClient, .{ a.io(), b, &cout });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, null), b.failure);
    try testing.expectEqual(@as(?anyerror, error.SocketNotListening), sout.shut_err);
    try testing.expectEqual(@as(?anyerror, error.ConnectionRefused), cout.to_shut);
    try testing.expectEqual(@as(?anyerror, error.ConnectionRefused), cout.to_nothing);
    for (cout.others) |e| try testing.expectEqual(@as(?anyerror, null), e);
    try testing.expectEqual(@as(usize, 5), sout.accepted);
}

fn closeWhileAccepting(io: Io, out: *?anyerror) !void {
    var l = try listen4(io, 9, .{});
    var blocked = io.async(acceptErr, .{ io, &l });
    try io.sleep(.fromMilliseconds(50), .awake);
    l.deinit(io); // another task closes the listener while this one waits in accept
    out.* = blocked.await(io);
}

test "triage-net: closing a listener wakes the task blocked in accept on it" {
    var sim: Sim = undefined;
    newSim(&sim, 95);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var err: ?anyerror = null;
    try a.spawn(closeWhileAccepting, .{ a.io(), &err });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, error.SocketNotListening), err);
}

fn acceptOnStream(io: Io, to: net.IpAddress, out: *?anyerror) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    var fake: net.Server = .{ .socket = s.socket, .options = {} };
    if (fake.accept(io)) |c| c.close(io) else |e| out.* = e;
}

test "triage-net: accept on a connected stream socket is SocketNotListening" {
    var sim: Sim = undefined;
    newSim(&sim, 86);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var acc: Accepted = .{};
    var err: ?anyerror = null;
    try b.spawn(acceptMany, .{ b.io(), 80, 1, &acc });
    try a.spawn(acceptOnStream, .{ a.io(), addr4(b, 80), &err });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, error.SocketNotListening), err);
}

const Fifo = struct { ports: [3]u16 = @splat(0), n: usize = 0, connected_at: [3]u64 = @splat(0) };

fn fifoServer(io: Io, backlog: u31, wait_ms: i64, out: *Fifo) !void {
    var l = try listen4(io, 20, .{ .kernel_backlog = backlog });
    defer l.deinit(io);
    try io.sleep(.fromMilliseconds(wait_ms), .awake);
    for (0..3) |_| {
        const s = try l.accept(io);
        out.ports[out.n] = s.socket.address.getPort();
        out.n += 1;
        s.close(io);
    }
}

fn fifoClient(io: Io, sim: *Sim, to: net.IpAddress, delay_ms: i64, slot: usize, out: *Fifo) !void {
    try io.sleep(.fromMilliseconds(delay_ms), .awake);
    const s = try to.connect(io, .{ .mode = .stream });
    out.connected_at[slot] = sim.now;
    s.close(io);
}

fn fifoRun(seed: u64, backlog: u31, wait_ms: i64) !Fifo {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: Fifo = .{};
    try b.spawn(fifoServer, .{ b.io(), backlog, wait_ms, &out });
    for (0..3) |i| try a.spawn(fifoClient, .{ a.io(), &sim, addr4(b, 20), @as(i64, @intCast(10 * (i + 1))), i, &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), b.failure);
    try testing.expectEqual(@as(usize, 0), a.failures);
    return out;
}

test "triage-net: queued connections are accepted in arrival order, as the connecting address" {
    const out = try fifoRun(87, 4, 1000);
    try testing.expectEqual(@as(usize, 3), out.n);
    // Three clients on one host connect 10 ms apart: ephemeral ports ascend.
    try testing.expect(out.ports[0] >= 49152);
    try testing.expect(out.ports[0] < out.ports[1] and out.ports[1] < out.ports[2]);
}

test "triage-net: a listener holds backlog + 1 pending connections, the next client waits for its SYN retry" {
    // Linux (measured on 2026-12-16 with listen(n) on loopback and connects
    // that are never accepted): n = 0, 1, 2 let 1, 2, 3 connects complete.
    // Nothing accepts for 5 s: clients 1..backlog+1 are queued at once, the
    // rest connect only after the accepts have begun (their SYN is retried).
    const queued = [_]usize{ 1, 2, 3 };
    for (queued, 0..) |want, backlog| {
        const out = try fifoRun(88 + backlog, @intCast(backlog), 5000);
        try testing.expectEqual(@as(usize, 3), out.n);
        for (out.connected_at, 0..) |at, i| {
            if (i < want) try testing.expect(at < ns_per_s) else try testing.expect(at >= 5 * ns_per_s);
        }
    }
}

test "triage-net: a listener with backlog 0 still takes a connection" {
    var sim: Sim = undefined;
    newSim(&sim, 89);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: Fifo = .{};
    try b.spawn(fifoServer, .{ b.io(), 0, 100, &out });
    var conn: ConnectOutcome = .{};
    try a.spawn(tryConnect, .{ a.io(), &sim, addr4(b, 20), within(5000), &conn });
    // Two more so the server's three accepts finish.
    var c2: ConnectOutcome = .{};
    var c3: ConnectOutcome = .{};
    try a.spawn(tryConnect, .{ a.io(), &sim, addr4(b, 20), .none, &c2 });
    try a.spawn(tryConnect, .{ a.io(), &sim, addr4(b, 20), .none, &c3 });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), conn.err);
    try testing.expect(conn.at_ns < ns_per_s);
}

fn queuedServer(io: Io) !void {
    var l = try listen4(io, 30, .{});
    try io.sleep(.fromMilliseconds(100), .awake);
    l.deinit(io); // a connection is queued and was never accepted
}

fn queuedClient(io: Io, to: net.IpAddress, out: *?anyerror) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    var buf: [8]u8 = undefined;
    var r = s.reader(io, &buf);
    var dst: [1]u8 = undefined;
    _ = r.interface.readSliceShort(&dst) catch {
        out.* = r.err;
        return;
    };
}

test "triage-net: closing a listener resets the connections nobody accepted and frees them" {
    var sim: Sim = undefined;
    newSim(&sim, 90);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var err: ?anyerror = null;
    try b.spawn(queuedServer, .{b.io()});
    try a.spawn(queuedClient, .{ a.io(), addr4(b, 30), &err });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, error.ConnectionResetByPeer), err);
    try testing.expectEqual(@as(u32, 0), sim.net.socks.count());
    try testing.expectEqual(@as(usize, 0), sim.net.pipes.count());
}

// ── handshake details ────────────────────────────────────────────────────────

fn greetServer(io: Io, sleep_s: i64, out: *[8]u8, n: *usize) !void {
    var l = try listen4(io, 9, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    if (sleep_s > 0) try io.sleep(.fromSeconds(sleep_s), .awake);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("hi");
    try w.interface.flush();
    _ = out;
    _ = n;
}

const Late = struct { got: [8]u8 = undefined, n: usize = 0, err: ?anyerror = null };

fn lateReader(io: Io, to: net.IpAddress, sleep_s: i64, out: *Late) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    try io.sleep(.fromSeconds(sleep_s), .awake);
    var rbuf: [8]u8 = undefined;
    var r = s.reader(io, &rbuf);
    out.n = r.interface.readSliceShort(&out.got) catch {
        out.err = r.err;
        return;
    };
}

test "triage-net: a late duplicate SYN reaching an established client does not reset it" {
    var sim: Sim = undefined;
    newSim(&sim, 91);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    // The first SYN is held 3 s; the retry at 1 s connects, the server answers
    // and closes; the old SYN then meets the tombstone of that connection.
    try sim.scheduleFault(0, .{ .delay_once = .{ .from = a.id, .to = b.id, .extra_ns = 3 * ns_per_s } });
    var junk: [8]u8 = undefined;
    var jn: usize = 0;
    var out: Late = .{};
    try b.spawn(greetServer, .{ b.io(), 0, &junk, &jn });
    try a.spawn(lateReader, .{ a.io(), addr4(b, 9), 5, &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), out.err);
    try testing.expectEqualStrings("hi", out.got[0..out.n]);
}

test "triage-net: an established connection outlives the SYN timeout" {
    var sim: Sim = undefined;
    newSim(&sim, 92);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var junk: [8]u8 = undefined;
    var jn: usize = 0;
    var out: Late = .{};
    try b.spawn(greetServer, .{ b.io(), 200, &junk, &jn });
    try a.spawn(lateReader, .{ a.io(), addr4(b, 9), 0, &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), out.err);
    try testing.expectEqualStrings("hi", out.got[0..out.n]);
}

fn sinkAndRead(io: Io, out: *Late) !void {
    var l = try listen4(io, 9, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    var rbuf: [8]u8 = undefined;
    var r = s.reader(io, &rbuf);
    out.n = r.interface.readSliceShort(&out.got) catch {
        out.err = r.err;
        return;
    };
}

fn lateWriter(io: Io, to: net.IpAddress) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    try io.sleep(.fromSeconds(4), .awake);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("x");
    try w.interface.flush();
}

test "triage-net: a SYN-ACK that arrives twice does not replace the connection's pipe" {
    var sim: Sim = undefined;
    newSim(&sim, 93);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    // The first SYN-ACK is held 3 s; the client's retry at 1 s is answered
    // again and connects; the held one then arrives at an established socket.
    try sim.scheduleFault(0, .{ .delay_once = .{ .from = b.id, .to = a.id, .extra_ns = 3 * ns_per_s } });
    var out: Late = .{};
    try b.spawn(sinkAndRead, .{ b.io(), &out });
    try a.spawn(lateWriter, .{ a.io(), addr4(b, 9) });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, null), out.err);
    try testing.expectEqualStrings("x", out.got[0..out.n]);
    // Everything closed: no pipe is left over from a second SYN-ACK.
    try testing.expectEqual(@as(usize, 0), sim.net.pipes.count());
    try testing.expectEqual(@as(u32, 0), sim.net.socks.count());
}

fn healAt(io: Io, sim: *Sim, a: *Host, b: *Host, after_s: i64) !void {
    try io.sleep(.fromSeconds(after_s), .awake);
    try sim.setLinkUp(a, b, true);
}

test "triage-net: SYN retries double up to the 60 s cap: 63 s, then 123 s" {
    var sim: Sim = undefined;
    newSim(&sim, 94);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try sim.setLinkUp(a, b, false);
    var acc: Accepted = .{};
    var out: ConnectOutcome = .{};
    try b.spawn(acceptMany, .{ b.io(), 80, 1, &acc });
    try a.spawn(tryConnect, .{ a.io(), &sim, addr4(b, 80), .none, &out });
    try a.spawn(healAt, .{ a.io(), &sim, a, b, 100 });
    _ = sim.run();
    // SYNs at 0, 1, 3, 7, 15, 31, 63 and (63 + 60) 123 s; the link heals at
    // 100 s, so the 123 s SYN connects: 1 ms there, 1 ms back.
    try testing.expectEqual(@as(?anyerror, null), out.err);
    try testing.expectEqual(@as(u64, 123 * ns_per_s + 2 * ns_per_ms), out.at_ns);
}

// ── streams under loss and partitions ────────────────────────────────────────

const StallMode = enum { lossy, down };
const StallOut = struct { err: ?anyerror = null, took_ns: u64 = 0 };

fn drainServer(io: Io, port: u16) !void {
    var l = try listen4(io, port, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    var buf: [64]u8 = undefined;
    var r = s.reader(io, &buf);
    while (true) _ = r.interface.discardRemaining() catch return;
}

fn stallClient(io: Io, sim: *Sim, a: *Host, b: *Host, mode: StallMode, two_segments: bool, out: *StallOut) !void {
    const s = try addr4(b, 9).connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wbuf: [16]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try io.sleep(.fromMilliseconds(100), .awake);
    try w.interface.writeAll("A");
    try w.interface.flush();
    try io.sleep(.fromMilliseconds(100), .awake);
    if (two_segments) {
        try w.interface.writeAll("C");
        try w.interface.flush();
    }
    switch (mode) {
        .lossy => try sim.link(a, b, .{ .loss_permille = 1000 }),
        .down => try sim.setLinkUp(a, b, false),
    }
    const t0 = sim.now;
    try w.interface.writeAll("B");
    try w.interface.flush();
    var rbuf: [8]u8 = undefined;
    var r = s.reader(io, &rbuf);
    var dst: [1]u8 = undefined;
    _ = r.interface.readSliceShort(&dst) catch {
        out.err = r.err;
        out.took_ns = sim.now - t0;
        return;
    };
}

fn stallRun(seed: u64, o: netmod.NetOptions, mode: StallMode, two_segments: bool) !StallOut {
    var sim: Sim = undefined;
    newSimNet(&sim, seed, o);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: StallOut = .{};
    try b.spawn(drainServer, .{ b.io(), 9 });
    try a.spawn(stallClient, .{ a.io(), &sim, a, b, mode, two_segments, &out });
    _ = sim.runFor(2000 * ns_per_s);
    try testing.expectEqual(@as(usize, 0), a.failures);
    return out;
}

const slow: netmod.NetOptions = .{ .tcp_rto_min_ns = ns_per_s, .tcp_rto_max_ns = 4 * ns_per_s, .tcp_user_timeout_ns = 20 * ns_per_s };
const flat: netmod.NetOptions = .{ .tcp_rto_min_ns = ns_per_s, .tcp_rto_max_ns = ns_per_s, .tcp_user_timeout_ns = 3 * ns_per_s };

test "triage-net: retransmissions of a lost segment back off 1, 2, 4, 4... s up to the user timeout" {
    // RTO 1 s doubling to a 4 s cap, user timeout 20 s. Retransmissions at
    // 1, 3, 7, 11, 15, 19 s; the next one would be at 23 s, past the limit
    // (checked at 0, 1, 3, 7, 11, 15, 19: all below 20; at 23 it is over): the
    // connection fails 23 s after the segment was sent.
    const out = try stallRun(100, slow, .lossy, false);
    try testing.expectEqual(@as(?anyerror, error.ConnectionTimedOut), out.err);
    try testing.expectEqual(@as(u64, 23 * ns_per_s), out.took_ns);
}

test "triage-net: a lost segment fails the connection exactly at the user timeout" {
    // RTO fixed at 1 s, user timeout 3 s: retransmissions at 1, 2, 3 s; at
    // 3 s the elapsed time reaches the limit and the connection is dead.
    const out = try stallRun(101, flat, .lossy, true);
    try testing.expectEqual(@as(?anyerror, error.ConnectionTimedOut), out.err);
    try testing.expectEqual(@as(u64, 3 * ns_per_s), out.took_ns);
}

test "triage-net: a partition's retry backoff is 1, 2, 4, 4... s as well" {
    const out = try stallRun(102, slow, .down, false);
    try testing.expectEqual(@as(?anyerror, error.ConnectionTimedOut), out.err);
    try testing.expectEqual(@as(u64, 23 * ns_per_s), out.took_ns);
}

test "triage-net: a partition fails the connection exactly at the user timeout" {
    const out = try stallRun(103, flat, .down, false);
    try testing.expectEqual(@as(?anyerror, error.ConnectionTimedOut), out.err);
    try testing.expectEqual(@as(u64, 3 * ns_per_s), out.took_ns);
}

fn twoOutagesClient(io: Io, sim: *Sim, a: *Host, b: *Host, out: *StallOut) !void {
    const s = try addr4(b, 9).connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wbuf: [16]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try io.sleep(.fromSeconds(1), .awake);
    try sim.setLinkUp(a, b, false); // first outage: 1 s .. 5 s, with a byte stuck in it
    try w.interface.writeAll("A");
    try w.interface.flush();
    try io.sleep(.fromSeconds(99), .awake);
    try sim.setLinkUp(a, b, false); // second outage, from 100 s on
    const t0 = sim.now;
    try w.interface.writeAll("B");
    try w.interface.flush();
    var rbuf: [8]u8 = undefined;
    var r = s.reader(io, &rbuf);
    var dst: [1]u8 = undefined;
    _ = r.interface.readSliceShort(&dst) catch {
        out.err = r.err;
        out.took_ns = sim.now - t0;
        return;
    };
}

test "triage-net: after a partition heals the next one gets a full user timeout of its own" {
    var sim: Sim = undefined;
    newSimNet(&sim, 104, .{ .tcp_user_timeout_ns = 20 * ns_per_s });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: StallOut = .{};
    try b.spawn(drainServer, .{ b.io(), 9 });
    try a.spawn(twoOutagesClient, .{ a.io(), &sim, a, b, &out });
    try a.spawn(healAt, .{ a.io(), &sim, a, b, 5 });
    _ = sim.runFor(2000 * ns_per_s);
    try testing.expectEqual(@as(?anyerror, error.ConnectionTimedOut), out.err);
    // Retries at 0, 0.2, 0.6, 1.4, 3.0, 6.2, 12.6 and 25.4 s after the write:
    // the first at or past 20 s is the one at 25.4 s.
    try testing.expectEqual(@as(u64, 25_400 * ns_per_ms), out.took_ns);
}

// ── stream read, write, shutdown semantics ───────────────────────────────────

const Semantics = struct {
    eof_after_shutdown_recv: ?usize = null,
    wrote_after_shutdown_recv: bool = false,
    reset_shutdown: ?anyerror = null,
    server_got: [8]u8 = undefined,
    server_n: usize = 0,
};

fn semServer(io: Io, out: *Semantics) !void {
    var l = try listen4(io, 9, .{});
    defer l.deinit(io);
    {
        const s = try l.accept(io);
        defer s.close(io);
        var buf: [8]u8 = undefined;
        var r = s.reader(io, &buf);
        out.server_n = r.interface.readSliceShort(&out.server_got) catch 0;
    }
    {
        // A second connection: close it with the client's byte unread -> reset.
        const s = try l.accept(io);
        try io.sleep(.fromMilliseconds(50), .awake);
        s.close(io);
    }
}

fn semClient(io: Io, to: net.IpAddress, out: *Semantics) !void {
    {
        const s = try to.connect(io, .{ .mode = .stream });
        defer s.close(io);
        try s.shutdown(io, .recv);
        // After SHUT_RD a read reports end of stream at once (POSIX).
        var rbuf: [8]u8 = undefined;
        var r = s.reader(io, &rbuf);
        var dst: [1]u8 = undefined;
        out.eof_after_shutdown_recv = r.interface.readSliceShort(&dst) catch null;
        // SHUT_RD does not end our side of sending.
        var wbuf: [8]u8 = undefined;
        var w = s.writer(io, &wbuf);
        if (w.interface.writeAll("ok")) |_| {
            w.interface.flush() catch {};
            out.wrote_after_shutdown_recv = true;
        } else |_| {}
        try s.shutdown(io, .send);
    }
    {
        const s = try to.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wbuf: [8]u8 = undefined;
        var w = s.writer(io, &wbuf);
        try w.interface.writeAll("q");
        try w.interface.flush();
        try io.sleep(.fromMilliseconds(200), .awake); // the server closed over our unread byte: RST
        if (s.shutdown(io, .send)) |_| {} else |e| out.reset_shutdown = e;
    }
}

test "triage-net: SHUT_RD ends reads but not writes; shutdown on a reset connection fails" {
    var sim: Sim = undefined;
    newSim(&sim, 105);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: Semantics = .{};
    try b.spawn(semServer, .{ b.io(), &out });
    try a.spawn(semClient, .{ a.io(), addr4(b, 9), &out });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(?usize, 0), out.eof_after_shutdown_recv);
    try testing.expect(out.wrote_after_shutdown_recv);
    try testing.expectEqualStrings("ok", out.server_got[0..out.server_n]);
    try testing.expect(out.reset_shutdown != null);
}

fn udpAsStream(io: Io, out: *[2]?anyerror) !void {
    const sock = try bindUdp(io, 7);
    defer sock.close(io);
    const st: net.Stream = .{ .socket = sock };
    var rbuf: [8]u8 = undefined;
    var r = st.reader(io, &rbuf);
    var dst: [1]u8 = undefined;
    _ = r.interface.readSliceShort(&dst) catch {
        out[0] = r.err;
    };
    var wbuf: [8]u8 = undefined;
    var w = st.writer(io, &wbuf);
    w.interface.writeAll("x") catch {
        out[1] = w.err;
        return;
    };
    w.interface.flush() catch {
        out[1] = w.err;
    };
}

test "triage-net: reading or writing a datagram socket as a stream is SocketUnconnected" {
    var sim: Sim = undefined;
    newSim(&sim, 106);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var out: [2]?anyerror = @splat(null);
    try a.spawn(udpAsStream, .{ a.io(), &out });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, error.SocketUnconnected), out[0]);
    try testing.expectEqual(@as(?anyerror, error.SocketUnconnected), out[1]);
}

const WinOut = struct { first: usize = 0, empty: ?anyerror = null, empty_n: usize = 99, elapsed_ns: u64 = 0 };

fn deafServer(io: Io) !void {
    var l = try listen4(io, 9, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    try io.sleep(.fromSeconds(30), .awake);
}

fn windowClient(io: Io, sim: *Sim, to: net.IpAddress, out: *WinOut) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    const big = try testing.allocator.alloc(u8, 300_000);
    defer testing.allocator.free(big);
    @memset(big, 7);
    const wr = try io.operate(.{ .net_write = .{ .socket_handle = s.socket.handle, .data = &.{big}, .splat = 1 } });
    out.first = wr.net_write catch 0;
    // The window (256 KiB by default) is full: a write of nothing is still immediate.
    const t0 = sim.now;
    const nothing = try io.operate(.{ .net_write = .{ .socket_handle = s.socket.handle, .data = &.{}, .splat = 1 } });
    if (nothing.net_write) |n| out.empty_n = n else |e| out.empty = e;
    out.elapsed_ns = sim.now - t0;
}

test "triage-net: a write is cut at the flow-control window; an empty write never waits" {
    var sim: Sim = undefined;
    newSim(&sim, 107);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: WinOut = .{};
    try b.spawn(deafServer, .{b.io()});
    try a.spawn(windowClient, .{ a.io(), &sim, addr4(b, 9), &out });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 256 * 1024), out.first);
    try testing.expectEqual(@as(?anyerror, null), out.empty);
    try testing.expectEqual(@as(usize, 0), out.empty_n);
    try testing.expectEqual(@as(u64, 0), out.elapsed_ns);
}

const Seg = struct { first_read: usize = 0, total: usize = 0 };

fn segServer(io: Io, out: *Seg) !void {
    var l = try listen4(io, 9, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    var buf: [16384]u8 = undefined;
    var bufs: [1][]u8 = .{&buf};
    while (true) {
        const res = try io.operate(.{ .net_read = .{ .socket_handle = s.socket.handle, .data = &bufs } });
        const n = (res.net_read catch return).data_len;
        if (n == 0) return;
        if (out.total == 0) out.first_read = n;
        out.total += n;
        if (out.total >= 8 * 1460) return;
    }
}

fn segClient(io: Io, to: net.IpAddress) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    const data: [8 * 1460]u8 = @splat(3);
    const r = try io.operate(.{ .net_write = .{ .socket_handle = s.socket.handle, .data = &.{&data}, .splat = 1 } });
    _ = try r.net_write;
    try io.sleep(.fromSeconds(1), .awake);
}

test "triage-net: a stream write is cut into MSS-sized segments that arrive separately" {
    var sim: Sim = undefined;
    newSimNet(&sim, 108, .{ .short_read_permille = 0 });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{ .latency_ns = ns_per_ms, .jitter_ns = 50 * ns_per_ms });
    var out: Seg = .{};
    try b.spawn(segServer, .{ b.io(), &out });
    try a.spawn(segClient, .{ a.io(), addr4(b, 9) });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 8 * 1460), out.total);
    // With 50 ms of jitter per segment the first read cannot hold all eight.
    try testing.expect(out.first_read < 8 * 1460);
}

fn unixListenTwice(io: Io, out: *?anyerror) !void {
    const ua = try net.UnixAddress.init("/run/reuse.sock");
    var l = try ua.listen(io, .{});
    l.deinit(io);
    var again = ua.listen(io, .{}) catch |e| {
        out.* = e;
        return;
    };
    again.deinit(io);
}

test "triage-net: a Unix socket path is free again once its listener is closed" {
    var sim: Sim = undefined;
    newSim(&sim, 109);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var err: ?anyerror = null;
    try h.spawn(unixListenTwice, .{ h.io(), &err });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqual(@as(?anyerror, null), err);
}

// ── cancelation ──────────────────────────────────────────────────────────────

const CancelOp = enum { connect, accept, read, write, receive, batch_receive, file_read, file_write, lookup };

const CancelOut = struct { err: ?anyerror = null, slept: bool = false, done: bool = false };

fn cancelOp(io: Io, op: CancelOp, held: bool, b_addr: net.IpAddress, c_addr: net.IpAddress) !void {
    var stream: ?net.Stream = null;
    defer if (stream) |s| s.close(io);
    var listener: ?net.Server = null;
    defer if (listener) |*l| l.deinit(io);
    var sock: ?net.Socket = null;
    defer if (sock) |s| s.close(io);
    var file: ?Io.File = null;
    defer if (file) |f| f.close(io);
    switch (op) {
        .read, .write => stream = try b_addr.connect(io, .{ .mode = .stream }),
        .accept => listener = try listen4(io, 8, .{}),
        .receive, .batch_receive => sock = try bindUdp(io, 9),
        .file_read, .file_write => file = try Io.Dir.cwd().createFile(io, "f", .{ .read = true }),
        .lookup, .connect => {},
    }
    if (held) {
        // The cancelation arrives while the task is protected from it; the
        // operation then starts with the request pending.
        const prev = io.swapCancelProtection(.blocked);
        io.sleep(.fromMilliseconds(100), .awake) catch {};
        _ = io.swapCancelProtection(prev);
    }
    var buf: [64]u8 = undefined;
    switch (op) {
        .connect => {
            const to = if (held) b_addr else c_addr;
            const s = try to.connect(io, .{ .mode = .stream });
            s.close(io);
        },
        .accept => {
            const s = try listener.?.accept(io);
            s.close(io);
        },
        .read => {
            var r = stream.?.reader(io, &buf);
            var dst: [1]u8 = undefined;
            _ = r.interface.readSliceShort(&dst) catch return r.err.?;
        },
        .write => {
            var w = stream.?.writer(io, &buf);
            if (held) {
                w.interface.writeAll("ten bytes!") catch return w.err.?;
                w.interface.flush() catch return w.err.?;
            } else {
                const big = try testing.allocator.alloc(u8, 400_000);
                defer testing.allocator.free(big);
                @memset(big, 1);
                w.interface.writeAll(big) catch return w.err.?;
            }
        },
        .receive => _ = try sock.?.receive(io, &buf),
        .batch_receive => {
            var msgs: [1]net.IncomingMessage = .{.init};
            const res = try io.operateTimeout(.{ .net_receive = .{
                .socket_handle = sock.?.handle,
                .message_buffer = &msgs,
                .data_buffer = &buf,
                .flags = .{},
            } }, within(30_000));
            _ = res;
        },
        .file_read => {
            var dst: [4]u8 = undefined;
            _ = try file.?.readStreaming(io, &.{&dst});
        },
        .file_write => _ = try file.?.writeStreaming(io, "", &.{"abc"}, 1),
        .lookup => {
            var qbuf: [4]net.HostName.LookupResult = undefined;
            var q: Io.Queue(net.HostName.LookupResult) = .init(&qbuf);
            const hn = try net.HostName.init("localhost");
            try hn.lookup(io, &q, .{ .port = 80 });
        },
    }
}

fn cancelWorker(io: Io, op: CancelOp, held: bool, b_addr: net.IpAddress, c_addr: net.IpAddress, out: *CancelOut) void {
    if (cancelOp(io, op, held, b_addr, c_addr)) |_| {} else |e| out.err = e;
    // The request was delivered once; later calls of this task are not canceled again.
    out.slept = if (io.sleep(.fromMilliseconds(1), .awake)) |_| true else |_| false;
    out.done = true;
}

fn cancelDriver(io: Io, op: CancelOp, held: bool, b_addr: net.IpAddress, c_addr: net.IpAddress, out: *CancelOut) !void {
    var f = io.async(cancelWorker, .{ io, op, held, b_addr, c_addr, out });
    try io.sleep(.fromMilliseconds(50), .awake);
    f.cancel(io);
}

fn cancelServer(io: Io, send: bool) !void {
    var l = try listen4(io, 7, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    if (send) {
        var wbuf: [8]u8 = undefined;
        var w = s.writer(io, &wbuf);
        try w.interface.writeAll("hello");
        try w.interface.flush();
    }
    try io.sleep(.fromSeconds(40), .awake);
}

fn queuedPeer(io: Io, to: net.IpAddress) !void {
    try io.sleep(.fromMilliseconds(10), .awake);
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    try io.sleep(.fromSeconds(40), .awake);
}

fn datagramPeer(io: Io, to: net.IpAddress) !void {
    try io.sleep(.fromMilliseconds(10), .awake);
    const s = try bindUdp(io, 0);
    defer s.close(io);
    try s.send(io, &to, "x");
}

fn cancelScenario(op: CancelOp, held: bool) !void {
    var sim: Sim = undefined;
    newSim(&sim, 200 + @as(u64, @backingInt(op)));
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    const c = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try sim.link(a, c, .{});
    try sim.setLinkUp(a, c, false);
    switch (op) {
        .connect, .read, .write => try b.spawn(cancelServer, .{ b.io(), held and op == .read }),
        .accept => if (held) try b.spawn(queuedPeer, .{ b.io(), addr4(a, 8) }),
        .receive, .batch_receive => if (held) try b.spawn(datagramPeer, .{ b.io(), addr4(a, 9) }),
        else => {},
    }
    var out: CancelOut = .{};
    try a.spawn(cancelDriver, .{ a.io(), op, held, addr4(b, 7), addr4(c, 7), &out });
    _ = sim.runFor(200 * ns_per_s);
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expect(out.done);
    try testing.expectEqual(@as(?anyerror, error.Canceled), out.err);
    try testing.expect(out.slept);
}

test "triage-net: a pending cancelation stops every blocking network call before it starts" {
    for ([_]CancelOp{ .connect, .accept, .read, .write, .receive, .batch_receive }) |op| try cancelScenario(op, true);
}

test "triage-net: a cancelation wakes every blocked network call once and is then spent" {
    for ([_]CancelOp{ .connect, .accept, .read, .write, .receive, .batch_receive }) |op| try cancelScenario(op, false);
}

test "triage-net: a pending cancelation stops file streaming and name lookup before they start" {
    for ([_]CancelOp{ .file_read, .file_write, .lookup }) |op| try cancelScenario(op, true);
}

// ── ICMP and UDP socket rules ────────────────────────────────────────────────

fn noMessage(io: Io, sock: net.Socket) !void {
    var buf: [64]u8 = undefined;
    try testing.expectError(error.Timeout, sock.receiveTimeout(io, &buf, within(20)));
}

fn pingRules(io: Io, to: [4]u8) !void {
    var icmp: [4]net.Socket = undefined;
    var udp: [4]net.Socket = undefined;
    for (0..4) |i| {
        const port: u16 = @intCast(5000 + i);
        icmp[i] = try bindIcmp(io, port);
        udp[i] = try bindUdp(io, port);
    }
    defer {
        for (0..4) |i| {
            icmp[i].close(io);
            udp[i].close(io);
        }
    }
    const dest: net.IpAddress = .{ .ip4 = .{ .bytes = to, .port = 0 } };
    for (0..4) |i| {
        // The smallest echo request: the 8-byte header, no payload.
        const req = [8]u8{ 8, 0, 0, 0, 0, 0, 0, @intCast(i) };
        try icmp[i].send(io, &dest, &req);
        var buf: [64]u8 = undefined;
        const msg = try icmp[i].receiveTimeout(io, &buf, within(1000));
        try testing.expectEqual(@as(usize, 8), msg.data.len);
        try testing.expectEqual(@as(u8, 0), msg.data[0]); // echo reply
        // The reply belongs to the pinging socket alone.
        for (0..4) |j| {
            try noMessage(io, udp[j]);
            if (j != i) try noMessage(io, icmp[j]);
        }
    }
}

test "triage-net: an echo reply goes to the ICMP socket whose identifier it carries, and to no other socket" {
    var sim: Sim = undefined;
    newSim(&sim, 110);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try a.spawn(pingRules, .{ a.io(), b.ip4 });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
}

const V6Pings = struct { replies: u32 = 0, wrong_type: u32 = 0 };

fn v6PingsOverNoisyLink(io: Io, to: *Host, out: *V6Pings) !void {
    const s = try net.IpAddress.bind(&.{ .ip6 = .unspecified(7000) }, io, .{ .mode = .dgram, .protocol = .icmpv6 });
    defer s.close(io);
    const dest: net.IpAddress = .{ .ip6 = .{ .bytes = to.ip6, .port = 0 } };
    var buf: [64]u8 = undefined;
    for (0..300) |i| {
        const req = [8]u8{ 128, 0, 0, 0, 0, 0, 0, @truncate(i) };
        try s.send(io, &dest, &req);
        const msg = s.receiveTimeout(io, &buf, within(5)) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        out.replies += 1;
        // ICMPv6 has no checked checksum here, so a flipped bit is delivered, but a
        // message whose type is neither an echo request nor a reply never reaches a socket.
        if (msg.data[0] != 129) out.wrong_type += 1;
    }
}

test "triage-net: an ICMPv6 message whose type byte was damaged on the way is dropped, not queued" {
    var sim: Sim = undefined;
    newSim(&sim, 113);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    // Every datagram on the link gets one random bit flipped, so over 300 pings
    // the type byte of some reply is hit.
    try sim.link(a, b, .{ .corrupt_permille = 1000 });
    var out: V6Pings = .{};
    try a.spawn(v6PingsOverNoisyLink, .{ a.io(), b, &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expect(out.replies > 50);
    try testing.expectEqual(@as(u32, 0), out.wrong_type);
}

const Connected = struct { port: u16 = 0, got: u8 = 0, from_port: u16 = 0, timeout: bool = false };

fn connectedReceiver(io: Io, peer: net.IpAddress, out: *Connected) !void {
    const s = try peer.connect(io, .{ .mode = .dgram });
    defer s.close(io);
    out.port = s.socket.address.getPort();
    var buf: [8]u8 = undefined;
    const msg = s.socket.receiveTimeout(io, &buf, within(1000)) catch |e| switch (e) {
        error.Timeout => {
            out.timeout = true;
            return;
        },
        else => return e,
    };
    out.got = msg.data[0];
    out.from_port = msg.from.getPort();
}

fn sendFrom(io: Io, delay_ms: i64, local_port: u16, to_host: *Host, out: *const Connected, byte: u8) !void {
    try io.sleep(.fromMilliseconds(delay_ms), .awake);
    const s = try bindUdp(io, local_port);
    defer s.close(io);
    const dest = addr4(to_host, out.port);
    const data = [1]u8{byte};
    try s.send(io, &dest, &data);
}

test "triage-net: a connected datagram socket only hears its peer" {
    var sim: Sim = undefined;
    newSim(&sim, 111);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    const c = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try sim.link(a, c, .{});
    var out: Connected = .{};
    try a.spawn(connectedReceiver, .{ a.io(), addr4(b, 100), &out });
    try c.spawn(sendFrom, .{ c.io(), 50, 100, a, &out, 'C' }); // a stranger, first
    try b.spawn(sendFrom, .{ b.io(), 200, 100, a, &out, 'B' }); // the peer, later
    _ = sim.run();
    try testing.expect(!out.timeout);
    try testing.expectEqual(@as(u8, 'B'), out.got);
    try testing.expectEqual(@as(u16, 100), out.from_port);
}

test "triage-net: an IPv6 datagram is not delivered to an IPv4 socket, bound to a host address or to 0.0.0.0" {
    var sim: Sim = undefined;
    newSim(&sim, 112);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: u32 = 0;
    try b.spawn(v4Listeners, .{ b.io(), b.ip4, &out });
    try a.spawn(v6Sender, .{ a.io(), b });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), b.failure);
    try testing.expectEqual(@as(u32, 0), out);
}

fn v4Listeners(io: Io, ip: [4]u8, out: *u32) !void {
    const any = try bindUdp(io, 9);
    defer any.close(io);
    const own = try net.IpAddress.bind(&.{ .ip4 = .{ .bytes = ip, .port = 10 } }, io, .{ .mode = .dgram });
    defer own.close(io);
    var buf: [8]u8 = undefined;
    if (any.receiveTimeout(io, &buf, within(300))) |_| out.* += 1 else |_| {}
    if (own.receiveTimeout(io, &buf, within(300))) |_| out.* += 1 else |_| {}
}

fn v6Sender(io: Io, to: *Host) !void {
    const s = try net.IpAddress.bind(&.{ .ip6 = .unspecified(0) }, io, .{ .mode = .dgram });
    defer s.close(io);
    try io.sleep(.fromMilliseconds(10), .awake);
    try s.send(io, &addr6(to, 9), "v6");
    try s.send(io, &addr6(to, 10), "v6");
}

fn sendRules(io: Io, to: *Host, out: *u32) !void {
    const gpa = testing.allocator;
    const s4 = try bindUdp(io, 0);
    defer s4.close(io);
    const d4 = addr4(to, 9);
    const d6 = addr6(to, 9);
    try testing.expectError(error.AddressFamilyUnsupported, s4.send(io, &d6, "x"));
    // The largest UDP payload: 65535 - 20 (IPv4) - 8 (UDP) = 65507.
    const big = try gpa.alloc(u8, 65528);
    defer gpa.free(big);
    @memset(big, 1);
    try s4.send(io, &d4, big[0..65507]);
    try testing.expectError(error.MessageOversize, s4.send(io, &d4, big[0..65508]));
    // IPv6 has no IP header in the payload length: 65535 - 8 = 65527.
    const s6 = try net.IpAddress.bind(&.{ .ip6 = .unspecified(0) }, io, .{ .mode = .dgram });
    defer s6.close(io);
    try s6.send(io, &d6, big[0..65527]);
    try testing.expectError(error.MessageOversize, s6.send(io, &d6, big[0..65528]));
    // A ping socket takes only echo requests with the 8-byte header.
    const p = try bindIcmp(io, 0);
    defer p.close(io);
    const dest: net.IpAddress = .{ .ip4 = .{ .bytes = to.ip4, .port = 0 } };
    try testing.expectError(error.Unexpected, p.send(io, &dest, &[4]u8{ 8, 0, 0, 0 }));
    try testing.expectError(error.Unexpected, p.send(io, &dest, &[8]u8{ 0, 0, 0, 0, 0, 0, 0, 1 }));
    out.* += 1;
}

test "triage-net: send enforces the address family, the UDP payload limits and the echo-request shape" {
    var sim: Sim = undefined;
    newSim(&sim, 113);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var ran: u32 = 0;
    try a.spawn(sendRules, .{ a.io(), b, &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

test "triage-net: receive buffer space is given back when a datagram is read" {
    var sim: Sim = undefined;
    newSimNet(&sim, 114, .{ .udp_rcvbuf = 4096 });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: Arrivals = .{};
    try b.spawn(sink, .{ b.io(), &sim, 9, &out });
    try a.spawn(slowBurst, .{ a.io(), addr4(b, 9) });
    _ = sim.run();
    // Ten 1 KiB datagrams, each read before the next is sent: none is dropped.
    try testing.expectEqual(@as(usize, 10), out.n);
}

fn slowBurst(io: Io, to: net.IpAddress) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    const data: [1024]u8 = @splat(5);
    for (0..10) |_| {
        try s.send(io, &to, &data);
        try io.sleep(.fromMilliseconds(10), .awake);
    }
}

fn multiReceive(io: Io, out: *u32) !void {
    const sock = try bindUdp(io, 9);
    defer sock.close(io);
    try io.sleep(.fromMilliseconds(100), .awake); // "AAAA", "BBBB" are queued
    var msgs: [4]net.IncomingMessage = .{ .init, .init, .init, .init };
    var buf: [16]u8 = undefined;
    const h = sock.handle;
    // Peek with more message slots than datagrams queued: two, queue untouched.
    var r = (try io.operate(.{ .net_receive = .{ .socket_handle = h, .message_buffer = &msgs, .data_buffer = &buf, .flags = .{ .peek = true } } })).net_receive;
    try testing.expect(r[0] == null);
    try testing.expectEqual(@as(usize, 2), r[1]);
    // Peek where the data buffer holds one datagram: one message.
    var small: [4]u8 = undefined;
    r = (try io.operate(.{ .net_receive = .{ .socket_handle = h, .message_buffer = &msgs, .data_buffer = &small, .flags = .{ .peek = true } } })).net_receive;
    try testing.expectEqual(@as(usize, 1), r[1]);
    // The same without peeking: "AAAA" only; "BBBB" stays queued.
    r = (try io.operate(.{ .net_receive = .{ .socket_handle = h, .message_buffer = &msgs, .data_buffer = &small, .flags = .{} } })).net_receive;
    try testing.expectEqual(@as(usize, 1), r[1]);
    try testing.expectEqualStrings("AAAA", msgs[0].data);
    // The datagram left over.
    var two: [8]u8 = undefined;
    r = (try io.operate(.{ .net_receive = .{ .socket_handle = h, .message_buffer = &msgs, .data_buffer = &two, .flags = .{} } })).net_receive;
    try testing.expectEqual(@as(usize, 1), r[1]);
    try testing.expectEqualStrings("BBBB", msgs[0].data);
    out.* += 1;
}

fn sendAB(io: Io, to: net.IpAddress) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    try io.sleep(.fromMilliseconds(10), .awake);
    try s.send(io, &to, "AAAA");
    try s.send(io, &to, "BBBB");
}

fn sendAABB(io: Io, to: net.IpAddress) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    try io.sleep(.fromMilliseconds(10), .awake);
    try s.send(io, &to, "CCCC");
    try s.send(io, &to, "DDDD");
}

fn twoInOneBuffer(io: Io, out: *u32) !void {
    const sock = try bindUdp(io, 9);
    defer sock.close(io);
    try io.sleep(.fromMilliseconds(100), .awake);
    var msgs: [2]net.IncomingMessage = .{ .init, .init };
    var buf: [8]u8 = undefined;
    const r = (try io.operate(.{ .net_receive = .{ .socket_handle = sock.handle, .message_buffer = &msgs, .data_buffer = &buf, .flags = .{} } })).net_receive;
    try testing.expectEqual(@as(usize, 2), r[1]);
    try testing.expectEqualStrings("CCCC", msgs[0].data);
    try testing.expectEqualStrings("DDDD", msgs[1].data);
    out.* += 1;
}

test "triage-net: receive and peek honour the message slots, the data buffer and each message's own range" {
    var sim: Sim = undefined;
    newSim(&sim, 115);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var ran: u32 = 0;
    try b.spawn(multiReceive, .{ b.io(), &ran });
    try a.spawn(sendAB, .{ a.io(), addr4(b, 9) });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), b.failure);
    try testing.expectEqual(@as(u32, 1), ran);

    var sim2: Sim = undefined;
    newSim(&sim2, 116);
    defer sim2.deinit();
    const c = try sim2.addHost(.{});
    const d = try sim2.addHost(.{});
    try sim2.link(c, d, .{});
    var ran2: u32 = 0;
    try d.spawn(twoInOneBuffer, .{ d.io(), &ran2 });
    try c.spawn(sendAABB, .{ c.io(), addr4(d, 9) });
    _ = sim2.run();
    try testing.expectEqual(@as(?anyerror, null), d.failure);
    try testing.expectEqual(@as(u32, 1), ran2);
}

// ── batches ──────────────────────────────────────────────────────────────────

fn recvOp(sock: net.Socket, msgs: *[1]net.IncomingMessage, buf: []u8) Io.Operation {
    return .{ .net_receive = .{ .socket_handle = sock.handle, .message_buffer = msgs, .data_buffer = buf, .flags = .{} } };
}

fn sockOf(slot: *const [4]u32, index: u32) u32 {
    for (slot, 0..) |s, i| if (s == index) return @intCast(i);
    return 99;
}

fn batchWorker(io: Io, sim: *Sim, out: *[8]u32) !void {
    var socks: [4]net.Socket = undefined;
    for (&socks, 0..) |*s, i| s.* = try bindUdp(io, @intCast(31 + i));
    defer for (socks) |s| s.close(io);
    var msgs: [4][1]net.IncomingMessage = @splat(.{.init});
    var bufs: [4][8]u8 = undefined;
    var storage: [4]Io.Operation.Storage = undefined;
    var batch: Io.Batch = .init(&storage);
    var slot: [4]u32 = @splat(1000);
    // Phase 1: three datagrams are already queued when the batch is awaited:
    // all three complete in one pass, in submission order.
    for (0..3) |i| slot[i] = batch.add(recvOp(socks[i], &msgs[i], &bufs[i]));
    try io.sleep(.fromMilliseconds(100), .awake);
    try batch.awaitConcurrent(io, within(1000));
    var n: usize = 0;
    while (batch.next()) |c| {
        out[n] = sockOf(&slot, c.index);
        n += 1;
    }
    // Phase 2: re-armed; the datagrams now come tail first, head second,
    // middle last (at 100, 200, 300 ms after the batch starts waiting).
    for (0..3) |i| slot[i] = batch.add(recvOp(socks[i], &msgs[i], &bufs[i]));
    for (0..3) |_| {
        try batch.awaitConcurrent(io, within(1000));
        const c = batch.next().?;
        out[n] = sockOf(&slot, c.index);
        n += 1;
        try testing.expect(batch.next() == null);
    }
    _ = sim;
}

fn batchEdges(io: Io, sim: *Sim, out: *u32) !void {
    var socks: [3]net.Socket = undefined;
    for (&socks, 0..) |*s, i| s.* = try bindUdp(io, @intCast(41 + i));
    defer for (socks) |s| s.close(io);
    var msgs: [3][1]net.IncomingMessage = @splat(.{.init});
    var bufs: [3][8]u8 = undefined;
    var storage: [3]Io.Operation.Storage = undefined;
    var batch: Io.Batch = .init(&storage);
    for (0..3) |i| _ = batch.add(recvOp(socks[i], &msgs[i], &bufs[i]));
    try io.sleep(.fromMilliseconds(100), .awake); // 41 and 42 have data, 43 has none
    try batch.awaitConcurrent(io, within(1000));
    _ = batch.next().?; // take one of the two completions only
    // A completion is still waiting to be taken: awaiting again returns at once.
    const t0 = sim.now;
    try batch.awaitConcurrent(io, within(500));
    try testing.expectEqual(t0, sim.now);
    _ = batch.next().?;
    try testing.expect(batch.next() == null);
    // Only the operation on 43 is left; drop it. An empty batch has nothing to wait for.
    batch.cancel(io);
    while (batch.next()) |_| {}
    const t1 = sim.now;
    try batch.awaitConcurrent(io, within(500));
    try testing.expectEqual(t1, sim.now);
    out.* += 1;
}

fn sendTwo(io: Io, a: *Host) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    try io.sleep(.fromMilliseconds(10), .awake);
    try s.send(io, &addr4(a, 41), "x");
    try s.send(io, &addr4(a, 42), "x");
}

test "triage-net: awaiting a batch returns at once when completions wait to be taken, or when nothing is submitted" {
    var sim: Sim = undefined;
    newSim(&sim, 123);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var ran: u32 = 0;
    try a.spawn(batchEdges, .{ a.io(), &sim, &ran });
    try b.spawn(sendTwo, .{ b.io(), a });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

fn batchSender(io: Io, a: *Host) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    const at = [_]u16{ 31, 32, 33 };
    try io.sleep(.fromMilliseconds(10), .awake);
    for (at) |p| try s.send(io, &addr4(a, p), "x");
    // Phase 2 starts after phase 1's 100 ms sleep: 2, 0, 1.
    try io.sleep(.fromMilliseconds(190), .awake);
    try s.send(io, &addr4(a, 33), "x");
    try io.sleep(.fromMilliseconds(100), .awake);
    try s.send(io, &addr4(a, 31), "x");
    try io.sleep(.fromMilliseconds(100), .awake);
    try s.send(io, &addr4(a, 32), "x");
}

test "triage-net: a batch keeps the operations that are not ready, whichever of them completes first" {
    var sim: Sim = undefined;
    newSim(&sim, 117);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: [8]u32 = @splat(99);
    try a.spawn(batchWorker, .{ a.io(), &sim, &out });
    try b.spawn(batchSender, .{ b.io(), a });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 2, 2, 0, 1 }, out[0..6]);
}

const BatchRead = struct { first_at_ns: u64 = 0, got: usize = 0 };

fn batchReadClient(io: Io, sim: *Sim, to: net.IpAddress, out: *BatchRead) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    var buf: [8]u8 = undefined;
    var data: [1][]u8 = .{&buf};
    const op: Io.Operation = .{ .net_read = .{ .socket_handle = s.socket.handle, .data = &data } };
    const t0 = sim.now;
    const res = try (try io.operateTimeout(op, within(10_000))).net_read;
    out.got = res.data_len;
    out.first_at_ns = sim.now - t0;
}

fn writerAt300(io: Io) !void {
    var l = try listen4(io, 9, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    try io.sleep(.fromMilliseconds(300), .awake);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("hi");
    try w.interface.flush();
    try io.sleep(.fromSeconds(20), .awake);
}

test "triage-net: a stream read in a batch completes when the bytes arrive, not when its deadline ends" {
    var sim: Sim = undefined;
    newSim(&sim, 118);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: BatchRead = .{};
    try b.spawn(writerAt300, .{b.io()});
    try a.spawn(batchReadClient, .{ a.io(), &sim, addr4(b, 9), &out });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(usize, 2), out.got);
    // Connected at ~2 ms, written at 300 ms after accept (~1 ms later), 1 ms in flight.
    try testing.expect(out.first_at_ns < ns_per_s);
}

// ── name lookup, clock, stderr, stdio, memory maps ───────────────────────────

fn lookupRules(io: Io, out: *u32) !void {
    {
        var qbuf: [4]net.HostName.LookupResult = undefined;
        var q: Io.Queue(net.HostName.LookupResult) = .init(&qbuf);
        const hn = try net.HostName.init("LocalHost");
        try hn.lookup(io, &q, .{ .port = 80 });
        var n: usize = 0;
        var first: ?net.IpAddress = null;
        while (q.getOneUncancelable(io)) |r| switch (r) {
            .address => |ad| {
                if (first == null) first = ad;
                n += 1;
            },
            .canonical_name => {},
        } else |_| {}
        try testing.expectEqual(@as(usize, 2), n);
        try testing.expect(first.?.eql(&.{ .ip4 = .loopback(80) }));
    }
    {
        // An address literal of another family than the one asked for names nobody.
        var qbuf: [4]net.HostName.LookupResult = undefined;
        var q: Io.Queue(net.HostName.LookupResult) = .init(&qbuf);
        const hn = try net.HostName.init("10.1.2.3");
        try testing.expectError(error.UnknownHostName, hn.lookup(io, &q, .{ .port = 80, .family = .ip6 }));
    }
    out.* += 1;
}

test "triage-net: localhost is case-insensitive; a family filter that leaves nothing is UnknownHostName" {
    var sim: Sim = undefined;
    newSim(&sim, 119);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var ran: u32 = 0;
    try a.spawn(lookupRules, .{ a.io(), &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

fn stderrRules(io: Io, h: *Host, out: *u32) !void {
    try testing.expectEqual(@as(i96, 1), (try Io.Clock.awake.resolution(io)).nanoseconds);
    var buf1: [64]u8 = undefined;
    const first = try io.lockStderr(&buf1, null);
    // A simulated host has no terminal: no colour unless asked for.
    try testing.expectEqual(Io.Terminal.Mode.no_color, first.terminal_mode);
    var buf2: [64]u8 = undefined;
    // The lock is held: try-lock says no.
    try testing.expect((try io.tryLockStderr(&buf2, null)) == null);
    try first.file_writer.interface.writeAll("buffered");
    io.unlockStderr();
    // Unlocking flushes what was buffered under the lock.
    try testing.expectEqualStrings("buffered", h.console());
    // Free again: try-lock succeeds.
    const second = try io.tryLockStderr(&buf2, null);
    try testing.expect(second != null);
    io.unlockStderr();
    out.* += 1;
}

test "triage-net: the clock resolves to 1 ns; stderr is locked, uncoloured and flushed on unlock" {
    var sim: Sim = undefined;
    newSim(&sim, 120);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var ran: u32 = 0;
    try a.spawn(stderrRules, .{ a.io(), a, &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

fn stdioRules(io: Io, out: *u32) !void {
    // stderr is a pipe or a terminal: positional I/O on it is Unseekable.
    try testing.expectError(error.Unseekable, Io.File.stderr().writePositional(io, &.{"x"}, 0));
    var dst: [1]u8 = undefined;
    try testing.expectError(error.Unseekable, Io.File.stderr().readPositional(io, &.{&dst}, 0));
    out.* += 1;
}

test "triage-net: positional I/O on stderr is Unseekable" {
    var sim: Sim = undefined;
    newSim(&sim, 121);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    var ran: u32 = 0;
    try a.spawn(stdioRules, .{ a.io(), &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

fn mapRules(io: Io, sim: *Sim, h: *Host, out: *u32) !void {
    const cwd = Io.Dir.cwd();
    // A map past the end of the file reads what is there and zero-fills the rest.
    try h.putFile("m.bin", "ABCDE");
    var f = try cwd.openFile(io, "m.bin", .{ .mode = .read_write });
    defer f.close(io);
    const before = h.liveAllocations();
    var mm = try Io.File.MemoryMap.create(io, f, .{ .len = 8, .offset = 2 });
    try testing.expectEqual(before + 1, h.liveAllocations());
    try testing.expectEqualSlices(u8, "CDE\x00\x00\x00\x00\x00", mm.memory);
    // After the file shrinks, a refresh zeroes what is no longer there.
    try f.setLength(io, 3);
    try mm.read(io);
    try testing.expectEqualSlices(u8, "C\x00\x00\x00\x00\x00\x00\x00", mm.memory);
    mm.destroy(io);
    try testing.expectEqual(before, h.liveAllocations());
    // A map that cannot be filled gives its memory back.
    sim.applyFault(.{ .disk_error = .{ .host = h.id, .op = .read } });
    if (Io.File.MemoryMap.create(io, f, .{ .len = 8 })) |made| {
        var mm2 = made;
        mm2.destroy(io);
        return error.TestUnexpectedResult;
    } else |_| {}
    try testing.expectEqual(before, h.liveAllocations());
    out.* += 1;
}

test "triage-net: memory maps read at their offset, zero-fill past the file and free their memory" {
    var sim: Sim = undefined;
    newSim(&sim, 122);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var ran: u32 = 0;
    try h.spawn(mapRules, .{ h.io(), &sim, h, &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

// ── the watchdog ─────────────────────────────────────────────────────────────

fn spinMs(ms: u64) void {
    const t0 = clock_lib.monotonicNs();
    while (clock_lib.monotonicNs() - t0 < ms * ns_per_ms) std.atomic.spinLoopHint();
}

/// Spins until the watchdog fires; gives up after 3 s of wall time.
fn spinUntilFired(sim: *Sim) void {
    const t0 = clock_lib.monotonicNs();
    while (!sim.watchdogFired() and clock_lib.monotonicNs() - t0 < 3 * ns_per_s) std.atomic.spinLoopHint();
}

fn flagSim(sim: *Sim, seed: u64, limit_ms: u32) void {
    sim.init(testing.allocator, .{ .seed = seed, .stack_size = 256 * 1024, .watchdog_ms = limit_ms, .watchdog_action = .flag });
}

test "triage-net: Watchdog.enter publishes the running task and bumps progress; leave clears it" {
    var w: wd.Watchdog = .{ .limit_ns = 0, .action = .flag };
    w.enter(7, 3, 99);
    try testing.expectEqual(@as(u64, 7), w.fiber_id.load(.monotonic));
    try testing.expectEqual(@as(u32, 3), w.host_id.load(.monotonic));
    try testing.expectEqual(@as(u64, 99), w.virtual_ns.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), w.progress.load(.monotonic));
    w.leave();
    try testing.expectEqual(@as(u64, 0), w.fiber_id.load(.monotonic));
    try testing.expectEqual(@as(u64, 2), w.progress.load(.monotonic));
}

fn mapFull(io: Io, h: *Host, out: *u32) !void {
    const cwd = Io.Dir.cwd();
    try h.putFile("m.bin", "ABCDEF");
    var f = try cwd.openFile(io, "m.bin", .{ .mode = .read_write });
    defer f.close(io);
    var mm = try Io.File.MemoryMap.create(io, f, .{ .len = 12 });
    defer mm.destroy(io);
    mm.memory[0] = 'Z';
    // The disk holds 10 bytes: the write-back stores what fits, then reports the disk full
    // (it must continue after the bytes already stored, not start again at the offset).
    try testing.expectError(error.NoSpaceLeft, mm.write(io));
    var buf: [12]u8 = undefined;
    const n = try f.readPositional(io, &.{&buf}, 0);
    try testing.expectEqual(@as(usize, 10), n);
    try testing.expectEqualStrings("ZBCDEF\x00\x00\x00\x00", buf[0..n]);
    out.* += 1;
}

test "triage-net: a memory map written back to a full disk stops with NoSpaceLeft after the bytes that fit" {
    var sim: Sim = undefined;
    newSim(&sim, 124);
    defer sim.deinit();
    const h = try sim.addHost(.{ .disk_bytes = 10 });
    var ran: u32 = 0;
    try h.spawn(mapFull, .{ h.io(), h, &ran });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqual(@as(u32, 1), ran);
}

fn spinOff(io: Io) void {
    _ = io;
    spinMs(150);
}

test "triage-net: watchdog_ms = 0 turns the watchdog off" {
    var sim: Sim = undefined;
    flagSim(&sim, 130, 0);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(spinOff, .{h.io()});
    _ = sim.run();
    try testing.expect(!sim.watchdogFired());
}

fn spinFired(io: Io, sim: *Sim) void {
    _ = io;
    spinUntilFired(sim);
}

fn quick(io: Io) void {
    io.sleep(.fromMilliseconds(1), .awake) catch {};
}

test "triage-net: the watchdog works in every run of a simulation and its flag is per run" {
    var sim: Sim = undefined;
    flagSim(&sim, 131, 100);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(spinFired, .{ h.io(), &sim });
    _ = sim.run();
    try testing.expect(sim.watchdogFired());
    // A second run starts a new watchdog: it must fire again for a new spinner...
    try h.spawn(spinFired, .{ h.io(), &sim });
    _ = sim.run();
    try testing.expect(sim.watchdogFired());
    // ...and a run that does not spin starts with the flag cleared.
    try h.spawn(quick, .{h.io()});
    _ = sim.run();
    try testing.expect(!sim.watchdogFired());
}

fn spinSleepSpin(io: Io, sim: *Sim) void {
    spinMs(30);
    io.sleep(.fromMilliseconds(1), .awake) catch {}; // the scheduler makes progress
    spinUntilFired(sim);
}

test "triage-net: the watchdog fires on a spinner that began after earlier progress" {
    var sim: Sim = undefined;
    flagSim(&sim, 132, 100);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(spinSleepSpin, .{ h.io(), &sim });
    _ = sim.run();
    try testing.expect(sim.watchdogFired());
}

fn pulsing(io: Io) void {
    for (0..6) |_| {
        spinMs(90);
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
}

test "triage-net: the watchdog counts from the last progress, not from the start of the run" {
    var sim: Sim = undefined;
    flagSim(&sim, 133, 200);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(pulsing, .{h.io()});
    _ = sim.run();
    // 540 ms of run, but never 200 ms without the scheduler running.
    try testing.expect(!sim.watchdogFired());
}

// ── routing tie-break: latency, then fewer hops ─────────────────────────────

/// One datagram from `s` to `d`; the sink records the arrival time.
fn routeRun(sim: *Sim, s: *Host, d: *Host, out: *Arrivals) !void {
    try d.spawn(sink, .{ d.io(), sim, 9, out });
    try s.spawn(burst, .{ s.io(), addr4(d, 9), 1, 1 });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
}

test "triage-net: between equal-latency routes the one with fewer hops wins" {
    // s-a 9 ms + a-d 1 ms (2 hops) against s-b 1 ms + b-c 1 ms + c-d 8 ms
    // (3 hops): both 10 ms. The 3-hop route is the one the search reaches
    // first (its hosts are nearer), and its b-c link loses every packet, so
    // a datagram that arrives took the 2-hop route.
    var sim: Sim = undefined;
    newSim(&sim, 300);
    defer sim.deinit();
    const s = try sim.addHost(.{});
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    const c = try sim.addHost(.{});
    const d = try sim.addHost(.{});
    try sim.link(s, b, .{ .latency_ns = 1 * ns_per_ms });
    try sim.link(b, c, .{ .latency_ns = 1 * ns_per_ms, .loss_permille = 1000 });
    try sim.link(c, d, .{ .latency_ns = 8 * ns_per_ms });
    try sim.link(s, a, .{ .latency_ns = 9 * ns_per_ms });
    try sim.link(a, d, .{ .latency_ns = 1 * ns_per_ms });
    var out: Arrivals = .{};
    try routeRun(&sim, s, d, &out);
    try testing.expectEqual(@as(usize, 1), out.n);
    try testing.expectEqual(10 * ns_per_ms, out.at[0]);
}

test "triage-net: a route faster by more than one nanosecond per extra hop beats the shorter one" {
    // s-a 1 ms + a-d 9 ms (2 hops, 10 ms; the s-a link loses every packet)
    // against s-b 4 ms + b-c 4 ms + c-d 2 ms - 2 ns (3 hops, 10 ms - 2 ns).
    // Cost is latency plus 1 ns per hop: 10 ms + 2 ns against 10 ms + 1 ns,
    // so the 3-hop route is taken and the datagram arrives 2 ns early.
    var sim: Sim = undefined;
    newSim(&sim, 301);
    defer sim.deinit();
    const s = try sim.addHost(.{});
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    const c = try sim.addHost(.{});
    const d = try sim.addHost(.{});
    try sim.link(s, a, .{ .latency_ns = 1 * ns_per_ms, .loss_permille = 1000 });
    try sim.link(a, d, .{ .latency_ns = 9 * ns_per_ms });
    try sim.link(s, b, .{ .latency_ns = 4 * ns_per_ms });
    try sim.link(b, c, .{ .latency_ns = 4 * ns_per_ms });
    try sim.link(c, d, .{ .latency_ns = 2 * ns_per_ms - 2 });
    var out: Arrivals = .{};
    try routeRun(&sim, s, d, &out);
    try testing.expectEqual(@as(usize, 1), out.n);
    try testing.expectEqual(10 * ns_per_ms - 2, out.at[0]);
}

// ── FIN to a closed socket, data after shutdown(.recv) ──────────────────────

const Orphan = struct { got: usize = 0, eof_err: ?anyerror = null, shut_recv: ?anyerror = null, write_err: ?anyerror = null };

fn orphanServer(io: Io) !void {
    var l = try listen4(io, 41, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("answer");
    try w.interface.flush();
    s.close(io); // clean close, nothing unread: FIN_WAIT2 orphan
}

fn orphanClient(io: Io, to: net.IpAddress, out: *Orphan, send_data: bool) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    try io.sleep(.fromMilliseconds(50), .awake); // the answer and the server's FIN are here
    if (send_data) {
        // Data for the closed socket: Linux answers RST (measured: the next send fails with EPIPE).
        var wbuf: [8]u8 = undefined;
        var w = s.writer(io, &wbuf);
        try w.interface.writeAll("d");
        try w.interface.flush();
        try io.sleep(.fromMilliseconds(50), .awake);
        var failed = false;
        w.interface.writeAll("e") catch {
            failed = true;
        };
        w.interface.flush() catch {
            failed = true;
        };
        if (failed) out.write_err = w.err orelse error.WriteFailed;
        return;
    }
    try s.shutdown(io, .send); // our FIN reaches the orphan: it is ACKed, not reset
    try io.sleep(.fromMilliseconds(50), .awake);
    if (s.shutdown(io, .recv)) |_| {} else |e| out.shut_recv = e;
    var rbuf: [16]u8 = undefined;
    var r = s.reader(io, &rbuf);
    var all: [16]u8 = undefined;
    out.got = r.interface.readSliceShort(&all) catch blk: {
        out.eof_err = r.err;
        break :blk 0;
    };
}

fn orphanRun(seed: u64, send_data: bool) !Orphan {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: Orphan = .{};
    try b.spawn(orphanServer, .{b.io()});
    try a.spawn(orphanClient, .{ a.io(), addr4(b, 41), &out, send_data });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
    try testing.expectEqual(@as(?anyerror, null), a.failure);
    return out;
}

test "triage-net: a FIN for a socket the application closed is ACKed, not reset" {
    // Linux (measured 2026-12-16): after close() the peer's FIN moves the
    // orphan FIN_WAIT2 -> TIME_WAIT; the peer sees no error and reads EOF.
    const out = try orphanRun(310, false);
    try testing.expectEqual(@as(?anyerror, null), out.shut_recv);
    try testing.expectEqual(@as(?anyerror, null), out.eof_err);
    try testing.expectEqual(@as(usize, 6), out.got);
}

test "triage-net: data for a socket the application closed is still reset" {
    // Linux (measured): data to the FIN_WAIT2 orphan is answered with RST,
    // the sender's next send fails.
    const out = try orphanRun(311, true);
    try testing.expect(out.write_err != null);
}

fn recvShutServer(io: Io, out: *[2]usize) !void {
    var l = try listen4(io, 42, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    try s.shutdown(io, .recv);
    try io.sleep(.fromMilliseconds(100), .awake); // the client's bytes arrive after the shutdown
    var rbuf: [16]u8 = undefined;
    var r = s.reader(io, &rbuf);
    var buf: [16]u8 = undefined;
    out[0] = r.interface.readSliceShort(&buf) catch 99; // queued bytes first, then end of stream
    out[1] = r.interface.readSliceShort(&buf) catch 99;
}

fn recvShutClient(io: Io, to: net.IpAddress) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    defer s.close(io);
    try io.sleep(.fromMilliseconds(20), .awake);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("hello");
    try w.interface.flush();
    try io.sleep(.fromMilliseconds(200), .awake);
}

test "triage-net: data that arrives after shutdown(.recv) is queued and read first, then end of stream" {
    // Linux (measured 2026-12-16): SHUT_RD, then the peer sends "hello":
    // recv gives b"hello", then b"" (and bytes queued before SHUT_RD read the same way).
    var sim: Sim = undefined;
    newSim(&sim, 320);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: [2]usize = .{ 7, 7 };
    try b.spawn(recvShutServer, .{ b.io(), &out });
    try a.spawn(recvShutClient, .{ a.io(), addr4(b, 42) });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 5), out[0]);
    try testing.expectEqual(@as(usize, 0), out[1]);
}

const RecvShutReset = struct { first: usize = 7, first_err: ?anyerror = null, second_err: ?anyerror = null };

fn recvShutResetServer(io: Io, out: *RecvShutReset) !void {
    var l = try listen4(io, 43, .{});
    defer l.deinit(io);
    const s = try l.accept(io);
    defer s.close(io);
    // One byte the client never reads, so its close() is a reset.
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("x");
    try w.interface.flush();
    try s.shutdown(io, .recv);
    try io.sleep(.fromMilliseconds(100), .awake); // "hello" and then the reset arrive meanwhile
    var rbuf: [16]u8 = undefined;
    var r = s.reader(io, &rbuf);
    // One read each (readSliceShort would try to fill the buffer and lose the
    // five bytes to the reset that follows them).
    const got = r.interface.peekGreedy(1) catch blk: {
        out.first_err = r.err;
        break :blk &.{};
    };
    out.first = got.len;
    r.interface.toss(got.len);
    _ = r.interface.peekGreedy(1) catch {
        out.second_err = r.err;
    };
}

fn recvShutResetClient(io: Io, to: net.IpAddress) !void {
    const s = try to.connect(io, .{ .mode = .stream });
    try io.sleep(.fromMilliseconds(20), .awake); // the server's byte arrives, unread
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("hello");
    try w.interface.flush();
    try io.sleep(.fromMilliseconds(20), .awake); // "hello" is on its way before the reset
    s.close(io); // unread data: a reset, as on Linux
}

test "triage-net: after shutdown(.recv), queued bytes are read before a pending reset" {
    // Linux (measured 2026-12-16): SHUT_RD, the peer sends b"hello" and then
    // resets; recv gives b"hello" first, then ECONNRESET.
    var sim: Sim = undefined;
    newSim(&sim, 321);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var out: RecvShutReset = .{};
    try b.spawn(recvShutResetServer, .{ b.io(), &out });
    try a.spawn(recvShutResetClient, .{ a.io(), addr4(b, 43) });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), out.first_err);
    try testing.expectEqual(@as(usize, 5), out.first);
    try testing.expectEqual(@as(?anyerror, error.ConnectionResetByPeer), out.second_err);
}
