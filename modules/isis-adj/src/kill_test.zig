// SPDX-License-Identifier: MIT
//! Tests added by the 2026-12 mutation audit: each pins a behaviour that a
//! mutant of `fsm.zig`, `lan.zig`, `restart.zig`, `adj_sid.zig` or
//! `three_way.zig` could change without any earlier test noticing. Expected
//! values come from ISO/IEC 10589 §8.2/§8.4, RFC 5303, RFC 5306, RFC 8667 and
//! the field/function documentation, never from running the module.

const std = @import("std");
const isis = @import("isis");
const fsm = @import("fsm.zig");
const lan = @import("lan.zig");
const restart = @import("restart.zig");
const adj_sid = @import("adj_sid.zig");
const three_way = @import("three_way.zig");

const testing = std.testing;
const Adjacency = fsm.Adjacency;
const LanCircuit = lan.LanCircuit;

// ── three_way / adj_sid ──────────────────────────────────────────────────────

test "TLV 240: a value longer than 15 octets is refused, never clamped to the full form" {
    const buf: [20]u8 = @splat(0);
    for ([_]usize{ 16, 17, 20 }) |n| {
        try testing.expectError(error.BadLength, three_way.ThreeWayTlv.decode(buf[0..n]));
    }
}

test "Adj-SID: the SID field has exactly the width its form says (RFC 8667 section 2.2.1)" {
    // V = L = 1 (label): 3 octets after flags and weight; a 4th is refused.
    try testing.expectError(error.BadLength, adj_sid.AdjSid.decode(adj_sid.sub_tlv_adj_sid, &.{ 0x30, 0, 1, 2, 3, 4 }));
    try testing.expectError(error.BadLength, adj_sid.AdjSid.decode(adj_sid.sub_tlv_adj_sid, &.{ 0x30, 0, 1, 2 }));
    // V = L = 0 (index): exactly 4 octets; a 5th is refused.
    try testing.expectError(error.BadLength, adj_sid.AdjSid.decode(adj_sid.sub_tlv_adj_sid, &.{ 0x00, 0, 1, 2, 3, 4, 5 }));
    try testing.expectError(error.BadLength, adj_sid.AdjSid.decode(adj_sid.sub_tlv_adj_sid, &.{ 0x00, 0, 1, 2, 3 }));
}

// ── P2P adjacency ────────────────────────────────────────────────────────────

const sys_a: fsm.SystemId = .{ 0, 0, 0, 0, 0, 0xA };
const sys_b: fsm.SystemId = .{ 0, 0, 0, 0, 0, 0xB };
const area_ours = [_]u8{ 0x49, 0x00, 0x01 };

fn cfgA() fsm.Config {
    return .{ .system_id = sys_a, .extended_local_circuit_id = 0xA1, .graceful_restart_helper = true };
}

/// B's hello echoing A: brings A Up.
fn echo() fsm.RxHello {
    return .{
        .source_id = sys_b,
        .holding_time = 30,
        .circuit_type = .level1_2,
        .local_circuit_id = 1,
        .three_way = .{ .state = .initializing, .extended_local_circuit_id = 0xB1, .neighbor = .{ .system_id = sys_a, .extended_local_circuit_id = 0xA1 } },
    };
}

/// B's hello that has heard nothing of A.
fn halfOpen() fsm.RxHello {
    var h = echo();
    h.three_way = .{ .state = .initializing, .extended_local_circuit_id = 0xB1 };
    return h;
}

fn bringUp(adj: *Adjacency) !void {
    _ = adj.start(0);
    const e = adj.rxHello(echo(), 1);
    try testing.expect(e.adjacency_up);
}

fn expectCleared(adj: *const Adjacency) !void {
    try testing.expectEqual(@as(?fsm.SystemId, null), adj.neighbor_system_id);
    try testing.expectEqual(@as(?u32, null), adj.neighbor_ext_circuit_id);
    try testing.expectEqual(@as(?u8, null), adj.neighbor_local_circuit_id);
    try testing.expectEqual(@as(?fsm.Usage, null), adj.usage);
    try testing.expect(!adj.helper.restart_mode);
    try testing.expect(!adj.helper.suppress);
}

/// Up, with the helper state set by an RR + SA hello from the neighbour.
fn upWithHelperState(adj: *Adjacency) !void {
    try bringUp(adj);
    var rr = echo();
    rr.restart = .{ .rr = true, .sa = true };
    _ = adj.rxHello(rr, 10);
    try testing.expect(adj.helper.restart_mode and adj.helper.suppress);
}

test "every way out of the adjacency clears the recorded neighbour, usage and helper state" {
    // stop
    var a = Adjacency.init(cfgA());
    try upWithHelperState(&a);
    _ = a.stop();
    try expectCleared(&a);
    // start over a live adjacency
    var b = Adjacency.init(cfgA());
    try upWithHelperState(&b);
    const e = b.start(20);
    try testing.expectEqual(@as(?fsm.DownReason, .stopped), e.adjacency_down);
    try expectCleared(&b);
    // hold expiry (the RR hello refreshed the hold to 10 + 30)
    var c = Adjacency.init(cfgA());
    try upWithHelperState(&c);
    _ = c.tick(39);
    try testing.expectEqual(fsm.State.up, c.currentState());
    const t = c.tick(40);
    try testing.expectEqual(@as(?fsm.DownReason, .hold_expired), t.adjacency_down);
    try expectCleared(&c);
    // the neighbour's Local Circuit ID changes (it moved to another interface)
    var d = Adjacency.init(cfgA());
    try upWithHelperState(&d);
    var moved = echo();
    moved.local_circuit_id = 2;
    const m = d.rxHello(moved, 12);
    try testing.expectEqual(@as(?fsm.DownReason, .circuit_id_changed), m.adjacency_down);
    try expectCleared(&d);
}

test "an RR hello from an Initializing neighbour is processed normally (RFC 5306 3.2.1: only an Up adjacency is helped)" {
    var adj = Adjacency.init(cfgA());
    _ = adj.start(0);
    var rr = halfOpen();
    rr.restart = .{ .rr = true };
    _ = adj.rxHello(halfOpen(), 1);
    try testing.expectEqual(fsm.State.initializing, adj.currentState());
    const e = adj.rxHello(rr, 2);
    try testing.expect(!e.send_csnp);
    try testing.expectEqual(@as(?bool, null), e.restart_mode);
    try testing.expect(!adj.helper.restart_mode);
    // It is still answered with an RA (section 3.2.1, last paragraph).
    try testing.expect(e.send_hello.?.restart.?.ra);
}

test "a hello with no restart request from the Up neighbour is not a restart (normal processing)" {
    var adj = Adjacency.init(cfgA());
    try bringUp(&adj);
    var h = halfOpen();
    h.restart = .{}; // a Restart TLV with every flag clear
    const e = adj.rxHello(h, 5);
    try testing.expectEqual(fsm.State.initializing, adj.currentState());
    try testing.expectEqual(@as(?fsm.DownReason, .neighbor_restarted), e.adjacency_down);
    try testing.expect(!e.send_csnp);
}

test "a helped RR hello counts as an accepted hello" {
    var adj = Adjacency.init(cfgA());
    try bringUp(&adj);
    const before = adj.counters.hellos_accepted;
    var rr = echo();
    rr.restart = .{ .rr = true };
    const e = adj.rxHello(rr, 5);
    try testing.expect(e.send_csnp);
    try testing.expectEqual(before + 1, adj.counters.hellos_accepted);
}

test "Down to Initializing is not an adjacency loss; Initializing to Up is not an init failure" {
    var adj = Adjacency.init(cfgA());
    _ = adj.start(0);
    const e = adj.rxHello(halfOpen(), 1);
    try testing.expectEqual(@as(?fsm.Transition, .{ .from = .down, .to = .initializing }), e.transition);
    try testing.expectEqual(@as(?fsm.DownReason, null), e.adjacency_down);
    try testing.expect(!e.adjacency_up);
    const u = adj.rxHello(echo(), 2);
    try testing.expect(u.adjacency_up);
    try testing.expectEqual(@as(u32, 0), adj.counters.init_fails);
    try testing.expectEqual(@as(u32, 1), adj.counters.adjacency_changes);
    // An Initializing adjacency that expires is an init failure.
    var b = Adjacency.init(cfgA());
    _ = b.start(0);
    _ = b.rxHello(halfOpen(), 1);
    const t = b.tick(100);
    try testing.expectEqual(@as(?fsm.Transition, .{ .from = .initializing, .to = .down }), t.transition);
    try testing.expectEqual(@as(u32, 1), b.counters.init_fails);
    try testing.expectEqual(@as(u32, 0), b.counters.adjacency_changes);
}

test "the hello carries the configured Maximum Area Addresses" {
    var c = cfgA();
    c.max_area_addresses = 5;
    var adj = Adjacency.init(c);
    try testing.expectEqual(@as(u8, 5), adj.helloFields().max_area_addresses);
    var buf: [128]u8 = undefined;
    const w = try fsm.buildHello(&buf, adj.start(0).send_hello.?);
    const p = try isis.P2pHello.decode(w);
    try testing.expectEqual(@as(u8, 5), p.header.max_area_addresses);
}

/// A well-formed hello of B followed by `tail`, with the PDU length field fixed.
fn withTail(buf: []u8, hf: fsm.HelloFields, tail: []const u8) ![]const u8 {
    const w = try fsm.buildHello(buf, hf);
    @memcpy(buf[w.len..][0..tail.len], tail);
    const n = w.len + tail.len;
    std.mem.writeInt(u16, buf[17..19], @intCast(n), .big);
    return buf[0..n];
}

test "a TLV that lies about its length BEHIND the three-way TLV refuses the whole IIH" {
    var b = Adjacency.init(.{ .system_id = sys_b, .extended_local_circuit_id = 0xB1 });
    var buf: [200]u8 = undefined;
    const bad = try withTail(&buf, b.start(0).send_hello.?, &.{ 0x99, 0x05, 0x00 });
    var a = Adjacency.init(cfgA());
    _ = a.start(0);
    const before = a;
    if (a.rxHelloBytes(bad, 1)) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expect(std.meta.eql(before, a));
}

fn areaTlv(n: u8) [4]u8 {
    return .{ 3, 0x49, 0x99, n };
}

test "area addresses split over nine Area TLVs: no overrun, the ninth is not consulted (fail closed)" {
    const local = [_][]const u8{&area_ours};
    for ([_]usize{ 0, 7, 8 }) |match_at| {
        var buf: [300]u8 = undefined;
        var pb = try isis.pdu.P2pHelloBuilder.init(&buf, .{
            .source_id = sys_b,
            .holding_time = 30,
            .local_circuit_id = 1,
            .circuit_type = .level1,
            .max_area_addresses = 3,
        });
        for (0..9) |i| {
            if (i == match_at) {
                try pb.tlvs.addTlv(isis.tlvs.code.area_addresses, &[_]u8{ 3, 0x49, 0x00, 0x01 });
            } else {
                const t = areaTlv(@intCast(i));
                try pb.tlvs.addTlv(isis.tlvs.code.area_addresses, &t);
            }
        }
        var a = Adjacency.init(.{
            .system_id = sys_a,
            .extended_local_circuit_id = 0xA1,
            .circuit_type = .level1,
            .local_areas = &local,
            .three_way_required = false,
        });
        _ = a.start(0);
        const e = try a.rxHelloBytes(pb.finish(), 1);
        if (match_at < 8) {
            try testing.expectEqual(@as(?fsm.RejectReason, null), e.rejected);
        } else {
            try testing.expectEqual(@as(?fsm.RejectReason, .area_mismatch), e.rejected);
        }
    }
}

// ── LAN circuit ──────────────────────────────────────────────────────────────

fn sid(n: u8) lan.SystemId {
    return .{ 0, 0, 0, 0, 0, n };
}
fn mac(n: u8) lan.Snpa {
    return .{ 0xaa, 0, 0, 0, 0, n };
}

fn lcfg(n: u8) lan.Config {
    return .{ .system_id = sid(n), .snpa = mac(n), .level = .l1 };
}

fn rxFrom(n: u8) lan.RxHello {
    return .{
        .snpa = mac(n),
        .level = .l1,
        .source_id = sid(n),
        .holding_time = 30,
        .circuit_type = .level1_2,
        .priority = 64,
        .lan_id = .{ 0, 0, 0, 0, 0, n, 1 },
    };
}

/// `rxFrom(n)` as a hello that lists `c`'s SNPA, so `c` takes the neighbour Up.
fn listing(c: *const LanCircuit, n: u8, store: *[1][]const u8) lan.RxHello {
    var r = rxFrom(n);
    store[0] = &c.cfg.snpa;
    r.neighbor_tlvs = store;
    return r;
}

test "Subnet.contains: a prefix longer than 32 contains nothing" {
    const s: lan.Subnet = .{ .addr = .{ 10, 0, 0, 0 }, .prefix_len = 33 };
    try testing.expect(!s.contains(.{ 10, 0, 0, 0 }));
    const s2: lan.Subnet = .{ .addr = .{ 10, 0, 0, 0 }, .prefix_len = 255 };
    try testing.expect(!s2.contains(.{ 10, 0, 0, 1 }));
}

test "find returns the neighbour of that SNPA, and null for an unknown one" {
    var st: [4]lan.Neighbor = undefined;
    var c = LanCircuit.init(lcfg(1), &st);
    c.start(0);
    _ = c.rxHello(rxFrom(2), 1);
    _ = c.rxHello(rxFrom(3), 1);
    try testing.expectEqual(sid(3), c.find(mac(3)).?.system_id);
    try testing.expectEqual(sid(2), c.find(mac(2)).?.system_id);
    try testing.expect(c.find(mac(9)) == null);
}

test "the DIS hello interval is a third of the normal one but never below one tick" {
    var st: [1]lan.Neighbor = undefined;
    var cf = lcfg(1);
    cf.hello_interval = 2;
    var c = LanCircuit.init(cf, &st);
    c.setDis(true);
    c.start(0);
    var out: [2]lan.Event = undefined;
    try testing.expect(!c.tick(0, &out).send_hello);
    try testing.expect(c.tick(1, &out).send_hello);
}

test "start restarts the table and the hello clock; stop drops it and counts the Up neighbours" {
    var st: [4]lan.Neighbor = undefined;
    var c = LanCircuit.init(lcfg(1), &st);
    c.start(0);
    _ = c.rxHello(rxFrom(2), 1);
    try testing.expectEqual(@as(usize, 1), c.neighbors().len);
    c.start(100);
    try testing.expectEqual(@as(usize, 0), c.neighbors().len);
    var out: [2]lan.Event = undefined;
    try testing.expect(!c.tick(100, &out).send_hello);
    try testing.expect(c.tick(110, &out).send_hello);

    var lst: [1][]const u8 = undefined;
    _ = c.rxHello(listing(&c, 2, &lst), 111);
    _ = c.rxHello(rxFrom(3), 111);
    try testing.expectEqual(@as(usize, 1), c.upCount());
    const changes = c.counters.adjacency_changes;
    try testing.expectEqual(@as(usize, 1), c.stop());
    try testing.expectEqual(changes + 1, c.counters.adjacency_changes);
    try testing.expectEqual(@as(usize, 0), c.neighbors().len);
    try testing.expectEqual(@as(?fsm.RejectReason, .not_started), c.rxHello(rxFrom(2), 112).rejected);
    try testing.expect(!c.tick(1000, &out).send_hello);
}

test "refused hellos are counted in total and per reason" {
    var st: [1]lan.Neighbor = undefined;
    var c = LanCircuit.init(lcfg(1), &st);
    c.start(0);
    var loop = rxFrom(2);
    loop.source_id = sid(1);
    try testing.expectEqual(@as(?fsm.RejectReason, .looped_back), c.rxHello(loop, 1).rejected);
    var lvl = rxFrom(2);
    lvl.level = .l2;
    _ = c.rxHello(lvl, 1);
    try testing.expectEqual(@as(u32, 2), c.counters.rejected_total);
    try testing.expectEqual(@as(u32, 1), c.counters.rejected.get(.looped_back));
    try testing.expectEqual(@as(u32, 1), c.counters.rejected.get(.level_mismatch));
    try testing.expectEqual(@as(u32, 0), c.counters.rejected.get(.not_started));
}

test "hold expiry: counters, event buffer limits and removal from a full table" {
    var st: [2]lan.Neighbor = undefined;
    var c = LanCircuit.init(lcfg(1), &st);
    c.start(0);
    var lst: [1][]const u8 = undefined;
    _ = c.rxHello(listing(&c, 2, &lst), 0);
    var r3 = listing(&c, 3, &lst);
    r3.holding_time = 60;
    _ = c.rxHello(r3, 0);
    try testing.expectEqual(@as(usize, 2), c.neighbors().len); // the table is full
    const changes = c.counters.adjacency_changes; // two Up events counted
    // Neighbour 2 expires at 30 with no room for any event: dropped, not overrun.
    var none: [0]lan.Event = undefined;
    const t = c.tick(30, &none);
    try testing.expectEqual(@as(usize, 0), t.events.len);
    try testing.expectEqual(@as(usize, 1), c.neighbors().len);
    try testing.expectEqual(mac(3), c.neighbors()[0].snpa);
    try testing.expectEqual(@as(u32, 1), c.counters.hold_expirations);
    try testing.expectEqual(changes + 1, c.counters.adjacency_changes);
    // Neighbour 3 expires at 60; one event fits (the `down`), the `deleted` is dropped.
    var one: [1]lan.Event = undefined;
    const t2 = c.tick(60, &one);
    try testing.expectEqual(@as(usize, 1), t2.events.len);
    try testing.expectEqual(lan.EventKind.down, t2.events[0].kind);
    try testing.expectEqual(@as(usize, 0), c.neighbors().len);
}

const key_a: isis.auth.Key = .{ .algorithm = .hmac_sha256, .id = 5, .secret = "link-secret" };
const key_b: isis.auth.Key = .{ .algorithm = .hmac_md5, .secret = "old-secret" };

test "LAN authentication: a hello signed with ANY configured key verifies (rollover)" {
    const ours = [_]isis.auth.Key{ key_a, key_b };
    const theirs = [_]isis.auth.Key{key_b};
    var c1 = lcfg(1);
    c1.auth_keys = &ours;
    var c2 = lcfg(2);
    c2.auth_keys = &theirs;
    var s1: [2]lan.Neighbor = undefined;
    var s2: [2]lan.Neighbor = undefined;
    var a = LanCircuit.init(c1, &s1);
    var b = LanCircuit.init(c2, &s2);
    a.start(0);
    b.start(0);
    var buf: [400]u8 = undefined;
    const e = try a.rxHelloBytes(try b.buildHello(&buf, .{}), mac(2), 1);
    try testing.expectEqual(@as(?fsm.RejectReason, null), e.rejected);
    try testing.expect(a.find(mac(2)) != null);
}

fn rawHello(buf: []u8, o: struct { src: u8 = 2, level: lan.Level = .l1, prio: u7 = 64, max_area: u8 = 3, lan_id: [7]u8 = @splat(0) }) !isis.pdu.LanHelloBuilder {
    return isis.pdu.LanHelloBuilder.init(buf, .{
        .is_l2 = o.level == .l2,
        .circuit_type = .level1_2,
        .source_id = sid(o.src),
        .holding_time = 30,
        .priority = o.prio,
        .lan_id = o.lan_id,
        .max_area_addresses = o.max_area,
    });
}

test "LAN hello with nine Area, IS Neighbours or IP address TLVs is read without overrun" {
    for ([_]u8{ isis.tlvs.code.area_addresses, isis.tlvs.code.is_neighbours_iih, isis.tlvs.code.ip_interface_address }) |code| {
        var buf: [600]u8 = undefined;
        var b = try rawHello(&buf, .{});
        for (0..9) |i| {
            const v: u8 = @intCast(i);
            switch (code) {
                isis.tlvs.code.area_addresses => try b.tlvs.addTlv(code, &[_]u8{ 2, 0x49, v }),
                isis.tlvs.code.is_neighbours_iih => try b.tlvs.addTlv(code, &[_]u8{ 1, 1, 1, 1, 1, v }),
                else => try b.tlvs.addTlv(code, &[_]u8{ 192, 0, 2, v }),
            }
        }
        var st: [2]lan.Neighbor = undefined;
        var c = LanCircuit.init(lcfg(1), &st);
        c.start(0);
        const e = try c.rxHelloBytes(b.finish(), mac(2), 1);
        try testing.expectEqual(@as(?fsm.RejectReason, null), e.rejected);
    }
}

test "LAN hello with two Protocols Supported TLVs: the first is the one used (as on a P2P circuit)" {
    var buf: [200]u8 = undefined;
    var b = try rawHello(&buf, .{});
    try b.tlvs.addTlv(isis.tlvs.code.protocols_supported, &[_]u8{0x81});
    try b.tlvs.addTlv(isis.tlvs.code.protocols_supported, &[_]u8{0xCC});
    var cf = lcfg(1);
    cf.protocols = &[_]u8{0xCC};
    var st: [2]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    const e = try c.rxHelloBytes(b.finish(), mac(2), 1);
    try testing.expectEqual(@as(?fsm.RejectReason, .no_common_protocol), e.rejected);
}

test "LAN hello with two Restart TLVs: the first is the one used; a malformed one is an error" {
    var cf = lcfg(1);
    cf.graceful_restart_helper = true;
    var st: [2]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    // Neighbour 2 is Up (lists us).
    var lst: [1][]const u8 = undefined;
    _ = c.rxHello(listing(&c, 2, &lst), 1);
    try testing.expectEqual(@as(usize, 1), c.upCount());

    var buf: [200]u8 = undefined;
    var b = try rawHello(&buf, .{});
    try b.tlvs.addTlv(restart.tlv_code, &[_]u8{restart.flag_rr});
    try b.tlvs.addTlv(restart.tlv_code, &[_]u8{0});
    const e = try c.rxHelloBytes(b.finish(), mac(2), 2);
    try testing.expectEqual(@as(?lan.SystemId, sid(2)), e.ack);

    var buf2: [200]u8 = undefined;
    var b2 = try rawHello(&buf2, .{});
    try b2.tlvs.addTlv(restart.tlv_code, &[_]u8{ 0, 0 });
    try testing.expectError(error.BadLength, c.rxHelloBytes(b2.finish(), mac(2), 3));
}

test "a malformed IS-neighbour, area or authenticated TLV stream is an error, never an accepted hello" {
    const k = [_]isis.auth.Key{key_a};
    var cf = lcfg(1);
    cf.auth_keys = &k;
    var st: [2]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var cf2 = lcfg(2);
    cf2.auth_keys = &k;
    var st2: [2]lan.Neighbor = undefined;
    const d = LanCircuit.init(cf2, &st2);
    var buf: [400]u8 = undefined;
    const w = try d.buildHello(&buf, .{});
    @memcpy(buf[w.len..][0..3], &[_]u8{ 0x99, 0x05, 0x00 });
    const n = w.len + 3;
    std.mem.writeInt(u16, buf[17..19], @intCast(n), .big);
    const before = c.counters.rejected_total;
    if (c.rxHelloBytes(buf[0..n], mac(2), 1)) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expectEqual(before, c.counters.rejected_total);
    try testing.expectEqual(@as(usize, 0), c.neighbors().len);
}

test "priority, LAN ID and Maximum Area Addresses survive the wire" {
    var ca = lcfg(1);
    ca.priority = 99;
    ca.max_area_addresses = 5;
    var cb = lcfg(2);
    cb.max_area_addresses = 5;
    var sa: [2]lan.Neighbor = undefined;
    var sb: [2]lan.Neighbor = undefined;
    var a = LanCircuit.init(ca, &sa);
    var b = LanCircuit.init(cb, &sb);
    a.start(0);
    b.start(0);
    a.setLanId(.{ 1, 2, 3, 4, 5, 6, 7 });
    var buf: [400]u8 = undefined;
    const e = try b.rxHelloBytes(try a.buildHello(&buf, .{}), mac(1), 1);
    try testing.expectEqual(@as(?fsm.RejectReason, null), e.rejected);
    const nb = b.find(mac(1)).?;
    try testing.expectEqual(@as(u7, 99), nb.priority);
    try testing.expectEqual([7]u8{ 1, 2, 3, 4, 5, 6, 7 }, nb.lan_id);
    // Our own Maximum Area Addresses of 0 means the default 3 (ISO 10589 section 9.6).
    var cz = lcfg(3);
    cz.max_area_addresses = 0;
    var sz: [2]lan.Neighbor = undefined;
    var z = LanCircuit.init(cz, &sz);
    z.start(0);
    try testing.expectEqual(@as(?fsm.RejectReason, null), z.rxHello(rxFrom(2), 1).rejected);
    var five = rxFrom(2);
    five.max_area_addresses = 5;
    try testing.expectEqual(@as(?fsm.RejectReason, .max_area_mismatch), z.rxHello(five, 2).rejected);
}

test "fail closed on a malformed Area Addresses or IS Neighbours TLV; a good TLV after it still counts" {
    const areas = [_][]const u8{&[_]u8{ 0x49, 0, 1 }};
    var cf = lcfg(1);
    cf.local_areas = &areas;
    var st: [2]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var r = rxFrom(2);
    const bad = [_][]const u8{&[_]u8{ 5, 1 }};
    r.area_tlvs = &bad;
    try testing.expectEqual(@as(?fsm.RejectReason, .area_mismatch), c.rxHello(r, 1).rejected);
    const mixed = [_][]const u8{ &[_]u8{ 5, 1 }, &[_]u8{ 3, 0x49, 0, 1 } };
    r.area_tlvs = &mixed;
    try testing.expectEqual(@as(?fsm.RejectReason, null), c.rxHello(r, 2).rejected);

    // A truncated SNPA list proves nothing: the neighbour stays Initializing.
    var r3 = rxFrom(3);
    r3.area_tlvs = &mixed;
    const short = [_][]const u8{&[_]u8{ 1, 2, 3 }};
    r3.neighbor_tlvs = &short;
    _ = c.rxHello(r3, 3);
    try testing.expectEqual(lan.NeighborState.initializing, c.find(mac(3)).?.state);
}

test "IPv4 subnet check: a short or foreign address list is a mismatch, a covered address passes" {
    const subs = [_]lan.Subnet{.{ .addr = .{ 10, 0, 0, 0 }, .prefix_len = 8 }};
    var cf = lcfg(1);
    cf.ipv4_subnets = &subs;
    var st: [2]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var r = rxFrom(2);
    const short = [_][]const u8{&[_]u8{ 10, 0, 0 }};
    r.ip_tlvs = &short;
    try testing.expectEqual(@as(?fsm.RejectReason, .ip_subnet_mismatch), c.rxHello(r, 1).rejected);
    const ok = [_][]const u8{&[_]u8{ 10, 1, 2, 3 }};
    r.ip_tlvs = &ok;
    try testing.expectEqual(@as(?fsm.RejectReason, null), c.rxHello(r, 2).rejected);
}

test "acceptance edges: the hold floor is inclusive, Level 1 without configured areas needs none, no #129 means CLNP" {
    var cf = lcfg(1);
    cf.min_neighbor_holding_time = 5;
    var st: [3]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var r = rxFrom(2);
    r.holding_time = 4;
    try testing.expectEqual(@as(?fsm.RejectReason, .holding_time_too_short), c.rxHello(r, 1).rejected);
    r.holding_time = 5;
    try testing.expectEqual(@as(?fsm.RejectReason, null), c.rxHello(r, 1).rejected); // no area TLV, no areas configured

    var pc = lcfg(1);
    pc.protocols = &[_]u8{0xCC};
    var st2: [2]lan.Neighbor = undefined;
    var c2 = LanCircuit.init(pc, &st2);
    c2.start(0);
    try testing.expectEqual(@as(?fsm.RejectReason, .no_common_protocol), c2.rxHello(rxFrom(2), 1).rejected);
    pc.protocols = &[_]u8{ 0xCC, 0x81 };
    var c3 = LanCircuit.init(pc, &st2);
    c3.start(0);
    try testing.expectEqual(@as(?fsm.RejectReason, null), c3.rxHello(rxFrom(2), 1).rejected);
}

test "entries: a replaced system, a refreshed hold, counters, circuit types and the DIS-input event" {
    var cf = lcfg(1);
    cf.graceful_restart_helper = false;
    var st: [3]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var lst: [1][]const u8 = undefined;
    // New neighbour that already lists us: new_neighbor + up, circuit type kept.
    var r = listing(&c, 2, &lst);
    r.circuit_type = .level1_2;
    var e = c.rxHello(r, 0);
    try testing.expectEqual(lan.EventKind.new_neighbor, e.event.?.kind);
    try testing.expectEqual(lan.EventKind.up, e.event2.?.kind);
    try testing.expect(e.send_hello);
    try testing.expectEqual(isis.pdu.CircuitType.level1_2, c.find(mac(2)).?.circuit_type);
    try testing.expectEqual(@as(u32, 1), c.counters.hellos_accepted);
    // Refresh at 20: the hold moves to 50, the circuit type follows the hello.
    var again = listing(&c, 2, &lst);
    again.circuit_type = .level1;
    e = c.rxHello(again, 20);
    try testing.expect(e.event == null and !e.send_hello);
    try testing.expectEqual(isis.pdu.CircuitType.level1, c.find(mac(2)).?.circuit_type);
    try testing.expectEqual(@as(u32, 2), c.counters.hellos_accepted);
    var out: [4]lan.Event = undefined;
    try testing.expectEqual(@as(usize, 0), c.tick(35, &out).events.len);
    try testing.expectEqual(@as(usize, 1), c.neighbors().len);
    // It stops listing us and changes priority in the same hello: `down` first, the DIS input second.
    var drop = rxFrom(2);
    drop.priority = 10;
    e = c.rxHello(drop, 36);
    try testing.expectEqual(lan.EventKind.down, e.event.?.kind);
    try testing.expectEqual(lan.EventKind.dis_input_changed, e.event2.?.kind);
    try testing.expect(e.send_hello);
    // Listing us again with a new priority: `up` first, the DIS input second.
    var up = listing(&c, 2, &lst);
    up.priority = 20;
    e = c.rxHello(up, 37);
    try testing.expectEqual(lan.EventKind.up, e.event.?.kind);
    try testing.expectEqual(lan.EventKind.dis_input_changed, e.event2.?.kind);
    try testing.expectEqual(@as(u7, 20), c.find(mac(2)).?.priority);
    // Another system answers from the same SNPA while Up: down, deleted, and a fresh entry.
    var other = listing(&c, 2, &lst);
    other.source_id = sid(9);
    other.priority = 50;
    other.holding_time = 40;
    other.circuit_type = .level1_2;
    const before = c.counters.hellos_accepted;
    e = c.rxHello(other, 50);
    try testing.expectEqual(lan.EventKind.down, e.event.?.kind);
    try testing.expectEqual(@as(?fsm.DownReason, .neighbor_restarted), e.event.?.reason);
    try testing.expectEqual(lan.EventKind.deleted, e.event2.?.kind);
    try testing.expectEqual(sid(2), e.event.?.system_id);
    try testing.expect(e.send_hello);
    try testing.expectEqual(before + 1, c.counters.hellos_accepted);
    const nb = c.find(mac(2)).?;
    try testing.expectEqual(sid(9), nb.system_id);
    try testing.expectEqual(@as(u7, 50), nb.priority);
    try testing.expectEqual(@as(lan.Time, 90), nb.hold_deadline);
    try testing.expectEqual(lan.NeighborState.up, nb.state);
}

test "RFC 5306 helper on a LAN: an RR from the Up neighbour is helped, from anyone else it is not" {
    var cf = lcfg(5);
    cf.graceful_restart_helper = true;
    var st: [4]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var lst: [1][]const u8 = undefined;
    _ = c.rxHello(listing(&c, 2, &lst), 0);
    const before = c.counters.hellos_accepted;
    // RR + SA from the Up neighbour: it does not list us any more, nothing changes but the flags.
    var rr = rxFrom(2);
    rr.priority = 70;
    rr.lan_id = .{ 9, 9, 9, 9, 9, 9, 9 };
    rr.restart = .{ .rr = true, .sa = true };
    var e = c.rxHello(rr, 10);
    try testing.expectEqual(lan.NeighborState.up, c.find(mac(2)).?.state);
    try testing.expectEqual(@as(?lan.SystemId, sid(2)), e.ack);
    try testing.expectEqual(true, e.suppress.?.on);
    try testing.expectEqual(mac(2), e.suppress.?.snpa);
    try testing.expectEqual(@as(u7, 70), c.find(mac(2)).?.priority);
    try testing.expectEqual([7]u8{ 9, 9, 9, 9, 9, 9, 9 }, c.find(mac(2)).?.lan_id);
    try testing.expect(c.find(mac(2)).?.helper.restart_mode);
    try testing.expectEqual(before + 1, c.counters.hellos_accepted);
    // The same neighbour clears SA: the suppression ends.
    rr.restart = .{ .rr = true };
    e = c.rxHello(rr, 11);
    try testing.expectEqual(false, e.suppress.?.on);

    // Another system answering from that SNPA with RR is a replacement, not a restart.
    var imp = rxFrom(2);
    imp.source_id = sid(8);
    imp.restart = .{ .rr = true };
    e = c.rxHello(imp, 12);
    try testing.expectEqual(lan.EventKind.down, e.event.?.kind);

    // An Initializing neighbour with RR: normal processing, RA, but no CSNPs and no restart mode.
    var init = rxFrom(3);
    _ = c.rxHello(init, 13);
    init.restart = .{ .rr = true };
    e = c.rxHello(init, 14);
    try testing.expect(!e.send_csnp);
    try testing.expectEqual(@as(?lan.SystemId, sid(3)), e.ack);
    try testing.expect(!c.find(mac(3)).?.helper.restart_mode);
}

/// Whether the router with SNPA `mac(5)` and priority 64 sends the CSNPs for a
/// restarting neighbour, with `others` (SNPA octet, priority, Up?) on the LAN.
fn csnpFor(others: []const struct { u8, u7, bool }) !bool {
    var cf = lcfg(5);
    cf.graceful_restart_helper = true;
    var st: [6]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var lst: [1][]const u8 = undefined;
    for (others) |o| {
        var r = if (o[2]) listing(&c, o[0], &lst) else rxFrom(o[0]);
        r.priority = o[1];
        _ = c.rxHello(r, 0);
    }
    _ = c.rxHello(listing(&c, 1, &lst), 0);
    var rr = rxFrom(1);
    rr.restart = .{ .rr = true };
    const e = c.rxHello(rr, 1);
    try testing.expectEqual(@as(?lan.SystemId, sid(1)), e.ack);
    return e.send_csnp;
}

test "RFC 5306 3.2.1 c: the CSNP router is the highest priority, then the highest SNPA, among the Up neighbours not restarting" {
    try testing.expect(try csnpFor(&.{}));
    try testing.expect(try csnpFor(&.{.{ 2, 64, true }})); // equal priority, lower SNPA than ours
    try testing.expect(!try csnpFor(&.{.{ 9, 64, true }})); // equal priority, higher SNPA
    try testing.expect(try csnpFor(&.{.{ 9, 10, true }})); // lower priority wins nothing
    try testing.expect(!try csnpFor(&.{.{ 2, 100, true }})); // higher priority
    try testing.expect(try csnpFor(&.{.{ 2, 100, false }})); // an Initializing neighbour does not count
}

test "hello padding while forming stops once every neighbour is Up (and applies to an empty table)" {
    var cf = lcfg(1);
    cf.hello_padding = .during_formation;
    cf.mtu = 200;
    var st: [3]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    var buf: [400]u8 = undefined;
    try testing.expectEqual(@as(usize, 200), (try c.buildHello(&buf, .{})).len);
    var lst: [1][]const u8 = undefined;
    _ = c.rxHello(rxFrom(3), 0);
    try testing.expectEqual(@as(usize, 200), (try c.buildHello(&buf, .{})).len);
    _ = c.rxHello(listing(&c, 3, &lst), 1);
    try testing.expect((try c.buildHello(&buf, .{})).len < 200);
}

test "the restart acknowledgement carries the neighbour and the time left on its hold timer" {
    var cf = lcfg(1);
    cf.graceful_restart_helper = true;
    var st: [3]lan.Neighbor = undefined;
    var c = LanCircuit.init(cf, &st);
    c.start(0);
    _ = c.rxHello(rxFrom(2), 0); // hold deadline 30
    var buf: [300]u8 = undefined;
    const known = try restartOf(try c.buildAck(&buf, sid(2), 12));
    try testing.expect(known.ra);
    try testing.expectEqual(@as(?u16, 18), known.remaining_time);
    try testing.expectEqual(@as(?[6]u8, sid(2)), known.neighbor_id);
    // A neighbour we do not know gets our own advertised holding time.
    const unknown = try restartOf(try c.buildAck(&buf, sid(9), 12));
    try testing.expectEqual(@as(?u16, 30), unknown.remaining_time);
    try testing.expectEqual(@as(?[6]u8, sid(9)), unknown.neighbor_id);
}

fn restartOf(bytes: []const u8) !restart.Restart {
    const p = try isis.LanHello.decode(bytes);
    const v = (try isis.tlv.findFirst(p.tlv_bytes, restart.tlv_code)) orelse return error.NoRestartTlv;
    return restart.Restart.decode(v);
}

test "with authentication configured, a malformed TLV stream is a decode error, not an authentication rejection" {
    const keys = [_]isis.auth.Key{key_a};
    var b = Adjacency.init(.{ .system_id = sys_b, .extended_local_circuit_id = 0xB1, .auth_keys = &keys });
    var buf: [200]u8 = undefined;
    const bad = try withTail(&buf, b.start(0).send_hello.?, &.{ 0x99, 0x05, 0x00 });
    var a = Adjacency.init(.{ .system_id = sys_a, .extended_local_circuit_id = 0xA1, .auth_keys = &keys });
    _ = a.start(0);
    if (a.rxHelloBytes(bad, 1)) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expectEqual(@as(u32, 0), a.counters.rejected_total);
}
