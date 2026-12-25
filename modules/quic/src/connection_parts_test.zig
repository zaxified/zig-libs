// SPDX-License-Identifier: MIT

//! The parts of a connection on their own: its connection IDs, its keys, and how a handshake is made.

const std = @import("std");
const testing = std.testing;
const quic_crypto = @import("quic-crypto");
const tlsserver = @import("tlsserver");
const ids = @import("connection_ids.zig");
const keys = @import("keys.zig");
const handshake = @import("handshake.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");
const unit = @import("connection_unit_test.zig");
const Cid = types.Cid;
const TransportError = @import("error_code.zig").TransportError;

fn cid8(n: u8) Cid {
    return Cid.init(&@as([8]u8, @splat(n))) catch unreachable;
}

fn token(n: u8) [16]u8 {
    return @splat(n);
}

// ── connection IDs of ours ──────────────────────────────────────────────────

test "local connection IDs: what is wanted, what is added, what is refused" {
    var l: ids.Local = .init(&cid8(0));
    try testing.expectEqual(ids.Local.Request{ .wanted = 1 }, l.request(2).?);
    try testing.expectEqual(ids.Local.Request{ .wanted = 3 }, l.request(100).?);
    // Another length, and more than the peer takes.
    try testing.expectError(error.Full, l.add(&(try Cid.init("seven77")), &token(1), 4));
    try testing.expectError(error.Full, l.add(&cid8(1), &token(1), 1));
    for (1..4) |i| {
        const n: u8 = @intCast(i);
        try l.add(&cid8(n), &token(n), 100);
        try testing.expectEqual(@as(?u62, @intCast(i)), l.find(cid8(n).slice()));
        try testing.expectEqual(@as(u62, 1), l.owed().?.seq);
    }
    try testing.expectError(error.Full, l.add(&cid8(9), &token(9), 100));
    try testing.expect(l.request(100) == null);
    // Without connection IDs there is nothing to give.
    var none: ids.Local = .init(&.{});
    try testing.expect(none.request(4) == null);
    try testing.expectError(error.Full, none.add(&.{}, &token(0), 4));
}

test "local connection IDs: retired once, forgotten once, not found and not owed after it" {
    var l: ids.Local = .init(&cid8(0));
    try l.add(&cid8(1), &token(1), 2);
    // Never given; the one the packet came to.
    try testing.expectError(error.ProtocolViolation, l.retire(2, null));
    try testing.expectError(error.ProtocolViolation, l.retire(1, 1));
    try testing.expect(try l.retire(1, 0));
    // Its frame had not left yet.
    try testing.expect(l.owed() == null and l.find(cid8(1).slice()) == null);
    l.lost(1);
    try testing.expect(l.owed() == null);
    try testing.expect(!try l.retire(1, 0));
    try testing.expectEqual(ids.Local.Request{ .retired = cid8(1) }, l.request(2).?);
    try testing.expectEqual(ids.Local.Request{ .wanted = 1 }, l.request(2).?);
    try testing.expect(!try l.retire(1, 0));
    // The new one gets a new number.
    try l.add(&cid8(2), &token(2), 2);
    try testing.expect(l.find(cid8(2).slice()).? == 2 and l.request(2) == null);
}

test "local connection IDs: a lost frame is owed again, only that one" {
    var l: ids.Local = .init(&cid8(0));
    for (1..4) |i| try l.add(&cid8(@intCast(i)), &token(0), 4);
    while (l.owed()) |s| s.owed = false;
    l.lost(2);
    try testing.expectEqual(@as(u62, 2), l.owed().?.seq);
    l.owed().?.owed = false;
    try testing.expect(l.owed() == null);
}

// ── connection IDs of the peer ──────────────────────────────────────────────

fn new(r: *ids.Remote, seq: u62, prior: u62, n: u8, t: u8) ?TransportError {
    const cid = cid8(n);
    return r.onNew(&.{ .sequence = seq, .retire_prior_to = prior, .cid = cid.slice(), .reset_token = token(t) });
}

/// The numbers RETIRE_CONNECTION_ID is owed for, now sent.
fn owedNow(r: *ids.Remote, buf: *[ids.max_retiring]u62) []const u62 {
    var n: usize = 0;
    while (r.owed()) |x| : (n += 1) {
        x.state = .sent;
        buf[n] = x.seq;
    }
    return buf[0..n];
}

test "remote connection IDs: the same one again, and what may not differ" {
    var r: ids.Remote = .init(&cid8(0));
    try testing.expect(!r.isResetToken(&token(1)));
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    // RFC 9000 §10.3.1: not the token of one that no packet went to.
    try testing.expect(!r.isResetToken(&token(1)));
    // Again is nothing; with another token, number or connection ID it is a fault.
    const before = r;
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    try testing.expectEqualDeep(before, r);
    try testing.expectEqual(@as(?TransportError, .protocol_violation), new(&r, 1, 0, 1, 2));
    try testing.expectEqual(@as(?TransportError, .protocol_violation), new(&r, 2, 0, 1, 1));
    try testing.expectEqual(@as(?TransportError, .protocol_violation), new(&r, 1, 0, 2, 1));
    // The first one gets its token this way.
    try testing.expectEqual(@as(?TransportError, null), new(&r, 0, 0, 0, 7));
    try testing.expect(r.isResetToken(&token(7)));
    try testing.expectEqual(@as(?TransportError, .protocol_violation), new(&r, 0, 0, 0, 8));
    // A peer without connection IDs has none to give.
    var none: ids.Remote = .init(&.{});
    try testing.expectEqual(@as(?TransportError, .protocol_violation), new(&none, 1, 0, 1, 1));
}

test "remote connection IDs: retire_prior_to, once for each, and on to the lowest left" {
    var r: ids.Remote = .init(&cid8(0));
    var buf: [ids.max_retiring]u62 = undefined;
    try testing.expectEqual(@as(?TransportError, null), new(&r, 3, 0, 3, 3));
    try testing.expectEqual(@as(?TransportError, null), new(&r, 2, 0, 2, 2));
    try testing.expect(r.first() != null);
    // Below 2: number 0 goes, 2 stays and is used, the lowest one.
    try testing.expectEqual(@as(?TransportError, null), new(&r, 4, 2, 4, 4));
    try testing.expectEqualSlices(u62, &.{0}, owedNow(&r, &buf));
    try testing.expectEqualStrings(cid8(2).slice(), r.cid().slice());
    try testing.expect(r.first() == null and !r.isResetToken(&token(0)));
    try testing.expect(r.isResetToken(&token(2)) and !r.isResetToken(&token(3)));
    // Acknowledged: over with it. The next ones do not bring it back.
    r.acked(0);
    try testing.expectEqual(@as(?TransportError, null), new(&r, 5, 3, 5, 5));
    try testing.expectEqualSlices(u62, &.{2}, owedNow(&r, &buf));
    try testing.expect(!r.isResetToken(&token(2)) and r.isResetToken(&token(3)));
    try testing.expectEqualStrings(cid8(3).slice(), r.cid().slice());
    // One that came late is retired at once, and only once while the frame is under way.
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    try testing.expectEqualSlices(u62, &.{1}, owedNow(&r, &buf));
    // Lost: that one again, and not one acknowledged since.
    r.lost(1);
    r.lost(0);
    try testing.expectEqualSlices(u62, &.{1}, owedNow(&r, &buf));
    r.acked(1);
    r.lost(1);
    try testing.expect(r.owed() == null);
    try testing.expectEqual(@as(usize, 1), underWay(&r));
    r.acked(2);
    try testing.expectEqual(@as(usize, 0), underWay(&r));
    // Retired, and nothing in its place yet.
    var q: ids.Remote = .init(&cid8(0));
    try testing.expectEqual(@as(?TransportError, null), new(&q, 1, 1, 1, 1));
    try testing.expect(q.isResetToken(&token(1)));
    try testing.expectEqual(@as(?TransportError, null), new(&q, 2, 2, 2, 2));
    try testing.expect(!q.isResetToken(&token(1)) and q.isResetToken(&token(2)));
    // Two at once, one place for the new one: what lies in the other place is forgotten all the same.
    var p: ids.Remote = .init(&cid8(0));
    for ([_][2]u62{ .{ 1, 0 }, .{ 2, 0 }, .{ 3, 1 }, .{ 4, 2 } }) |x| {
        try testing.expectEqual(@as(?TransportError, null), new(&p, x[0], x[1], @intCast(x[0]), @intCast(x[0])));
    }
    try testing.expect(p.isResetToken(&token(2)));
    try testing.expectEqual(@as(?TransportError, null), new(&p, 5, 4, 5, 5));
    try testing.expect(!p.isResetToken(&token(2)) and p.isResetToken(&token(4)));
    // Everything goes and nothing comes.
    try testing.expectEqual(@as(?TransportError, .protocol_violation), new(&r, 1, 100, 1, 1));
}

fn underWay(r: *const ids.Remote) usize {
    var n: usize = 0;
    for (&r.retiring) |*x| n += @intFromBool(x.state != .free);
    return n;
}

test "remote connection IDs: one given up out of order stays given up" {
    var r: ids.Remote = .init(&cid8(0));
    var buf: [ids.max_retiring]u62 = undefined;
    for (1..4) |i| try testing.expectEqual(@as(?TransportError, null), new(&r, @intCast(i), 0, @intCast(i), @intCast(i)));
    // Path by path, and number 0 is kept for the first one.
    try testing.expectEqual(@as(?u62, 1), r.spare());
    try testing.expect(r.use(1) and !r.use(9));
    try testing.expectEqualStrings(cid8(1).slice(), r.cid().slice());
    try testing.expect(r.isResetToken(&token(1)));
    try testing.expectEqual(@as(?u62, 2), r.spare());
    try testing.expect(r.use(2) and r.giveUp(1));
    try testing.expect(!r.isResetToken(&token(1)) and r.isResetToken(&token(2)));
    try testing.expectEqualSlices(u62, &.{1}, owedNow(&r, &buf));
    r.acked(1);
    // The peer took the frame for lost and sends it again: no fifth one, no second retirement.
    const before = r;
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    try testing.expectEqualDeep(before, r);
    try testing.expectEqual(@as(?TransportError, null), new(&r, 4, 0, 4, 4));
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    // 0 goes too: now one number says it all.
    try testing.expect(r.retired_below == 0 and r.gone_count == 1);
    try testing.expect(r.giveUp(0));
    try testing.expect(r.retired_below == 2 and r.gone_count == 0);
    // Given up twice is given up.
    try testing.expect(r.giveUp(0));
    // Retire Prior To goes over what was remembered.
    try testing.expect(r.use(4) and r.giveUp(2) and r.retired_below == 3);
    try testing.expectEqual(@as(?TransportError, null), new(&r, 5, 0, 5, 5));
    try testing.expect(r.use(5) and r.giveUp(4));
    try testing.expect(r.retired_below == 3 and r.gone_count == 1);
    try testing.expectEqual(@as(?TransportError, null), new(&r, 6, 4, 6, 6));
    try testing.expect(r.retired_below == 5 and r.gone_count == 0);
    try testing.expectEqualStrings(cid8(5).slice(), r.cid().slice());
}

test "remote connection IDs: none for a new path while there is no room to give up those in use" {
    // A peer that never acknowledges a retirement.
    var r: ids.Remote = .init(&cid8(0));
    var seq: u62 = 0;
    var paths: usize = 0;
    while (true) : (paths += 1) {
        try testing.expectEqual(@as(?TransportError, null), new(&r, seq + 1, 0, @intCast(seq + 1), 1));
        const next = r.spare() orelse break;
        try testing.expect(r.use(next) and r.giveUp(seq));
        seq = next;
    }
    // One more path would have two in use.
    try testing.expectEqual(ids.max_retiring - 1, paths);
    r.acked(0);
    try testing.expectEqual(@as(?u62, seq + 1), r.spare());

    // One that keeps number 0 with its first path and has others retired: they are remembered one by one.
    var q: ids.Remote = .init(&cid8(0));
    paths = 0;
    while (true) : (paths += 1) {
        const n: u62 = @intCast(paths + 1);
        try testing.expectEqual(@as(?TransportError, null), new(&q, n, 0, @intCast(n), 1));
        const next = q.spare() orelse break;
        try testing.expect(q.use(next) and q.use(0) and q.giveUp(next));
        q.acked(next);
    }
    try testing.expect(paths == ids.max_gone - 1 and q.gone_count == ids.max_gone - 1);
    for (1..ids.max_gone) |n| try testing.expectEqual(@as(?TransportError, null), new(&q, @intCast(n), 0, @intCast(n), 1));
}

test "remote connection IDs: when the one in use is retired, not the one of another path takes its place" {
    var r: ids.Remote = .init(&cid8(0));
    for (1..4) |i| try testing.expectEqual(@as(?TransportError, null), new(&r, @intCast(i), 0, @intCast(i), @intCast(i)));
    // 2 is kept by a path that was left, 1 is in use.
    try testing.expect(r.use(2) and r.use(1));
    try testing.expectEqual(@as(?TransportError, null), new(&r, 4, 2, 4, 4));
    try testing.expectEqualStrings(cid8(3).slice(), r.cid().slice());
    // A number that was retired already brings nothing, and only the other path's is left.
    try testing.expect(r.use(4) and r.use(3));
    try testing.expectEqual(@as(?TransportError, null), new(&r, 1, 0, 1, 1));
    try testing.expectEqual(@as(?TransportError, null), r.onNew(&.{ .sequence = 1, .retire_prior_to = 1, .cid = cid8(1).slice(), .reset_token = token(1) }));
    try testing.expectEqualStrings(cid8(3).slice(), r.cid().slice());
    try testing.expectEqual(@as(?TransportError, null), r.onNew(&.{ .sequence = 4, .retire_prior_to = 4, .cid = cid8(4).slice(), .reset_token = token(4) }));
    try testing.expectEqualStrings(cid8(4).slice(), r.cid().slice());
}

test "remote connection IDs: eight retirements under way, and four kept" {
    var r: ids.Remote = .init(&cid8(0));
    // Number 100 makes everything below late.
    try testing.expectEqual(@as(?TransportError, null), new(&r, 100, 100, 1, 1));
    for (1..8) |i| try testing.expectEqual(@as(?TransportError, null), new(&r, @intCast(i), 0, @intCast(i + 10), 1));
    try testing.expectEqual(@as(?TransportError, .connection_id_limit_error), new(&r, 8, 0, 30, 1));
    r.acked(3);
    try testing.expectEqual(@as(?TransportError, null), new(&r, 8, 0, 30, 1));
    try testing.expectEqual(@as(?TransportError, .connection_id_limit_error), new(&r, 101, 101, 31, 1));

    var q: ids.Remote = .init(&cid8(0));
    for (1..4) |i| try testing.expectEqual(@as(?TransportError, null), new(&q, @intCast(i), 0, @intCast(i), 1));
    try testing.expectEqual(@as(?TransportError, .connection_id_limit_error), new(&q, 4, 0, 4, 1));
}

// ── keys ────────────────────────────────────────────────────────────────────

fn isZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

test "key ring: what it refuses, and what it counts" {
    var k: keys.KeyRing = .init(testing.allocator, .v1);
    defer k.deinit();
    const secret: [48]u8 = @splat(5);
    try testing.expectError(error.BadSecret, k.install(.write, .application, .aes_256_gcm_sha384, secret[0..32]));
    try testing.expectError(error.BadSecret, k.install(.write, .handshake, .aes_128_gcm_sha256, &secret));
    try testing.expect(!k.has(.write, .application) and !k.has(.write, .handshake));
    var buf: [100]u8 = @splat(0);
    const w = try packet.writeShort(&buf, .{ .dcid = "a cid", .pn = 9, .pn_len = 1 });
    try testing.expectError(error.NoKeys, k.seal(.application, &buf, w, 20, 9));
    try k.install(.write, .handshake, .aes_256_gcm_sha384, &secret);
    _ = try k.seal(.handshake, &buf, w, 20, 3);
    try k.install(.write, .application, .aes_256_gcm_sha384, &secret);
    try testing.expectEqual(quic_crypto.Suite.aes_256_gcm_sha384, k.suite);
    // Too little room, too little to protect the header with.
    try testing.expectError(error.Unsealed, k.seal(.application, buf[0 .. w.len + 35], w, 20, 9));
    try testing.expectError(error.Unsealed, k.seal(.application, &buf, w, 2, 9));
    try testing.expectEqual(@as(usize, w.len + 19), try k.seal(.application, &buf, w, 3, 9));
    try testing.expectEqual(@as(usize, w.len + 36), try k.seal(.application, buf[0 .. w.len + 36], w, 20, 10));
    // Since number 9, and an ACK of it is what an update waits for.
    try testing.expect(k.write_from.? == 9 and k.sealed[3] == 2);
    k.updateWrite();
    try testing.expect(k.write_from == null and k.sealed[3] == 0);

    // Initial packets have a suite of their own, with its limit.
    try k.install(.write, .application, .chacha20_poly1305_sha256, secret[0..32]);
    k.sealed = @splat(1 << 23);
    try testing.expect(k.writeUsedUp(.initial) and !k.writeUsedUp(.application));
}

test "key ring: an old key above a number of the new one, and what is too short to open" {
    var k: keys.KeyRing = .init(testing.allocator, .v1);
    defer k.deinit();
    const secret: [32]u8 = @splat(5);
    for ([_]keys.Direction{ .read, .write }) |dir| try k.install(dir, .application, .aes_128_gcm_sha256, &secret);
    var short: [40]u8 = @splat(0x40);
    try testing.expectError(error.Refused, k.open(.application, short[0 .. 9 + packet.min_protected_len - 1], 9, null));

    var o: keys.Opened = .{ .pn = 10, .first = 0, .payload = &.{}, .epoch = .next };
    try testing.expectEqual(keys.KeyRing.Follow.fine, k.follow(&o, 100));
    // One of the new key that was overtaken: the update began at 8 at the latest.
    o = .{ .pn = 8, .first = 0, .payload = &.{} };
    try testing.expectEqual(keys.KeyRing.Follow.fine, k.follow(&o, 100));
    o = .{ .pn = 7, .first = 0, .payload = &.{}, .epoch = .previous };
    try testing.expectEqual(keys.KeyRing.Follow.fine, k.follow(&o, 100));
    o.pn = 9;
    try testing.expectEqual(keys.KeyRing.Follow.violation, k.follow(&o, 100));
}

test "key ring: discarded keys are zeros" {
    var k: keys.KeyRing = .init(testing.allocator, .v1);
    const secret: [32]u8 = @splat(5);
    try k.installInitial(.client, "12345678");
    for ([_]keys.Direction{ .read, .write }) |dir| {
        try k.install(dir, .handshake, .aes_128_gcm_sha256, &secret);
        try k.install(dir, .application, .aes_128_gcm_sha256, &secret);
    }
    try k.install(.read, .early, .aes_128_gcm_sha256, &secret);
    const b = k.before.?;
    try testing.expect(!isZero(std.mem.asBytes(&b.initial[0])) and !isZero(std.mem.asBytes(&b.initial[1])));
    // One level after the other; the last one takes the block with it.
    k.discard(.initial);
    for (&b.initial) |*x| try testing.expect(wiped(x));
    try testing.expect(!wiped(&b.early) and !wiped(&b.handshake[0]));
    k.discard(.early);
    try testing.expect(wiped(&b.early));
    k.deinit();
    try testing.expect(k.before == null and wiped(&k.write) and wiped(&k.read) and wipedPacket(&k.read_odd));
    try testing.expect(isZero(&k.write_secret) and isZero(&k.read_secret));
}

fn wiped(k: *const quic_crypto.Keys) bool {
    return isZero(std.mem.asBytes(&k.header)) and wipedPacket(&k.packet);
}

fn wipedPacket(k: *const quic_crypto.PacketKey) bool {
    return isZero(std.mem.asBytes(k));
}

// ── making a handshake ──────────────────────────────────────────────────────

test "handshake: the longest parameters and resumption data, and one octet more" {
    var b: unit.Bench = try .init(unit.plain, null);
    defer b.deinit();
    const Handshake = handshake.Handshake;
    const long: [Handshake.max_parameters + 1]u8 = @splat(0);
    const client: handshake.Tls = .{ .client = &b.d.ends[0].held.options };
    const server: handshake.Tls = .{ .server = &b.d.ends[1].held.tls };
    try testing.expectError(error.InvalidConfig, Handshake.create(testing.allocator, client, .{}, &long, ""));
    try testing.expectError(error.InvalidConfig, Handshake.create(testing.allocator, server, .{}, "", long[0 .. Handshake.max_resumption + 1]));
    const c = try Handshake.create(testing.allocator, client, .{}, long[0..Handshake.max_parameters], "");
    c.destroy();
    const s = try Handshake.create(testing.allocator, server, .{}, long[0..Handshake.max_parameters], long[0..Handshake.max_resumption]);
    s.destroy();
    // A TLS configuration that is not for QUIC.
    var other = b.d.ends[1].held.tls;
    other.quic = null;
    try testing.expectError(error.InvalidConfig, Handshake.create(testing.allocator, .{ .server = &other }, .{}, "", ""));
}

test "handshake: room for a client's certificates only where they are asked for, for ECH only with it" {
    var auth = unit.plain;
    auth.client_auth = true;
    var b: unit.Bench = try .init(unit.plain, auth);
    defer b.deinit();
    var cfg = b.d.ends[1].held.tls;
    const ech: tlsserver.ech.Ech = .{ .keys = &.{} };
    cfg.ech = &ech;
    const with = try handshake.Handshake.create(testing.allocator, .{ .server = &cfg }, .{}, "", "");
    defer with.destroy();
    cfg.client_auth = null;
    cfg.ech = null;
    const without = try handshake.Handshake.create(testing.allocator, .{ .server = &cfg }, .{}, "", "");
    defer without.destroy();
    const x = with.engine.server;
    const y = without.engine.server;
    try testing.expect(x.joiner.len >= 20 * 1024 and y.joiner.len >= 8 * 1024 and y.joiner.len < 12 * 1024);
    try testing.expect(x.peer.len != 0 and y.peer.len == 0);
    try testing.expectEqual(tlsserver.ech.bufferLen(ech.max_client_hello_len), x.ech.len);
    try testing.expect(x.tls.ech_buf.ptr == x.ech.ptr and y.ech.len == 0);
}
