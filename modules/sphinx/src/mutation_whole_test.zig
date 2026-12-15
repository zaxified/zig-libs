// SPDX-License-Identifier: MIT

//! Tests added by the 2026-12-15 whole-module mutation run (one per surviving mutant of the first pass).
//! Expected values come from BOLT#4 (route length arithmetic, TLV and failure packet layouts, the attribution
//! HMAC formula, the route-blinding algorithm read from the receiving side) or from std recomputations, never from
//! the module's own output.

const std = @import("std");
const testing = std.testing;
const Secp256k1 = @import("k256").Secp256k1;
const sphinx = @import("root.zig");
const core = sphinx.core;
const failure = sphinx.failure;
const attribution = sphinx.attribution;
const fulfillment = sphinx.fulfillment;
const bl = sphinx.blinded;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const ChaCha20IETF = std.crypto.stream.chacha.ChaCha20IETF;

fn pubOf(priv: [32]u8) ![33]u8 {
    return (try Secp256k1.combMulBase(priv, .big)).toCompressedSec1();
}

fn sessionKey() [32]u8 {
    var s: [32]u8 = undefined;
    for (&s, 0..) |*b, i| b.* = @intCast(i + 1);
    return s;
}

fn xorStream(buf: []u8, ss: *const [32]u8, label: []const u8) void {
    var key: [32]u8 = undefined;
    HmacSha256.create(&key, ss, label);
    const nonce: [12]u8 = @splat(0);
    var ks: [1024]u8 = undefined;
    ChaCha20IETF.stream(ks[0..buf.len], 0, key, nonce);
    for (buf, ks[0..buf.len]) |*b, k| b.* ^= k;
}

// ── core ─────────────────────────────────────────────────────────────────

test "mutation whole 2026-12-15: deriveHopSecrets of an empty route is a no-op, whatever the session key" {
    const zero: [32]u8 = @splat(0);
    var out: [0]core.HopSecret = .{};
    try core.deriveHopSecrets(&zero, &[_][33]u8{}, &out);
}

test "mutation whole 2026-12-15: 37 hops of 2-byte payloads (37 * 35 = 1295 <= 1300) are built and peeled, 38 are refused" {
    const node_priv: [32]u8 = @splat(0x42);
    const node_pub = try pubOf(node_priv);
    const pubs: [38][33]u8 = @splat(node_pub);
    var pay: [38][2]u8 = undefined;
    var payloads: [38][]const u8 = undefined;
    for (&pay, &payloads, 0..) |*p, *s, i| {
        p.* = .{ 0x01, @intCast(i) };
        s.* = p;
    }
    const session = sessionKey();
    var pkt = try core.construct(&session, pubs[0..37], payloads[0..37], "ad");
    for (0..37) |i| {
        const r = try core.process(&node_priv, pkt, "ad");
        try testing.expectEqualSlices(u8, &pay[i], r.payload());
        if (i == 0) for (r.payload_buf[r.payload_len..]) |b| try testing.expectEqual(@as(u8, 0), b);
        if (i < 36) {
            pkt = r.next_packet.?;
        } else {
            try testing.expect(r.next_packet == null);
        }
    }
    try testing.expectError(error.RouteTooLong, core.construct(&session, pubs[0..38], payloads[0..38], "ad"));
}

test "mutation whole 2026-12-15: frames with 3-byte length prefixes count at their real size against the 1300 bytes" {
    const node_priv: [32]u8 = @splat(0x42);
    const node_pub = try pubOf(node_priv);
    const pubs: [5][33]u8 = @splat(node_pub);
    const big: [253]u8 = @splat(0x5a); // frame = 3 + 253 + 32 = 288
    const session = sessionKey();
    // 4 * 288 + (1 + 120 + 32) = 1305 > 1300
    const over: [120]u8 = @splat(0x77);
    const too_long = [_][]const u8{ &big, &big, &big, &big, &over };
    try testing.expectError(error.RouteTooLong, core.construct(&session, &pubs, &too_long, "ad"));
    // 4 * 288 + (1 + 115 + 32) = 1300 exactly: built, and every hop peels
    const fit: [115]u8 = @splat(0x77);
    const exact = [_][]const u8{ &big, &big, &big, &big, &fit };
    var pkt = try core.construct(&session, &pubs, &exact, "ad");
    for (exact, 0..) |want, i| {
        const r = try core.process(&node_priv, pkt, "ad");
        try testing.expectEqualSlices(u8, want, r.payload());
        if (i < 4) pkt = r.next_packet.? else try testing.expect(r.next_packet == null);
    }
}

// ── route blinding ───────────────────────────────────────────────────────

test "mutation whole 2026-12-15: a three-hop blinded path opens hop by hop from the receiving side (non-palindromic session key)" {
    var privs: [3][32]u8 = undefined;
    var ids: [3][33]u8 = undefined;
    for (&privs, &ids, 1..) |*p, *id, k| {
        p.* = @splat(0);
        p[31] = @intCast(k);
        id.* = try pubOf(p.*);
    }
    const payloads = [_][]const u8{ "one", "second payload", "3" };
    var bufs: [3][40]u8 = undefined;
    var out: [3]bl.BlindedHop = undefined;
    for (&out, payloads, &bufs) |*o, p, *b| o.* = .{ .blinded_node_id = undefined, .encrypted_data = b[0 .. p.len + bl.tag_len] };
    const session = sessionKey();
    var path_key = try bl.createPath(&session, &ids, &payloads, &out);
    for (0..3) |i| {
        var plain: [40]u8 = undefined;
        const pl = plain[0..payloads[i].len];
        var u: bl.Unblinded = undefined;
        try bl.unblind(&privs[i], &path_key, out[i].encrypted_data, pl, &u);
        try testing.expectEqualSlices(u8, payloads[i], pl);
        // BOLT#4 route blinding: blinded_node_id = node_id * HMAC("blinded_node_id", ss), so the blinded private key opens it
        const blinded_id = try pubOf(u.blinded_privkey);
        try testing.expectEqualSlices(u8, &blinded_id, &out[i].blinded_node_id);
        path_key = u.next_path_key;
    }
}

test "mutation whole 2026-12-15: unblind refuses ciphertext shorter than the tag" {
    var priv: [32]u8 = @splat(0);
    priv[31] = 1;
    const pk = try pubOf(priv);
    var u: bl.Unblinded = undefined;
    var plain: [0]u8 = .{};
    const short: [15]u8 = @splat(0);
    try testing.expectError(error.LengthMismatch, bl.unblind(&priv, &pk, &short, &plain, &u));
}

// ── failure packets ──────────────────────────────────────────────────────

test "mutation whole 2026-12-15: createAttributed pads message plus pad to 256 bytes" {
    const ss: [32]u8 = @splat(7);
    var out: [2048]u8 = undefined;
    var attr: attribution.Data = undefined;
    const p = try failure.createAttributed(&out, &attr, &ss, "abc", 1);
    // 32 (hmac) + 2 + 3 + 2 + (256 - 3) = 292
    try testing.expectEqual(@as(usize, 292), p.len);
}

test "mutation whole 2026-12-15: createPaddedAttributed: 32768 bytes exactly is the limit, the output buffer must hold it" {
    const ss: [32]u8 = @splat(7);
    const buf = try testing.allocator.alloc(u8, failure.max_packet_len);
    defer testing.allocator.free(buf);
    const msg: [100]u8 = @splat(0x33);
    var attr: attribution.Data = undefined;
    // 32 + 2 + 100 + 2 + 32632 = 32768
    const p = try failure.createPaddedAttributed(buf, &attr, &ss, &msg, 32632, 1);
    try testing.expectEqual(@as(usize, 32768), p.len);
    try testing.expectError(error.OutputTooSmall, failure.createPaddedAttributed(buf[0 .. buf.len - 1], &attr, &ss, &msg, 32632, 1));
    try testing.expectError(error.FailureTooLong, failure.createPaddedAttributed(buf, &attr, &ss, &msg, 32633, 1));
}

test "mutation whole 2026-12-15: unwrap and unwrapAttributed: 291 bytes are too short, 292 are searched" {
    const ss = [_][32]u8{@splat(3)};
    var attr: attribution.Data = @splat(0);
    var p291: [291]u8 = @splat(0x11);
    try testing.expectError(error.PacketTooShort, failure.unwrap(&p291, &ss));
    try testing.expectError(error.PacketTooShort, failure.unwrapAttributed(&p291, &attr, &ss));
    var p292: [292]u8 = @splat(0x11);
    try testing.expectError(error.SourceUnidentified, failure.unwrap(&p292, &ss));
    const r = try failure.unwrapAttributed(&p292, &attr, &ss);
    try testing.expect(r.source == null);
}

/// A packet whose HMAC verifies under the `um` key of an all-ones secret, which is not on the route, obfuscated
/// with the route's own layers: the origin must not attribute it to any hop.
fn forged(f: *[300]u8) void {
    f.* = @splat(0x33);
    const outside: [32]u8 = @splat(1);
    var um: [32]u8 = undefined;
    HmacSha256.create(&um, &outside, "um");
    HmacSha256.create(f[0..32], f[32..], &um);
}

test "mutation whole 2026-12-15: a packet authenticated under a key outside the route is attributed to no hop (unwrap)" {
    const route = [_][32]u8{ @splat(5), @splat(6) };
    var f: [300]u8 = undefined;
    forged(&f);
    var pkt = f;
    for (&route) |*s| xorStream(&pkt, s, "ammag");
    try testing.expectError(error.SourceUnidentified, failure.unwrap(&pkt, &route));
    // peeled through all layers, and nothing else applied to it
    try testing.expectEqualSlices(u8, &f, &pkt);
}

test "mutation whole 2026-12-15: a packet authenticated under a key outside the route is attributed to no hop (unwrapAttributed)" {
    const route = [_][32]u8{ @splat(5), @splat(6) };
    var f: [300]u8 = undefined;
    forged(&f);
    var pkt = f;
    for (&route) |*s| xorStream(&pkt, s, "ammag");
    const attr: attribution.Data = @splat(0);
    const r = try failure.unwrapAttributed(&pkt, &attr, &route);
    try testing.expect(r.source == null);
    try testing.expectEqualSlices(u8, &f, &pkt);
}

test "mutation whole 2026-12-15: the source's data is the plain failure packet body, later layers and dummy rounds leave it alone" {
    var route: [5][32]u8 = undefined;
    for (&route, 0..) |*s, i| s.* = @splat(@intCast(0x20 + i));
    var out: [512]u8 = undefined;
    const p = try failure.create(&out, &route[2], "mid");
    _ = failure.forward(p, &route[1]);
    _ = failure.forward(p, &route[0]);
    var expect: [260]u8 = @splat(0);
    expect[1] = 3; // failure_len
    @memcpy(expect[2..5], "mid");
    expect[5] = 0;
    expect[6] = 253; // pad_len = 256 - 3, then 253 zero bytes
    const attr: attribution.Data = @splat(0);
    var pkt: [292]u8 = undefined;
    @memcpy(&pkt, p);
    const r = try failure.unwrapAttributed(&pkt, &attr, &route);
    try testing.expectEqual(@as(usize, 2), r.source.?.hop);
    try testing.expectEqualSlices(u8, &expect, r.source.?.data);
    @memcpy(&pkt, p);
    const r2 = try failure.unwrap(&pkt, &route);
    try testing.expectEqual(@as(usize, 2), r2.hop);
    try testing.expectEqualSlices(u8, &expect, r2.data);
}

// ── attribution verifier ─────────────────────────────────────────────────

test "mutation whole 2026-12-15: a Verifier ignores steps past the end of its route" {
    const ss0: [32]u8 = @splat(0x31);
    const ss1: [32]u8 = @splat(0x32);
    var attr: attribution.Data = undefined;
    attribution.initialize(&attr, "c1", &ss1, 7);
    attribution.update(&attr, true, "c0", &ss0, 3);
    var v = attribution.Verifier.init(&attr, 2);
    v.step("c0", &ss0);
    v.step("c1", &ss1);
    v.step("c2", &ss0);
    v.step("c3", &ss1);
    const r = v.report();
    try testing.expectEqual(@as(usize, 2), r.verified);
    try testing.expect(r.complete);
    try testing.expectEqualSlices(u32, &.{ 3, 7 }, r.hold_times[0..2]);
}

test "mutation whole 2026-12-15: a route of 20 or more hops is checked as 20 hops, never past the 20 HMAC rows" {
    const ss: [32]u8 = @splat(0x31);
    const zero: attribution.Data = @splat(0);
    var v = attribution.Verifier.init(&zero, 25);
    v.step("x", &ss);
    const r = v.report();
    try testing.expectEqual(@as(usize, 0), r.verified);
    try testing.expect(!r.complete);
}

test "mutation whole 2026-12-15: after the first failing hop a later hop that would verify is not counted" {
    // Two hops. The block is built so that hop 1's check (hmac_0_0 over covered1 and hold_times[0..1], at entry 19 of
    // row 0, byte 80 + 19 * 4) holds once both layers are peeled, while hop 0's check cannot hold.
    const ss0: [32]u8 = @splat(0x41);
    const ss1: [32]u8 = @splat(0x42);
    var plain: attribution.Data = @splat(0);
    std.mem.writeInt(u32, plain[0..4], 0x01020304, .big);
    var um1: [32]u8 = undefined;
    HmacSha256.create(&um1, &ss1, "um");
    var h = HmacSha256.init(&um1);
    h.update("c1");
    h.update(plain[0..4]);
    var full: [32]u8 = undefined;
    h.final(&full);
    @memcpy(plain[80 + 19 * 4 ..][0..4], full[0..4]);
    // obfuscate with the ammagext streams of both hops
    var data = plain;
    for ([_]*const [32]u8{ &ss1, &ss0 }) |s| {
        var key: [32]u8 = undefined;
        HmacSha256.create(&key, s, "ammagext");
        var ks: [attribution.len]u8 = undefined;
        ChaCha20IETF.stream(&ks, 0, key, @as([12]u8, @splat(0)));
        for (&data, ks) |*b, k| b.* ^= k;
    }
    var v = attribution.Verifier.init(&data, 2);
    v.step("c0", &ss0);
    v.step("c1", &ss1);
    const r = v.report();
    try testing.expectEqual(@as(usize, 0), r.verified);
    try testing.expect(!r.complete);
    try testing.expectEqualSlices(u32, &.{ 0, 0 }, r.hold_times[0..2]);
}

// ── fulfillment payload ──────────────────────────────────────────────────

/// A valid TLV stream of exactly `n` (>= 2) bytes: odd types 3, 5, 7 ... with values of at most 250 bytes.
fn tlvOfLen(buf: []u8, n: usize) []u8 {
    var off: usize = 0;
    var t: u8 = 3;
    while (off < n) : (t += 2) {
        const rest = n - off;
        var v: usize = @min(rest - 2, 250);
        if (rest - 2 - v == 1) v -= 1;
        buf[off] = t;
        buf[off + 1] = @intCast(v);
        @memset(buf[off + 2 ..][0..v], 0x5c);
        off += 2 + v;
    }
    return buf[0..n];
}

test "mutation whole 2026-12-15: fulfillment padding at the edges of what a padding record can fill" {
    const ss: [32]u8 = @splat(0x55);
    var tl_buf: [300]u8 = undefined;
    var out: [600]u8 = undefined;
    // records of 256 bytes fill a block exactly: no padding record
    {
        const tl = tlvOfLen(&tl_buf, 256);
        try testing.expectEqual(@as(?usize, 272), fulfillment.payloadLen(256));
        const p = try fulfillment.create(&out, &ss, tl);
        try testing.expectEqual(@as(usize, 272), p.len);
        const o = try fulfillment.open(p, null, &[_][32]u8{ss});
        try testing.expectEqualSlices(u8, tl, o.payload.tlvs);
    }
    // 254 bytes: padding record of 2 bytes, type 1 length 0
    {
        const tl = tlvOfLen(&tl_buf, 254);
        try testing.expectEqual(@as(?usize, 272), fulfillment.payloadLen(254));
        const p = try fulfillment.create(&out, &ss, tl);
        const o = try fulfillment.open(p, null, &[_][32]u8{ss});
        try testing.expectEqualSlices(u8, &.{ 1, 0 }, o.payload.tlvs[0..2]);
        try testing.expectEqualSlices(u8, tl, o.payload.tlvs[2..]);
    }
    // 2 bytes: padding record of 254 bytes, type 1 length 252 (one length byte), then 252 zeros
    {
        const tl = tlvOfLen(&tl_buf, 2);
        try testing.expectEqual(@as(?usize, 272), fulfillment.payloadLen(2));
        const p = try fulfillment.create(&out, &ss, tl);
        const o = try fulfillment.open(p, null, &[_][32]u8{ss});
        try testing.expectEqual(@as(usize, 256), o.payload.tlvs.len);
        try testing.expectEqualSlices(u8, &.{ 1, 252 }, o.payload.tlvs[0..2]);
        for (o.payload.tlvs[2..254]) |b| try testing.expectEqual(@as(u8, 0), b);
        try testing.expectEqualSlices(u8, tl, o.payload.tlvs[254..]);
    }
    // 255 bytes: a 255-byte gap cannot be a padding record, the next block takes a record of 257 bytes
    // (type 1, length 253 as 0xfd 0x00 0xfd, 253 zeros)
    {
        const tl = tlvOfLen(&tl_buf, 255);
        try testing.expectEqual(@as(?usize, 528), fulfillment.payloadLen(255));
        const p = try fulfillment.create(&out, &ss, tl);
        const o = try fulfillment.open(p, null, &[_][32]u8{ss});
        try testing.expectEqual(@as(usize, 512), o.payload.tlvs.len);
        try testing.expectEqualSlices(u8, &.{ 1, 0xfd, 0x00, 0xfd }, o.payload.tlvs[0..4]);
        for (o.payload.tlvs[4..257]) |b| try testing.expectEqual(@as(u8, 0), b);
        try testing.expectEqualSlices(u8, tl, o.payload.tlvs[257..]);
    }
    // one byte of records leaves a gap of 255 (not fillable) in the first block
    try testing.expectEqual(@as(?usize, 528), fulfillment.payloadLen(1));
}

test "mutation whole 2026-12-15: fulfillment limits are inclusive: 32768 bytes are relayed and opened as payloads, 16 bytes are not too short" {
    const ss: [32]u8 = @splat(0x55);
    const big = try testing.allocator.alloc(u8, fulfillment.max_payload_len);
    defer testing.allocator.free(big);
    @memset(big, 0);
    try fulfillment.relay(big, null, false, &ss, 1);
    @memset(big, 0);
    const o = try fulfillment.open(big, null, &[_][32]u8{ss});
    try testing.expectEqual(fulfillment.Ignored.bad_tag, o.payload.ignored);
    var sixteen: [16]u8 = @splat(0);
    const o2 = try fulfillment.open(&sixteen, null, &[_][32]u8{ss});
    try testing.expectEqual(fulfillment.Ignored.bad_tag, o2.payload.ignored);
}

test "mutation whole 2026-12-15: records stops at a record whose length runs past the stream" {
    var it = fulfillment.records(&.{ 0x03, 0x05, 0x01 });
    try testing.expect(it.next() == null);
}
