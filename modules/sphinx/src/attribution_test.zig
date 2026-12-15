// SPDX-License-Identifier: MIT
//! `option_attribution_data` against the BOLT#4 vectors (`attribution_vectors.zig`), hop by hop, plus tamper cases.

const std = @import("std");
const testing = std.testing;
const sphinx = @import("root.zig");
const attribution = sphinx.attribution;
const failure = sphinx.failure;
const fulfillment = sphinx.fulfillment;
const fv = @import("failure_vectors.zig");
const av = @import("attribution_vectors.zig");

const A = attribution.Data;

fn hexN(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn secrets() [5][32]u8 {
    var out: [5][32]u8 = undefined;
    inline for (fv.shared_secrets, 0..) |h, i| out[i] = hexN(32, h);
    return out;
}

/// The spec's failure trace: node 4 creates, nodes 3..0 relay; `visit` sees every hop's output.
fn runFailure(comptime check: bool, out_attr: *A, out_packet: []u8, tamper_after: ?usize, drop_at: ?usize) !usize {
    const ss = secrets();
    var buf: [2048]u8 = undefined;
    const fm = hexN(320, fv.trace_failure);
    var attr: A = undefined;
    var p = try failure.createPaddedAttributed(&buf, &attr, &ss[4], &fm, fv.trace_pad_len, 1);
    var present = true;
    var k: usize = 4;
    while (true) {
        if (check) {
            try testing.expectEqualSlices(u8, &hexN(1060, av.failure_packet[k]), p);
            try testing.expectEqualSlices(u8, &hexN(attribution.len, av.failure_attr[k]), &attr);
        }
        if (tamper_after == k) attr[0] ^= 1;
        if (k == 0) break;
        k -= 1;
        if (drop_at == k + 1) present = false;
        p = failure.forwardAttributed(p, &attr, present, &ss[k], @intCast(5 - k));
        present = true;
    }
    @memcpy(out_packet[0..p.len], p);
    out_attr.* = attr;
    return p.len;
}

test "KAT: failure attribution data and packet at every hop (nodes 4..0)" {
    var attr: A = undefined;
    var pkt: [1060]u8 = undefined;
    _ = try runFailure(true, &attr, &pkt, null, null);
}

test "KAT: failure, the origin verifies all five hops and reads the hold times 5..1" {
    const ss = secrets();
    var attr: A = undefined;
    var pkt: [1060]u8 = undefined;
    const n = try runFailure(false, &attr, &pkt, null, null);
    const r = try failure.unwrapAttributed(pkt[0..n], &attr, &ss);
    try testing.expectEqual(@as(usize, 4), r.source.?.hop);
    try testing.expectEqual(@as(usize, 5), r.report.verified);
    try testing.expect(r.report.complete);
    try testing.expectEqualSlices(u32, &av.hold_times, r.report.hold_times[0..5]);
    try testing.expect(std.mem.allEqual(u32, r.report.hold_times[5..], 0));
}

test "KAT: the vectors' own attribution data and packet verify at the origin" {
    const ss = secrets();
    var attr = hexN(attribution.len, av.failure_attr[0]);
    var pkt = hexN(1060, av.failure_packet[0]);
    const r = try failure.unwrapAttributed(&pkt, &attr, &ss);
    try testing.expectEqual(@as(usize, 4), r.source.?.hop);
    try testing.expect(r.report.complete);
    try testing.expectEqualSlices(u32, &av.hold_times, r.report.hold_times[0..5]);
}

test "tamper: a byte flipped in node k's output stops attribution at hop k" {
    const ss = secrets();
    for (0..5) |k| {
        var attr: A = undefined;
        var pkt: [1060]u8 = undefined;
        const n = try runFailure(false, &attr, &pkt, k, null);
        const r = try failure.unwrapAttributed(pkt[0..n], &attr, &ss);
        try testing.expectEqual(k, r.report.verified);
        try testing.expect(!r.report.complete);
        try testing.expectEqual(@as(?usize, 4), r.source.?.hop);
        // the hold times before the break are the genuine ones
        for (0..k) |i| try testing.expectEqual(@as(u32, @intCast(5 - i)), r.report.hold_times[i]);
        try testing.expect(std.mem.allEqual(u32, r.report.hold_times[k..], 0));
    }
}

test "tamper: a flipped bit in node k's own HMAC entry for the failing position stops attribution at hop k" {
    // The entry `hmac_0_{4-k}` of node k is the one hop k-1 covers and the origin checks for hop k.
    const ss = secrets();
    for (0..5) |k| {
        const ctx = struct {
            fn run(tamper_k: usize, attr_out: *A, pkt_out: []u8) !usize {
                const sec = secrets();
                var buf: [2048]u8 = undefined;
                const fm = hexN(320, fv.trace_failure);
                var attr: A = undefined;
                var p = try failure.createPaddedAttributed(&buf, &attr, &sec[4], &fm, fv.trace_pad_len, 1);
                var i: usize = 4;
                while (true) {
                    if (i == tamper_k) attr[80 + 4 * (19 - (4 - i))] ^= 0x80;
                    if (i == 0) break;
                    i -= 1;
                    p = failure.forwardAttributed(p, &attr, true, &sec[i], @intCast(5 - i));
                }
                @memcpy(pkt_out[0..p.len], p);
                attr_out.* = attr;
                return p.len;
            }
        };
        var attr: A = undefined;
        var pkt: [1060]u8 = undefined;
        const n = try ctx.run(k, &attr, &pkt);
        const r = try failure.unwrapAttributed(pkt[0..n], &attr, &ss);
        try testing.expectEqual(k, r.report.verified);
        try testing.expectEqual(@as(usize, 4), r.source.?.hop);
    }
}

test "tamper: a flipped byte in the packet after node 2: hops 0 and 1 verify, node 2 does not, the packet source is unknown" {
    const ss = secrets();
    var buf: [2048]u8 = undefined;
    const fm = hexN(320, fv.trace_failure);
    var attr: A = undefined;
    var p = try failure.createPaddedAttributed(&buf, &attr, &ss[4], &fm, fv.trace_pad_len, 1);
    var k: usize = 4;
    while (k > 0) {
        k -= 1;
        p = failure.forwardAttributed(p, &attr, true, &ss[k], @intCast(5 - k));
        if (k == 2) p[300] ^= 1;
    }
    const r = try failure.unwrapAttributed(p, &attr, &ss);
    try testing.expect(r.source == null);
    try testing.expectEqual(@as(usize, 2), r.report.verified);
    try testing.expect(!r.report.complete);
}

test "a node without attribution support in the middle: the chain starts below it, the packet source is still found" {
    const ss = secrets();
    var attr: A = undefined;
    var pkt: [1060]u8 = undefined;
    // node 3 forwards without attribution: node 2 receives none and starts a zero block
    const n = try runFailure(false, &attr, &pkt, null, 3);
    const r = try failure.unwrapAttributed(pkt[0..n], &attr, &ss);
    try testing.expectEqual(@as(usize, 4), r.source.?.hop);
    try testing.expectEqual(@as(usize, 3), r.report.verified);
    try testing.expect(!r.report.complete);
    try testing.expectEqualSlices(u32, &.{ 5, 4, 3 }, r.report.hold_times[0..3]);
}

test "failure attribution: an all-zero attribution block verifies nowhere; a route cut short is checked for the hops it has" {
    const ss = secrets();
    var attr: A = @splat(0);
    var pkt = hexN(1060, av.failure_packet[0]);
    const r = try failure.unwrapAttributed(&pkt, &attr, &ss);
    try testing.expectEqual(@as(usize, 0), r.report.verified);
    try testing.expectEqual(@as(?usize, 4), r.source.?.hop);
    // a route that ends before the failing node: the HMAC at position 4 is not looked for
    var attr2 = hexN(attribution.len, av.failure_attr[0]);
    var pkt2 = hexN(1060, av.failure_packet[0]);
    const r2 = try failure.unwrapAttributed(&pkt2, &attr2, ss[0..3]);
    try testing.expectEqual(@as(usize, 3), r2.report.verified);
    try testing.expect(r2.report.complete);
    try testing.expect(r2.source == null);
}

test "oversized: createAttributed refuses over 32768 bytes; forwardAttributed truncates before covering" {
    const ss = secrets();
    const big = try testing.allocator.alloc(u8, failure.max_packet_len + 100);
    defer testing.allocator.free(big);
    @memset(big, 0x77);
    var attr: A = undefined;
    try testing.expectError(error.FailureTooLong, failure.createAttributed(big, &attr, &ss[0], big[0 .. failure.max_packet_len - 35], 1));
    // the same packet, once too long and once cut by hand: identical attribution data and packet
    const a = try testing.allocator.dupe(u8, big);
    defer testing.allocator.free(a);
    var attr_a: A = @splat(0);
    var attr_b: A = @splat(0);
    const pa = failure.forwardAttributed(a, &attr_a, false, &ss[1], 7);
    const pb = failure.forwardAttributed(big[0..failure.max_packet_len], &attr_b, false, &ss[1], 7);
    try testing.expectEqual(@as(usize, failure.max_packet_len), pa.len);
    try testing.expectEqualSlices(u8, pb, pa);
    try testing.expectEqualSlices(u8, &attr_b, &attr_a);
    // a change in the cut-off part does not matter, in the kept part it does
    @memset(big, 0x77); // `forwardAttributed` obfuscated the first 32768 bytes in place
    @memset(big[failure.max_packet_len..], 0x11);
    var attr_c: A = @splat(0);
    _ = failure.forwardAttributed(big, &attr_c, false, &ss[1], 7);
    try testing.expectEqualSlices(u8, &attr_b, &attr_c);
}

// ── success path ─────────────────────────────────────────────────────────

const tlvs_hex = av.extra_tlv;

fn runSuccess(comptime check: bool, with_payload: bool, out_attr: *A, out_payload: *[272]u8, tamper_after: ?usize) !void {
    const ss = secrets();
    var attr: A = undefined;
    var pay: [272]u8 = undefined;
    const tl = hexN(9, tlvs_hex);
    if (with_payload) {
        const p = try fulfillment.create(&pay, &ss[4], &tl);
        try testing.expectEqual(@as(usize, 272), p.len);
    }
    fulfillment.finalAttribution(&attr, &ss[4], 1);
    var k: usize = 4;
    while (true) {
        if (check) {
            const want = if (with_payload) av.payload_attr[k] else av.success_attr[k];
            try testing.expectEqualSlices(u8, &hexN(attribution.len, want), &attr);
            if (with_payload) try testing.expectEqualSlices(u8, &hexN(272, av.payload[k]), &pay);
        }
        if (tamper_after == k) {
            attr[0] ^= 1;
            if (with_payload) pay[10] ^= 1;
        }
        if (k == 0) break;
        k -= 1;
        try fulfillment.relay(if (with_payload) &pay else null, &attr, true, &ss[k], @intCast(5 - k));
    }
    out_attr.* = attr;
    out_payload.* = pay;
}

test "KAT: success without payload, attribution data at every hop (nodes 4..0)" {
    var attr: A = undefined;
    var pay: [272]u8 = undefined;
    try runSuccess(true, false, &attr, &pay, null);
}

test "KAT: success with fulfillment_payload, payload and attribution data at every hop (nodes 4..0)" {
    var attr: A = undefined;
    var pay: [272]u8 = undefined;
    try runSuccess(true, true, &attr, &pay, null);
}

test "KAT: the origin opens the payload and verifies the hold times, with and without payload" {
    const ss = secrets();
    var attr: A = undefined;
    var pay: [272]u8 = undefined;
    try runSuccess(false, true, &attr, &pay, null);
    const r = try fulfillment.open(&pay, &attr, &ss);
    try testing.expect(r.report.complete);
    try testing.expectEqual(@as(usize, 5), r.report.verified);
    try testing.expectEqualSlices(u32, &av.hold_times, r.report.hold_times[0..5]);
    const tlvs = r.payload.tlvs;
    try testing.expectEqual(@as(usize, 256), tlvs.len);
    try testing.expectEqual(@as(u8, 1), tlvs[0]);
    try testing.expectEqual(@as(u8, 245), tlvs[1]);
    try testing.expect(std.mem.allEqual(u8, tlvs[2..247], 0));
    try testing.expectEqualSlices(u8, &hexN(9, tlvs_hex), tlvs[247..]);
    var it = fulfillment.records(tlvs);
    const rec = it.next().?;
    try testing.expectEqual(@as(u64, 65537), rec.type);
    try testing.expectEqualSlices(u8, &.{ 7, 8, 9 }, rec.value);
    try testing.expect(it.next() == null);

    var attr2: A = undefined;
    try runSuccess(false, false, &attr2, &pay, null);
    const r2 = try fulfillment.open(null, &attr2, &ss);
    try testing.expect(r2.report.complete);
    try testing.expect(r2.payload == .absent);
    try testing.expectEqualSlices(u32, &av.hold_times, r2.report.hold_times[0..5]);
    // the vectors themselves
    var pv = hexN(272, av.payload[0]);
    var av0 = hexN(attribution.len, av.payload_attr[0]);
    const r3 = try fulfillment.open(&pv, &av0, &ss);
    try testing.expect(r3.report.complete);
    try testing.expectEqual(@as(usize, 256), r3.payload.tlvs.len);
}

test "tamper: success, a byte flipped in node k's output (payload and hold time)" {
    const ss = secrets();
    for (0..5) |k| {
        var attr: A = undefined;
        var pay: [272]u8 = undefined;
        try runSuccess(false, true, &attr, &pay, k);
        const r = try fulfillment.open(&pay, &attr, &ss);
        try testing.expectEqual(k, r.report.verified);
        try testing.expect(!r.report.complete);
        try testing.expectEqual(fulfillment.Ignored.bad_tag, r.payload.ignored);
    }
}

test "fulfillment payload: sizes, padding, limits" {
    const ss = secrets();
    var out: [fulfillment.max_payload_len + 64]u8 = undefined;
    // `vlen` = 0 means no records; otherwise one type-65537 record with a value of `vlen - 1` bytes
    for ([_]usize{ 0, 4, 100, 240, 241, 242, 244, 245, 246, 247, 248, 249, 250, 300, 500, 1000, 32500 }) |vlen| {
        var tl: std.ArrayList(u8) = .empty;
        defer tl.deinit(testing.allocator);
        if (vlen > 0) {
            try tl.appendSlice(testing.allocator, &.{ 0xfe, 0, 1, 0, 1 });
            if (vlen < 253) try tl.append(testing.allocator, @intCast(vlen)) else try tl.appendSlice(testing.allocator, &.{ 0xfd, @intCast(vlen >> 8), @intCast(vlen & 255) });
            try tl.appendNTimes(testing.allocator, 0x42, vlen);
        }
        const want = fulfillment.payloadLen(tl.items.len);
        if (want == null) {
            try testing.expectError(error.PayloadTooLong, fulfillment.create(&out, &ss[4], tl.items));
            continue;
        }
        const p = try fulfillment.create(&out, &ss[4], tl.items);
        try testing.expectEqual(want.?, p.len);
        try testing.expect((p.len - 16) % 256 == 0 and p.len - 16 >= 256 and p.len <= fulfillment.max_payload_len);
        const o = try fulfillment.open(p, null, ss[4..5]);
        const t = o.payload.tlvs;
        try testing.expectEqual(p.len - 16, t.len);
        var it = fulfillment.records(t);
        if (tl.items.len > 0) try testing.expectEqual(@as(u64, 65537), it.next().?.type);
        try testing.expect(it.next() == null);
    }
    // 256 exactly where a padding record can fill the gap
    try testing.expectEqual(@as(?usize, 272), fulfillment.payloadLen(9));
    // an empty stream cannot be padded to exactly 256 with one record: next multiple
    try testing.expectEqual(@as(?usize, 512 + 16), fulfillment.payloadLen(0));
    try testing.expectEqual(@as(?usize, null), fulfillment.payloadLen(32513));
    try testing.expectError(error.InvalidTlvs, fulfillment.create(&out, &ss[4], &.{ 0x01, 0x00 }));
    try testing.expectError(error.OutputTooSmall, fulfillment.create(out[0..271], &ss[4], &hexN(9, tlvs_hex)));
}

test "fulfillment open: too short, too long, bad tag, malformed streams are ignored; empty route" {
    const ss = secrets();
    try testing.expectError(error.EmptyRoute, fulfillment.open(null, null, ss[0..0]));
    var short: [15]u8 = @splat(0);
    try testing.expectEqual(fulfillment.Ignored.too_short, (try fulfillment.open(&short, null, ss[4..5])).payload.ignored);
    const big = try testing.allocator.alloc(u8, fulfillment.max_payload_len + 1);
    defer testing.allocator.free(big);
    @memset(big, 0);
    try testing.expectEqual(fulfillment.Ignored.too_long, (try fulfillment.open(big, null, ss[4..5])).payload.ignored);
    try testing.expectError(error.PayloadTooLong, fulfillment.relay(big, null, false, &ss[0], 1));
    var attr: A = undefined;
    try testing.expectError(error.PayloadTooLong, fulfillment.relay(big, &attr, false, &ss[0], 1));

    // genuinely encrypted streams that violate the TLV rules
    const bad = [_][]const u8{
        &.{ 0x02, 0x00 }, // unknown even type
        &.{ 0x03, 0x00, 0x01, 0x00 }, // 3 then 1: unordered
        &.{ 0x03, 0x00, 0x03, 0x00 }, // duplicate
        &.{ 0x03, 0x05, 0x00 }, // length past the end
        &.{ 0x03, 0xfd, 0x00, 0x01, 0x00 }, // non-canonical length
    };
    for (bad) |plain| {
        var buf: [64]u8 = undefined;
        @memcpy(buf[0..plain.len], plain);
        var key: [32]u8 = undefined;
        sphinx.generateKey(&key, .fulfillment, &ss[4]);
        const nonce: [12]u8 = @splat(0);
        std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(buf[0..plain.len], buf[plain.len..][0..16], buf[0..plain.len], "", nonce, key);
        const o = try fulfillment.open(buf[0 .. plain.len + 16], null, ss[4..5]);
        try testing.expectEqual(fulfillment.Ignored.malformed_tlvs, o.payload.ignored);
    }
    // padding alone and an odd unknown record are fine
    try testing.expect(fulfillment.validTlvs(&.{ 0x01, 0x02, 0x00, 0x00, 0x03, 0x01, 0xaa }));
}

test "relay without a payload still extends the chain; nothing received starts a zero block" {
    const ss = secrets();
    var attr: A = @splat(0xaa);
    try fulfillment.relay(null, &attr, false, &ss[2], 9);
    var fresh: A = undefined;
    attribution.initialize(&fresh, &.{}, &ss[2], 9);
    try testing.expectEqualSlices(u8, &fresh, &attr);
}

test "mutation whole 2026-12-15: a payload over 32768 bytes is ignored, and the attribution data is verified as if there were none" {
    const ss = secrets();
    var attr: A = undefined;
    var pay: [272]u8 = undefined;
    try runSuccess(false, false, &attr, &pay, null);
    const big = try testing.allocator.alloc(u8, fulfillment.max_payload_len + 1);
    defer testing.allocator.free(big);
    @memset(big, 0x66);
    const o = try fulfillment.open(big, &attr, &ss);
    try testing.expectEqual(fulfillment.Ignored.too_long, o.payload.ignored);
    try testing.expectEqual(@as(usize, 5), o.report.verified);
    try testing.expect(o.report.complete);
    try testing.expectEqualSlices(u32, &.{ 5, 4, 3, 2, 1 }, o.report.hold_times[0..5]);
}
