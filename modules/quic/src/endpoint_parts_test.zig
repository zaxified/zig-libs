// SPDX-License-Identifier: MIT

//! The parts of an endpoint on their own: the routing table, the timer heap, the tokens and the
//! answers without a connection.

const std = @import("std");
const testing = std.testing;
const quic_crypto = @import("quic-crypto");
const types = @import("types.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const routes_mod = @import("endpoint_routes.zig");
const answers = @import("endpoint_answers.zig");
const token = @import("token.zig");
const TimerHeap = @import("timer_heap.zig").TimerHeap;
const Routes = routes_mod.Routes;
const Address = types.Address;
const Cid = types.Cid;

fn v4(last: u8, port: u16) Address {
    return .{ .ip4 = .{ .bytes = .{ 192, 0, 2, last }, .port = port } };
}
fn v6(bytes: [16]u8, port: u16) Address {
    return .{ .ip6 = .{ .bytes = bytes, .port = port } };
}
const mapped = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

// ── the table ───────────────────────────────────────────────────────────────

test "routes: rows come and go in any order, against a list" {
    var prng: std.Random.DefaultPrng = .init(5);
    const random = prng.random();
    var t: Routes = undefined;
    try t.init(testing.allocator, 300, &.{ .bytes = @splat(9) });
    defer t.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 512), t.places.len);
    const Item = struct { hash: u32, ref: routes_mod.Ref };
    var list: std.ArrayList(Item) = .empty;
    defer list.deinit(testing.allocator);
    for (0..30_000) |step| {
        // Full most of the time, and empty now and then.
        const grow = list.items.len == 0 or (list.items.len < 300 and random.uintLessThan(u8, 10) < @as(u8, if (step / 2000 % 2 == 0) 7 else 4));
        if (grow) {
            // Hashes that crowd, some the same, and around the end of the table.
            const hash = (random.uintLessThan(u32, 40) * 13 -% 20) | random.uintLessThan(u32, 3) << 20;
            const ref: routes_mod.Ref = .{ .row = @fromBackingInt(random.int(u3)), .slot = @intCast(step) };
            t.insert(hash, ref);
            try list.append(testing.allocator, .{ .hash = hash, .ref = ref });
        } else {
            const x = list.swapRemove(random.uintLessThan(usize, list.items.len));
            t.remove(x.hash, x.ref);
        }
        try testing.expectEqual(list.items.len, t.len);
        if (step % 50 != 0) continue;
        for (list.items) |x| {
            var same: usize = 0;
            var it = t.search(x.hash);
            var found = false;
            while (it.next()) |ref| {
                same += 1;
                found = found or @as(u32, @bitCast(ref)) == @as(u32, @bitCast(x.ref));
            }
            try testing.expect(found);
            var want: usize = 0;
            for (list.items) |y| want += @intFromBool(y.hash == x.hash);
            try testing.expectEqual(want, same);
        }
    }
    while (list.pop()) |x| t.remove(x.hash, x.ref);
    for (t.places) |p| try testing.expectEqual(@as(u28, std.math.maxInt(u28)), p.ref.slot);
}

test "routes: a quarter is free, and coming and going does not wear it out" {
    for ([_]usize{ 0, 1, 2, 3, 47, 48, 49, 767, 768, 769 }) |rows| {
        var t: Routes = undefined;
        try t.init(testing.allocator, rows, &.{ .bytes = @splat(1) });
        defer t.deinit(testing.allocator);
        try testing.expect(t.places.len * 3 >= rows * 4 and t.places.len > rows and t.places.len <= 2 * (rows + rows / 3 + 1));
    }
    // As full as they get, one large and one small.
    for ([_]u64{ 3000, 96_000 }) |n| {
        var t: Routes = undefined;
        try t.init(testing.allocator, @intCast(n), &.{ .bytes = @splat(3) });
        defer t.deinit(testing.allocator);
        var next: u64 = 0;
        const hashOf = struct {
            fn f(x: *const Routes, i: u64) u32 {
                return x.ofCid(std.mem.asBytes(&i));
            }
        }.f;
        while (next < n) : (next += 1) t.insert(hashOf(&t, next), .{ .row = .own0, .slot = @intCast(next) });
        var steps: [2]usize = undefined;
        for (&steps) |*s| {
            routes_mod.test_steps = 0;
            for (0..2000) |i| {
                var it = t.search(hashOf(&t, @as(u64, 1) << 40 | i));
                while (it.next()) |_| {}
            }
            s.* = routes_mod.test_steps;
            // Many more rows than there is room for, one after another.
            for (0..@intCast(@max(60_000, n))) |_| {
                t.remove(hashOf(&t, next - n), .{ .row = .own0, .slot = @intCast(next - n) });
                t.insert(hashOf(&t, next), .{ .row = .own0, .slot = @intCast(next) });
                next += 1;
            }
        }
        // Load 0.73: about eight places for a name nobody has (Knuth: (1 + 1/(1-a)^2)/2),
        // however large the table is.
        try testing.expect(steps[0] < 2000 * 12 and steps[1] < 2000 * 12);
    }
}

test "routes: a name's kind, length, address and port all count" {
    var t: Routes = undefined;
    try t.init(testing.allocator, 1, &.{ .bytes = @splat(7) });
    defer t.deinit(testing.allocator);
    const a = v4(1, 443);
    var seen: [12]u32 = undefined;
    const sixteen: [16]u8 = "0123456789abcdef".*;
    seen = .{
        t.ofCid("12345678"),       t.ofCid("123456780"),               t.ofCid("0123456789abcdef"),
        t.ofFirst("12345678", &a), t.ofFirst("12345678", &v4(2, 443)), t.ofFirst("12345678", &v4(1, 444)),
        t.ofReset(&sixteen, &a),   t.ofFirst(&sixteen, &a),            t.ofAddress(&a),
        t.ofFirst("", &a),         t.ofAddress(&v4(1, 444)),           t.ofAddress(&v6(@splat(1), 443)),
    };
    for (seen, 0..) |x, i| for (seen[0..i]) |y| try testing.expect(x != y);
    // Another key gives other hashes.
    var other: Routes = undefined;
    try other.init(testing.allocator, 1, &.{ .bytes = @splat(8) });
    defer other.deinit(testing.allocator);
    try testing.expect(t.ofCid("12345678") != other.ofCid("12345678"));
    // Longer than a connection ID can be: cut, not written past.
    _ = t.ofFirst(&@as([255]u8, @splat(1)), &a);
}

// ── the heap ────────────────────────────────────────────────────────────────

test "timer heap: against a list, every operation in any order" {
    var prng: std.Random.DefaultPrng = .init(11);
    const random = prng.random();
    const n = 90;
    var h: TimerHeap = try .init(testing.allocator, n);
    defer h.deinit(testing.allocator);
    var want: [n]?u64 = @splat(null);
    for (0..40_000) |_| {
        const slot = random.uintLessThan(u32, n);
        switch (random.uintLessThan(u8, 10)) {
            0...5 => {
                const at = random.uintLessThan(u64, 200);
                h.set(slot, at);
                want[slot] = at;
            },
            6, 7 => {
                h.remove(slot);
                want[slot] = null;
            },
            else => if (h.first()) |x| {
                try testing.expectEqual(want[x.slot].?, x.at);
                h.remove(x.slot);
                want[x.slot] = null;
            },
        }
        var least: ?u64 = null;
        var count: usize = 0;
        for (want) |x| if (x) |at| {
            least = @min(at, least orelse at);
            count += 1;
        };
        try testing.expectEqual(count, h.len);
        try testing.expectEqual(least, if (h.first()) |x| x.at else null);
    }
    var last: u64 = 0;
    while (h.first()) |x| {
        try testing.expect(x.at >= last);
        last = x.at;
        h.remove(x.slot);
    }
}

// ── tokens ──────────────────────────────────────────────────────────────────

const key_a: token.Key = @splat(0xa1);
const key_b: token.Key = @splat(0xb2);
const noon: i64 = 1_797_984_000;

fn retryToken(client: *const Address, scid: *const Cid, unix: i64) [token.retry_len]u8 {
    var out: [token.retry_len]u8 = undefined;
    token.sealRetry(&out, &key_a, &@splat(3), client, scid, &(Cid.init("original-12") catch unreachable), unix);
    return out;
}
fn newToken(client: *const Address, unix: i64) [token.new_token_len]u8 {
    var out: [token.new_token_len]u8 = undefined;
    token.sealNewToken(&out, &key_a, &@splat(4), client, unix, 0);
    return out;
}
const Said = @typeInfo(token.Verdict).@"union".tag_type.?;
fn said(t: []const u8, keys: token.Keys, client: Address, dcid: *const Cid, unix: i64) Said {
    return token.verify(t, keys, &client, dcid, unix);
}

test "token: of a Retry, good for one address, port, connection ID and ten seconds" {
    const client = v4(7, 5000);
    const scid = try Cid.init("scid-abc");
    const t = retryToken(&client, &scid, noon);
    const keys: token.Keys = .{ .now = &key_a };
    const v = token.verify(&t, keys, &client, &scid, noon);
    try testing.expectEqualSlices(u8, "original-12", v.retry.slice());
    try testing.expectEqual(Said.bad_retry, said(&t, keys, v4(8, 5000), &scid, noon));
    try testing.expectEqual(Said.bad_retry, said(&t, keys, v4(7, 5001), &scid, noon));
    try testing.expectEqual(Said.bad_retry, said(&t, keys, client, &(try Cid.init("scid-abd")), noon));
    try testing.expectEqual(Said.bad_retry, said(&t, keys, client, &(try Cid.init("scid-ab")), noon));
    // Ten seconds, and five that clocks may differ, on both sides.
    for ([_]struct { i64, Said }{ .{ 15, .retry }, .{ 16, .bad_retry }, .{ -5, .retry }, .{ -6, .bad_retry } }) |x| {
        try testing.expectEqual(x[1], said(&t, keys, client, &scid, noon + x[0]));
    }
    // The key before, the other one, and neither.
    try testing.expectEqual(Said.retry, said(&t, .{ .now = &key_b, .before = &key_a }, client, &scid, noon));
    try testing.expectEqual(Said.retry, said(&t, .{ .now = &key_a, .before = &key_b }, client, &scid, noon));
    try testing.expectEqual(Said.bad_retry, said(&t, .{ .now = &key_b }, client, &scid, noon));
    // Every octet counts, and so does the length.
    for (0..t.len) |i| {
        var x = t;
        x[i] ^= 1;
        try testing.expectEqual(if (i == 0) Said.none else .bad_retry, said(&x, keys, client, &scid, noon));
    }
    try testing.expectEqual(Said.none, said(t[0 .. t.len - 1], keys, client, &scid, noon));
    try testing.expectEqual(Said.none, said("", keys, client, &scid, noon));
    // Clocks at either end of their range.
    try testing.expectEqual(Said.bad_retry, said(&t, keys, client, &scid, std.math.maxInt(i64)));
    try testing.expectEqual(Said.bad_retry, said(&t, keys, client, &scid, std.math.minInt(i64)));
    const late = retryToken(&client, &scid, std.math.maxInt(i64));
    try testing.expectEqual(Said.retry, said(&late, keys, client, &scid, std.math.maxInt(i64)));
}

test "token: of NEW_TOKEN, good for a day, any port, and the network of an IPv6 address" {
    const keys: token.Keys = .{ .now = &key_a };
    const none = try Cid.init("whatever");
    const t = newToken(&v4(7, 5000), noon);
    try testing.expectEqual(Said.new_token, said(&t, keys, v4(7, 6000), &none, noon));
    try testing.expectEqual(Said.none, said(&t, keys, v4(8, 5000), &none, noon));
    // The same host behind a socket for both families, and not its neighbours.
    try testing.expectEqual(Said.new_token, said(&t, keys, v6(mapped ++ [4]u8{ 192, 0, 2, 7 }, 1), &none, noon));
    try testing.expectEqual(Said.none, said(&t, keys, v6(mapped ++ [4]u8{ 192, 0, 2, 8 }, 1), &none, noon));
    const day = 24 * 60 * 60;
    for ([_]struct { i64, Said }{ .{ day + 5, .new_token }, .{ day + 6, .none }, .{ -5, .new_token }, .{ -6, .none } }) |x| {
        try testing.expectEqual(x[1], said(&t, keys, v4(7, 1), &none, noon + x[0]));
    }
    const six = [16]u8{ 0x20, 1, 0xd, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const u = newToken(&v6(six, 1), noon);
    var other = six;
    other[8] ^= 0xff;
    other[15] ^= 0xff;
    try testing.expectEqual(Said.new_token, said(&u, keys, v6(other, 2), &none, noon));
    other = six;
    other[7] ^= 1;
    try testing.expectEqual(Said.none, said(&u, keys, v6(other, 1), &none, noon));
    for (0..u.len) |i| {
        var x = u;
        x[i] ^= 1;
        try testing.expectEqual(Said.none, said(&x, keys, v6(six, 1), &none, noon));
    }
    // An IPv6 address that begins like an IPv4 one is not that one.
    try testing.expectEqual(Said.none, said(&newToken(&v4(7, 1), noon), keys, v6([4]u8{ 192, 0, 2, 7 } ++ @as([12]u8, @splat(0)), 1), &none, noon));
}

test "token: a Retry is bound to the whole IPv6 address" {
    const keys: token.Keys = .{ .now = &key_a };
    const scid = try Cid.init("scid-abc");
    const six = [16]u8{ 0x20, 1, 0xd, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const t = retryToken(&v6(six, 9), &scid, noon);
    try testing.expectEqual(Said.retry, said(&t, keys, v6(six, 9), &scid, noon));
    var other = six;
    other[15] ^= 1;
    try testing.expectEqual(Said.bad_retry, said(&t, keys, v6(other, 9), &scid, noon));
}

test "token: neither kind passes for the other" {
    const client = v4(7, 5000);
    const scid = try Cid.init("scid-abc");
    const keys: token.Keys = .{ .now = &key_a };
    var r = retryToken(&client, &scid, noon);
    r[0] = 2;
    try testing.expectEqual(Said.none, said(&r, keys, client, &scid, noon));
    try testing.expectEqual(Said.none, said(r[0..token.new_token_len], keys, client, &scid, noon));
    var n: [token.retry_len]u8 = @splat(0);
    n[0..token.new_token_len].* = newToken(&client, noon);
    n[0] = 1;
    try testing.expectEqual(Said.bad_retry, said(&n, keys, client, &scid, noon));
    // Nor when the octets of the one are sealed under the same nonce with the kind of the other left out.
    try testing.expect(token.retry_len != token.new_token_len);
}

test "token: the layout, sealed with a second implementation of the AEAD" {
    // XChaCha20-Poly1305 of std over what the comment of the file says.
    const client = v4(7, 5000);
    const scid = try Cid.init("scid-abc");
    var ad: [41]u8 = @splat(0);
    ad[0] = 1;
    ad[1] = 4;
    ad[2..6].* = .{ 192, 0, 2, 7 };
    ad[18..20].* = .{ 0x13, 0x88 };
    ad[20] = 8;
    ad[21..29].* = "scid-abc".*;
    var body: [29]u8 = @splat(0);
    std.mem.writeInt(i64, body[0..8], noon + 10, .big);
    body[8] = 11;
    body[9..20].* = "original-12".*;
    var want: [70]u8 = undefined;
    want[0] = 1;
    want[1..25].* = @splat(3);
    var tag: [16]u8 = undefined;
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.encrypt(want[25..54], &tag, &body, &ad, @splat(3), key_a);
    want[54..70].* = tag;
    try testing.expectEqualSlices(u8, &want, &retryToken(&client, &scid, noon));
    // Somebody with the key who says 200 octets does not get a connection ID of 200.
    body[8] = 200;
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.encrypt(want[25..54], &tag, &body, &ad, @splat(3), key_a);
    want[54..70].* = tag;
    const v = token.verify(&want, .{ .now = &key_a, .before = null }, &client, &scid, noon);
    try testing.expectEqual(@as(u8, 20), v.retry.len);
    // The other kind, for the network of an IPv6 address.
    const six: [16]u8 = "a network, else.".*;
    var ad6: [18]u8 = @splat(0);
    ad6[0..2].* = .{ 2, 6 };
    ad6[2..10].* = six[0..8].*;
    var end: [8]u8 = undefined;
    std.mem.writeInt(i64, &end, noon + 24 * 3600, .big);
    var want6: [49]u8 = undefined;
    want6[0] = 2;
    want6[1..25].* = @splat(4);
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.encrypt(want6[25..33], want6[33..49], &end, &ad6, @splat(4), key_a);
    try testing.expectEqualSlices(u8, &want6, &newToken(&v6(six, 5000), noon));
}

test "token: of NEW_TOKEN, which memory of used tokens it names, before a time of five octets" {
    const client = v4(7, 5000);
    const none = try Cid.init("whatever");
    var t: [token.new_token_len]u8 = undefined;
    token.sealNewToken(&t, &key_a, &@splat(4), &client, noon, 0x010203);
    const v = token.verify(&t, .{ .now = &key_a }, &client, &none, noon);
    try testing.expectEqual(@as(u24, 0x010203), v.new_token.issuer);
    try testing.expectEqual(noon + 24 * 3600, v.new_token.expiry);
    var ad: [18]u8 = @splat(0);
    ad[0..2].* = .{ 2, 4 };
    ad[2..6].* = .{ 192, 0, 2, 7 };
    var body: [8]u8 = .{ 1, 2, 3, 0, 0, 0, 0, 0 };
    std.mem.writeInt(u40, body[3..8], @intCast(noon + 24 * 3600), .big);
    var want: [49]u8 = undefined;
    want[0] = 2;
    want[1..25].* = @splat(4);
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.encrypt(want[25..33], want[33..49], &body, &ad, @splat(4), key_a);
    try testing.expectEqualSlices(u8, &want, &t);
    // One of a server without such a memory names none, and is what it was when eight octets were the time.
    const plain = token.verify(&newToken(&client, noon), .{ .now = &key_a }, &client, &none, noon);
    try testing.expectEqual(@as(u24, 0), plain.new_token.issuer);
    try testing.expectEqual(noon + 24 * 3600, plain.new_token.expiry);
    // A clock from before the count of seconds began makes tokens that end at 0, which nobody takes then.
    token.sealNewToken(&t, &key_a, &@splat(4), &client, -200_000, 5);
    try testing.expectEqual(Said.none, said(&t, .{ .now = &key_a }, client, &none, -200_000));
}

test "token: a reset token is HMAC-SHA256 of the connection ID, cut to 16 octets" {
    var got: [16]u8 = undefined;
    token.reset(&got, &key_a, "12345678");
    var want: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&want, "12345678", &key_a);
    try testing.expectEqualSlices(u8, want[0..16], &got);
    var other: [16]u8 = undefined;
    token.reset(&other, &key_a, "12345679");
    try testing.expect(!std.mem.eql(u8, &got, &other));
}

// ── answers ─────────────────────────────────────────────────────────────────

test "answers: Version Negotiation names our versions and one that nobody speaks" {
    var buf: [answers.max_len]u8 = undefined;
    const long: [255]u8 = @splat(0xcd);
    for ([_]u64{ 0, 0x12345678, std.math.maxInt(u64) }) |random| {
        const reserved = @as(u32, @truncate(random)) & 0xf0f0f0f0 | 0x0a0a0a0a;
        for ([_]u32{ 0xff00001d, reserved }) |theirs| {
            const bytes = answers.versionNegotiation(&buf, "dcid-of-them", &long, theirs, &.{ .v1, .v2 }, random);
            const p = (try packet.parse(bytes, .{ .short_dcid_len = 8 })).version_negotiation;
            try testing.expectEqualSlices(u8, &long, p.dcid);
            try testing.expectEqualSlices(u8, "dcid-of-them", p.scid);
            var it = p.iterator();
            const grease = it.next().?;
            try testing.expectEqual(@as(u32, 0x0a0a0a0a), grease & 0x0f0f0f0f);
            try testing.expect(grease == if (theirs == reserved) reserved ^ 0x10000000 else reserved);
            try testing.expectEqual(@as(?u32, 1), it.next());
            try testing.expectEqual(@as(?u32, 0x6b3343cf), it.next());
            try testing.expectEqual(@as(?u32, null), it.next());
            try testing.expect(bytes[0] & 0xc0 == 0xc0);
        }
    }
    const most = answers.versionNegotiation(&buf, &long, &long, 5, &.{ .v1, .v2, .v1, .v2 }, 1);
    try testing.expectEqual(answers.max_len, most.len);
}

test "answers: a Retry a client can check" {
    var buf: [answers.max_len]u8 = undefined;
    for ([_]quic_crypto.Version{ .v1, .v2 }) |version| {
        const dcid = try Cid.init("their-dcid");
        const bytes = answers.retry(&buf, version, &dcid, &(try Cid.init("cl")), &(try Cid.init("ournewid")), "a token", 5);
        const p = (try packet.parse(bytes, .{ .short_dcid_len = 8 })).retry;
        try testing.expectEqualSlices(u8, "cl", p.dcid);
        try testing.expectEqualSlices(u8, "ournewid", p.scid);
        try testing.expectEqualSlices(u8, "a token", p.token);
        try quic_crypto.verifyRetryTag(version, dcid.slice(), p.bytes);
        try testing.expectEqual(@as(u8, 5), bytes[0] & 0x0f);
    }
}

test "answers: a close that a client reads with its Initial keys" {
    var buf: [answers.max_len]u8 = undefined;
    for ([_]quic_crypto.Version{ .v1, .v2 }) |version| {
        const dcid = try Cid.init("their-dcid");
        const bytes = answers.close(&buf, version, &dcid, &(try Cid.init("client")), &(try Cid.init("ournewid")), .invalid_token);
        const p = (try packet.parse(bytes, .{ .short_dcid_len = 8 })).initial;
        try testing.expectEqualSlices(u8, "client", p.dcid);
        try testing.expectEqualSlices(u8, "ournewid", p.scid);
        try testing.expectEqual(bytes.len, p.bytes.len);
        var ring: @import("keys.zig").KeyRing = .init(testing.allocator, version);
        defer ring.deinit();
        try ring.installInitial(.client, dcid.slice());
        const o = try ring.open(.initial, p.bytes, p.pn_offset, null);
        try testing.expectEqual(@as(u62, 0), o.pn);
        var it: frame.Iterator = .init(o.payload);
        const f = (try it.next()).?.connection_close;
        try testing.expectEqual(@as(u62, 0x0b), @backingInt(f.code));
        try testing.expectEqual(@as(usize, 0), f.reason.len);
        try testing.expect((try it.next()) == null);
    }
}

test "answers: a reset looks like a short packet and is shorter than what it answers" {
    var buf: [answers.max_len]u8 = undefined;
    const t: [16]u8 = "the reset token!".*;
    var seen: [4]bool = @splat(false);
    for (0..8) |i| {
        var noise: [answers.reset_most]u8 = @splat(0xff);
        noise[answers.reset_most - 1] = @intCast(0xf8 + i);
        if (i > 3) noise[0] = 0;
        const bytes = answers.reset(&buf, &t, &noise);
        try testing.expect(bytes.len >= 39 and bytes.len <= answers.reset_most);
        seen[bytes.len - 39] = true;
        try testing.expectEqual(@as(u8, 0x40), bytes[0] & 0xc0);
        try testing.expectEqualSlices(u8, &t, bytes[bytes.len - 16 ..]);
        try testing.expect(std.mem.allEqual(u8, bytes[1 .. bytes.len - 16], 0xff));
    }
    try testing.expectEqual(@as([4]bool, @splat(true)), seen);
    try testing.expectEqual(answers.reset_most + 1, answers.reset_cause);
}

// ── whose Initial it is ─────────────────────────────────────────────────────

test "endpoint: an Initial opens with the keys of the connection ID it carries, or it is no new client's" {
    const KeyRing = @import("keys.zig").KeyRing;
    for ([_]quic_crypto.Version{ .v1, .v2 }) |version| for ([_]bool{ true, false }) |own| {
        var ring: KeyRing = .init(testing.allocator, version);
        defer ring.deinit();
        // What a client made up, and what its server answered with.
        try ring.installInitial(.client, "made up!");
        const dcid = if (own) "made up!" else "answered";
        var buf: [1200]u8 = @splat(0);
        const w = try packet.writeLong(&buf, .{ .version = version, .type = .initial, .dcid = dcid, .scid = "client", .pn = 3, .pn_len = 2 });
        const payload_len = buf.len - w.len - 16;
        try packet.setLength(&buf, w, payload_len + 16);
        try testing.expectEqual(buf.len, try ring.seal(.initial, &buf, w, payload_len, 3));
        const sent = buf;
        try testing.expectEqual(own, KeyRing.opensAlone(version, dcid, &buf, w.pn_offset));
        // Nor with one octet of it changed, nor too short to have a sample for its header protection.
        buf = sent;
        buf[1199] ^= 1;
        try testing.expect(!KeyRing.opensAlone(version, dcid, &buf, w.pn_offset));
        buf = sent;
        try testing.expect(!KeyRing.opensAlone(version, dcid, buf[0 .. w.pn_offset + packet.min_protected_len - 1], w.pn_offset));
    };
}

test "endpoint: what is allocated is counted through every call of an allocator" {
    var memory: [4096]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&memory);
    var count: @FieldType(@import("endpoint.zig").Endpoint, "count") = .{ .child = fixed.allocator() };
    const a = count.allocator();
    var x = try a.alloc(u8, 100);
    try testing.expectEqual(@as(usize, 100), count.live);
    try testing.expect(a.resize(x, 300));
    x.len = 300;
    try testing.expectEqual(@as(usize, 300), count.live);
    x = a.remap(x, 250).?;
    try testing.expectEqual(@as(usize, 250), count.live);
    // Not possible, and nothing changes.
    try testing.expect(!a.resize(x, 5000));
    try testing.expect(a.remap(x, 5000) == null);
    try testing.expectError(error.OutOfMemory, a.alloc(u8, 5000));
    try testing.expectEqual(@as(usize, 250), count.live);
    a.free(x);
    try testing.expectEqual(@as(usize, 0), count.live);
    try testing.expectEqual(@as(u64, 1), count.calls);
}
