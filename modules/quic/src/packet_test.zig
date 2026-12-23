// SPDX-License-Identifier: MIT

//! Headers against RFC 9001 appendix A and RFC 9369 appendix A, the writers, and the walk over a
//! coalesced datagram.

const std = @import("std");
const testing = std.testing;
const quic_crypto = @import("quic-crypto");
const packet = @import("packet.zig");
const packet_number = @import("packet_number.zig");
const Version = packet.Version;

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(20_000);
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable; // unreachable: comptime literals
    return out;
}

const dcid8 = hex("8394c8f03e515708");
const scid8 = hex("f067a5502a4262b5");
const opts: packet.Options = .{ .short_dcid_len = 0 };

/// The header followed by filler up to the length the header's Length field announces.
fn padded(comptime total: usize, header: []const u8) [total]u8 {
    var out: [total]u8 = @splat(0xaa);
    @memcpy(out[0..header.len], header);
    return out;
}

const Case = struct {
    version: Version,
    plain: []const u8,
    protected: []const u8,
    dcid: []const u8,
    scid: []const u8,
    total: usize,
    pn: u62,
    pn_len: u3,
};

const cases = [_]Case{
    // RFC 9001 A.2, the client Initial: 1200 octets, Length 1182.
    .{
        .version = .v1,
        .plain = &hex("c300000001088394c8f03e5157080000449e00000002"),
        .protected = &hex("c000000001088394c8f03e5157080000449e7b9aec34"),
        .dcid = &dcid8,
        .scid = "",
        .total = 1200,
        .pn = 2,
        .pn_len = 4,
    },
    // RFC 9001 A.3, the server Initial: Length 117.
    .{
        .version = .v1,
        .plain = &hex("c1000000010008f067a5502a4262b50040750001"),
        .protected = &hex("cf000000010008f067a5502a4262b5004075c0d9"),
        .dcid = "",
        .scid = &scid8,
        .total = 135,
        .pn = 1,
        .pn_len = 2,
    },
    // RFC 9369 A.2, the same client Initial in version 2.
    .{
        .version = .v2,
        .plain = &hex("d36b3343cf088394c8f03e5157080000449e00000002"),
        .protected = &hex("d76b3343cf088394c8f03e5157080000449ea0c95e82"),
        .dcid = &dcid8,
        .scid = "",
        .total = 1200,
        .pn = 2,
        .pn_len = 4,
    },
};

test "RFC 9001 and 9369 appendix A: Initial headers, protected and not, and written again" {
    for (cases) |c| {
        for ([_][]const u8{ c.plain, c.protected }) |header| {
            var buf: [1200]u8 = @splat(0xaa);
            @memcpy(buf[0..header.len], header);
            const p = try packet.parse(buf[0..c.total], opts);
            const l = p.initial;
            try testing.expectEqual(c.version, l.version);
            try testing.expectEqualSlices(u8, c.dcid, l.dcid);
            try testing.expectEqualSlices(u8, c.scid, l.scid);
            try testing.expectEqual(@as(usize, 0), l.token.len);
            try testing.expectEqual(header.len - c.pn_len, l.pn_offset);
            try testing.expectEqual(c.total, l.bytes.len);
        }
        try testing.expectEqual(c.pn_len, packet.pnLen(c.plain[0]));
        try testing.expect(packet.reservedBitsClear(c.plain[0]));

        var out: [64]u8 = undefined;
        const w = try packet.writeLong(&out, .{
            .version = c.version,
            .type = .initial,
            .dcid = c.dcid,
            .scid = c.scid,
            .pn = c.pn,
            .pn_len = c.pn_len,
        });
        try packet.setLength(&out, w, c.total - w.len);
        try testing.expectEqualSlices(u8, c.plain, out[0..w.len]);
        try testing.expectEqual(c.plain.len - c.pn_len, w.pn_offset);
    }
}

test "RFC 9001 A.5: a short header with an empty connection ID" {
    var bytes = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    const p = try packet.parse(&bytes, opts);
    try testing.expectEqual(@as(usize, 1), p.short.pn_offset);
    try testing.expectEqual(bytes.len, p.short.bytes.len);
    // One octet less and the header protection sample is missing.
    try testing.expectError(error.Malformed, packet.parse(bytes[0..20], opts));
    // The unprotected header of the RFC: 4200bff4, key phase 0, three octets of packet number.
    var out: [8]u8 = undefined;
    const w = try packet.writeShort(&out, .{ .dcid = "", .pn = 654360564 & 0x3fff_ffff, .pn_len = 3 });
    try testing.expectEqualSlices(u8, &hex("4200bff4"), out[0..w.len]);
    try testing.expectEqual(@as(u3, 3), packet.pnLen(out[0]));
    try testing.expect(!packet.keyPhase(out[0]));
}

test "RFC 9001 and 9369 appendix A.4: Retry, whose tag quic-crypto verifies" {
    const retries = [_]struct { v: Version, bytes: []const u8, unused: u4 }{
        .{ .v = .v1, .bytes = &hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"), .unused = 0xf },
        .{ .v = .v2, .bytes = &hex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6"), .unused = 0xf },
    };
    for (retries) |r| {
        var wire: [64]u8 = undefined;
        @memcpy(wire[0..r.bytes.len], r.bytes);
        const p = (try packet.parse(wire[0..r.bytes.len], opts)).retry;
        try testing.expectEqual(r.v, p.version);
        try testing.expectEqual(@as(usize, 0), p.dcid.len);
        try testing.expectEqualSlices(u8, &scid8, p.scid);
        try testing.expectEqualStrings("token", p.token);
        try quic_crypto.verifyRetryTag(r.v, &dcid8, p.bytes);
        try testing.expectEqualSlices(u8, r.bytes[r.bytes.len - 16 ..], p.tag);
        var out: [64]u8 = undefined;
        const n = try packet.writeRetry(&out, r.v, "", &scid8, "token", r.unused);
        try testing.expectEqualSlices(u8, r.bytes[0 .. r.bytes.len - 16], out[0..n]);
    }
}

test "a Retry without a token is refused" {
    // First octet, version 1, two empty connection IDs, then the tag alone.
    var buf: [7 + 16]u8 = @splat(0);
    buf[0] = 0xf0;
    buf[4] = 1;
    try testing.expectError(error.Malformed, packet.parse(&buf, opts));
    var with: [7 + 17]u8 = @splat(0);
    with[0] = 0xf0;
    with[4] = 1;
    try testing.expectEqual(@as(usize, 1), (try packet.parse(&with, opts)).retry.token.len);
}

test "every long type of both versions is written and read back, with a token on Initial only" {
    for ([_]Version{ .v1, .v2 }) |version| {
        for ([_]packet.LongType{ .initial, .zero_rtt, .handshake }) |t| {
            var out: [128]u8 = @splat(0);
            const token: []const u8 = if (t == .initial) "tok" else "";
            const w = try packet.writeLong(&out, .{
                .version = version,
                .type = t,
                .dcid = "abcd",
                .scid = "efghij",
                .token = token,
                .pn = 0x0102,
                .pn_len = 2,
            });
            try packet.setLength(&out, w, 30);
            const p = try packet.parse(out[0 .. w.len + 30], opts);
            const l = switch (p) {
                .initial => |l| l,
                .zero_rtt => |l| l,
                .handshake => |l| l,
                else => return error.WrongType,
            };
            try testing.expectEqualStrings(@tagName(t), @tagName(p));
            try testing.expectEqualStrings("abcd", l.dcid);
            try testing.expectEqualStrings("efghij", l.scid);
            try testing.expectEqualStrings(token, l.token);
            try testing.expectEqual(w.pn_offset, l.pn_offset);
            try testing.expectEqual(w.len + 30, l.bytes.len);
            try testing.expectEqual(@as(u8, 0x01), l.bytes[l.pn_offset]);
        }
    }
}

test "writers refuse what a reader would refuse" {
    var out: [128]u8 = undefined;
    const long: [21]u8 = @splat(1);
    const base: packet.LongHeader = .{ .version = .v1, .type = .handshake, .dcid = "", .scid = "", .pn = 1, .pn_len = 1 };
    var h = base;
    h.type = .retry;
    try testing.expectError(error.Unencodable, packet.writeLong(&out, h));
    h = base;
    h.dcid = &long;
    try testing.expectError(error.Unencodable, packet.writeLong(&out, h));
    h = base;
    h.scid = &long;
    try testing.expectError(error.Unencodable, packet.writeLong(&out, h));
    h = base;
    h.token = "t";
    try testing.expectError(error.Unencodable, packet.writeLong(&out, h));
    h = base;
    h.pn_len = 0;
    try testing.expectError(error.Unencodable, packet.writeLong(&out, h));
    h.pn_len = 5;
    try testing.expectError(error.Unencodable, packet.writeLong(&out, h));
    try testing.expectError(error.BufferTooShort, packet.writeLong(out[0..9], base));

    const w = try packet.writeLong(&out, base);
    try packet.setLength(&out, w, packet.max_long_length - 1);
    try testing.expectEqualSlices(u8, &.{ 0x7f, 0xff }, out[w.pn_offset - 2 ..][0..2]);
    try testing.expectError(error.Unencodable, packet.setLength(&out, w, packet.max_long_length));
    try testing.expectError(error.BufferTooShort, packet.setLength(out[0 .. w.pn_offset - 1], w, 20));
    try testing.expectError(error.Unencodable, packet.setLength(&out, .{ .len = 10, .pn_offset = 1 }, 20));
    try testing.expectError(error.Unencodable, packet.setLength(&out, .{ .len = 3, .pn_offset = 4 }, 20));
    // No room for the Length field before the packet number; a packet number of five octets.
    try testing.expectError(error.Unencodable, packet.setLength(&out, .{ .len = 2, .pn_offset = 1 }, 20));
    try testing.expectError(error.Unencodable, packet.setLength(&out, .{ .len = w.pn_offset + 5, .pn_offset = w.pn_offset }, 20));

    try testing.expectError(error.Unencodable, packet.writeShort(&out, .{ .dcid = &long, .pn = 0, .pn_len = 1 }));
    try testing.expectError(error.Unencodable, packet.writeShort(&out, .{ .dcid = "", .pn = 0, .pn_len = 0 }));
    try testing.expectError(error.Unencodable, packet.writeRetry(&out, .v1, "", "", "", 0));
    try testing.expectError(error.Unencodable, packet.writeRetry(&out, .v1, &long, "", "t", 0));
    try testing.expectError(error.Unencodable, packet.writeRetry(&out, .v1, "", &long, "t", 0));
    const huge: [256]u8 = @splat(0);
    try testing.expectError(error.Unencodable, packet.writeVersionNegotiation(&out, &huge, "", &.{1}, 0));
    try testing.expectError(error.Unencodable, packet.writeVersionNegotiation(&out, "", &huge, &.{1}, 0));
    try testing.expectError(error.Unencodable, packet.writeVersionNegotiation(&out, "", "", &.{}, 0));
}

test "short header bits: spin, key phase, fixed bit" {
    var out: [64]u8 = @splat(0);
    _ = try packet.writeShort(&out, .{ .dcid = "ab", .pn = 0, .pn_len = 1, .spin = true, .key_phase = true });
    try testing.expectEqual(@as(u8, 0x64), out[0]);
    try testing.expect(packet.keyPhase(out[0]));
    try testing.expect(packet.keyPhase(0x44));
    try testing.expect(!packet.keyPhase(0x60));
    _ = try packet.writeShort(&out, .{ .dcid = "ab", .pn = 0, .pn_len = 4, .fixed_bit = false });
    try testing.expectEqual(@as(u8, 0x03), out[0]);
    const o: packet.Options = .{ .short_dcid_len = 2 };
    try testing.expectError(error.FixedBitClear, packet.parse(out[0..23], o));
    const p = try packet.parse(out[0..23], .{ .short_dcid_len = 2, .grease_bit = true });
    try testing.expectEqualStrings("ab", p.short.dcid);
    try testing.expectEqual(@as(usize, 3), p.short.pn_offset);
}

test "long header refusals: fixed bit, CID length, Length against the datagram and the sample" {
    var out: [128]u8 = @splat(0);
    const w = try packet.writeLong(&out, .{ .version = .v1, .type = .handshake, .dcid = "", .scid = "", .pn = 1, .pn_len = 1, .fixed_bit = false });
    try packet.setLength(&out, w, 19);
    try testing.expectError(error.FixedBitClear, packet.parse(out[0 .. w.len + 19], opts));
    _ = try packet.parse(out[0 .. w.len + 19], .{ .short_dcid_len = 0, .grease_bit = true });
    out[0] |= 0x40;
    _ = try packet.parse(out[0 .. w.len + 19], opts); // Length 20, the shortest
    try testing.expectError(error.Truncated, packet.parse(out[0 .. w.len + 18], opts));
    try packet.setLength(&out, w, 18);
    try testing.expectError(error.Malformed, packet.parse(out[0 .. w.len + 18], opts));

    // 21 octets of connection ID: refused for version 1, read for an unknown version.
    var long: [64]u8 = @splat(0);
    long[0] = 0xc0;
    long[4] = 1;
    long[5] = 21;
    try testing.expectError(error.CidTooLong, packet.parse(&long, opts));
    long[5] = 0;
    long[6] = 21;
    try testing.expectError(error.CidTooLong, packet.parse(&long, opts));
    long[6] = 0;
    long[5] = 21;
    long[4] = 9;
    try testing.expectEqual(@as(usize, 21), (try packet.parse(&long, opts)).unknown_version.dcid.len);
}

test "unknown versions are read by the invariants alone, connection IDs up to 255" {
    var buf: [600]u8 = @splat(0x55);
    buf[0] = 0x80; // fixed bit zero, which a version may define otherwise
    std.mem.writeInt(u32, buf[1..5], 0x0a0a0a0a, .big);
    buf[5] = 255;
    buf[6 + 255] = 255;
    const p = (try packet.parse(&buf, opts)).unknown_version;
    try testing.expectEqual(@as(u32, 0x0a0a0a0a), p.version);
    try testing.expectEqual(@as(usize, 255), p.dcid.len);
    try testing.expectEqual(@as(usize, 255), p.scid.len);
    try testing.expectEqual(buf.len, p.bytes.len);
    try testing.expectError(error.Truncated, packet.parse(buf[0..516], opts));
}

test "Version Negotiation written and read" {
    var out: [600]u8 = undefined;
    const cid: [255]u8 = @splat(3);
    const n = try packet.writeVersionNegotiation(&out, &cid, "xy", &.{ 1, 0x6b3343cf, 0x1a2a3a4a }, 0x3f);
    try testing.expectEqual(@as(u8, 0xff), out[0]);
    _ = try packet.writeVersionNegotiation(out[n..], "", "", &.{1}, 0);
    try testing.expectEqual(@as(u8, 0xc0), out[n]);
    var vn = (try packet.parse(out[0..n], opts)).version_negotiation;
    try testing.expectEqualSlices(u8, &cid, vn.dcid);
    try testing.expectEqualStrings("xy", vn.scid);
    var it = vn.iterator();
    try testing.expectEqual(@as(?u32, 1), it.next());
    try testing.expectEqual(@as(?u32, 0x6b3343cf), it.next());
    try testing.expectEqual(@as(?u32, 0x1a2a3a4a), it.next());
    try testing.expectEqual(@as(?u32, null), it.next());
    try testing.expectError(error.Malformed, packet.parse(out[0 .. n - 1], opts));
    try testing.expectError(error.Malformed, packet.parse(out[0 .. n - 12], opts));
}

fn coalesce(out: []u8, types: []const packet.LongType, dcids: []const []const u8) !usize {
    var pos: usize = 0;
    for (types, dcids) |t, d| {
        const w = try packet.writeLong(out[pos..], .{ .version = .v1, .type = t, .dcid = d, .scid = "", .pn = 0, .pn_len = 1 });
        try packet.setLength(out[pos..], w, 24);
        @memset(out[pos + w.len ..][0..24], 0);
        pos += w.len + 24;
    }
    return pos;
}

test "walk: coalesced packets, another connection ID passed over, a damaged packet ends it quietly" {
    var buf: [512]u8 = @splat(0);
    const o: packet.Options = .{ .short_dcid_len = 4 };
    var n = try coalesce(&buf, &.{ .initial, .zero_rtt, .handshake }, &.{ "aaaa", "bbbb", "aaaa" });
    const w = try packet.writeShort(buf[n..], .{ .dcid = "aaaa", .pn = 0, .pn_len = 1 });
    n += w.len + 20;

    var it = packet.Walker.init(buf[0..n], o);
    try testing.expectEqualStrings("initial", @tagName(it.next().?));
    try testing.expectEqualStrings("handshake", @tagName(it.next().?));
    try testing.expectEqualStrings("short", @tagName(it.next().?));
    try testing.expectEqual(@as(?packet.Packet, null), it.next());
    try testing.expectEqual(@as(usize, 1), it.ignored);
    try testing.expectEqual(@as(?packet.Error, null), it.damaged);

    // Cut inside the second packet: the first one is still delivered.
    const first = (try packet.parse(buf[0..n], o)).bytes().len;
    it = packet.Walker.init(buf[0 .. first + 10], o);
    try testing.expect(it.next() != null);
    try testing.expectEqual(@as(?packet.Packet, null), it.next());
    try testing.expectEqual(@as(?packet.Error, error.Truncated), it.damaged);
    try testing.expectEqual(@as(?packet.Packet, null), it.next());

    // Zeros behind the last packet: a short header with the fixed bit clear.
    n = try coalesce(&buf, &.{.initial}, &.{"aaaa"});
    @memset(buf[n..], 0);
    it = packet.Walker.init(&buf, o);
    try testing.expect(it.next() != null);
    try testing.expectEqual(@as(?packet.Packet, null), it.next());
    try testing.expectEqual(@as(?packet.Error, error.FixedBitClear), it.damaged);

    it = packet.Walker.init(&.{}, o);
    try testing.expectEqual(@as(?packet.Packet, null), it.next());
}

test "walk: a packet that cannot be used but has a Length is skipped, and its connection ID counts" {
    var buf: [512]u8 = @splat(0);
    const o: packet.Options = .{ .short_dcid_len = 4 };
    // Three Handshake packets of 24 octets of payload each; the first is then spoiled.
    const Spoil = enum { runt, fixed_bit, long_cid };
    for ([_]Spoil{ .runt, .fixed_bit, .long_cid }) |spoil| {
        var n: usize = 0;
        if (spoil == .long_cid) {
            // 21 octets of connection ID, which `writeLong` refuses: built by hand.
            const head = [_]u8{ 0xe0, 0, 0, 0, 1, 21 } ++ @as([21]u8, @splat('c')) ++ [_]u8{ 0, 0x40, 24 } ++ @as([24]u8, @splat(0));
            @memcpy(buf[0..head.len], &head);
            n = head.len;
        } else {
            n = try coalesce(&buf, &.{.handshake}, &.{"aaaa"});
            if (spoil == .fixed_bit) buf[0] &= 0xbf else {
                // Length 19: one octet short of the sample.
                buf[n - 25 - 1] = 19;
                n -= 24 + 1 - 19;
            }
        }
        const same = if (spoil == .long_cid) "ccccccccccccccccccccc" else "aaaa";
        const bad = n;
        n += try coalesce(buf[n..], &.{.handshake}, &.{"aaaa"});
        var it = packet.Walker.init(buf[0..n], o);
        const got = it.next();
        try testing.expectEqual(@as(usize, 1), it.skipped);
        try testing.expectEqualStrings(same, it.first_dcid.?);
        if (spoil == .long_cid) {
            // What follows has another connection ID than the first packet.
            try testing.expectEqual(@as(?packet.Packet, null), got);
            try testing.expectEqual(@as(usize, 1), it.ignored);
        } else {
            try testing.expectEqual(@as(usize, n - bad), got.?.bytes().len);
            try testing.expectEqual(@as(?packet.Packet, null), it.next());
        }
        try testing.expectEqual(@as(?packet.Error, null), it.damaged);
    }

    // A datagram of nothing but runts: each moves the walk, and the walk ends.
    var runts: [8 * 8]u8 = @splat(0);
    for (0..8) |i| @memcpy(runts[i * 8 ..][0..8], &[_]u8{ 0xe0, 0, 0, 0, 1, 0, 0, 0 });
    var it = packet.Walker.init(&runts, o);
    try testing.expectEqual(@as(?packet.Packet, null), it.next());
    try testing.expectEqual(@as(usize, 8), it.skipped);
    try testing.expectEqual(runts.len, it.pos);
    try testing.expectEqual(@as(?packet.Error, null), it.damaged);
    try testing.expectError(error.Malformed, packet.parse(&runts, o));
}

test "minPayload is what the parser asks for" {
    var buf: [64]u8 = @splat(0);
    for ([_]u3{ 1, 2, 3, 4 }) |pn_len| {
        const w = try packet.writeShort(&buf, .{ .dcid = "", .pn = 0, .pn_len = pn_len });
        const need = packet.minPayload(pn_len);
        _ = try packet.parse(buf[0 .. w.len + need], opts);
        try testing.expectError(error.Malformed, packet.parse(buf[0 .. w.len + need - 1], opts));
    }
}

test "RFC 9001 A.3 twice in one datagram: header protection comes off in place, the walk goes on" {
    const protected = hex("cf000000010008f067a5502a4262b5004075c0d9" ++ "5a48" ++ "2cd0991cd25b0aac406a5816b6394100");
    const hp = hex("c206b8d9b9f0f37644430b490eeaa314");
    var buf: [2 * 135]u8 = undefined;
    for (0..2) |i| {
        const one = padded(135, &protected);
        @memcpy(buf[i * 135 ..][0..135], &one);
    }
    var it = packet.Walker.init(&buf, opts);
    var count: usize = 0;
    while (it.next()) |p| : (count += 1) {
        const l = p.initial;
        const mask = try quic_crypto.headerprot.computeMaskAes(&hp, l.bytes[l.pn_offset + 4 ..][0..16].*);
        const removed = try quic_crypto.headerprot.remove(l.bytes, .long, l.pn_offset, mask);
        try testing.expectEqualSlices(u8, &hex("c1000000010008f067a5502a4262b50040750001"), l.bytes[0 .. l.pn_offset + removed.pn_len]);
        try testing.expectEqual(@as(u62, 1), try packet_number.decodeBytes(null, l.bytes[l.pn_offset..][0..removed.pn_len]));
        try testing.expectEqualSlices(u8, &scid8, l.scid);
        try testing.expectEqualStrings("", it.first_dcid.?);
    }
    try testing.expectEqual(@as(usize, 2), count);
}

test "what makes a packet unusable is named before what else is missing, and refuses a Retry too" {
    var retry: [7 + 17]u8 = @splat(0);
    retry[0] = 0xb0; // fixed bit clear
    retry[4] = 1;
    try testing.expectError(error.FixedBitClear, packet.parse(&retry, opts));
    try testing.expect((try packet.parse(&retry, .{ .short_dcid_len = 0, .grease_bit = true })) == .retry);

    // An Initial with a clear fixed bit, cut inside the token length, the token, the Length, and
    // inside what the Length announces.
    var initial = [_]u8{ 0x80, 0, 0, 0, 1, 0, 0, 2, 't', 'k', 30 } ++ @as([30]u8, @splat(0));
    for ([_]usize{ 7, 9, 10, 20 }) |n|
        try testing.expectError(error.FixedBitClear, packet.parse(initial[0..n], opts));
    initial[0] = 0xc0;
    for ([_]usize{ 7, 9, 10, 20 }) |n|
        try testing.expectError(error.Truncated, packet.parse(initial[0..n], opts));
}
