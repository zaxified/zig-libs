// SPDX-License-Identifier: MIT

//! No-panic sweep: every parser over every input of one and two octets and over every prefix of
//! valid inputs; every writer into every buffer length up to what it needs; a connection under short
//! datagrams, and under every short payload behind its real keys; an endpoint under both kinds of
//! header cut at every length, and tokens of every length.

const std = @import("std");
const testing = std.testing;
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const tp = @import("transport_params.zig");
const varint = @import("varint.zig");
const types = @import("types.zig");
const token = @import("token.zig");
const v = @import("quicgo_vectors.zig");
const real = @import("sim/real.zig");
const duo = @import("sim/duo.zig");
const Rig = @import("endpoint_rules_test.zig").Rig;
const Frame = frame.Frame;

const opts = [_]packet.Options{
    .{ .short_dcid_len = 0 },
    .{ .short_dcid_len = 20, .grease_bit = true },
    .{ .short_dcid_len = 255 },
};

/// Runs every parser; the values are used so that nothing is optimised away.
fn all(bytes: []const u8) void {
    var copy: [4096]u8 = undefined;
    @memcpy(copy[0..bytes.len], bytes);
    for (opts) |o| {
        var w = packet.Walker.init(copy[0..bytes.len], o);
        while (w.next()) |p| std.mem.doNotOptimizeAway(p.bytes().len);
    }
    var it = frame.Iterator.init(bytes);
    while (true) {
        const f = (it.next() catch break) orelse break;
        if (f == .ack) {
            var r = f.ack.ranges();
            while (r.next()) |x| std.mem.doNotOptimizeAway(x);
        }
        std.mem.doNotOptimizeAway(f.encodedLen());
    }
    for ([_]types.Side{ .client, .server }) |s| {
        if (tp.parse(bytes, s)) |p| std.mem.doNotOptimizeAway(p.initial_max_data) else |_| {}
    }
    if (varint.read(bytes)) |r| std.mem.doNotOptimizeAway(r.value) else |_| {}
}

test "every input of zero, one and two octets" {
    all("");
    for (0..256) |a| all(&.{@intCast(a)});
    for (0..65536) |x| all(&.{ @intCast(x >> 8), @truncate(x) });
}

test "every first octet of a long header of every version, cut at every length" {
    var buf: [48]u8 = undefined;
    for ([_]u32{ 0, 1, 0x6b3343cf, 0xff000000 }) |version| {
        for (0..128) |low| {
            @memset(&buf, 1);
            buf[0] = @intCast(0x80 | low);
            std.mem.writeInt(u32, buf[1..5], version, .big);
            for (0..buf.len + 1) |n| all(buf[0..n]);
        }
    }
}

test "length fields of the largest value are refused, not used" {
    const big = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    // CRYPTO, NEW_TOKEN, STREAM, CONNECTION_CLOSE, ACK range count.
    for ([_][]const u8{ &.{ 0x06, 0 }, &.{0x07}, &.{ 0x0a, 0 }, &.{ 0x1c, 0, 0 }, &.{ 0x1d, 0 }, &.{ 0x02, 5, 0 } }) |head| {
        var buf: [16]u8 = @splat(0);
        @memcpy(buf[0..head.len], head);
        @memcpy(buf[head.len..][0..8], &big);
        try testing.expectError(error.Truncated, frame.parse(&buf));
    }
    // A packet Length and a token length.
    var pkt: [64]u8 = @splat(0);
    pkt[0] = 0xc0;
    pkt[4] = 1;
    @memcpy(pkt[7..15], &big);
    try testing.expectError(error.Truncated, packet.parse(&pkt, opts[0]));
    pkt[7] = 0; // no token
    @memcpy(pkt[8..16], &big);
    try testing.expectError(error.Truncated, packet.parse(&pkt, opts[0]));
    try testing.expectError(error.Truncated, tp.parse(&(.{0} ++ big), .server));
}

test "a prefix of a valid frame is Truncated, but for the two forms that have no length" {
    const frames = [_][]const u8{
        v.ack_one,             v.ack_ranges_ecn,    v.reset_stream,         v.stop_sending,
        v.crypto,              v.new_token,         v.stream_plain,         v.stream_offset_fin,
        v.stream_empty_fin,    v.max_data,          v.max_stream_data,      v.max_streams_bidi,
        v.max_streams_uni,     v.data_blocked,      v.stream_data_blocked,  v.streams_blocked_bidi,
        v.streams_blocked_uni, v.new_connection_id, v.retire_connection_id, v.path_challenge,
        v.path_response,       v.connection_close,  v.application_close,
    };
    for (frames) |whole| {
        try testing.expectEqual(whole.len, (try frame.parse(whole)).len);
        for (1..whole.len) |n| try testing.expectError(error.Truncated, frame.parse(whole[0..n]));
    }
    // STREAM to the end of the packet: cut inside the header it is Truncated, behind it shorter data.
    for (1..v.stream_to_end.len) |n| {
        if (frame.parse(v.stream_to_end[0..n])) |p| {
            try testing.expect(n >= 4);
            try testing.expectEqual(n - 4, p.frame.stream.data.len);
        } else |err| {
            try testing.expect(n < 4);
            try testing.expectEqual(error.Truncated, err);
        }
    }
}

test "a prefix of a valid transport parameter block parses only at a parameter boundary" {
    for ([_]struct { b: []const u8, s: types.Side }{ .{ .b = v.params_client, .s = .client }, .{ .b = v.params_server, .s = .server } }) |c| {
        var boundary: [1024]bool = @splat(false);
        var pos: usize = 0;
        while (pos < c.b.len) {
            boundary[pos] = true;
            pos += (try varint.read(c.b[pos..])).len;
            const l = try varint.read(c.b[pos..]);
            pos += l.len + @as(usize, @intCast(l.value));
        }
        for (0..c.b.len) |n| {
            if (tp.parse(c.b[0..n], c.s)) |_| {
                try testing.expect(boundary[n]);
            } else |err| {
                try testing.expect(!boundary[n]);
                try testing.expectEqual(error.Truncated, err);
            }
        }
    }
}

test "a prefix of a packet: long headers are refused, the forms without a length end at the AEAD" {
    var buf: [128]u8 = @splat(7);
    const w = try packet.writeLong(&buf, .{ .version = .v1, .type = .initial, .dcid = "12345678", .scid = "abcd", .token = "tk", .pn = 9, .pn_len = 2 });
    try packet.setLength(&buf, w, 40);
    for (0..w.len + 40) |n| {
        if (packet.parse(buf[0..n], opts[0])) |_| return error.PrefixAccepted else |err| try testing.expectEqual(error.Truncated, err);
    }
    // A short header carries no length: a prefix that still holds the sample parses, and its tag fails.
    const s = try packet.writeShort(&buf, .{ .dcid = "12345678", .pn = 9, .pn_len = 2 });
    const o: packet.Options = .{ .short_dcid_len = 8 };
    for (0..s.len + 40) |n| {
        const ok = if (packet.parse(buf[0..n], o)) |_| true else |_| false;
        try testing.expectEqual(n >= 1 + 8 + packet.min_protected_len, ok);
    }
}

test "every writer, into every shorter buffer, says so, and fills one of exactly its size" {
    var out: [256]u8 = undefined;
    var full: [256]u8 = undefined;
    var it = frame.Iterator.init(v.ack_ranges_ecn ++ v.new_connection_id ++ v.connection_close ++ v.stream_offset_fin);
    while (try it.next()) |f| {
        const need = try f.write(&full);
        for (0..need) |n| try testing.expectError(error.BufferTooShort, f.write(out[0..n]));
        try testing.expectEqualSlices(u8, full[0..need], out[0..try f.write(out[0..need])]);
    }
    const p = try tp.parse(v.params_server, .server);
    const need = try tp.write(&full, &p, .server, .{ .n = 1, .value = "x" });
    for (0..need) |n| try testing.expectError(error.BufferTooShort, tp.write(out[0..n], &p, .server, .{ .n = 1, .value = "x" }));
    try testing.expectEqualSlices(u8, full[0..need], out[0..try tp.write(out[0..need], &p, .server, .{ .n = 1, .value = "x" })]);

    const header: packet.LongHeader = .{ .version = .v2, .type = .initial, .dcid = "abc", .scid = "de", .token = "f", .pn = 1, .pn_len = 4 };
    const l = (try packet.writeLong(&full, header)).len;
    for (0..l) |n| try testing.expectError(error.BufferTooShort, packet.writeLong(out[0..n], header));
    try testing.expectEqualSlices(u8, full[0..l], out[0..(try packet.writeLong(out[0..l], header)).len]);
    const sh: packet.ShortHeader = .{ .dcid = "abc", .pn = 1, .pn_len = 4 };
    const sl = (try packet.writeShort(&full, sh)).len;
    for (0..sl) |n| try testing.expectError(error.BufferTooShort, packet.writeShort(out[0..n], sh));
    try testing.expectEqualSlices(u8, full[0..sl], out[0..(try packet.writeShort(out[0..sl], sh)).len]);
    const rl = try packet.writeRetry(&full, .v1, "ab", "cd", "tok", 0);
    for (0..rl) |n| try testing.expectError(error.BufferTooShort, packet.writeRetry(out[0..n], .v1, "ab", "cd", "tok", 0));
    try testing.expectEqualSlices(u8, full[0..rl], out[0..try packet.writeRetry(out[0..rl], .v1, "ab", "cd", "tok", 0)]);
    const vl = try packet.writeVersionNegotiation(&full, "ab", "cd", &.{ 1, 2 }, 0);
    for (0..vl) |n| try testing.expectError(error.BufferTooShort, packet.writeVersionNegotiation(out[0..n], "ab", "cd", &.{ 1, 2 }, 0));
    try testing.expectEqualSlices(u8, full[0..vl], out[0..try packet.writeVersionNegotiation(out[0..vl], "ab", "cd", &.{ 1, 2 }, 0)]);
}

test "a connection under every datagram of up to two octets, and every header with little behind it" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(duo.Duo);
    defer testing.allocator.destroy(d);
    for ([_]bool{ false, true }) |connected| {
        try d.init(testing.allocator, .{ .client = .{ .world = w } });
        defer d.deinit();
        if (connected) try d.connect() else _ = try d.send(0);
        for ([_]u1{ 0, 1 }) |to| {
            for (0..256) |a| {
                var one = [1]u8{@intCast(a)};
                d.hit(to, &one);
            }
            for (0..65536) |x| {
                var two = [2]u8{ @intCast(x >> 8), @truncate(x) };
                d.hit(to, &two);
            }
            // To the right connection ID, for each first octet and version, cut anywhere.
            for ([_]u32{ 0, 1, 0x6b3343cf, 0xff000000 }) |version| for (0..256) |first| for ([_]usize{ 0, 1, 7, 14, 15, 23, 24, 25, 26, 45, 60, 1200 }) |n| {
                var buf: [1200]u8 = @splat(0);
                buf[0] = @intCast(first);
                const cid = d.ends[to].c.local_cid.slice();
                if (first & 0x80 == 0) @memcpy(buf[1..9], cid) else {
                    std.mem.writeInt(u32, buf[1..5], version, .big);
                    buf[5] = 8;
                    @memcpy(buf[6..14], cid);
                    buf[14] = 8;
                    buf[25] = 0x40;
                    buf[26] = 30;
                }
                d.hit(to, buf[0..n]);
            };
            // A Version Negotiation packet alone may end a client that has heard nothing.
            if (connected) try testing.expect(!d.ends[to].c.isOver());
        }
        if (connected) try d.wait(100 * duo.ms);
    }
}

test "a connection under every type of frame with little or nonsense behind it" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(duo.Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w } });
    defer d.deinit();
    try d.connect();
    var closed: usize = 0;
    // Two octet types are in the shortest encoding from 0x40 on.
    // Every type with every length from both ends; the fill rotates, so each
    // type meets all five (every fill with each, with QUIC_FUZZ set). An attack
    // that closes the connection costs a new handshake.
    const full = @import("testkit").longForm("QUIC_FUZZ");
    const fills = [_]u8{ 0, 1, 0x3f, 0x7f, 0xff };
    for (0..0x44) |t| for (fills, 0..) |fill, fi| for ([_]usize{ 0, 1, 2, 9, 40 }, 0..) |n, ni| for ([_]u1{ 0, 1 }) |from| {
        if (!full and fi != (t + ni + 2 * @as(usize, from)) % fills.len) continue;
        var raw: [42]u8 = @splat(fill);
        const head: usize = if (t < 0x40) 1 else 2;
        if (head == 1) raw[0] = @intCast(t) else raw[0..2].* = .{ 0x40, @intCast(t) };
        try d.attack(from, &.{}, .{ .raw = raw[0 .. head + n] });
        if (!d.ends[from ^ 1].c.isOver()) continue;
        closed += 1;
        while (d.ends[from ^ 1].c.event()) |_| {}
        // The other one may never hear of it: then its idle timer ends it.
        try d.wait(40_000 * duo.ms);
        try testing.expect(d.client().finished() and d.server().finished());
        d.deinit();
        try d.init(testing.allocator, .{ .seed = closed, .client = .{ .world = w } });
        try d.connect();
    };
    try testing.expect(closed > @as(usize, if (full) 500 else 100));
}

test "an endpoint under every datagram of up to two octets, and every header cut at every length" {
    var r: Rig = try .init(.{ .workers = 3 });
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(100 * std.time.ns_per_ms);
    const who = r.t.hosts[1].address;
    var buf: [1500]u8 = undefined;
    for (0..256) |a| {
        buf[0] = @intCast(a);
        _ = r.hit(e, who, buf[0..1]);
        for (0..256) |b| {
            buf[0..2].* = .{ @intCast(a), @intCast(b) };
            _ = r.hit(e, who, buf[0..2]);
        }
    }
    // Lengths of the two connection IDs and of the token: none, usual, the longest, past the end.
    for ([_]u32{ 0, 1, 0x6b3343cf, 0x0a0a0a0a }) |version| for ([_]u8{ 0, 0x10, 0x20, 0x30, 0x7f }) |low| for ([_]u8{ 0, 8, 20, 21, 255 }) |dcid| for ([_]u8{ 0, 8, 21, 255 }) |scid| {
        for ([_]usize{ 1, 5, 6, 7, 14, 15, 23, 24, 25, 60, 500, 1199, 1200, 1500 }) |n| {
            @memset(&buf, 1);
            buf[0] = 0x80 | low;
            std.mem.writeInt(u32, buf[1..5], version, .big);
            buf[5] = dcid;
            buf[6 + @as(usize, dcid)] = scid;
            const o = r.hit(e, who, buf[0..n]) orelse continue;
            switch (o) {
                .incoming => |id| try testing.expectError(error.Junk, e.accept(r.t.now, id, .{ .tls = &r.t.tls })),
                // At its rate: later ones are not said.
                .reply => |x| try testing.expect(x.len * 3 <= 1200),
                .other_worker => {},
            }
        }
    };
    try testing.expectEqual(@as(u32, 1), e.stats().connections);
    try testing.expectEqual(@as(u32, 0), e.stats().waiting);
}

test "a token of every length and first octet" {
    const key: token.Key = @splat(7);
    const cid = try types.Cid.init("12345678");
    var buf: [200]u8 = @splat(0);
    for (0..buf.len) |n| for (0..4) |kind| {
        if (n != 0) buf[0] = @intCast(kind);
        const x = token.verify(buf[0..n], .{ .now = &key, .before = &key }, &.{ .ip4 = .unspecified(1) }, &cid, 0);
        try testing.expect(x == .none or (x == .bad_retry and n == token.retry_len and kind == 1));
    };
}
