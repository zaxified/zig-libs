// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for the codecs.
//!
//! `QUIC_FUZZ=<runs>[,<first seed>]` runs the harnesses (testkit's fuzz driver; `_ONLY` selects one
//! by name). Under the driver each builds structured input and damages it; under `zig build --fuzz`
//! the input goes to the parsers as it is.
//! - `quic-datagram`: coalesced datagrams of every header form, then damaged: the walk ends, having
//!   used up the datagram unless it says why not, every slice lies inside its packet, an undamaged
//!   datagram gives the packets it was made of.
//! - `quic-frames`: frames of every kind with arbitrary field values: what `write` accepts parses
//!   back to the same value (what it refuses is not asked of the parser); damaged payloads parse or fail, and what parses is written
//!   back no longer and reads the same.
//! - `quic-params`: transport parameters, the same two ways.
//! - `quic-pn`: packet numbers through `encodedLen`, `write` and `decode`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const tp = @import("transport_params.zig");
const pn = @import("packet_number.zig");
const varint = @import("varint.zig");
const types = @import("types.zig");
const fuzz_driver = testkit.fuzz.driver;
const Frame = frame.Frame;

/// Reach counters for one harness's labels.
fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

/// A `u62` of any width, small ones as likely as large ones.
fn number(src: anytype) u62 {
    return src.value(u62) >> src.valueRangeAtMost(u6, 0, 61);
}

/// A few damaged octets, sometimes a shorter input. Returns the new length.
fn damage(src: anytype, buf: []u8, len: usize) usize {
    var n = len;
    for (0..1 + src.index(3)) |_| {
        if (n == 0) return 0;
        switch (src.index(4)) {
            0 => buf[src.index(n)] ^= @as(u8, 1) << src.valueRangeAtMost(u3, 0, 7),
            1 => buf[src.index(n)] = src.value(u8),
            // The head, where types and lengths are.
            2 => buf[src.index(@min(n, 8))] = src.value(u8),
            else => n = src.index(n),
        }
    }
    return n;
}

fn inside(whole: []const u8, part: []const u8) bool {
    if (part.len == 0) return true;
    const a = @intFromPtr(whole.ptr);
    const b = @intFromPtr(part.ptr);
    return b >= a and b + part.len <= a + whole.len;
}

// ── quic-datagram ───────────────────────────────────────────────────────────

const DgLabel = enum { initial, zero_rtt, handshake, short, retry, version_negotiation, unknown_version, intact, damaged, ignored_dcid, walk_refused, skipped };
const Dg = Marker(DgLabel);

fn checkWalk(datagram: []u8, options: packet.Options) !usize {
    var w = packet.Walker.init(datagram, options);
    var count: usize = 0;
    var end: usize = 0;
    var moved: usize = 0;
    while (w.next()) |p| {
        if (w.pos <= moved) return error.WalkDoesNotMove;
        moved = w.pos;
        count += 1;
        if (count > datagram.len) return error.WalkDoesNotEnd;
        const b = p.bytes();
        if (b.len == 0 or !inside(datagram, b)) return error.PacketOutsideDatagram;
        const start = @intFromPtr(b.ptr) - @intFromPtr(datagram.ptr);
        if (start < end) return error.PacketsOverlap;
        end = start + b.len;
        if (!inside(b, p.dcid())) return error.SliceOutsidePacket;
        switch (p) {
            .initial, .zero_rtt, .handshake => |l| {
                if (!inside(b, l.scid) or !inside(b, l.token)) return error.SliceOutsidePacket;
                if (l.pn_offset > b.len or b.len - l.pn_offset < packet.min_protected_len) return error.BadPnOffset;
                if (l.dcid.len > types.max_cid_len or l.scid.len > types.max_cid_len) return error.LongCid;
            },
            .short => |s| {
                if (b.len - s.pn_offset < packet.min_protected_len) return error.BadPnOffset;
            },
            .retry => |r| {
                if (!inside(b, r.scid) or !inside(b, r.token) or r.token.len == 0) return error.SliceOutsidePacket;
            },
            .version_negotiation => |v| {
                if (!inside(b, v.scid) or !inside(b, v.versions)) return error.SliceOutsidePacket;
                var it = v.iterator();
                var n: usize = 0;
                while (it.next()) |_| n += 1;
                if (n != v.versions.len / 4 or n == 0) return error.BadVersionList;
            },
            .unknown_version => |u| {
                if (!inside(b, u.scid)) return error.SliceOutsidePacket;
            },
        }
        switch (p) {
            inline else => |_, tag| Dg.mark(@field(DgLabel, @tagName(tag))),
        }
    }
    if (w.ignored > 0) Dg.mark(.ignored_dcid);
    if (w.damaged != null) Dg.mark(.walk_refused);
    if (w.skipped > 0) Dg.mark(.skipped);
    // Every turn of the walk moves: it stops short of the end only where it says why.
    if (w.damaged == null and w.pos != datagram.len) return error.WalkStopsShort;
    if (w.skipped + w.ignored + count > datagram.len) return error.WalkDoesNotEnd;
    return count;
}

pub fn fuzzDatagram(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [1024]u8 = undefined;
    const dcid_len = src.index(9);
    var dcid: [8]u8 = undefined;
    src.bytes(&dcid);
    var other: [8]u8 = undefined;
    src.bytes(&other);
    const version: packet.Version = if (src.value(bool)) .v1 else .v2;

    var pos: usize = 0;
    var made: usize = 0;
    var passed: usize = 0;
    var first_dcid: ?[]const u8 = null;
    const wanted = 1 + src.index(4);
    while (made + passed < wanted) {
        const d = if (src.index(6) == 0) other[0..dcid_len] else dcid[0..dcid_len];
        const mine = first_dcid == null or std.mem.eql(u8, first_dcid.?, d);
        const payload = packet.min_protected_len + src.index(40);
        var ends = false;
        const out = buf[pos..];
        switch (src.index(9)) {
            0, 1, 2 => |k| {
                const t: packet.LongType = switch (k) {
                    0 => .initial,
                    1 => .zero_rtt,
                    else => .handshake,
                };
                const token: []const u8 = if (t == .initial) other[0..src.index(9)] else "";
                const w = try packet.writeLong(out, .{ .version = version, .type = t, .dcid = d, .scid = other[0..src.index(9)], .token = token, .pn = number(src), .pn_len = src.valueRangeAtMost(u3, 1, 4) });
                // Now and then a runt: too short to sample, and the walk goes past it.
                const runt = src.index(8) == 0;
                const size = if (runt) src.index(packet.minPayload(@intCast(w.len - w.pn_offset))) else payload;
                try packet.setLength(out, w, size);
                src.bytes(out[w.len..][0..size]);
                pos += w.len + size;
                if (runt) {
                    if (first_dcid == null) first_dcid = d;
                    if (pos > 700) break;
                    continue;
                }
            },
            3 => {
                const w = try packet.writeShort(out, .{ .dcid = d, .pn = number(src), .pn_len = src.valueRangeAtMost(u3, 1, 4), .spin = src.value(bool), .key_phase = src.value(bool) });
                src.bytes(out[w.len..][0..payload]);
                pos += w.len + payload;
                ends = true;
            },
            4 => {
                const n = try packet.writeRetry(out, version, d, other[0..4], other[0 .. 1 + src.index(8)], src.value(u4));
                src.bytes(out[n..][0..16]);
                pos += n + 16;
                ends = true;
            },
            5 => {
                pos += try packet.writeVersionNegotiation(out, d, other[0..4], &.{ src.value(u32), 1 }, src.value(u6));
                ends = true;
            },
            6 => {
                out[0] = 0x80 | src.value(u8);
                std.mem.writeInt(u32, out[1..5], 0x1a2a3a4a, .big);
                out[5] = @intCast(d.len);
                @memcpy(out[6..][0..d.len], d);
                out[6 + d.len] = 0;
                pos += 7 + d.len + src.index(20);
                ends = true;
            },
            else => continue,
        }
        if (mine) made += 1 else passed += 1;
        if (first_dcid == null) first_dcid = d;
        if (ends) break;
        if (pos > 700) break;
    }

    const options: packet.Options = .{ .short_dcid_len = @intCast(dcid_len), .grease_bit = src.index(8) == 0 };
    if (src.value(bool)) {
        Dg.mark(.intact);
        if (try checkWalk(buf[0..pos], options) != made) return error.PacketsLost;
    } else {
        Dg.mark(.damaged);
        pos = damage(src, &buf, pos);
        _ = try checkWalk(buf[0..pos], options);
    }
}

// ── quic-frames ─────────────────────────────────────────────────────────────

const Fr = Marker(FrLabel);
const FrLabel = enum {
    padding,
    ping,
    ack,
    reset_stream,
    stop_sending,
    crypto,
    new_token,
    stream,
    max_data,
    max_stream_data,
    max_streams,
    data_blocked,
    stream_data_blocked,
    streams_blocked,
    new_connection_id,
    retire_connection_id,
    path_challenge,
    path_response,
    connection_close,
    application_close,
    handshake_done,
    datagram,
    ack_frequency,
    immediate_ack,
    unencodable,
    damaged_parsed,
    damaged_refused,
    ack_ranges_many,
};

comptime {
    for (@typeInfo(frame.Kind).@"enum".field_names, 0..) |name, i| std.debug.assert(std.mem.eql(u8, name, @typeInfo(FrLabel).@"enum".field_names[i]));
}

fn sameRanges(a: *const frame.Ack, b: *const frame.Ack) !void {
    var x = a.ranges();
    var y = b.ranges();
    while (x.next()) |r| {
        try testing.expectEqualDeep(@as(?frame.Range, r), y.next());
    }
    try testing.expectEqual(@as(?frame.Range, null), y.next());
    try testing.expectEqual(a.delay, b.delay);
    try testing.expectEqualDeep(a.ecn, b.ecn);
}

fn same(a: Frame, b: Frame) !void {
    if (a == .ack and b == .ack) return sameRanges(&a.ack, &b.ack);
    try testing.expectEqualDeep(a, b);
}

/// What `parse` returns, written again, reads back the same and is a fixed point.
fn rewrite(f: Frame, len: usize) !void {
    var a: [2048]u8 = undefined;
    var b: [2048]u8 = undefined;
    const n = try f.write(&a);
    if (n != f.encodedLen()) return error.LengthDisagrees;
    if (n > len) return error.LongerThanRead;
    const p = try frame.parse(a[0..n]);
    if (p.len != n) return error.LengthDisagrees;
    try same(f, p.frame);
    const m = try p.frame.write(&b);
    try testing.expectEqualSlices(u8, a[0..n], b[0..m]);
}

fn walkPayload(payload: []const u8) !void {
    var it = frame.Iterator.init(payload);
    var turns: usize = 0;
    var at: usize = 0;
    while (true) {
        const f = (it.next() catch {
            Fr.mark(.damaged_refused);
            return;
        }) orelse return;
        turns += 1;
        if (turns > payload.len) return error.WalkDoesNotEnd;
        Fr.mark(.damaged_parsed);
        if (f == .ack) {
            var r = f.ack.ranges();
            var prev: ?u62 = null;
            var count: usize = 0;
            while (r.next()) |x| : (count += 1) {
                if (x.smallest > x.largest or (prev != null and x.largest + 2 > prev.?)) return error.BadRange;
                prev = x.smallest;
            }
            if (count > payload.len) return error.WalkDoesNotEnd;
        }
        // A STREAM frame without a Length keeps that form, so no frame grows when written again.
        try rewrite(f, it.pos - at);
        at = it.pos;
    }
}

pub fn fuzzFrames(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var wire: [2048]u8 = undefined;
    var data: [64]u8 = undefined;
    src.bytes(&data);
    var token: [16]u8 = undefined;
    src.bytes(&token);
    var ranges: [40]frame.Range = undefined;
    var pos: usize = 0;
    for (0..1 + src.index(5)) |_| {
        const slice = data[0..src.index(data.len + 1)];
        const kind = src.value(frame.Kind);
        const limit = if (src.index(4) == 0) number(src) else number(src) >> 2;
        var ack_buf: [1024]u8 = undefined;
        const f: Frame = switch (kind) {
            .padding => .{ .padding = 1 + src.index(20) },
            .ping => .ping,
            .handshake_done => .handshake_done,
            .datagram => .{ .datagram = .{ .data = slice, .last = false } },
            .ack => blk: {
                // Built downwards from a random top.
                var count: usize = 0;
                var top: u62 = number(src);
                const want = 1 + src.index(ranges.len);
                while (count < want) {
                    const len = @min(number(src) >> 30, top);
                    ranges[count] = .{ .largest = top, .smallest = top - len };
                    count += 1;
                    const gap = 2 + (number(src) >> 40);
                    if (top - len < gap) break;
                    top = top - len - gap;
                }
                if (count > 8) Fr.mark(.ack_ranges_many);
                const ecn: ?frame.EcnCounts = if (src.value(bool)) .{ .ect0 = number(src), .ect1 = number(src), .ce = number(src) } else null;
                const delay = number(src);
                const n = try frame.writeAck(&ack_buf, delay, ranges[0..count], ecn);
                if (n != try frame.ackLen(delay, ranges[0..count], ecn)) return error.LengthDisagrees;
                const p = try frame.parse(ack_buf[0..n]);
                var it = p.frame.ack.ranges();
                for (ranges[0..count]) |r| try testing.expectEqualDeep(@as(?frame.Range, r), it.next());
                try testing.expectEqual(@as(?frame.Range, null), it.next());
                break :blk p.frame;
            },
            .reset_stream => .{ .reset_stream = .{ .id = @fromBackingInt(number(src)), .code = number(src), .final_size = number(src) } },
            .stop_sending => .{ .stop_sending = .{ .id = @fromBackingInt(number(src)), .code = number(src) } },
            .crypto => .{ .crypto = .{ .offset = if (src.index(8) == 0) varint.max - (number(src) >> 56) else number(src), .data = slice } },
            .new_token => .{ .new_token = slice },
            .stream => .{ .stream = .{ .id = @fromBackingInt(number(src)), .offset = if (src.index(8) == 0) varint.max - (number(src) >> 56) else number(src), .data = slice, .fin = src.value(bool), .last = src.value(bool) } },
            .max_data => .{ .max_data = number(src) },
            .max_stream_data => .{ .max_stream_data = .{ .id = @fromBackingInt(number(src)), .max = number(src) } },
            .max_streams => .{ .max_streams = .{ .dir = src.value(types.Dir), .max = limit } },
            .data_blocked => .{ .data_blocked = number(src) },
            .stream_data_blocked => .{ .stream_data_blocked = .{ .id = @fromBackingInt(number(src)), .limit = number(src) } },
            .streams_blocked => .{ .streams_blocked = .{ .dir = src.value(types.Dir), .limit = limit } },
            .new_connection_id => .{ .new_connection_id = .{ .sequence = number(src), .retire_prior_to = number(src), .cid = data[0..src.index(25)], .reset_token = token } },
            .retire_connection_id => .{ .retire_connection_id = number(src) },
            .path_challenge => .{ .path_challenge = data[0..8].* },
            .path_response => .{ .path_response = data[0..8].* },
            .connection_close => .{ .connection_close = .{ .code = @fromBackingInt(number(src)), .frame_type = number(src), .reason = slice } },
            .application_close => .{ .application_close = .{ .code = number(src), .reason = slice } },
            .ack_frequency => .{ .ack_frequency = .{ .sequence = number(src), .eliciting_threshold = number(src), .max_ack_delay_us = number(src), .reordering_threshold = number(src) } },
            .immediate_ack => .immediate_ack,
        };
        const out = wire[pos..];
        const n = f.write(out) catch |err| switch (err) {
            error.Unencodable => {
                Fr.mark(.unencodable);
                continue;
            },
            error.BufferTooShort => break,
        };
        if (n != f.encodedLen()) return error.LengthDisagrees;
        // What `write` accepted, `parse` gives back.
        const p = try frame.parse(out[0..n]);
        if (p.len != n) return error.LengthDisagrees;
        try same(f, p.frame);
        // Exactly one octet less of room is refused.
        var short: [2048]u8 = undefined;
        try testing.expectError(error.BufferTooShort, f.write(short[0 .. n - 1]));
        switch (kind) {
            inline else => |k| Fr.mark(@field(FrLabel, @tagName(k))),
        }
        if (f == .stream and f.stream.last) {
            try walkPayload(out[0..n]);
            continue;
        }
        pos += n;
    }
    var len = pos;
    if (src.value(bool)) len = damage(src, &wire, len) else if (src.index(8) == 0) {
        len = src.index(64);
        src.bytes(wire[0..len]);
    }
    try walkPayload(wire[0..len]);
}

// ── quic-params ─────────────────────────────────────────────────────────────

const Pa = Marker(enum { client, server, round_trip, unencodable, preferred_address, version_information, greased, damaged_parsed, damaged_refused });

fn sameParams(a: tp.Parameters, b: tp.Parameters) !void {
    var x = a;
    var y = b;
    // The one borrowed field is compared by content.
    if ((x.version_information == null) != (y.version_information == null)) return error.VersionInformationLost;
    if (x.version_information) |v| {
        try testing.expectEqual(v.chosen, y.version_information.?.chosen);
        try testing.expectEqualSlices(u8, v.available, y.version_information.?.available);
    }
    x.version_information = null;
    y.version_information = null;
    try testing.expectEqualDeep(x, y);
}

fn checkParams(bytes: []const u8, sender: types.Side) !void {
    const p = tp.parse(bytes, sender) catch {
        Pa.mark(.damaged_refused);
        return;
    };
    Pa.mark(.damaged_parsed);
    var out: [2048]u8 = undefined;
    const n = try tp.write(&out, &p, sender, null);
    if (n > bytes.len) return error.LongerThanRead;
    try sameParams(p, try tp.parse(out[0..n], sender));
}

pub fn fuzzParams(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var wire: [1024]u8 = undefined;
    const sender = src.value(types.Side);
    var cid_bytes: [20]u8 = undefined;
    src.bytes(&cid_bytes);
    var p: tp.Parameters = .{};
    var list: [32]u8 = undefined;
    // Each field is set with some chance, sometimes outside its range.
    if (src.value(bool)) p.max_idle_timeout_ms = number(src);
    if (src.value(bool)) p.max_udp_payload_size = 1199 + (number(src) >> 40);
    if (src.value(bool)) p.initial_max_data = number(src);
    if (src.value(bool)) p.initial_max_stream_data_bidi_local = number(src);
    if (src.value(bool)) p.initial_max_stream_data_bidi_remote = number(src);
    if (src.value(bool)) p.initial_max_stream_data_uni = number(src);
    if (src.value(bool)) p.initial_max_streams_bidi = number(src) >> 1;
    if (src.value(bool)) p.initial_max_streams_uni = number(src) >> 1;
    if (src.value(bool)) p.ack_delay_exponent = src.valueRangeAtMost(u8, 0, 22);
    if (src.value(bool)) p.max_ack_delay_ms = src.valueRangeAtMost(u16, 0, 17000);
    p.disable_active_migration = src.value(bool);
    p.grease_quic_bit = src.value(bool);
    if (src.value(bool)) p.active_connection_id_limit = @intCast(src.index(20));
    if (src.value(bool)) p.initial_source_connection_id = try types.Cid.init(cid_bytes[0..src.index(21)]);
    if (src.index(4) == 0) p.original_destination_connection_id = try types.Cid.init(cid_bytes[0..src.index(21)]);
    if (src.index(4) == 0) p.retry_source_connection_id = try types.Cid.init(cid_bytes[0..src.index(21)]);
    if (src.index(4) == 0) p.stateless_reset_token = cid_bytes[0..16].*;
    if (src.index(4) == 0) p.preferred_address = .{
        .ipv4 = cid_bytes[0..4].*,
        .ipv4_port = src.value(u16),
        .ipv6 = cid_bytes[4..20].*,
        .ipv6_port = src.value(u16),
        .cid = try types.Cid.init(cid_bytes[0..src.index(21)]),
        .reset_token = cid_bytes[0..16].*,
    };
    if (src.index(3) == 0) {
        var versions: [8]u32 = undefined;
        const count = src.index(versions.len);
        for (versions[0..count]) |*v| v.* = src.valueRangeAtMost(u32, 0, 3);
        p.version_information = .{ .chosen = src.valueRangeAtMost(u32, 0, 3), .available = try tp.encodeVersions(&list, versions[0..count]) };
    }
    const grease: ?tp.Grease = if (src.value(bool)) .{ .n = src.value(u32), .value = cid_bytes[0..src.index(8)] } else null;

    const n = tp.write(&wire, &p, sender, grease) catch |err| switch (err) {
        error.Unencodable => {
            Pa.mark(.unencodable);
            return;
        },
        error.BufferTooShort => return err,
    };
    if (n != tp.encodedLen(&p, grease)) return error.LengthDisagrees;
    try sameParams(p, try tp.parse(wire[0..n], sender));
    Pa.mark(.round_trip);
    if (sender == .client) Pa.mark(.client) else Pa.mark(.server);
    if (p.preferred_address != null) Pa.mark(.preferred_address);
    if (p.version_information != null) Pa.mark(.version_information);
    if (grease != null) Pa.mark(.greased);
    const len = damage(src, &wire, n);
    try checkParams(wire[0..len], sender);
}

// ── quic-pn ─────────────────────────────────────────────────────────────────

const Pn = Marker(enum { one, two, three, four, too_far, arbitrary });

pub fn fuzzPacketNumber(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [21]u8 = undefined;
    src.bytes(&raw);
    // Arbitrary octets: any `largest`, truncated value and width give a number in range.
    const largest = std.mem.readInt(u64, raw[0..8], .little);
    const truncated = std.mem.readInt(u32, raw[8..12], .little);
    const got = pn.decode(if (raw[12] & 1 == 0) null else @truncate(largest), truncated, @truncate(raw[12] >> 1));
    if (got > pn.max) return error.OutOfRange;
    Pn.mark(.arbitrary);

    const acked: u62 = @truncate(std.mem.readInt(u64, raw[13..21], .little));
    const distance = 1 + (@as(u64, truncated) >> @intCast(raw[12] % 32));
    if (acked > pn.max - distance) return;
    const full: u62 = @intCast(acked + distance);
    const n = pn.encodedLen(full, acked) catch {
        if (distance <= 1 << 31) return error.RefusedInRange;
        Pn.mark(.too_far);
        return;
    };
    var out: [4]u8 = undefined;
    try pn.write(&out, full, n);
    var t: u32 = 0;
    for (out[0..n]) |b| t = t << 8 | b;
    // Any receiver that has seen something from `acked` to the packet before this one.
    if (pn.decode(acked, t, n) != full or pn.decode(full - 1, t, n) != full) return error.NotRecovered;
    switch (n) {
        1 => Pn.mark(.one),
        2 => Pn.mark(.two),
        3 => Pn.mark(.three),
        else => Pn.mark(.four),
    }
}

// ── drivers ─────────────────────────────────────────────────────────────────

// Under `zig build --fuzz` the input is the datagram, payload or extension itself, so that a crash
// it finds is the bytes that caused it. The structured harnesses above run under the driver.
fn smithDatagram(_: void, smith: *std.testing.Smith) !void {
    var buf: [1024]u8 = undefined;
    const n = smith.slice(&buf);
    _ = try checkWalk(buf[0..n], .{ .short_dcid_len = 8 });
}
fn smithFrames(_: void, smith: *std.testing.Smith) !void {
    var wire: [2048]u8 = undefined;
    const n = smith.slice(&wire);
    try walkPayload(wire[0..n]);
}
fn smithParams(_: void, smith: *std.testing.Smith) !void {
    var wire: [1024]u8 = undefined;
    const n = smith.slice(&wire);
    try checkParams(wire[0..n], .client);
    try checkParams(wire[0..n], .server);
}
fn smithPacketNumber(_: void, smith: *std.testing.Smith) !void {
    try fuzzPacketNumber(std.testing.Smith, smith, testing.allocator);
}

test "fuzz: datagram walk over arbitrary octets" {
    try testing.fuzz({}, smithDatagram, .{});
}
test "fuzz: frames of an arbitrary payload" {
    try testing.fuzz({}, smithFrames, .{});
}
test "fuzz: arbitrary transport parameters" {
    try testing.fuzz({}, smithParams, .{});
}
test "fuzz: packet numbers" {
    try testing.fuzz({}, smithPacketNumber, .{});
}

test "fuzz driver: QUIC_FUZZ (datagram)" {
    try fuzz_driver.run(fuzzDatagram, .{ .prefix = "QUIC_FUZZ", .name = "quic-datagram" });
}
test "fuzz driver: QUIC_FUZZ (frames)" {
    try fuzz_driver.run(fuzzFrames, .{ .prefix = "QUIC_FUZZ", .name = "quic-frames" });
}
test "fuzz driver: QUIC_FUZZ (params)" {
    try fuzz_driver.run(fuzzParams, .{ .prefix = "QUIC_FUZZ", .name = "quic-params" });
}
test "fuzz driver: QUIC_FUZZ (packet number)" {
    try fuzz_driver.run(fuzzPacketNumber, .{ .prefix = "QUIC_FUZZ", .name = "quic-pn" });
}

test "fuzz harness: datagram, 600 seeds, reaches every outcome" {
    try Dg.reach(fuzzDatagram, "quic-datagram", 600);
}
test "fuzz harness: frames, 600 seeds, reaches every kind" {
    try Fr.reach(fuzzFrames, "quic-frames", 600);
}
test "fuzz harness: params, 600 seeds, reaches every outcome" {
    try Pa.reach(fuzzParams, "quic-params", 600);
}
test "fuzz harness: packet number, 4000 seeds, reaches every width" {
    try Pn.reach(fuzzPacketNumber, "quic-pn", 4000);
}
