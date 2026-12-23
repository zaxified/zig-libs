// SPDX-License-Identifier: MIT

//! Against octets quic-go wrote (`quicgo_vectors.zig`, made by `tools/quicgo-vectors`): each frame
//! is parsed to the expected value and the value is written to the same octets; transport parameters
//! are compared as sets of (identifier, value).

const std = @import("std");
const testing = std.testing;
const v = @import("quicgo_vectors.zig");
const frame = @import("frame.zig");
const tp = @import("transport_params.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");
const Frame = frame.Frame;
const Id = types.StreamId;

fn id(n: u62) Id {
    return @fromBackingInt(n);
}

fn expectFrame(octets: []const u8, want: Frame) !void {
    const p = try frame.parse(octets);
    try testing.expectEqual(octets.len, p.len);
    try testing.expectEqualDeep(want, p.frame);
    var out: [128]u8 = undefined;
    const n = try want.write(&out);
    try testing.expectEqualSlices(u8, octets, out[0..n]);
    try testing.expectEqual(n, want.encodedLen());
}

test "quic-go: every frame parses to its value and the value writes the same octets" {
    try expectFrame(v.ping, .ping);
    try expectFrame(v.reset_stream, .{ .reset_stream = .{ .id = id(4), .code = 0x1234, .final_size = 1 << 32 } });
    try expectFrame(v.stop_sending, .{ .stop_sending = .{ .id = id(7), .code = 9 } });
    try expectFrame(v.crypto, .{ .crypto = .{ .offset = 1200, .data = "client hello" } });
    try expectFrame(v.new_token, .{ .new_token = "a token of the server" });
    try expectFrame(v.stream_plain, .{ .stream = .{ .id = id(0), .data = "GET" } });
    try expectFrame(v.stream_offset_fin, .{ .stream = .{ .id = id(1 << 20), .offset = 1 << 30, .data = "tail", .fin = true } });
    try expectFrame(v.stream_to_end, .{ .stream = .{ .id = id(2), .offset = 64, .data = "rest of the packet", .last = true } });
    try expectFrame(v.stream_empty_fin, .{ .stream = .{ .id = id(3), .offset = 5, .data = "", .fin = true } });
    try expectFrame(v.max_data, .{ .max_data = 1 << 61 });
    try expectFrame(v.max_stream_data, .{ .max_stream_data = .{ .id = id(5), .max = 16384 } });
    try expectFrame(v.max_streams_bidi, .{ .max_streams = .{ .dir = .bidi, .max = 100 } });
    try expectFrame(v.max_streams_uni, .{ .max_streams = .{ .dir = .uni, .max = 1 << 60 } });
    try expectFrame(v.data_blocked, .{ .data_blocked = 63 });
    try expectFrame(v.stream_data_blocked, .{ .stream_data_blocked = .{ .id = id(9), .limit = 64 } });
    try expectFrame(v.streams_blocked_bidi, .{ .streams_blocked = .{ .dir = .bidi, .limit = 1 } });
    try expectFrame(v.streams_blocked_uni, .{ .streams_blocked = .{ .dir = .uni, .limit = 16383 } });
    try expectFrame(v.new_connection_id, .{ .new_connection_id = .{
        .sequence = 6,
        .retire_prior_to = 2,
        .cid = &.{ 1, 2, 3, 4, 5, 6, 7, 8 },
        .reset_token = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    } });
    try expectFrame(v.retire_connection_id, .{ .retire_connection_id = 300 });
    try expectFrame(v.path_challenge, .{ .path_challenge = .{ 8, 7, 6, 5, 4, 3, 2, 1 } });
    try expectFrame(v.path_response, .{ .path_response = .{ 8, 7, 6, 5, 4, 3, 2, 1 } });
    try expectFrame(v.connection_close, .{ .connection_close = .{ .code = .protocol_violation, .frame_type = 6, .reason = "bad frame" } });
    try expectFrame(v.application_close, .{ .application_close = .{ .code = 0x100 } });
    try expectFrame(v.handshake_done, .handshake_done);
}

fn expectAck(octets: []const u8, delay: u62, ranges: []const frame.Range, ecn: ?frame.EcnCounts) !void {
    const p = try frame.parse(octets);
    try testing.expectEqual(octets.len, p.len);
    const ack = p.frame.ack;
    try testing.expectEqual(delay, ack.delay);
    try testing.expectEqualDeep(ecn, ack.ecn);
    var it = ack.ranges();
    for (ranges) |r| try testing.expectEqualDeep(@as(?frame.Range, r), it.next());
    try testing.expectEqual(@as(?frame.Range, null), it.next());
    var out: [128]u8 = undefined;
    const n = try frame.writeAck(&out, delay, ranges, ecn);
    try testing.expectEqualSlices(u8, octets, out[0..n]);
    try testing.expectEqual(n, try frame.ackLen(delay, ranges, ecn));
    const m = try p.frame.write(&out);
    try testing.expectEqualSlices(u8, octets, out[0..m]);
}

test "quic-go: ACK frames, their ranges and ECN counts" {
    // quic-go's ack delay is in microseconds divided by 2^3.
    try expectAck(v.ack_one, 100, &.{.{ .smallest = 3, .largest = 17 }}, null);
    try expectAck(v.ack_ranges_ecn, 20000, &.{
        .{ .smallest = 100000, .largest = 100010 },
        .{ .smallest = 500, .largest = 99998 },
        .{ .smallest = 7, .largest = 7 },
        .{ .smallest = 0, .largest = 2 },
    }, .{ .ect0 = 5, .ect1 = 70, .ce = 20000 });
}

const cid8 = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
const token16 = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

fn expectedClient() !tp.Parameters {
    return .{
        .initial_max_stream_data_bidi_local = 1 << 18,
        .initial_max_stream_data_bidi_remote = 1 << 19,
        .initial_max_stream_data_uni = 1 << 17,
        .initial_max_data = 1 << 20,
        .initial_max_streams_bidi = 100,
        .initial_max_streams_uni = 3,
        .max_idle_timeout_ms = 30_000,
        .max_ack_delay_ms = 26,
        .ack_delay_exponent = 4,
        .disable_active_migration = true,
        .max_udp_payload_size = 1452,
        .active_connection_id_limit = 4,
        .initial_source_connection_id = try types.Cid.init(&cid8),
    };
}

fn expectedServer() !tp.Parameters {
    var p = try expectedClient();
    p.original_destination_connection_id = try types.Cid.init(&.{ 0xa, 0xb, 0xc, 0xd, 0xe });
    p.retry_source_connection_id = try types.Cid.init(&.{ 9, 9, 9 });
    p.stateless_reset_token = token16;
    var v6: [16]u8 = @splat(0);
    v6[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
    v6[15] = 1;
    p.preferred_address = .{
        .ipv4 = .{ 192, 0, 2, 1 },
        .ipv4_port = 443,
        .ipv6 = v6,
        .ipv6_port = 8443,
        .cid = try types.Cid.init(&cid8),
        .reset_token = token16,
    };
    return p;
}

const Entry = struct { id: u62, value: []const u8 };

fn entries(bytes: []const u8, buf: []Entry) ![]Entry {
    var pos: usize = 0;
    var n: usize = 0;
    while (pos < bytes.len) : (n += 1) {
        const i = try varint.read(bytes[pos..]);
        pos += i.len;
        const l = try varint.read(bytes[pos..]);
        pos += l.len;
        buf[n] = .{ .id = i.value, .value = bytes[pos..][0..@intCast(l.value)] };
        pos += @intCast(l.value);
    }
    return buf[0..n];
}

fn expectParams(octets: []const u8, want: tp.Parameters, sender: types.Side) !void {
    const got = try tp.parse(octets, sender);
    try testing.expectEqualDeep(want, got);

    var out: [256]u8 = undefined;
    const n = try tp.write(&out, &want, sender, null);
    try testing.expectEqual(n, tp.encodedLen(&want, null));
    var ours_buf: [32]Entry = undefined;
    var theirs_buf: [32]Entry = undefined;
    const ours = try entries(out[0..n], &ours_buf);
    const theirs = try entries(octets, &theirs_buf);
    for (ours) |o| {
        for (theirs) |t| {
            if (t.id == o.id) {
                try testing.expectEqualSlices(u8, o.value, t.value);
                break;
            }
        } else return error.NotWrittenByQuicGo;
    }
    // quic-go writes one greased parameter more than we do, and nothing else.
    var extra: usize = 0;
    for (theirs) |t| {
        for (ours) |o| {
            if (t.id == o.id) break;
        } else {
            try testing.expectEqual(@as(u62, 27), t.id % 31);
            extra += 1;
        }
    }
    try testing.expectEqual(@as(usize, 1), extra);
    try testing.expectEqualDeep(want, try tp.parse(out[0..n], sender));
}

test "quic-go: transport parameters of a client and of a server, both directions" {
    try expectParams(v.params_client, try expectedClient(), .client);
    try expectParams(v.params_server, try expectedServer(), .server);
    try testing.expectError(error.ForbiddenFromClient, tp.parse(v.params_server, .client));
}
