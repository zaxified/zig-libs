// SPDX-License-Identifier: MIT

//! Benchmark of the codecs per packet: header plus frames read, and header plus frames written. It
//! compares nothing foreign; the numbers say what the codecs add to a packet, beside an AEAD that
//! costs several hundred nanoseconds at 1200 octets.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-quic` runs it (always ReleaseFast); `zig build
//! check-interop` compiles it. It needs nothing outside this repository. Arguments filter workloads
//! by substring, `BENCH_ROUNDS` sets the rounds.
//!
//! Workloads: `data` is a 1-RTT packet with one STREAM frame of 1150 octets, `ack` a 1-RTT packet
//! with an ACK of 8 ranges and ECN counts, `initial` a 1200-octet Initial with a CRYPTO frame and
//! padding, `params` a client's transport parameters.

const std = @import("std");
const bench = @import("benchkit");
const quic = @import("quic");

const bench_name = "bench-quic";
const cid: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
const options: quic.packet.Options = .{ .short_dcid_len = 8 };
const tag_len = 16;

var stream_data: [1150]u8 = @splat(0x5a);
var crypto_data: [300]u8 = @splat(0xc4);
var out_buf: [1500]u8 = undefined;
var data_packet: [1500]u8 = undefined;
var data_len: usize = 0;
var ack_packet: [200]u8 = undefined;
var ack_len: usize = 0;
var initial_packet: [1200]u8 = undefined;
var params_buf: [200]u8 = undefined;
var params_len: usize = 0;
var packet_number: u62 = 1000;

const ranges = [_]quic.frame.Range{
    .{ .smallest = 990, .largest = 1000 }, .{ .smallest = 970, .largest = 985 },
    .{ .smallest = 960, .largest = 967 },  .{ .smallest = 900, .largest = 950 },
    .{ .smallest = 880, .largest = 890 },  .{ .smallest = 800, .largest = 870 },
    .{ .smallest = 700, .largest = 750 },  .{ .smallest = 0, .largest = 600 },
};

var params: quic.transport_params.Parameters = .{
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = 1 << 18,
    .initial_max_stream_data_bidi_remote = 1 << 18,
    .initial_max_stream_data_uni = 1 << 18,
    .initial_max_streams_bidi = 100,
    .initial_max_streams_uni = 3,
    .max_idle_timeout_ms = 30_000,
    .active_connection_id_limit = 4,
};

fn writeData() u64 {
    packet_number +%= 1;
    const h = quic.packet.writeShort(&out_buf, .{ .dcid = &cid, .pn = packet_number, .pn_len = 2 }) catch unreachable;
    const s = quic.frame.writeStreamHeader(out_buf[h.len..], @fromBackingInt(4), 1 << 20, stream_data.len, false) catch unreachable;
    @memcpy(out_buf[h.len + s ..][0..stream_data.len], &stream_data);
    return h.len + s + stream_data.len + tag_len;
}

fn writeAckPacket() u64 {
    packet_number +%= 1;
    const h = quic.packet.writeShort(&out_buf, .{ .dcid = &cid, .pn = packet_number, .pn_len = 2 }) catch unreachable;
    const n = quic.frame.writeAck(out_buf[h.len..], 100, &ranges, .{ .ect0 = 1000, .ect1 = 0, .ce = 2 }) catch unreachable;
    return h.len + n + tag_len;
}

fn writeInitial() u64 {
    packet_number +%= 1;
    const h = quic.packet.writeLong(&out_buf, .{ .version = .v1, .type = .initial, .dcid = &cid, .scid = &cid, .pn = packet_number, .pn_len = 2 }) catch unreachable;
    const payload = out_buf[h.len .. 1200 - tag_len];
    const c = quic.frame.writeCryptoHeader(payload, 0, crypto_data.len) catch unreachable;
    @memcpy(payload[c..][0..crypto_data.len], &crypto_data);
    const used = c + crypto_data.len;
    _ = (quic.frame.Frame{ .padding = payload.len - used }).write(payload[used..]) catch unreachable;
    quic.packet.setLength(&out_buf, h, payload.len + tag_len) catch unreachable;
    return 1200;
}

fn writeParams() u64 {
    return quic.transport_params.write(&out_buf, &params, .client, .{ .n = 3 }) catch unreachable;
}

/// What the Initial's frames add up to: CRYPTO data and padding.
fn initialPayload() u64 {
    // Header: 1 + 4 + 9 + 9 + 1 (token length) + 2 (Length) + 2 (packet number) = 28.
    // CRYPTO header: type, offset, two-octet length = 4.
    return 1200 - 28 - tag_len - 4;
}

/// Header, then every frame, ACK ranges included. `pn_len` is taken as 2, as written.
fn read(datagram: []const u8) u64 {
    var sum: u64 = 0;
    var walker = quic.packet.Walker.init(datagram, options);
    while (walker.next()) |packet| {
        const start, const bytes = switch (packet) {
            .short => |p| .{ p.pn_offset + 2, p.bytes },
            .initial => |p| .{ p.pn_offset + 2, p.bytes },
            else => unreachable,
        };
        var frames = quic.frame.Iterator.init(bytes[start .. bytes.len - tag_len]);
        while (frames.next() catch unreachable) |f| {
            sum +%= switch (f) {
                .stream => |s| s.data.len,
                .crypto => |c| c.data.len,
                .padding => |n| n,
                .ack => |a| blk: {
                    var it = a.ranges();
                    var n: u64 = 0;
                    while (it.next()) |r| n +%= r.largest - r.smallest;
                    break :blk n;
                },
                else => unreachable,
            };
        }
    }
    return sum;
}

fn readData() u64 {
    return read(data_packet[0..data_len]);
}
fn readAckPacket() u64 {
    return read(ack_packet[0..ack_len]);
}
fn readInitial() u64 {
    return read(&initial_packet);
}
fn readParams() u64 {
    const p = quic.transport_params.parse(params_buf[0..params_len], .client) catch unreachable;
    return p.initial_max_data;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    data_len = @intCast(writeData());
    @memcpy(data_packet[0..data_len], out_buf[0..data_len]);
    ack_len = @intCast(writeAckPacket());
    @memcpy(ack_packet[0..ack_len], out_buf[0..ack_len]);
    _ = writeInitial();
    @memcpy(&initial_packet, out_buf[0..1200]);
    params_len = @intCast(writeParams());
    @memcpy(params_buf[0..params_len], out_buf[0..params_len]);
    // Gate: what is read back is what was written.
    var acked: u64 = 0;
    for (ranges) |r| acked += r.largest - r.smallest;
    if (readData() != stream_data.len or readAckPacket() != acked or
        readInitial() != initialPayload() or readParams() != params.initial_max_data)
    {
        std.debug.print("{s}: gate FAILED: {d} {d} {d} {d}\n", .{ bench_name, readData(), readAckPacket(), readInitial(), readParams() });
        return 1;
    }

    var obuf: [4096]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &obuf);
    const w = &fw.interface;
    const cyc: bench.Cycles = .open();
    defer cyc.close();
    try w.print("{s:<16} {s:>8} {s:>10} {s:>7}\n", .{ "workload", "ns", "cycles", "spread" });
    inline for (.{
        .{ "write_data", writeData },       .{ "read_data", readData },
        .{ "write_ack", writeAckPacket },   .{ "read_ack", readAckPacket },
        .{ "write_initial", writeInitial }, .{ "read_initial", readInitial },
        .{ "write_params", writeParams },   .{ "read_params", readParams },
    }) |work| {
        if (bench.selected(work[0], filters)) {
            var side: bench.Side = .{};
            for (0..rounds) |_| side.add(bench.timeIt(io, cyc, work[1], .{}, false));
            const by = side.best_cyc > 0;
            try w.print("{s:<16} {d:>8.1} {d:>10.0} {d:>6.1}%\n", .{ work[0], side.best_ns, side.best_cyc, 100 * side.spread(by) });
            try w.flush();
        }
    }
    try w.flush();
    return 0;
}
