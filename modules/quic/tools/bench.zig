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
//! padding, `params` a client's transport parameters. `sender` is what loss detection does for one
//! packet with 1000 in flight: permit, number, `packetSent`, and half of an ACK for two packets;
//! `sender_loss` the same with every 20th packet lost; `receiver` is `packetReceived` and half of an
//! ACK frame written, `receiver_loss` with every 20th number missing.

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
fn read(datagram: []u8) u64 {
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

// ── Recovery ────────────────────────────────────────────────────────────────

const Recovery = quic.recovery.Recovery(u64);
const in_flight = 1000;
/// Between two packets: 960 Mbit/s.
const gap_ns = 10_000;

const Verdicts = struct {
    acked: u64 = 0,
    lost: u64 = 0,
    pub fn onAcked(v: *Verdicts, _: quic.recovery.Space, _: quic.recovery.Packet, record: u64) error{OutOfMemory}!void {
        v.acked +%= record;
    }
    pub fn onLost(v: *Verdicts, _: quic.recovery.Space, _: quic.recovery.Packet, record: u64) error{OutOfMemory}!void {
        v.lost +%= record;
    }
    pub fn onDropped(_: *Verdicts, _: quic.recovery.Space, _: quic.recovery.Packet, _: u64) error{OutOfMemory}!void {}
};

fn Sender(comptime lossy: bool) type {
    return struct {
        var r: Recovery = undefined;
        var peer: Recovery = undefined;
        var v: Verdicts = .{};
        var now: u64 = 1 << 30;
        /// Numbers under way, oldest first.
        var way: [in_flight]u62 = undefined;
        var at: usize = 0;
        var gpa: std.mem.Allocator = undefined;

        fn start(allocator: std.mem.Allocator) void {
            gpa = allocator;
            r = .init(.{ .side = .server, .seed = @splat(7) });
            peer = .init(.{ .side = .client, .seed = @splat(8) });
            r.handshakeConfirmed(now);
            for (&way) |*pn| pn.* = send();
        }

        fn send() u62 {
            now += gap_ns;
            _ = r.mayTransmit(now);
            const pn = r.nextPacketNumber(.application) catch unreachable;
            r.packetSent(gpa, now, .application, .{ .number = pn, .size = 1200, .ack_eliciting = true, .ecn = r.ecnToSend(), .record = 1 }) catch unreachable;
            return pn;
        }

        fn packet() u64 {
            const old = way[at];
            way[at] = send();
            at = (at + 1) % in_flight;
            if (!lossy or old % 20 != 0) _ = peer.packetReceived(now, .application, old, true, .ect0);
            if (at % 2 == 0) {
                var buf: [200]u8 = undefined;
                const w = peer.writeAck(now, .application, &buf).?;
                const parsed = quic.frame.parse(buf[0..w.len]) catch unreachable;
                const out = r.ackReceived(gpa, now, .application, &parsed.frame.ack, &v) catch unreachable;
                return out.acked;
            }
            return 0;
        }
    };
}

fn Receiver(comptime lossy: bool) type {
    return struct {
        var r: Recovery = .init(.{ .side = .client, .seed = @splat(8) });
        var pn: u62 = 0;

        fn packet() u64 {
            pn += 1;
            if (lossy and pn % 20 == 0) pn += 1;
            var n: u64 = @backingInt(r.packetReceived(@as(u64, pn) * gap_ns, .application, pn, true, .not_ect));
            if (r.ackDue(.application)) {
                var buf: [200]u8 = undefined;
                const w = r.writeAck(@as(u64, pn) * gap_ns, .application, &buf).?;
                n += w.len;
                const number = r.nextPacketNumber(.application) catch unreachable;
                r.packetSent(std.testing.failing_allocator, @as(u64, pn) * gap_ns, .application, .{ .number = number, .size = 40, .ack_eliciting = false, .acked = w.largest, .record = 0 }) catch unreachable;
            }
            return n;
        }
    };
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

    inline for (.{ false, true }) |lossy| {
        const S = Sender(lossy);
        S.start(std.heap.smp_allocator);
        for (0..200_000) |_| _ = S.packet();
        // Gate: about 1000 under way, 5 % lost or none, nobody refused the marks.
        const want: u64 = if (lossy) 190_000 else 200_000;
        const lost: u64 = if (lossy) 10_000 else 0;
        if (@max(S.v.acked, want) - @min(S.v.acked, want) > 100 or S.v.lost + 100 < lost or S.v.lost > lost + 100) {
            std.debug.print("{s}: gate FAILED: acked {d} lost {d}\n", .{ bench_name, S.v.acked, S.v.lost });
            return 1;
        }
    }

    var obuf: [4096]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &obuf);
    const w = &fw.interface;
    const cyc: bench.Cycles = .open();
    defer cyc.close();
    try w.print("{s:<16} {s:>8} {s:>10} {s:>7}\n", .{ "workload", "ns", "cycles", "spread" });
    inline for (.{
        .{ "write_data", writeData },            .{ "read_data", readData },
        .{ "write_ack", writeAckPacket },        .{ "read_ack", readAckPacket },
        .{ "write_initial", writeInitial },      .{ "read_initial", readInitial },
        .{ "write_params", writeParams },        .{ "read_params", readParams },
        .{ "sender", Sender(false).packet },     .{ "sender_loss", Sender(true).packet },
        .{ "receiver", Receiver(false).packet }, .{ "receiver_loss", Receiver(true).packet },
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
