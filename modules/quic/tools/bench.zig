// SPDX-License-Identifier: MIT

//! Benchmark of the codecs per packet: header plus frames read, and header plus frames written; these
//! rows compare nothing foreign, the numbers say what the codecs add to a packet, beside an AEAD that
//! costs several hundred nanoseconds at 1200 octets. The `cmp_*` rows compare whole connections with
//! quinn-proto and ngtcp2 (`bench_compare.zig`, `tools/peers.sh`); `BENCH_STAT=1` adds datagrams and memory.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-quic` runs it (always ReleaseFast); `zig build
//! check-interop` compiles it. Only the `cmp_*` rows need something outside this repository. Arguments filter workloads
//! by substring, `BENCH_ROUNDS` sets the rounds.
//!
//! Workloads: `data` is a 1-RTT packet with one STREAM frame of 1150 octets, `ack` a 1-RTT packet
//! with an ACK of 8 ranges and ECN counts, `initial` a 1200-octet Initial with a CRYPTO frame and
//! padding, `params` a client's transport parameters.
//!
//! Loss recovery: `sender` is what it does for one packet with 1000 in flight: permit, number,
//! `packetSent`, and half of an ACK for two packets; `sender_loss` the same with every 20th packet
//! lost; `receiver` is `packetReceived` and half of an ACK frame written, `receiver_loss` with every
//! 20th number missing.
//!
//! The streams, per 1200-octet packet with 1 and with 100 streams taking turns: `recv` hands an
//! in-order STREAM frame of 1150 octets to the table, reads it and writes the window updates that
//! fall due; `send` writes 1150 octets to a stream, fills a packet and reports the packet sent 32
//! packets ago as acknowledged.
//!
//! Two whole connections over a wire of memory, both ends counted, AES-128-GCM: `conn_bulk` carries
//! 100 full packets one way, with the ACKs back, 16 datagrams a batch; `conn_requests` is 10 requests of
//! 60 octets, each on a stream of its own, and their answers of 300; `conn_bulk_1452` is the first in datagrams
//! of 1452 octets, found by the search for the path MTU; `conn_handshake` a whole handshake
//! with an Ed25519 certificate and X25519, and both `deinit`.
//!
//! An endpoint with that many connections, each with a whole handshake behind it, one drawn at random
//! for each call: `ep_route` finds it by its connection ID; `ep_receive` gives it a datagram of 60
//! octets that does not authenticate, and its turn (`receive`, `next`, `get`, `transmit`, `rearm`);
//! `ep_stray` is a datagram for nobody, up to the reset that the rate does not allow; `ep_trial` is an
//! Initial of 1200 octets that names another worker and is found to be for it; `ep_timer` moves a deadline in the heap; `ep_next_timeout` asks for the first one. `BENCH_ENDPOINT` is a list of
//! numbers of connections, `100,10000` without it; 100000 take a gigabyte and a minute.

const std = @import("std");
const bench = @import("benchkit");
const compare = @import("bench_compare.zig");
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");

const bench_name = "bench-quic";

/// The dearest packet the receive buffer can be sent: 200 one-octet frames, each opening a range in
/// front of a table that is nearly full for a 6 MiB window. One measurement per prepared buffer.
fn gapFlood(io: std.Io, gpa: std.mem.Allocator) !u64 {
    const buffers = 200;
    const frames = 200;
    const window = 6 << 20;
    const held = quic.recv_buffer.maxGaps(window) - frames;
    var pool: quic.pool.Pool = .init(gpa, .{});
    defer pool.deinit();
    var list: [buffers]quic.recv_buffer.RecvBuffer = @splat(.empty);
    defer for (&list) |*b| b.deinit(&pool);
    const front = 2 * frames + 2;
    for (&list) |*b| {
        for (0..held) |i| _ = try b.insert(&pool, front + 2 * i, "x", false, window);
    }
    // Each buffer's packet is timed on its own and the median taken: a preemption then spoils one
    // sample, not the figure.
    var times: [buffers]u64 = undefined;
    for (&list, &times) |*b, *t| {
        const start = std.Io.Clock.awake.now(io);
        for (0..frames) |j| _ = try b.insert(&pool, front - 2 - 2 * j, "x", false, window);
        t.* = @intCast(start.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
    }
    for (&list) |*b| {
        if (b.ranges.count() != held + frames) return error.Gate;
    }
    std.mem.sort(u64, &times, {}, std.sort.asc(u64));
    return times[buffers / 2];
}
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

const flight = 32;

/// One end of a connection with `n` bidirectional streams, for one workload.
fn Rig(comptime n: usize, comptime side: quic.Side) type {
    return struct {
        var pool: quic.pool.Pool = undefined;
        var streams: quic.streams.Streams = undefined;
        var records: [flight]quic.streams.Record = @splat(.empty);
        var offsets: [n]u62 = @splat(0);
        var turn: usize = 0;
        var slot: usize = 0;
        var now: u64 = 0;

        fn init() !void {
            pool = .init(std.heap.smp_allocator, .{});
            streams = .init(&pool, side, .{ .max_streams_bidi = n });
            streams.setPeerLimits(&.{
                .initial_max_data = std.math.maxInt(u62),
                .initial_max_stream_data_bidi_local = std.math.maxInt(u62),
                .initial_max_stream_data_bidi_remote = std.math.maxInt(u62),
                .initial_max_streams_bidi = n,
            });
            if (side == .client) for (0..n) |_| {
                _ = try streams.openStream(.bidi);
            };
        }

        fn next() usize {
            turn = if (turn + 1 == n) 0 else turn + 1;
            return turn;
        }

        fn recv() u64 {
            const i = next();
            const id: quic.StreamId = @fromBackingInt(@intCast(i * 4));
            const f: quic.frame.Frame = .{ .stream = .{ .id = id, .offset = offsets[i], .data = &stream_data } };
            if ((streams.onFrame(f, 8) catch unreachable) != null) @panic("fault");
            offsets[i] += stream_data.len;
            var sum: u64 = 0;
            while (true) {
                const r = streams.peek(id) catch unreachable;
                if (r.bytes.len == 0) break;
                sum += r.bytes.len;
                streams.consume(id, r.bytes.len);
            }
            while (streams.event()) |_| {}
            if (streams.wantsWrite()) {
                now += 1000;
                const w = streams.writeFrames(&out_buf, now, 100_000) catch unreachable;
                streams.onAcked(w.record) catch unreachable;
            }
            return sum;
        }

        fn send() u64 {
            const i = next();
            const id: quic.StreamId = @fromBackingInt(@intCast(i * 4));
            if ((streams.write(id, &stream_data) catch unreachable) != stream_data.len) @panic("short write");
            const w = streams.writeFrames(out_buf[0..1200], now, 0) catch unreachable;
            streams.onAcked(records[slot]) catch unreachable;
            records[slot] = w.record;
            slot = (slot + 1) % flight;
            while (streams.event()) |_| {}
            return w.len;
        }
    };
}

/// Two connections joined by a buffer.
const Wire = struct {
    const Ends = [2]quic.Connection;
    var ends: Ends = undefined;
    var pools: [2]quic.pool.Pool = undefined;
    var now: u64 = 1;
    var chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
    var key: std.crypto.sign.Ed25519.SecretKey = undefined;
    var certificate: tlsserver.CertifiedKey = undefined;
    var csprng: std.Random.DefaultCsprng = .init(@splat(7));
    const quic_mode: tlsserver.server.Quic = .{ .transport_parameters = "" };
    var server_tls: tlsserver.Config = undefined;
    var entropy: [tlsclient.Client.Options.entropy_len]u8 = @splat(9);
    var client_tls: tlsclient.quic.Options = undefined;
    var config: quic.connection.Config = .{ .max_datagram = 1200 };
    const addresses = [2]quic.Address{ .{ .ip4 = .loopback(50_000) }, .{ .ip4 = .loopback(443) } };
    var bulk: quic.StreamId = undefined;
    var datagrams: u64 = 0;

    fn prepare(gpa: std.mem.Allocator) !void {
        key = try .fromBytes(tlsserver.test_fixtures.ed25519_secret);
        certificate = .{ .chain = &chain, .key = .{ .ed25519 = &key } };
        server_tls = .{ .certificate = .{ .fixed = &certificate }, .alpn_protocols = &.{"b"}, .random = csprng.random(), .quic = &quic_mode };
        client_tls = .{
            .host = .{ .explicit = "localhost" },
            .ca = .self_signed,
            .alpn_protocols = &.{"b"},
            .transport_parameters = "",
            .realtime_now = .{ .nanoseconds = 1_797_984_000 * std.time.ns_per_s },
            .entropy = &entropy,
        };
        for (&pools) |*p| p.* = .init(gpa, .{});
    }

    fn connect() void {
        const ids = [3]quic.Cid{ quic.Cid.init("client01") catch unreachable, quic.Cid.init("server01") catch unreachable, quic.Cid.init("original") catch unreachable };
        const seed: [32]u8 = @splat(3);
        for (&ends, 0..) |*c, i| c.init(.{
            .now = now,
            .config = &config,
            .tls = if (i == 0) .{ .client = &client_tls } else .{ .server = &server_tls },
            .pool = &pools[i],
            .seed = &seed,
            .local = addresses[i],
            .remote = addresses[1 - i],
            .local_cid = ids[i],
            .remote_cid = if (i == 0) .{} else ids[0],
            .original_dcid = ids[2],
        }) catch @panic("init");
        for (0..10) |_| {
            turn();
            if (ends[0].state == .confirmed and ends[1].state == .confirmed) return;
        }
        @panic("no handshake");
    }

    /// Everything both have to send now, and the timers a tenth of a millisecond later.
    fn turn() void {
        var buf: [16 * 1452]u8 = undefined;
        for ([_]usize{ 1, 0 }) |i| {
            while (ends[i].transmit(now, &buf, 16)) |t| {
                var at: usize = 0;
                while (at < t.len) : (at += t.segment_size) {
                    ends[1 - i].receive(now, .{ .local = t.remote, .remote = t.local, .ecn = t.ecn, .bytes = buf[at..@min(t.len, at + t.segment_size)] });
                    datagrams += 1;
                }
            }
        }
        now += 100_000;
        for (&ends) |*c| {
            if (c.nextTimeout()) |t| if (t <= now) c.handleTimeout(now);
            while (c.notice()) |_| {}
        }
    }

    fn take(i: usize, id: quic.StreamId) u64 {
        var sum: u64 = 0;
        while (true) {
            const x = ends[i].peek(id) catch return sum;
            const n = x.bytes.len;
            const fin = x.fin;
            if (n == 0 and !fin) return sum;
            ends[i].consume(id, n);
            sum += n;
            if (fin) return sum;
        }
    }

    fn fill() void {
        for (0..16) |_| if ((ends[0].write(bulk, &stream_data) catch @panic("write")) == 0) return;
    }

    /// `receive` alone, of full packets from the address in use: ns a packet, the median of batches of 4 to 16.
    fn receiveAlone(io: std.Io) !u64 {
        const batches = 4000;
        var times: [batches]u64 = undefined;
        var buf: [16 * 1200]u8 = undefined;
        for (&times) |*x| {
            fill();
            var tries: u32 = 0;
            while (true) : (tries += 1) {
                if (tries == 1000) return error.NeverABatch;
                const t = ends[0].transmit(now, &buf, 16) orelse {
                    turn();
                    _ = take(1, bulk);
                    fill();
                    continue;
                };
                const n = t.len / t.segment_size;
                const start = std.Io.Clock.awake.now(io);
                for (0..n) |i| ends[1].receive(now, .{ .local = t.remote, .remote = t.local, .ecn = t.ecn, .bytes = buf[i * t.segment_size ..][0..t.segment_size] });
                const ns: u64 = @intCast(start.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
                if (n * t.segment_size != t.len) ends[1].receive(now, .{ .local = t.remote, .remote = t.local, .ecn = t.ecn, .bytes = buf[n * t.segment_size .. t.len] });
                if (n < 4 or t.segment_size != 1200) continue;
                x.* = ns / n;
                break;
            }
            turn();
            _ = take(1, bulk);
            while (ends[1].event()) |_| {}
            while (ends[0].event()) |_| {}
        }
        std.mem.sort(u64, &times, {}, std.sort.asc(u64));
        return times[batches / 2];
    }

    const bulk_octets = 100 * 1150;

    fn bulkRun() u64 {
        var left: usize = bulk_octets;
        var got: u64 = 0;
        while (got < bulk_octets) {
            while (left != 0) {
                const n = ends[0].write(bulk, stream_data[0..@min(left, stream_data.len)]) catch @panic("write");
                if (n == 0) break;
                left -= n;
            }
            turn();
            while (ends[1].event()) |_| {}
            while (ends[0].event()) |_| {}
            got += take(1, bulk);
        }
        return got;
    }

    fn requests() u64 {
        var ids: [10]quic.StreamId = undefined;
        for (&ids) |*id| {
            id.* = ends[0].openStream(.bidi) catch @panic("open");
            _ = ends[0].write(id.*, stream_data[0..60]) catch @panic("write");
            ends[0].finish(id.*) catch @panic("finish");
        }
        var got: u64 = 0;
        while (got < 300 * ids.len) {
            turn();
            while (ends[1].event()) |e| switch (e) {
                .stream_opened => while (ends[1].acceptStream(.bidi) catch @panic("accept")) |_| {},
                .readable => |id| if (id != bulk and take(1, id) == 60) {
                    _ = ends[1].write(id, stream_data[0..300]) catch @panic("write");
                    ends[1].finish(id) catch @panic("finish");
                },
                else => {},
            };
            turn();
            while (ends[0].event()) |e| switch (e) {
                .readable => |id| got += take(0, id),
                else => {},
            };
        }
        return got;
    }

    fn handshakes() u64 {
        connect();
        const n = ends[0].stats.packets_sent;
        for (&ends) |*c| c.deinit();
        return n;
    }
};

/// An endpoint whose clients are gone.
const Many = struct {
    var e: quic.Endpoint = undefined;
    var cfg: quic.endpoint.Config = undefined;
    const config: quic.connection.Config = .{ .idle_timeout_ms = 3_600_000 };
    var n: u32 = 0;
    var handles: []quic.endpoint.Handle = &.{};
    var cids: [][8]u8 = &.{};
    var prng: std.Random.DefaultPrng = .init(5);
    var now: u64 = 1;
    var reply: [quic.endpoint.max_reply]u8 = undefined;
    var junk: [60]u8 = @splat(0x5a);

    /// With this many connections already, one more: its client lives as long as its handshake.
    fn add(c: *quic.Endpoint, k: u32) !void {
        const server = Wire.addresses[1];
        const client: quic.Address = .{ .ip4 = .{ .bytes = .{ 10, @truncate(k >> 16), @truncate(k >> 8), @truncate(k) }, .port = 5000 } };
        std.mem.writeInt(u32, entropy[0..4], k, .big);
        const h = try c.connect(now, .{ .local = client, .remote = server, .tls = &tls });
        var mine: ?quic.endpoint.Handle = null;
        var buf: [16 * 1200]u8 = undefined;
        for (0..8) |_| {
            while (c.next(now)) |x| {
                while (c.get(x).?.transmit(now, &buf, 16)) |t| {
                    var b: quic.endpoint.Batch = .{ .local = server, .remote = client, .bytes = buf[0..t.len], .segment_size = t.segment_size };
                    while (e.receive(now, &b, &reply)) |o| mine = try e.accept(now, o.incoming, .{ .tls = &Wire.server_tls });
                }
                c.rearm(x, null);
            }
            while (e.next(now)) |x| {
                while (e.get(x).?.transmit(now, &buf, 16)) |t| {
                    var b: quic.endpoint.Batch = .{ .local = client, .remote = server, .bytes = buf[0..t.len], .segment_size = t.segment_size };
                    // Some are for clients that are gone: a reset, that nobody sends.
                    while (c.receive(now, &b, &reply)) |_| {}
                }
                while (e.get(x).?.notice()) |_| {}
                e.rearm(x, null);
            }
            now += 100_000;
        }
        if (e.get(mine.?).?.state != .confirmed) return error.NoHandshake;
        handles[k] = mine.?;
        cids[k] = e.get(mine.?).?.local_cid.buf[0..8].*;
        c.release(h);
    }

    var entropy: [tlsclient.Client.Options.entropy_len]u8 = @splat(9);
    var tls: tlsclient.quic.Options = undefined;

    fn prepare(gpa: std.mem.Allocator, count: u32) !void {
        n = count;
        handles = try gpa.alloc(quic.endpoint.Handle, n);
        cids = try gpa.alloc([8]u8, n);
        tls = Wire.client_tls;
        tls.entropy = &entropy;
        cfg = .{ .connection = &config, .server = true, .max_connections = n + 1, .unix_at_zero = 0 };
        try e.init(gpa, &cfg, &@as([32]u8, @splat(1)));
        const own: quic.endpoint.Config = .{ .connection = &config, .server = false, .max_connections = 1, .unix_at_zero = 0 };
        var c: quic.Endpoint = undefined;
        try c.init(gpa, &own, &@as([32]u8, @splat(2)));
        defer c.deinit();
        for (0..n) |k| try add(&c, @intCast(k));
        // Every ACK that is still owed.
        var buf: [1200]u8 = undefined;
        now += std.time.ns_per_s;
        while (e.next(now)) |x| {
            while (e.get(x).?.transmit(now, &buf, 1)) |_| {}
            e.rearm(x, null);
        }
    }

    fn finish(gpa: std.mem.Allocator) void {
        e.deinit();
        gpa.free(handles);
        gpa.free(cids);
    }

    fn any() u32 {
        return prng.random().uintLessThan(u32, n);
    }

    fn route() u64 {
        return e.findCid(&cids[any()]).?;
    }

    fn receive() u64 {
        junk[0] = 0x41;
        junk[1..9].* = cids[any()];
        var b: quic.endpoint.Batch = .{ .local = Wire.addresses[1], .remote = Wire.addresses[0], .bytes = &junk };
        if (e.receive(now, &b, &reply) != null) return 0;
        var k: u64 = 0;
        while (e.next(now)) |h| {
            k += @intFromBool(e.get(h).?.transmit(now, &out_buf, 1) != null);
            e.rearm(h, null);
        }
        return k;
    }

    fn stray() u64 {
        junk[0] = 0x41;
        std.mem.writeInt(u64, junk[1..9], prng.next(), .little);
        std.mem.writeInt(u64, junk[44..52], prng.next(), .little);
        var b: quic.endpoint.Batch = .{ .local = Wire.addresses[1], .remote = Wire.addresses[0], .bytes = &junk };
        return @intFromBool(e.receive(now, &b, &reply) != null);
    }

    /// Of two workers: an Initial that names the other and does not open with keys of its own.
    fn trial() u64 {
        cfg.workers = 2;
        cfg.trials_per_second = std.time.ns_per_s;
        defer cfg.workers = 1;
        std.debug.assert(initial_packet[5] >= 8);
        initial_packet[6] = cfg.cid_mask ^ 1;
        now += 1;
        var b: quic.endpoint.Batch = .{ .local = Wire.addresses[1], .remote = Wire.addresses[0], .bytes = &initial_packet };
        return @intFromBool(e.receive(now, &b, &reply).? == .other_worker);
    }

    fn timer() u64 {
        const i = any();
        e.timers.set(handles[i].index, now + (prng.next() >> 20));
        return i;
    }

    fn nextTimeout() u64 {
        return e.nextTimeout() orelse 0;
    }
};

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
    // A server receives on the client's streams; a client sends on its own.
    const Recv1 = Rig(1, .server);
    const Recv100 = Rig(100, .server);
    const Send1 = Rig(1, .client);
    const Send100 = Rig(100, .client);
    inline for (.{ Recv1, Recv100, Send1, Send100 }) |R| try R.init();
    // Gate: the octets go in and come out.
    if (Recv1.recv() != stream_data.len or Send1.send() < stream_data.len) {
        std.debug.print("{s}: streams gate FAILED\n", .{bench_name});
        return 1;
    }

    try Wire.prepare(std.heap.smp_allocator);
    _ = Wire.handshakes();
    Wire.connect();
    Wire.bulk = try Wire.ends[0].openStream(.uni);
    for (0..100) |_| _ = Wire.bulkRun();
    Wire.datagrams = 0;
    // Gate: full packets, and an ACK for every second one at most.
    const bulk_got = Wire.bulkRun();
    if (bulk_got != Wire.bulk_octets or Wire.datagrams < 100 or Wire.datagrams > 160 or Wire.requests() != 3000) {
        std.debug.print("{s}: connection gate FAILED: {d} octets, {d} datagrams\n", .{ bench_name, bulk_got, Wire.datagrams });
        return 1;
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
        .{ "recv_1_stream", Recv1.recv },        .{ "recv_100_streams", Recv100.recv },
        .{ "send_1_stream", Send1.send },        .{ "send_100_streams", Send100.send },
        .{ "sender", Sender(false).packet },     .{ "sender_loss", Sender(true).packet },
        .{ "receiver", Receiver(false).packet }, .{ "receiver_loss", Receiver(true).packet },
        .{ "conn_bulk", Wire.bulkRun },          .{ "conn_requests", Wire.requests },
    }) |work| {
        if (bench.selected(work[0], filters)) {
            var side: bench.Side = .{};
            for (0..rounds) |_| side.add(bench.timeIt(io, cyc, work[1], .{}, false));
            const by = side.best_cyc > 0;
            try w.print("{s:<16} {d:>8.1} {d:>10.0} {d:>6.1}%\n", .{ work[0], side.best_ns, side.best_cyc, 100 * side.spread(by) });
            try w.flush();
        }
    }
    if (bench.selected("conn_receive", filters)) {
        var best: u64 = std.math.maxInt(u64);
        for (0..rounds) |_| best = @min(best, try Wire.receiveAlone(io));
        try w.print("{s:<16} {d:>8} ns per full packet\n", .{ "conn_receive", best });
        try w.flush();
    }
    if (bench.selected("conn_bulk_1452", filters)) {
        for (&Wire.ends) |*c| c.deinit();
        Wire.config.max_datagram = 1452;
        Wire.connect();
        Wire.bulk = try Wire.ends[0].openStream(.uni);
        for (0..100) |_| _ = Wire.bulkRun();
        if (Wire.ends[0].max_datagram != 1452) {
            std.debug.print("{s}: the search for the path MTU ended at {d}\n", .{ bench_name, Wire.ends[0].max_datagram });
            return 1;
        }
        var side: bench.Side = .{};
        for (0..rounds) |_| side.add(bench.timeIt(io, cyc, Wire.bulkRun, .{}, false));
        try w.print("{s:<16} {d:>8.1} {d:>10.0} {d:>6.1}%\n", .{ "conn_bulk_1452", side.best_ns, side.best_cyc, 100 * side.spread(side.best_cyc > 0) });
        Wire.config.max_datagram = 1200;
    }
    // It takes the place of the two above.
    if (bench.selected("conn_handshake", filters)) {
        for (&Wire.ends) |*c| c.deinit();
        var side: bench.Side = .{};
        for (0..rounds) |_| side.add(bench.timeIt(io, cyc, Wire.handshakes, .{}, false));
        try w.print("{s:<16} {d:>8.1} {d:>10.0} {d:>6.1}%\n", .{ "conn_handshake", side.best_ns, side.best_cyc, 100 * side.spread(side.best_cyc > 0) });
    }
    if (bench.selected("gap_flood", filters))
        try w.print("gap_flood        {d} ns per packet of 200 frames\n", .{try gapFlood(io, std.heap.smp_allocator)});
    try w.flush();
    try compare.run(io, arena, std.heap.smp_allocator, filters, rounds, init.environ_map.get("BENCH_STAT") != null, w);
    inline for (.{ "ep_route", "ep_receive", "ep_stray", "ep_trial", "ep_timer", "ep_next_timeout" }) |name| {
        if (bench.selected(name, filters)) break;
    } else {
        try w.flush();
        return 0;
    }
    var sizes = std.mem.splitScalar(u8, init.environ_map.get("BENCH_ENDPOINT") orelse "100,10000", ',');
    while (sizes.next()) |size| {
        const count = try std.fmt.parseInt(u32, size, 10);
        try Many.prepare(std.heap.smp_allocator, count);
        defer Many.finish(std.heap.smp_allocator);
        try w.print("{d} connections, {d} octets each\n", .{ count, Many.e.inUse() / count });
        inline for (.{ .{ "ep_route", Many.route }, .{ "ep_receive", Many.receive }, .{ "ep_stray", Many.stray }, .{ "ep_trial", Many.trial }, .{ "ep_next_timeout", Many.nextTimeout }, .{ "ep_timer", Many.timer } }) |work| {
            if (bench.selected(work[0], filters)) {
                var side: bench.Side = .{};
                for (0..rounds) |_| side.add(bench.timeIt(io, cyc, work[1], .{}, false));
                try w.print("{s:<16} {d:>8.1} {d:>10.0} {d:>6.1}%\n", .{ work[0], side.best_ns, side.best_cyc, 100 * side.spread(side.best_cyc > 0) });
                try w.flush();
            }
        }
    }
    try w.flush();
    return 0;
}
