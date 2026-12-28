// SPDX-License-Identifier: MIT

//! Test only: a transport over our own stream layer without a connection. Two `quic.streams.Streams`
//! hand each other their frames; there are no packets, keys or timers, and losses and a limit for what
//! the server sends only where a test asks for them. It has every capability, and its answers are those of the engine.
//!
//! `Pair` is the same as `socket_model.Pair`: `init`, `client`, `server`, `step` until it says
//! false, `deinit`.

const std = @import("std");
const quic = @import("quic");
const transport = @import("transport.zig");
const streams = quic.streams;
const StreamId = transport.StreamId;
const Side = transport.Side;
const Dir = transport.Dir;
const Closed = transport.Closed;

pub const EarlyData = enum { none, accepted, rejected };

pub const Options = struct {
    /// Receive window of one stream, and of the connection.
    stream_buffer: u32 = 2048,
    connection_buffer: u32 = 16 << 10,
    /// What a stream may write though the others filled the send buffer; `quic` allows 16 KiB. With 0 a
    /// writer meets a shut window at once, with more its octets wait behind it in the buffer.
    send_share: u32 = 0,
    max_streams_bidi: u32 = 100,
    max_streams_uni: u32 = 3,
    early_data: EarlyData = .none,
    /// The peer's limits are unknown, so 0, until `completeHandshake`. Not together with early data,
    /// which is sent under the limits of the last connection.
    limits_at_handshake: bool = false,
};

pub const StreamsTransport = struct {
    /// Calls of `peek` and `write` since `event`: a loop of the caller that does not end is a
    /// failure here, not a hang.
    calls: u32 = 0,
    streams: streams.Streams,
    /// What `event` says or said last.
    closed: ?Closed = null,
    told: bool = false,
    early: bool = false,
    /// The last word of `keepAlive`; nothing here is ever lost for silence.
    kept_alive: bool = false,
    rejected: bool = false,
    close_code: ?u62 = null,

    /// Datagrams are what a test says: nothing of them crosses the pair.
    datagram_max: ?usize = null,
    datagrams_in: []const []const u8 = &.{},
    /// How many more it takes before it says that its queue is full.
    datagram_room: u32 = std.math.maxInt(u32),
    /// The last one that was sent, and how many were.
    datagram_out: [64]u8 = undefined,
    datagram_out_len: usize = 0,
    datagrams_sent: u32 = 0,
    /// What `info` says: a test writes it.
    figures: quic.connection.Info = .{ .rtt = null, .congestion_window = 0, .bytes_in_flight = 0, .slow_start_threshold = null, .max_datagram = 1200, .stats = .{} },

    /// What `held` says: a test writes it.
    octets_held: u64 = 0,
    /// What `sendProgress` says of every stream, if a test writes it.
    says: ?transport.SendProgress = null,

    pub fn held(t: *const StreamsTransport) u64 {
        return t.octets_held;
    }

    pub fn info(t: *const StreamsTransport) quic.connection.Info {
        return t.figures;
    }

    pub const Pair = PairOf;
    pub const Config = Options;
    pub const caps: transport.Caps = .{
        .borrowed_write = true,
        .priorities = true,
        .per_stream_backpressure = true,
        .wide_error_codes = true,
        .datagrams = true,
        .send_progress = true,
    };

    pub fn sendDatagram(t: *StreamsTransport, bytes: []const u8) transport.DatagramError!void {
        const most = t.datagram_max orelse return error.Unsupported;
        if (bytes.len > most or bytes.len > t.datagram_out.len) return error.TooLarge;
        if (t.datagram_room == 0) return error.QueueFull;
        t.datagram_room -= 1;
        @memcpy(t.datagram_out[0..bytes.len], bytes);
        t.datagram_out_len = bytes.len;
        t.datagrams_sent += 1;
    }

    pub fn maxDatagramPayload(t: *const StreamsTransport) ?usize {
        return t.datagram_max;
    }

    pub fn peekDatagram(t: *const StreamsTransport) ?[]const u8 {
        return if (t.datagrams_in.len == 0) null else t.datagrams_in[0];
    }

    pub fn consumeDatagram(t: *StreamsTransport) void {
        t.datagrams_in = t.datagrams_in[1..];
    }

    pub fn event(t: *StreamsTransport) ?transport.Event {
        t.calls = 0;
        if (t.told) return null;
        if (t.rejected and t.close_code == null) {
            t.rejected = false;
            return .early_data_rejected;
        }
        if (t.close_code == null) if (t.streams.event()) |e| return switch (e) {
            .stream_opened => |d| .{ .stream_opened = d },
            .streams_available => |d| .{ .streams_available = d },
            .readable => |id| .{ .readable = id },
            .writable => |id| .{ .writable = id },
            .stream_done => |id| .{ .stream_done = id },
            .stream_reset => |r| .{ .stream_reset = .{ .id = r.id, .code = r.code } },
            .stop_sending => |r| .{ .stop_sending = .{ .id = r.id, .code = r.code } },
        };
        const c = t.closed orelse return null;
        t.told = true;
        return .{ .closed = c };
    }

    pub fn acceptStream(t: *StreamsTransport, dir: Dir) transport.AcceptError!?StreamId {
        if (t.told or t.close_code != null) return null;
        return t.streams.acceptStream(dir);
    }

    pub fn openStream(t: *StreamsTransport, dir: Dir) transport.OpenError!StreamId {
        if (t.closed != null) return error.Closed;
        return t.streams.openStream(dir);
    }

    fn called(t: *StreamsTransport) void {
        t.calls += 1;
        if (t.calls > 100_000) @panic("a loop over the transport does not end");
    }

    pub fn peek(t: *StreamsTransport, id: StreamId) transport.ReadError!transport.Readable {
        t.called();
        if (t.close_code != null) return error.UnknownStream;
        const r = try t.streams.peek(id);
        return .{ .bytes = r.bytes, .fin = r.fin };
    }

    pub fn consume(t: *StreamsTransport, id: StreamId, n: usize) void {
        if (t.close_code == null) t.streams.consume(id, n);
    }

    pub fn write(t: *StreamsTransport, id: StreamId, bytes: []const u8) transport.WriteError!usize {
        t.called();
        if (t.closed != null) return error.UnknownStream;
        return t.streams.write(id, bytes);
    }

    pub fn writeBorrowed(t: *StreamsTransport, id: StreamId, bytes: []const u8, release: transport.Release) transport.WriteError!usize {
        if (t.closed != null) return error.UnknownStream;
        return t.streams.writeBorrowed(id, bytes, .{ .ctx = release.ctx, .func = release.func });
    }

    pub fn finish(t: *StreamsTransport, id: StreamId) transport.FinishError!void {
        if (t.closed != null) return error.UnknownStream;
        return t.streams.finish(id);
    }

    pub fn reset(t: *StreamsTransport, id: StreamId, code: u62) void {
        if (t.close_code == null) t.streams.reset(id, transport.fitCode(caps, code));
    }

    pub fn stopSending(t: *StreamsTransport, id: StreamId, code: u62) void {
        if (t.close_code == null) t.streams.stopSending(id, transport.fitCode(caps, code));
    }

    pub fn sendProgress(t: *const StreamsTransport, id: StreamId) ?transport.SendProgress {
        if (t.close_code != null) return null;
        if (t.says) |p| return p;
        const p = t.streams.sendProgress(id) orelse return null;
        return .{ .given = p.given, .acked = p.acked, .acked_all = p.acked_all, .out_all = p.out_all, .waits = p.waits, .turns = p.turns };
    }

    pub fn setPriority(t: *StreamsTransport, id: StreamId, p: transport.Priority) void {
        if (t.closed == null) t.streams.setPriority(id, .{ .urgency = p.urgency, .incremental = p.incremental });
    }

    pub fn close(t: *StreamsTransport, code: u62, reason: []const u8) void {
        _ = reason;
        if (t.close_code != null) return;
        // Nobody reads any more: as `quic.Connection` has it.
        if (t.told) return t.streams.rejectEarlyData(&.{});
        t.close_code = transport.fitCode(caps, code);
        t.closed = .local;
    }

    pub fn alpn(_: *const StreamsTransport) []const u8 {
        return "h3";
    }

    pub fn peer(t: *const StreamsTransport) ?transport.Address {
        return .{ .ip4 = .loopback(if (t.streams.side == .server) 50_000 else 443) };
    }

    pub fn earlyData(t: *const StreamsTransport) bool {
        return t.early;
    }

    pub fn keepAlive(t: *StreamsTransport, on: bool) void {
        t.kept_alive = on;
    }

    /// For tests: streams that hold state.
    pub fn live(t: *const StreamsTransport) usize {
        var n: usize = 0;
        for (&t.streams.kinds) |*k| n += k.list.items.len;
        return n;
    }

    /// For tests: a breach of the contract by the session. This transport looks for none.
    pub fn misused(_: *const StreamsTransport) ?[]const u8 {
        return null;
    }
};

const PairOf = struct {
    pool: quic.pool.Pool,
    client: StreamsTransport,
    server: StreamsTransport,
    prng: std.Random.DefaultPrng,
    now: u64 = 0,
    early: EarlyData,
    limits_at_handshake: bool,
    /// What a congestion window would do to the server: octets of packets it may still send.
    room: u64 = std.math.maxInt(u64),
    /// One packet of the server in so many gets lost. 0: none.
    loss: u32 = 0,
    /// The client has what it was sent, and acknowledges it when `acknowledge` says so.
    withholds: bool = false,
    withheld: [256]streams.Record = undefined,
    withheld_len: usize = 0,
    params: quic.transport_params.Parameters = .{},

    pub fn init(p: *PairOf, gpa: std.mem.Allocator, seed: u64, options: Options) error{OutOfMemory}!void {
        const config: streams.Config = .{
            .max_data = options.connection_buffer,
            .max_data_window = options.connection_buffer,
            .stream_data_bidi_local = options.stream_buffer,
            .stream_data_bidi_remote = options.stream_buffer,
            .stream_data_uni = options.stream_buffer,
            .max_stream_window = options.stream_buffer,
            .max_streams_bidi = options.max_streams_bidi,
            .max_streams_uni = options.max_streams_uni,
            .send_stream_cap = options.stream_buffer,
            .send_conn_cap = options.connection_buffer,
            .send_stream_share = options.send_share,
        };
        p.* = .{
            .pool = .init(gpa, .{}),
            .client = undefined,
            .server = undefined,
            .prng = .init(seed),
            .early = options.early_data,
            .limits_at_handshake = options.limits_at_handshake,
        };
        p.client = .{ .streams = .init(&p.pool, .client, config), .early = options.early_data != .none };
        p.server = .{ .streams = .init(&p.pool, .server, config), .early = options.early_data == .accepted };
        // Both ends allow the same.
        p.client.streams.transportParameters(&p.params);
        if (!options.limits_at_handshake) p.setLimits();
    }

    fn setLimits(p: *PairOf) void {
        p.client.streams.setPeerLimits(&p.params);
        p.server.streams.setPeerLimits(&p.params);
    }

    pub fn deinit(p: *PairOf) void {
        p.client.streams.deinit();
        p.server.streams.deinit();
        p.pool.deinit();
    }

    /// Ends the handshake of a pair that was made before it: with early data, or without limits.
    pub fn completeHandshake(p: *PairOf) void {
        if (p.early == .rejected and p.client.closed == null) {
            p.client.streams.rejectEarlyData(&p.params);
            p.client.rejected = true;
        }
        if (p.limits_at_handshake) p.setLimits();
        p.early = .none;
        p.client.early = false;
        p.server.early = false;
    }

    /// Moves what is due. False: nothing was.
    pub fn step(p: *PairOf) bool {
        // The server takes nothing of rejected early data, the client nothing before the handshake.
        if (p.early == .rejected) return false;
        var moved = false;
        for ([2][2]*StreamsTransport{ .{ &p.client, &p.server }, .{ &p.server, &p.client } }) |way| {
            const from, const to = way;
            // What was written just before a close has left already, or has not.
            const sends = from.closed == null or (from.close_code != null and p.prng.random().boolean());
            if (sends and to.closed == null) {
                moved = p.transfer(from, to) catch |err| blk: {
                    // Out of memory, or a violation: `Streams` found one in what `Streams` wrote.
                    const code: quic.TransportError = if (err == error.OutOfMemory) .internal_error else .protocol_violation;
                    to.closed = .{ .transport = @backingInt(code) };
                    if (from.closed == null) from.closed = to.closed;
                    break :blk true;
                } or moved;
            }
            if (from.close_code) |code| if (to.closed == null) {
                to.closed = .{ .application = code };
                moved = true;
            };
        }
        return moved;
    }

    /// The oldest packet the client has not acknowledged.
    pub fn acknowledge(p: *PairOf) !void {
        try p.server.streams.onAcked(p.withheld[0]);
        p.withheld_len -= 1;
        @memmove(p.withheld[0..p.withheld_len], p.withheld[1..][0..p.withheld_len]);
    }

    fn transfer(p: *PairOf, from: *StreamsTransport, to: *StreamsTransport) !bool {
        var moved = false;
        while (true) {
            var buf: [1200]u8 = undefined;
            var size = p.prng.random().intRangeAtMost(usize, 64, buf.len);
            if (from == &p.server and p.room != std.math.maxInt(u64)) {
                size = @min(size, p.room);
                // Below that there may be no room for a frame.
                if (size < 64) return moved;
            }
            p.now += 1;
            const w = try from.streams.writeFrames(buf[0..size], p.now, 0);
            if (w.len == 0) return moved;
            moved = true;
            if (from == &p.server) {
                if (p.room != std.math.maxInt(u64)) p.room -= w.len;
                if (p.loss != 0 and p.prng.random().uintLessThan(u32, p.loss) == 0) {
                    try from.streams.onLost(w.record);
                    continue;
                }
            }
            var frames = quic.frame.Iterator.init(buf[0..w.len]);
            while (try frames.next()) |f| {
                if (try to.streams.onFrame(f, frames.frameType())) |_| return error.Fault;
            }
            if (from == &p.server and p.withholds) {
                p.withheld[p.withheld_len] = w.record;
                p.withheld_len += 1;
            } else try from.streams.onAcked(w.record);
            // The rest is still on its way, a close may come before it.
            if (p.prng.random().uintLessThan(u8, 8) == 0) return true;
        }
    }
};
