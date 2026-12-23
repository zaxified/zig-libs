// SPDX-License-Identifier: MIT

//! The first subject of the rig: a small reliable transfer over 1-RTT packets of the real codec
//! under real keys, with acknowledgements, loss detection, a probe timer, a window, path
//! validation, the 3x limit and a close. It is not QUIC (no handshake, no flow control); it exists
//! to show that the rig sees defects. `Config.defect` plants one.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const packet = @import("../packet.zig");
const packet_number = @import("../packet_number.zig");
const frame = @import("../frame.zig");
const api = @import("api.zig");

const Allocator = std.mem.Allocator;
const Address = api.Address;
const StreamId = api.StreamId;
const Instant = api.Instant;
const ms = 1_000_000;

pub const Defect = enum {
    none,
    /// Lost data that does not start a stream is not sent again.
    lost_retransmission,
    /// A retransmission carries the octets from one further on.
    wrong_offset,
    /// The probe deadline is the time of the last send.
    timer_past,
    /// The 3x limit is not applied.
    amplification,
    /// 4 KiB per packet received are allocated and forgotten.
    leak,
    /// `transmit` never runs out of acknowledgements to send.
    endless_transmit,
    /// A lost packet stays counted as in flight.
    inflight_wrong,
    /// A packet whose tag does not verify is decrypted all the same.
    accept_flipped,
    /// The server does not follow the peer to a new address.
    old_address,
    /// A packet that brings nothing new is not acknowledged.
    lost_last_ack,
    /// `stream_done` is reported when the FIN leaves, not when it is acknowledged.
    early_done,
};

pub const Config = struct { defect: Defect = .none };

pub const cid_len = 8;
const max_udp = 1200;
const idle_ns = 30_000 * ms;
const max_streams = 16;
const app_close_code = 0;
/// A client that hears nothing for this long says something. A server cannot find a client again
/// after a NAT rebinding until the client speaks.
const keepalive_ns = 1_000 * ms;

const Range = frame.Range;

const Chunk = struct { stream: u16, off: u32, len: u16, fin: bool };

const Sent = struct {
    pn: u62,
    time: Instant,
    size: u32,
    chunks: [4]Chunk = undefined,
    n: u8 = 0,
    done: bool = false,
    reset: ?u16 = null,
    stop: ?u16 = null,
    challenge: bool = false,
};

const Stream = struct {
    id: StreamId,
    accepted: bool,
    // Sending.
    out: std.ArrayList(u8) = .empty,
    borrowed: []const u8 = &.{},
    fin_set: bool = false,
    fin_sent: bool = false,
    next_off: u32 = 0,
    acked: u32 = 0,
    fin_acked: bool = false,
    done_told: bool = false,
    lost: std.ArrayList(Chunk) = .empty,
    reset_code: ?u62 = null,
    reset_pending: bool = false,
    stop_pending: bool = false,
    // Receiving.
    in: std.ArrayList(u8) = .empty,
    have: std.ArrayList([2]u32) = .empty,
    read_off: u32 = 0,
    fin_size: ?u32 = null,
    was_reset: bool = false,

    fn data(s: *const Stream) []const u8 {
        return if (s.borrowed.len > 0) s.borrowed else s.out.items;
    }

    fn contiguous(s: *const Stream) u32 {
        return if (s.have.items.len > 0 and s.have.items[0][0] == 0) s.have.items[0][1] else 0;
    }

    /// Adds `[from, to)`; says whether any octet of it was new.
    fn mark(s: *Stream, gpa: Allocator, from: u32, to: u32) !bool {
        if (from == to) return false;
        var i: usize = 0;
        while (i < s.have.items.len and s.have.items[i][1] < from) i += 1;
        var new: [2]u32 = .{ from, to };
        if (i < s.have.items.len and s.have.items[i][0] <= from and s.have.items[i][1] >= to) return false;
        while (i < s.have.items.len and s.have.items[i][0] <= new[1]) {
            new = .{ @min(new[0], s.have.items[i][0]), @max(new[1], s.have.items[i][1]) };
            _ = s.have.orderedRemove(i);
        }
        try s.have.insert(gpa, i, new);
        return true;
    }
};

pub const Toy = struct {
    pub const caps: api.Caps = .{ .uni_streams = true, .server_streams = true, .borrowed_write = true, .reset = true, .stop_sending = true };

    gpa: Allocator,
    side: api.Side,
    defect: Defect,
    local: Address,
    remote: Address,
    tx: quic_crypto.Keys,
    rx: quic_crypto.Keys,

    next_pn: u62 = 0,
    ranges: [32]Range = undefined,
    nranges: usize = 0,
    ack_needed: bool = false,
    ce_seen: u62 = 0,
    peer_ce: u62 = 0,

    sent: std.ArrayList(Sent) = .empty,
    in_flight: u64 = 0,
    cwnd: u64 = 12_000,
    ssthresh: u64 = 1 << 30,
    recovery_until: u62 = 0,
    srtt: u64 = 200 * ms,
    pto_count: u5 = 0,
    pto_base: Instant,
    probe: bool = false,

    streams: std.ArrayList(*Stream) = .empty,
    /// Streams of each direction opened here, and by the peer.
    opened: [2]u32 = .{ 0, 0 },
    peer_opened: [2]u32 = .{ 0, 0 },
    events: std.ArrayList(api.Event) = .empty,
    events_read: usize = 0,

    confirmed: bool = false,
    heard: bool = false,
    ping: bool = false,
    done_pending: bool = false,
    validated: bool,
    path_rx: u64 = 0,
    path_tx: u64 = 0,
    /// An acknowledgement of this packet number or a later one proves the current path.
    validate_from: u62 = 0,
    challenge: [8]u8 = @splat(0),
    challenge_pending: bool = false,
    response: ?[8]u8 = null,
    paths_seen: u8 = 1,

    closed: ?enum { local, peer, idle } = null,
    close_code: u62 = 0,
    /// A transport error (CONNECTION_CLOSE 0x1c) and not the application's close.
    close_transport: bool = false,
    close_pending: bool = false,
    closes_sent: u8 = 0,
    last_rx: Instant,
    /// The client's next keep-alive counts from here.
    last_ping: Instant,

    pub fn init(gpa: Allocator, setup: api.Setup) !Toy {
        const config: Config = if (setup.ctx) |p| @as(*const Config, @ptrCast(@alignCast(p))).* else .{};
        var keys: api.TraceKeys = undefined;
        traceKeys(setup, &keys);
        const client = setup.side == .client;
        var t: Toy = .{
            .gpa = gpa,
            .side = setup.side,
            .defect = config.defect,
            .local = setup.local,
            .remote = setup.remote,
            .tx = if (client) keys.client else keys.server,
            .rx = if (client) keys.server else keys.client,
            .pto_base = setup.now,
            .last_rx = setup.now,
            .last_ping = setup.now,
            .validated = client,
        };
        if (client) {
            // The client may send with its first flight, as with 0-RTT: that is what makes a
            // server want to send more than three times what it has received.
            t.ping = true;
            try t.events.append(gpa, .{ .connected = .{ .alpn = "toy", .early = true } });
        }
        return t;
    }

    pub fn traceKeys(setup: api.Setup, out: *api.TraceKeys) void {
        var dcid: [cid_len]u8 = undefined;
        std.mem.writeInt(u64, &dcid, setup.seed, .big);
        var secrets: quic_crypto.InitialSecrets = undefined;
        quic_crypto.deriveInitialSecrets(&secrets, &dcid);
        out.cid_len = cid_len;
        out.client.initInto(.aes_128_gcm_sha256, .v1, &secrets.client_initial_secret) catch unreachable; // unreachable: 32 octets
        out.server.initInto(.aes_128_gcm_sha256, .v1, &secrets.server_initial_secret) catch unreachable; // unreachable: 32 octets
    }

    pub fn deinit(t: *Toy) void {
        for (t.streams.items) |s| {
            s.out.deinit(t.gpa);
            s.lost.deinit(t.gpa);
            s.in.deinit(t.gpa);
            s.have.deinit(t.gpa);
            t.gpa.destroy(s);
        }
        t.streams.deinit(t.gpa);
        t.sent.deinit(t.gpa);
        t.events.deinit(t.gpa);
        t.tx.wipe();
        t.rx.wipe();
    }

    pub fn inspect(t: *const Toy) api.Inspect {
        var sum: u64 = 0;
        for (t.sent.items) |s| sum += s.size;
        return .{ .bytes_in_flight = t.in_flight, .sent_sum = sum };
    }

    fn emit(t: *Toy, ev: api.Event) void {
        // Out of memory drops the event; the run then ends incomplete.
        t.events.append(t.gpa, ev) catch {};
    }

    pub fn event(t: *Toy) ?api.Event {
        if (t.events_read == t.events.items.len) {
            t.events.clearRetainingCapacity();
            t.events_read = 0;
            return null;
        }
        defer t.events_read += 1;
        return t.events.items[t.events_read];
    }

    // ── streams ─────────────────────────────────────────────────────────────

    fn find(t: *Toy, id: StreamId) ?*Stream {
        for (t.streams.items) |s| if (s.id == id) return s;
        return null;
    }

    fn create(t: *Toy, id: StreamId, accepted: bool) !*Stream {
        const s = try t.gpa.create(Stream);
        errdefer t.gpa.destroy(s);
        s.* = .{ .id = id, .accepted = accepted };
        try t.streams.append(t.gpa, s);
        return s;
    }

    pub fn openStream(t: *Toy, dir: api.Dir) error{ StreamLimit, Closed }!StreamId {
        if (t.closed != null) return error.Closed;
        const n = &t.opened[@backingInt(dir)];
        if (n.* == max_streams) return error.StreamLimit;
        const id = StreamId.init(t.side, dir, @intCast(n.*));
        _ = t.create(id, true) catch return error.StreamLimit;
        n.* += 1;
        return id;
    }

    pub fn acceptStream(t: *Toy, dir: api.Dir) error{OutOfMemory}!?StreamId {
        for (t.streams.items) |s| {
            if (s.accepted or s.id.dir() != dir) continue;
            s.accepted = true;
            return s.id;
        }
        return null;
    }

    pub fn peek(t: *Toy, id: StreamId) error{ UnknownStream, Reset }!api.Readable {
        const s = t.find(id) orelse return error.UnknownStream;
        if (s.was_reset) return error.Reset;
        const end = s.contiguous();
        return .{ .bytes = s.in.items[s.read_off..end], .fin = if (s.fin_size) |f| f == end else false };
    }

    pub fn consume(t: *Toy, id: StreamId, n: usize) void {
        const s = t.find(id) orelse return;
        s.read_off += @intCast(n);
    }

    pub fn write(t: *Toy, id: StreamId, bytes: []const u8) error{ UnknownStream, Finished, Closed }!usize {
        const s = t.find(id) orelse return error.UnknownStream;
        if (t.closed != null) return error.Closed;
        if (s.fin_set or s.reset_code != null) return error.Finished;
        s.out.appendSlice(t.gpa, bytes) catch return 0;
        return bytes.len;
    }

    /// `bytes` of later calls continue the buffer of the first.
    pub fn writeBorrowed(t: *Toy, id: StreamId, bytes: []const u8) error{ UnknownStream, Finished, Closed }!usize {
        const s = t.find(id) orelse return error.UnknownStream;
        if (t.closed != null) return error.Closed;
        if (s.fin_set or s.reset_code != null) return error.Finished;
        s.borrowed = if (s.borrowed.len == 0) bytes else s.borrowed.ptr[0 .. s.borrowed.len + bytes.len];
        return bytes.len;
    }

    pub fn finish(t: *Toy, id: StreamId) error{ UnknownStream, Closed }!void {
        const s = t.find(id) orelse return error.UnknownStream;
        if (t.closed != null) return error.Closed;
        s.fin_set = true;
    }

    pub fn reset(t: *Toy, id: StreamId, code: u62) void {
        const s = t.find(id) orelse return;
        if (s.reset_code != null) return;
        s.reset_code = code;
        s.reset_pending = true;
        s.lost.clearRetainingCapacity();
    }

    pub fn stopSending(t: *Toy, id: StreamId, _: u62) void {
        const s = t.find(id) orelse return;
        s.stop_pending = true;
    }

    pub fn close(t: *Toy, _: Instant, code: u62, _: []const u8) void {
        if (t.closed != null) return;
        t.closed = .local;
        t.close_code = code;
        t.close_pending = true;
        t.emit(.{ .closed = .{ .local = .{ .space = .application, .code = code } } });
    }

    fn fail(t: *Toy, code: frame_error) void {
        if (t.closed != null) return;
        t.closed = .local;
        t.close_code = @backingInt(code);
        t.close_transport = true;
        t.close_pending = true;
        t.emit(.{ .closed = .{ .local = .{ .space = .transport, .code = t.close_code } } });
    }

    const frame_error = @import("../error_code.zig").TransportError;

    // ── receiving ───────────────────────────────────────────────────────────

    fn seen(t: *const Toy, pn: u62) bool {
        for (t.ranges[0..t.nranges]) |r| if (pn >= r.smallest and pn <= r.largest) return true;
        return false;
    }

    /// Ranges highest first, at most 32; the oldest is forgotten.
    fn note(t: *Toy, pn: u62) void {
        var i: usize = 0;
        while (i < t.nranges and t.ranges[i].smallest > pn +| 1) i += 1;
        if (i < t.nranges and t.ranges[i].largest +| 1 >= pn) {
            const r = &t.ranges[i];
            r.largest = @max(r.largest, pn);
            r.smallest = @min(r.smallest, pn);
            if (i + 1 < t.nranges and t.ranges[i + 1].largest +| 1 >= r.smallest) {
                r.smallest = t.ranges[i + 1].smallest;
                std.mem.copyForwards(Range, t.ranges[i + 1 .. t.nranges - 1], t.ranges[i + 2 .. t.nranges]);
                t.nranges -= 1;
            }
            return;
        }
        if (i == t.ranges.len) return;
        const last: usize = @min(t.nranges, t.ranges.len - 1);
        std.mem.copyBackwards(Range, t.ranges[i + 1 .. last + 1], t.ranges[i..last]);
        t.ranges[i] = .{ .smallest = pn, .largest = pn };
        t.nranges = last + 1;
    }

    pub fn receive(t: *Toy, now: Instant, dgram: anytype) void {
        const bytes: []u8 = dgram.bytes;
        const p = packet.parse(bytes, .{ .short_dcid_len = cid_len }) catch return;
        const short = switch (p) {
            .short => |s| s,
            else => return,
        };
        if (short.bytes.len < short.pn_offset + 20) return;
        const mask = t.rx.header.mask(short.bytes[short.pn_offset + 4 ..][0..16]);
        const removed = quic_crypto.headerprot.remove(short.bytes, .short, short.pn_offset, mask) catch return;
        const head = short.pn_offset + removed.pn_len;
        const largest: ?u62 = if (t.nranges == 0) null else t.ranges[0].largest;
        const pn = packet_number.decodeBytes(largest, short.bytes[short.pn_offset..head]) catch return;
        if (short.bytes.len < head + 16) return;
        var plain: [2048]u8 = undefined;
        if (short.bytes.len - head > plain.len) return;
        const len = t.rx.packet.open(pn, short.bytes[0..head], short.bytes[head..], &plain) catch blk: {
            if (t.defect != .accept_flipped) return;
            // The cipher is a counter mode: sealing the ciphertext decrypts it.
            var out: [2064]u8 = undefined;
            const n = short.bytes.len - head - 16;
            _ = t.rx.packet.seal(pn, short.bytes[0..head], short.bytes[head..][0..n], &out) catch return;
            @memcpy(plain[0..n], out[0..n]);
            break :blk n;
        };
        if (t.defect == .leak) _ = t.gpa.alloc(u8, 4096) catch {};
        if (t.closed != null) {
            // Still closing: say so again, a few times.
            if (t.closed.? == .local and t.closes_sent < 5 and !hasClose(plain[0..len])) t.close_pending = true;
            return;
        }
        if (t.seen(pn)) return;
        const newest = largest == null or pn > largest.?;
        t.note(pn);
        t.last_rx = now;
        if (dgram.ecn == .ce) t.ce_seen += 1;

        if (t.side == .server and !api.sameAddress(dgram.remote, t.remote)) {
            if (newest and t.defect != .old_address) {
                t.remote = dgram.remote;
                t.validated = false;
                t.path_rx = 0;
                t.path_tx = 0;
                t.validate_from = t.next_pn;
                std.mem.writeInt(u64, &t.challenge, @as(u64, t.paths_seen) *% 0x9e3779b97f4a7c15, .big);
                t.paths_seen +%= 1;
                t.challenge_pending = true;
            }
        }
        if (api.sameAddress(dgram.remote, t.remote)) t.path_rx += bytes.len;
        if (t.side == .server and !t.heard) {
            t.heard = true;
            t.done_pending = true;
            t.emit(.{ .connected = .{ .alpn = "toy", .early = false } });
        }

        var eliciting = false;
        var useful = false;
        var it = frame.Iterator.init(plain[0..len]);
        while (t.closed == null) {
            const f = (it.next() catch return t.fail(.frame_encoding_error)) orelse break;
            switch (f) {
                .padding => {},
                .ack => |a| t.onAck(now, a),
                .ping => eliciting = true,
                .stream => |s| {
                    eliciting = true;
                    if (t.onStream(s)) useful = true;
                },
                .reset_stream => |x| {
                    eliciting = true;
                    useful = true;
                    const s = t.peerStream(x.id) orelse continue;
                    if (!s.was_reset) t.emit(.{ .stream_reset = .{ .id = x.id, .code = x.code } });
                    s.was_reset = true;
                },
                .stop_sending => |x| {
                    eliciting = true;
                    useful = true;
                    if (t.peerStream(x.id) != null) t.emit(.{ .stop_sending = .{ .id = x.id, .code = x.code } });
                },
                .handshake_done => {
                    eliciting = true;
                    useful = true;
                    t.confirmed = true;
                },
                .path_challenge => |d| {
                    // One answer is owed per path; the newest challenge wins.
                    eliciting = true;
                    useful = true;
                    t.response = d;
                },
                .path_response => |d| {
                    eliciting = true;
                    useful = true;
                    if (std.mem.eql(u8, &d, &t.challenge) and t.paths_seen > 1) t.validated = true;
                },
                .connection_close => |c| t.peerClosed(@backingInt(c.code)),
                .application_close => |c| t.peerClosed(c.code),
                else => return t.fail(.protocol_violation),
            }
        }
        // A PING or a second copy brings nothing new, and is acknowledged all the same.
        if (eliciting and (useful or t.defect != .lost_last_ack)) t.ack_needed = true;
    }

    fn hasClose(payload: []const u8) bool {
        var it = frame.Iterator.init(payload);
        while (it.next() catch return false) |f| switch (f) {
            .connection_close, .application_close => return true,
            else => {},
        };
        return false;
    }

    fn peerClosed(t: *Toy, code: u62) void {
        t.closed = .peer;
        t.close_pending = false;
        t.emit(.{ .closed = .{ .peer = .{ .space = .application, .code = code } } });
    }

    /// The stream a frame from the peer names, opening it and those before it. Null after a close.
    fn peerStream(t: *Toy, id: StreamId) ?*Stream {
        if (t.find(id)) |s| return s;
        if (id.initiator() == t.side) {
            t.fail(.stream_state_error);
            return null;
        }
        if (id.index() >= max_streams) {
            t.fail(.stream_limit_error);
            return null;
        }
        const d = @backingInt(id.dir());
        var i = t.peer_opened[d];
        while (i <= id.index()) : (i += 1) {
            _ = t.create(.init(id.initiator(), id.dir(), @intCast(i)), false) catch return null;
            t.peer_opened[d] = i + 1;
        }
        return t.find(id);
    }

    fn onStream(t: *Toy, f: frame.Stream) bool {
        const s = t.peerStream(f.id) orelse return false;
        if (f.offset + f.data.len > 1 << 24) {
            t.fail(.flow_control_error);
            return false;
        }
        const from: u32 = @intCast(f.offset);
        const to: u32 = from + @as(u32, @intCast(f.data.len));
        var new = false;
        if (f.fin and s.fin_size == null) {
            s.fin_size = to;
            new = true;
        }
        if (to > s.in.items.len) s.in.resize(t.gpa, to) catch return false;
        // Octets already given to the application are not written again.
        const begin = @max(from, s.read_off);
        if (begin < to) @memcpy(s.in.items[begin..to], f.data[begin - from ..]);
        if (s.mark(t.gpa, from, to) catch return false) new = true;
        if (new) t.emit(.{ .readable = f.id });
        return new;
    }

    fn onAck(t: *Toy, now: Instant, a: frame.Ack) void {
        if (a.largest >= t.next_pn) return t.fail(.protocol_violation);
        var newest_time: ?Instant = null;
        var acked: u64 = 0;
        var i: usize = 0;
        while (i < t.sent.items.len) {
            const p = t.sent.items[i];
            var ranges = a.ranges();
            const hit = while (ranges.next()) |r| {
                if (p.pn >= r.smallest and p.pn <= r.largest) break true;
            } else false;
            if (!hit) {
                i += 1;
                continue;
            }
            _ = t.sent.orderedRemove(i);
            t.in_flight -= p.size;
            acked += p.size;
            if (p.pn == a.largest) newest_time = p.time;
            if (p.pn >= t.validate_from) t.validated = true;
            for (p.chunks[0..p.n]) |c| {
                const s = t.streams.items[c.stream];
                s.acked += c.len;
                if (c.fin) s.fin_acked = true;
                if (s.fin_acked and s.acked >= s.data().len and !s.done_told) {
                    s.done_told = true;
                    t.emit(.{ .stream_done = s.id });
                }
            }
        }
        if (newest_time) |time| {
            t.srtt = (7 * t.srtt + (now - time)) / 8;
            t.pto_count = 0;
        }
        if (acked > 0) {
            t.cwnd += if (t.cwnd < t.ssthresh) acked else @max(1, max_udp * acked / t.cwnd);
            t.cwnd = @min(t.cwnd, 128 * 1024);
        }
        const ce = if (a.ecn) |e| e.ce else 0;
        if (ce > t.peer_ce) {
            t.peer_ce = ce;
            t.congested(a.largest);
        }
        // Three packets newer than it were acknowledged: it is lost.
        i = 0;
        while (i < t.sent.items.len) {
            if (t.sent.items[i].pn + 3 <= a.largest) t.lose(i) else i += 1;
        }
    }

    fn congested(t: *Toy, pn: u62) void {
        if (pn < t.recovery_until) return;
        t.recovery_until = t.next_pn;
        t.ssthresh = @max(t.cwnd / 2, 2 * max_udp);
        t.cwnd = t.ssthresh;
    }

    fn lose(t: *Toy, index: usize) void {
        const p = t.sent.orderedRemove(index);
        if (t.defect != .inflight_wrong) t.in_flight -= p.size;
        t.congested(p.pn);
        for (p.chunks[0..p.n]) |c| {
            const s = t.streams.items[c.stream];
            if (s.reset_code != null) continue;
            if (t.defect == .lost_retransmission and c.off > 0) continue;
            s.lost.append(t.gpa, c) catch {};
        }
        if (p.done) t.done_pending = true;
        if (p.reset) |s| t.streams.items[s].reset_pending = true;
        if (p.stop) |s| t.streams.items[s].stop_pending = true;
        if (p.challenge and !t.validated) t.challenge_pending = true;
    }

    // ── sending ─────────────────────────────────────────────────────────────

    /// Octets the 3x limit leaves.
    fn budget(t: *const Toy) u64 {
        if (t.validated or t.defect == .amplification) return max_udp;
        return (3 * t.path_rx) -| t.path_tx;
    }

    pub fn transmit(t: *Toy, now: Instant, out: []u8, _: u16) ?api.Transmit {
        const room: u64 = @min(max_udp, t.budget(), out.len);
        if (room < 64) return null;
        var payload: [max_udp]u8 = undefined;
        const header_len = 1 + cid_len + 4;
        const cap: usize = @intCast(room - header_len - 16);
        var n: usize = 0;
        var rec: Sent = .{ .pn = t.next_pn, .time = now, .size = 0 };
        var eliciting = false;

        if (t.closed != null) {
            if (!t.close_pending) return null;
            t.close_pending = false;
            t.closes_sent += 1;
            n += put(payload[n..cap], if (t.close_transport)
                .{ .connection_close = .{ .code = @fromBackingInt(t.close_code) } }
            else
                .{ .application_close = .{ .code = t.close_code } });
        } else {
            const endless = t.defect == .endless_transmit and t.nranges > 0;
            if (t.nranges > 0 and (t.ack_needed or t.wantsData() or endless)) {
                var ranges: [8]Range = undefined;
                const k: usize = @min(t.nranges, ranges.len);
                @memcpy(ranges[0..k], t.ranges[0..k]);
                const ecn: ?frame.EcnCounts = if (t.ce_seen > 0) .{ .ect0 = 0, .ect1 = 0, .ce = t.ce_seen } else null;
                n += frame.writeAck(payload[n..cap], 0, ranges[0..k], ecn) catch 0;
                if (!t.ack_needed and !endless) eliciting = false;
            }
            const acked_only = n;
            if (t.response) |d| {
                n += put(payload[n..cap], .{ .path_response = d });
                t.response = null;
            }
            if (t.challenge_pending) {
                n += put(payload[n..cap], .{ .path_challenge = t.challenge });
                t.challenge_pending = false;
                rec.challenge = true;
            }
            if (t.done_pending) {
                n += put(payload[n..cap], .handshake_done);
                t.done_pending = false;
                rec.done = true;
            }
            for (t.streams.items, 0..) |s, index| {
                if (s.reset_pending and cap - n > 32) {
                    n += put(payload[n..cap], .{ .reset_stream = .{ .id = s.id, .code = s.reset_code.?, .final_size = s.next_off } });
                    s.reset_pending = false;
                    rec.reset = @intCast(index);
                }
                if (s.stop_pending and cap - n > 32) {
                    n += put(payload[n..cap], .{ .stop_sending = .{ .id = s.id, .code = 9 } });
                    s.stop_pending = false;
                    rec.stop = @intCast(index);
                }
            }
            if (t.probe or t.in_flight + room <= t.cwnd) n = t.fill(&payload, n, cap, &rec);
            if (t.ping) {
                n += put(payload[n..cap], .ping);
                t.ping = false;
            }
            eliciting = n > acked_only;
            if (!eliciting and !(t.ack_needed and n > 0) and !endless) return null;
        }
        if (n == 0) return null;
        t.ack_needed = false;
        t.probe = false;
        // The client's first flight is a full datagram, as an Initial is.
        if (t.side == .client and t.next_pn == 0 and cap > n) {
            @memset(payload[n..cap], 0);
            n = cap;
        }

        const head = packet.writeShort(out, .{ .dcid = &cidOf(t.side.peer()), .pn = t.next_pn, .pn_len = 4 }) catch return null;
        const sealed = t.tx.packet.seal(t.next_pn, out[0..head.len], payload[0..n], out[head.len..]) catch return null;
        const total = head.len + sealed;
        const mask = t.tx.header.mask(out[head.pn_offset + 4 ..][0..16]);
        quic_crypto.headerprot.apply(out[0..total], .short, head.pn_offset, 4, mask) catch return null;
        t.next_pn += 1;
        t.path_tx += total;
        if (eliciting) {
            rec.size = @intCast(total);
            t.sent.append(t.gpa, rec) catch return null;
            t.in_flight += total;
            t.pto_base = now;
        }
        return .{ .local = t.local, .remote = t.remote, .ecn = .ect0, .len = total, .segment_size = @intCast(total) };
    }

    fn cidOf(side: api.Side) [cid_len]u8 {
        return @splat(@as(u8, 0xc0) | @backingInt(side));
    }

    fn put(buf: []u8, f: frame.Frame) usize {
        return f.write(buf) catch 0;
    }

    fn wantsData(t: *const Toy) bool {
        if (!(t.probe or t.in_flight + 64 <= t.cwnd)) return false;
        for (t.streams.items) |s| {
            if (s.reset_code != null) continue;
            if (s.lost.items.len > 0 or s.next_off < s.data().len or (s.fin_set and !s.fin_sent)) return true;
        }
        return false;
    }

    /// STREAM frames: what was lost first, then new data.
    fn fill(t: *Toy, payload: []u8, start: usize, cap: usize, rec: *Sent) usize {
        var n = start;
        for (t.streams.items, 0..) |s, index| {
            if (s.reset_code != null) continue;
            while (rec.n < rec.chunks.len and cap - n > 32) {
                const again = s.lost.items.len > 0;
                var c: Chunk = undefined;
                if (again) {
                    c = s.lost.items[0];
                } else {
                    const left = s.data().len - s.next_off;
                    if (left == 0 and !(s.fin_set and !s.fin_sent)) break;
                    c = .{ .stream = @intCast(index), .off = s.next_off, .len = @intCast(@min(left, cap)), .fin = false };
                    c.fin = s.fin_set and c.off + c.len == s.data().len;
                }
                const fits = frame.maxStreamData(cap - n, s.id, c.off, true) orelse break;
                if (fits == 0 and c.len > 0) break;
                if (c.len > fits) {
                    if (again) {
                        s.lost.items[0] = .{ .stream = c.stream, .off = c.off + @as(u32, @intCast(fits)), .len = c.len - @as(u16, @intCast(fits)), .fin = c.fin };
                    }
                    c.len = @intCast(fits);
                    c.fin = false;
                } else if (again) {
                    _ = s.lost.orderedRemove(0);
                }
                const head = frame.writeStreamHeader(payload[n..cap], s.id, c.off, c.len, c.fin) catch break;
                const data = s.data();
                const shift: u32 = if (again and t.defect == .wrong_offset and c.off + c.len < data.len) 1 else 0;
                @memcpy(payload[n + head ..][0..c.len], data[c.off + shift ..][0..c.len]);
                n += head + c.len;
                if (!again) s.next_off += c.len;
                if (c.fin) {
                    s.fin_sent = true;
                    if (t.defect == .early_done and !s.done_told) {
                        s.done_told = true;
                        t.emit(.{ .stream_done = s.id });
                    }
                }
                rec.chunks[rec.n] = c;
                rec.n += 1;
            }
        }
        return n;
    }

    // ── time ────────────────────────────────────────────────────────────────

    fn pto(t: *const Toy) ?Instant {
        const waiting = t.sent.items.len > 0 or (t.side == .client and !t.confirmed);
        // At the 3x limit there is nothing a probe could do.
        if (!waiting or t.budget() < 64) return null;
        if (t.defect == .timer_past) return t.pto_base;
        return t.pto_base + ((t.srtt + @max(t.srtt / 2, 10 * ms)) << @min(t.pto_count, 6));
    }

    pub fn nextTimeout(t: *const Toy) ?Instant {
        if (t.closed != null) return null;
        var next = t.last_rx + idle_ns;
        if (t.pto()) |p| next = @min(next, p);
        if (t.side == .client) next = @min(next, @max(t.last_rx, t.last_ping) + keepalive_ns);
        return next;
    }

    pub fn handleTimeout(t: *Toy, now: Instant) void {
        if (t.closed != null) return;
        if (now >= t.last_rx + idle_ns) {
            t.closed = .idle;
            t.emit(.{ .closed = .idle_timeout });
            return;
        }
        if (t.side == .client and now >= @max(t.last_rx, t.last_ping) + keepalive_ns) {
            t.last_ping = now;
            t.ping = true;
            t.probe = true;
        }
        const due = t.pto() orelse return;
        if (now < due) return;
        t.pto_count +|= 1;
        t.pto_base = now;
        t.probe = true;
        t.ping = true;
        var k: usize = 0;
        while (k < 2 and t.sent.items.len > 0) : (k += 1) t.lose(0);
    }
};

const testing = std.testing;

test "toy: the ranges of received packet numbers stay sorted and merged" {
    var t: Toy = undefined;
    t.nranges = 0;
    for ([_]u62{ 5, 1, 3, 2, 9, 8, 0 }) |pn| t.note(pn);
    try testing.expectEqual(@as(usize, 3), t.nranges);
    try testing.expectEqual(Range{ .smallest = 8, .largest = 9 }, t.ranges[0]);
    try testing.expectEqual(Range{ .smallest = 5, .largest = 5 }, t.ranges[1]);
    try testing.expectEqual(Range{ .smallest = 0, .largest = 3 }, t.ranges[2]);
    try testing.expect(t.seen(2) and !t.seen(4) and !t.seen(10));
}
