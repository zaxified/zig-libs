// SPDX-License-Identifier: MIT

//! Test only: a transport with the manners of the Linux kernel's QUIC sockets, and an adapter over
//! them as one would write it. The kernel is modelled from its documented interface, not from its
//! source. What differs from our own engine:
//!
//! - One socket for the connection. A receive returns octets of WHICHEVER stream is next, with its
//!   id; resets, stops, delivery, new stream credit and the close come through the same queue.
//! - The adapter sorts the octets into one bounded buffer per stream. When one of them could not take
//!   another message it stops receiving altogether.
//! - One send space for the whole connection; a send may be short, or refused, at any time.
//! - Everything is copied. No priorities. Error codes of 32 bits. Stream limits of 16 bits.
//! - The close event has no cause, and the kernel may have thrown away what it had not delivered.
//!
//! All chance comes from the seed. The model is also a judge: octets given by `peek` are overwritten
//! at the next call, and a call that breaks the contract is noted in `misused`.

const std = @import("std");
const transport = @import("transport.zig");
const EarlyData = @import("streams_transport.zig").EarlyData;
const StreamId = transport.StreamId;
const Side = transport.Side;
const Dir = transport.Dir;
const Closed = transport.Closed;
const Bytes = std.ArrayList(u8);

pub const Options = struct {
    /// What the adapter keeps for one stream; the largest message a receive gives; what the kernel
    /// takes from one side before the other has received it. None of them may be 0.
    stream_buffer: u32 = 2048,
    message: u32 = 512,
    connection_buffer: u32 = 16 << 10,
    max_streams_bidi: u16 = 100,
    max_streams_uni: u16 = 3,
    early_data: EarlyData = .none,
    /// The peer's stream limits are 0 until `completeHandshake`. Not together with early data, which
    /// is sent under the limits of the last connection.
    limits_at_handshake: bool = false,
    /// False: nothing is refused or cut without a reason. Which stream is next stays random.
    luck: bool = true,
};

/// One direction of a stream: the kernel's part of it and the adapters' at its two ends.
const Half = struct {
    exists: bool,

    // the kernel
    data: Bytes = .empty,
    fin: bool = false,
    /// The receiving adapter has the FIN.
    fin_given: bool = false,
    reset: ?u32 = null,
    stop: ?u32 = null,

    // the sending adapter
    finished: bool = false,
    was_reset: bool = false,
    was_stopped: bool = false,
    done: bool = false,
    /// A write was short: `writable` is owed.
    short: bool = false,

    // the receiving adapter
    buffer: Bytes = .empty,
    buffer_fin: bool = false,
    read_over: bool = false,
    /// What the last `peek` gave and `consume` may take, and when.
    shown: usize = 0,
    shown_fin: bool = false,
    shown_at: u64 = 0,

    fn sendOver(h: *const Half) bool {
        return !h.exists or h.was_reset or h.was_stopped or h.done;
    }
    fn readOver(h: *const Half) bool {
        return !h.exists or h.read_over;
    }
};

const Stream = struct {
    id: StreamId,
    /// By the side that sends.
    halves: [2]Half,
    accepted: bool = false,
    /// By side: this end is done with it.
    dead: [2]bool = @splat(false),

    fn half(s: *Stream, sender: Side) *Half {
        return &s.halves[@backingInt(sender)];
    }
};

/// What one receive can bring.
const Message = union(enum) {
    data: *Stream,
    reset: *Stream,
    stop: *Stream,
    done: *Stream,
    credit: Dir,
    closed,
};

pub const SocketModel = struct {
    /// Calls of `peek` and `write` since `event`: a loop of the caller that does not end is a
    /// failure here, not a hang.
    calls: u32 = 0,
    pair: *Pair,
    side: Side,
    /// The last word of `keepAlive`; nothing here is ever lost for silence.
    kept_alive: bool = false,
    /// Streams we opened, how many we may, and what is owed about it.
    opened: [2]u64 = @splat(0),
    limit: [2]u64,
    refused: [2]bool = @splat(false),
    credit: [2]bool = @splat(false),
    /// Streams of the peer: seen, and handed out.
    seen: [2]u64 = @splat(0),
    accepted: [2]u64 = @splat(0),
    /// Octets the kernel took from this side and the other has not received.
    in_kernel: u64 = 0,
    /// The kernel has nothing to give until the next `step`.
    starved: bool = false,
    pending: ?transport.Event = null,
    rejected: bool = false,
    /// The peer closed; what was not delivered by then was thrown away, or will still come.
    peer_closed: bool = false,
    fate_known: bool = false,
    own_close: bool = false,
    closed: ?Closed = null,
    told: bool = false,
    view: [256]u8 = @splat(poison),
    /// Counts `event` calls: what was peeked before one may not be consumed after it.
    clock: u64 = 0,
    misuse: ?[]const u8 = null,

    pub const Pair = PairOf;
    pub const Config = Options;
    pub const poison = 0xdb;
    pub const caps: transport.Caps = .{
        .borrowed_write = false,
        .priorities = false,
        .per_stream_backpressure = false,
        .wide_error_codes = false,
    };

    fn blame(m: *SocketModel, what: []const u8) void {
        if (m.misuse == null) m.misuse = what;
    }

    /// Ends every call but `peek`: what `peek` gave is not valid any more.
    fn spoil(m: *SocketModel) void {
        @memset(&m.view, poison);
    }

    /// A stream the session may name. One it never got is its mistake, one that is gone is not.
    fn find(m: *SocketModel, id: StreamId) ?*Stream {
        // All are gone, which the session has not been told yet.
        if (m.rejected) return null;
        const own = id.initiator() == m.side;
        const d = @backingInt(id.dir());
        if (id.index() >= if (own) m.opened[d] else m.accepted[d]) {
            m.blame("a stream id the transport never gave");
            return null;
        }
        const s = m.pair.streams.get(id) orelse return null;
        return if (s.dead[@backingInt(m.side)]) null else s;
    }

    /// Is the stream over for this side? Then the peer gets its place back, and with the other side
    /// done too it is freed.
    fn settle(m: *SocketModel, s: *Stream) void {
        const own = s.id.initiator() == m.side;
        if (!own and !s.accepted) return;
        const mine = @backingInt(m.side);
        if (!s.half(m.side).sendOver() or !s.half(m.side.peer()).readOver()) return;
        s.dead[mine] = true;
        const theirs = m.other();
        if (!own) {
            const d = @backingInt(s.id.dir());
            theirs.limit[d] += 1;
            if (theirs.refused[d]) theirs.credit[d] = true;
        }
        if (s.dead[@backingInt(theirs.side)]) m.pair.forget(s);
    }

    fn other(m: *SocketModel) *SocketModel {
        return if (m.side == .client) &m.pair.server else &m.pair.client;
    }

    pub fn event(m: *SocketModel) ?transport.Event {
        m.calls = 0;
        defer m.spoil();
        m.clock += 1;
        if (m.told) return null;
        if (m.closed == null) {
            if (m.rejected) {
                m.rejected = false;
                return .early_data_rejected;
            }
            if (m.pending) |e| {
                m.pending = null;
                return e;
            }
            // Room to send is asked of the socket itself; it does not wait in the receive queue.
            if (m.pair.even()) if (m.writable()) |e| return e;
            const got = m.receive() catch blk: {
                m.closed = .unknown;
                m.other().peer_closed = true;
                break :blk null;
            };
            if (got) |e| return e;
            if (m.closed == null) return m.writable();
        }
        m.told = true;
        return .{ .closed = m.closed.? };
    }

    fn writable(m: *SocketModel) ?transport.Event {
        if (m.in_kernel >= m.pair.options.connection_buffer or m.peer_closed) return null;
        var choice: Choice(*Stream) = .{ .pair = m.pair };
        for (m.pair.streams.values()) |s| if (s.half(m.side).short) choice.offer(s);
        const s = choice.taken orelse return null;
        s.half(m.side).short = false;
        return .{ .writable = s.id };
    }

    /// The adapter could not store another message of this stream.
    fn stalled(m: *SocketModel) bool {
        for (m.pair.streams.values()) |s| {
            const h = s.half(m.side.peer());
            if (h.buffer.items.len + m.pair.options.message > m.pair.options.stream_buffer) return true;
        }
        return false;
    }

    /// Receives one message and says what it means.
    fn receive(m: *SocketModel) error{OutOfMemory}!?transport.Event {
        if (m.pair.early == .rejected or m.starved or m.stalled()) return null;
        if (m.pair.lucky(8)) {
            m.starved = true;
            return null;
        }
        const s, const e: transport.Event = switch (m.next() orelse return null) {
            .data => |s| .{ s, try m.sort(s) },
            .reset => |s| blk: {
                const h = s.half(m.side.peer());
                h.read_over = true;
                break :blk .{ s, .{ .stream_reset = .{ .id = s.id, .code = h.reset.? } } };
            },
            .stop => |s| blk: {
                const h = s.half(m.side);
                h.was_stopped = true;
                h.short = false;
                break :blk .{ s, .{ .stop_sending = .{ .id = s.id, .code = h.stop.? } } };
            },
            .done => |s| blk: {
                s.half(m.side).done = true;
                break :blk .{ s, .{ .stream_done = s.id } };
            },
            .credit => |d| {
                m.credit[@backingInt(d)] = false;
                m.refused[@backingInt(d)] = false;
                return .{ .streams_available = d };
            },
            .closed => {
                m.closed = .unknown;
                return null;
            },
        };
        const dir = s.id.dir();
        const opened = m.noteOpened(s.id);
        m.settle(s);
        if (!opened) return e;
        m.pending = e;
        return .{ .stream_opened = dir };
    }

    /// A message of a stream of the peer opens it and all before it. True when it did.
    fn noteOpened(m: *SocketModel, id: StreamId) bool {
        const d = @backingInt(id.dir());
        if (id.initiator() == m.side or id.index() < m.seen[d]) return false;
        m.seen[d] = @as(u64, id.index()) + 1;
        return true;
    }

    /// The kernel's choice among everything it could give.
    fn next(m: *SocketModel) ?Message {
        if (m.peer_closed and !m.fate_known) {
            m.fate_known = true;
            if (m.pair.lucky(3)) m.pair.discard(m);
        }
        var choice: Choice(Message) = .{ .pair = m.pair };
        for (m.pair.streams.values()) |s| {
            const in = s.half(m.side.peer());
            if (!in.readOver()) {
                if (in.reset != null) {
                    choice.offer(.{ .reset = s });
                } else if (in.data.items.len != 0 or (in.fin and !in.fin_given)) choice.offer(.{ .data = s });
            }
            const out = s.half(m.side);
            if (!out.sendOver()) {
                if (out.stop != null) {
                    choice.offer(.{ .stop = s });
                } else if (out.fin and (out.fin_given or out.read_over)) choice.offer(.{ .done = s });
            }
        }
        for ([_]Dir{ .bidi, .uni }) |d| if (m.credit[@backingInt(d)]) choice.offer(.{ .credit = d });
        // Behind everything else.
        if (choice.taken == null and m.peer_closed) return .closed;
        return choice.taken;
    }

    /// One message from the kernel's queue into the buffer of its stream.
    fn sort(m: *SocketModel, s: *Stream) error{OutOfMemory}!transport.Event {
        const h = s.half(m.side.peer());
        const n = m.pair.piece(@min(h.data.items.len, m.pair.options.message));
        try h.buffer.appendSlice(m.pair.gpa, h.data.items[0..n]);
        h.data.replaceRangeAssumeCapacity(0, n, &.{});
        m.other().in_kernel -= n;
        // With the last octets, or on its own after them.
        if (h.fin and h.data.items.len == 0 and (n == 0 or !m.pair.lucky(2))) {
            h.fin_given = true;
            h.buffer_fin = true;
        }
        return .{ .readable = s.id };
    }

    /// Octets the kernel took from this side and will not deliver.
    fn dropData(m: *SocketModel, h: *Half) void {
        m.in_kernel -= h.data.items.len;
        h.data.clearRetainingCapacity();
    }

    fn ended(m: *const SocketModel) bool {
        return m.peer_closed or m.closed != null;
    }

    pub fn acceptStream(m: *SocketModel, dir: Dir) transport.AcceptError!?StreamId {
        defer m.spoil();
        const d = @backingInt(dir);
        if (m.told or m.own_close or m.accepted[d] >= m.seen[d]) return null;
        const id = StreamId.init(m.side.peer(), dir, @intCast(m.accepted[d]));
        m.accepted[d] += 1;
        // Only an accepted stream is ever freed.
        const s = m.pair.streams.get(id).?;
        s.accepted = true;
        m.settle(s);
        return id;
    }

    pub fn openStream(m: *SocketModel, dir: Dir) transport.OpenError!StreamId {
        defer m.spoil();
        if (m.ended()) return error.Closed;
        const d = @backingInt(dir);
        if (m.opened[d] >= m.limit[d]) {
            m.refused[d] = true;
            return error.StreamLimit;
        }
        const id = StreamId.init(m.side, dir, @intCast(m.opened[d]));
        try m.pair.add(id);
        m.opened[d] += 1;
        return id;
    }

    fn called(m: *SocketModel) void {
        m.calls += 1;
        if (m.calls > 100_000) @panic("a loop over the transport does not end");
    }

    pub fn peek(m: *SocketModel, id: StreamId) transport.ReadError!transport.Readable {
        m.called();
        m.spoil();
        if (m.own_close) return error.UnknownStream;
        const s = m.find(id) orelse return error.UnknownStream;
        const h = s.half(m.side.peer());
        if (h.readOver()) return error.UnknownStream;
        const all = h.buffer.items.len;
        const n = m.pair.piece(@min(all, m.view.len));
        @memcpy(m.view[0..n], h.buffer.items[0..n]);
        h.shown = n;
        h.shown_fin = h.buffer_fin and n == all;
        h.shown_at = m.clock;
        return .{ .bytes = m.view[0..n], .fin = h.shown_fin };
    }

    pub fn consume(m: *SocketModel, id: StreamId, n: usize) void {
        defer m.spoil();
        if (m.own_close) return;
        const s = m.find(id) orelse return;
        const h = s.half(m.side.peer());
        if (h.readOver()) return;
        if (n > h.shown) m.blame("consumed more than peek gave");
        if (n == 0 and !h.shown_fin) m.blame("consumed an end that peek did not show");
        if (h.shown_at != m.clock) m.blame("consumed after an event what was peeked before it");
        const taken = @min(n, h.shown);
        h.buffer.replaceRangeAssumeCapacity(0, taken, &.{});
        h.shown -= taken;
        if (h.shown == 0 and h.shown_fin) {
            h.read_over = true;
            m.settle(s);
        }
    }

    /// The sending half of a stream that takes octets or a FIN.
    fn target(m: *SocketModel, id: StreamId) transport.FinishError!*Half {
        if (m.ended()) return error.UnknownStream;
        const s = m.find(id) orelse return error.UnknownStream;
        const h = s.half(m.side);
        if (!h.exists) return error.UnknownStream;
        if (h.was_reset) return error.Finished;
        // The kernel knows of the stop before its event is received.
        if (h.stop != null) return error.Stopped;
        return h;
    }

    pub fn write(m: *SocketModel, id: StreamId, bytes: []const u8) transport.WriteError!usize {
        m.called();
        defer m.spoil();
        const h = try m.target(id);
        if (h.finished) return error.Finished;
        if (bytes.len == 0) return 0;
        const space = m.pair.options.connection_buffer - m.in_kernel;
        var n: usize = @intCast(@min(space, bytes.len));
        if (m.pair.lucky(3)) n = m.pair.prng.random().uintAtMost(usize, n);
        try h.data.appendSlice(m.pair.gpa, bytes[0..n]);
        m.in_kernel += n;
        h.short = n < bytes.len;
        return n;
    }

    pub fn finish(m: *SocketModel, id: StreamId) transport.FinishError!void {
        defer m.spoil();
        const h = try m.target(id);
        h.finished = true;
        h.fin = true;
        h.short = false;
    }

    pub fn reset(m: *SocketModel, id: StreamId, code: u62) void {
        defer m.spoil();
        if (m.own_close) return;
        const s = m.find(id) orelse return;
        const h = s.half(m.side);
        if (h.sendOver()) return;
        h.was_reset = true;
        h.short = false;
        // Too late for a receiver that has everything.
        if (!h.fin_given) {
            h.reset = @intCast(transport.fitCode(caps, code));
            m.dropData(h);
        }
        m.settle(s);
    }

    pub fn stopSending(m: *SocketModel, id: StreamId, code: u62) void {
        defer m.spoil();
        if (m.own_close) return;
        const s = m.find(id) orelse return;
        // Called between `stream_opened` and the event that came with it: the session wants none.
        if (m.pending) |e| switch (e) {
            .readable => |x| if (x == id) {
                m.pending = null;
            },
            .stream_reset => |x| if (x.id == id) {
                m.pending = null;
            },
            else => {},
        };
        const h = s.half(m.side.peer());
        if (h.readOver()) return;
        h.read_over = true;
        h.buffer.clearRetainingCapacity();
        m.other().dropData(h);
        if (!h.fin) h.stop = @intCast(transport.fitCode(caps, code));
        m.settle(s);
    }

    pub fn setPriority(m: *SocketModel, id: StreamId, p: transport.Priority) void {
        defer m.spoil();
        _ = p;
        _ = m.find(id);
    }

    pub fn close(m: *SocketModel, code: u62, reason: []const u8) void {
        defer m.spoil();
        // The other side's event has no place for them.
        _ = code;
        _ = reason;
        if (m.told or m.own_close) return;
        m.own_close = true;
        m.closed = .local;
        m.other().peer_closed = true;
    }

    pub fn alpn(_: *const SocketModel) []const u8 {
        return "h3";
    }

    pub fn peer(m: *const SocketModel) ?transport.Address {
        return .{ .ip4 = .loopback(if (m.side == .server) 50_000 else 443) };
    }

    pub fn earlyData(m: *const SocketModel) bool {
        return if (m.side == .client) m.pair.early != .none else m.pair.early == .accepted;
    }

    pub fn keepAlive(m: *SocketModel, on: bool) void {
        m.kept_alive = on;
    }

    /// For tests: streams that are not over for this side, those not accepted yet included.
    pub fn live(m: *const SocketModel) usize {
        var n: usize = 0;
        for (m.pair.streams.values()) |s| n += @intFromBool(!s.dead[@backingInt(m.side)]);
        return n;
    }

    /// For tests: the first breach of the contract by the session.
    pub fn misused(m: *const SocketModel) ?[]const u8 {
        return m.misuse;
    }
};

/// One of the things offered, each as likely as any other.
fn Choice(comptime T: type) type {
    return struct {
        pair: *PairOf,
        taken: ?T = null,
        offered: u32 = 0,

        fn offer(c: *@This(), x: T) void {
            c.offered += 1;
            if (c.pair.prng.random().uintLessThan(u32, c.offered) == 0) c.taken = x;
        }
    };
}

const PairOf = struct {
    gpa: std.mem.Allocator,
    client: SocketModel,
    server: SocketModel,
    options: Options,
    prng: std.Random.DefaultPrng,
    /// Every stream that is not over for both sides.
    streams: std.AutoArrayHashMapUnmanaged(StreamId, *Stream) = .empty,
    early: EarlyData,

    pub fn init(p: *PairOf, gpa: std.mem.Allocator, seed: u64, options: Options) error{OutOfMemory}!void {
        const limit: [2]u64 = if (options.limits_at_handshake) @splat(0) else limits(options);
        p.* = .{
            .gpa = gpa,
            .client = .{ .pair = p, .side = .client, .limit = limit },
            .server = .{ .pair = p, .side = .server, .limit = limit },
            .options = options,
            .prng = .init(seed),
            .early = options.early_data,
        };
        // A message has to fit into a buffer.
        p.options.message = @min(options.message, options.stream_buffer);
    }

    fn limits(options: Options) [2]u64 {
        return .{ options.max_streams_bidi, options.max_streams_uni };
    }

    pub fn deinit(p: *PairOf) void {
        while (p.streams.count() != 0) p.forget(p.streams.values()[p.streams.count() - 1]);
        p.streams.deinit(p.gpa);
    }

    /// Ends the handshake of a pair that was made before it: with early data, or without limits.
    pub fn completeHandshake(p: *PairOf) void {
        if (p.early == .rejected) {
            var i = p.streams.count();
            while (i != 0) {
                i -= 1;
                const s = p.streams.values()[i];
                if (s.id.initiator() == .client) p.forget(s);
            }
            const c = &p.client;
            c.opened = @splat(0);
            c.refused = @splat(false);
            c.in_kernel = 0;
            c.rejected = true;
        }
        p.early = .none;
        if (p.options.limits_at_handshake) for ([_]*SocketModel{ &p.client, &p.server }) |m| {
            m.limit = limits(p.options);
            m.credit = m.refused;
        };
    }

    /// Lets the kernel go on where it had refused by chance. False: it had not.
    pub fn step(p: *PairOf) bool {
        defer {
            p.client.starved = false;
            p.server.starved = false;
        }
        return p.client.starved or p.server.starved;
    }

    fn add(p: *PairOf, id: StreamId) error{OutOfMemory}!void {
        const s = try p.gpa.create(Stream);
        errdefer p.gpa.destroy(s);
        const both = id.dir() == .bidi;
        s.* = .{ .id = id, .halves = .{
            .{ .exists = both or id.initiator() == .client },
            .{ .exists = both or id.initiator() == .server },
        } };
        try p.streams.put(p.gpa, id, s);
    }

    fn forget(p: *PairOf, s: *Stream) void {
        for (&s.halves) |*h| {
            h.data.deinit(p.gpa);
            h.buffer.deinit(p.gpa);
        }
        _ = p.streams.swapRemove(s.id);
        p.gpa.destroy(s);
    }

    /// The kernel throws away what it had for `m`.
    fn discard(p: *PairOf, m: *SocketModel) void {
        for (p.streams.values()) |s| {
            const in = s.half(m.side.peer());
            m.other().dropData(in);
            in.fin = false;
            in.reset = null;
            const out = s.half(m.side);
            out.stop = null;
            out.fin = false;
        }
        m.credit = @splat(false);
    }

    /// Once in `n` times, if there is luck at all.
    fn lucky(p: *PairOf, n: u32) bool {
        return p.options.luck and p.prng.random().uintLessThan(u32, n) == 0;
    }

    fn even(p: *PairOf) bool {
        return p.prng.random().boolean();
    }

    /// How much of `most` octets come in one piece: at least one if there are any.
    fn piece(p: *PairOf, most: usize) usize {
        if (most == 0 or !p.lucky(2)) return most;
        return p.prng.random().intRangeAtMost(usize, 1, most);
    }
};
