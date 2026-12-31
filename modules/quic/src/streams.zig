// SPDX-License-Identifier: MIT

//! The streams of one QUIC connection (RFC 9000 §2 to §4, RFC 9218) and nothing else of it: no
//! packets, keys, timers or sockets. The connection hands in the stream-related frames (`onFrame`),
//! asks for frames to put into a packet (`writeFrames`), and keeps the `Record` it gets with that
//! packet, to report it once as acknowledged or lost.
//!
//! Nothing here reads a clock or draws a random number. A violation by the peer comes back as a
//! `Fault` to close with; lack of memory is an error value and leaves the state good for closing.

const std = @import("std");
const types = @import("types.zig");
const frame = @import("frame.zig");
const flow = @import("flow.zig");
const transport_params = @import("transport_params.zig");
const TransportError = @import("error_code.zig").TransportError;
const Pool = @import("pool.zig").Pool;
const recv_buffer = @import("recv_buffer.zig");
const send_buffer = @import("send_buffer.zig");
const ReadyHeap = @import("ready_heap.zig").ReadyHeap;
const RecvBuffer = recv_buffer.RecvBuffer;
const SendBuffer = send_buffer.SendBuffer;

pub const StreamId = types.StreamId;
pub const Side = types.Side;
pub const Dir = types.Dir;
pub const Readable = recv_buffer.Readable;
pub const Release = send_buffer.Release;
pub const Priority = struct { urgency: u3 = 3, incremental: bool = false };

/// What became of the octets written to a stream (`Streams.sendProgress`). Who looks twice learns from the difference
/// how much the peer took in between, and whom the stream waited for.
pub const SendProgress = struct {
    /// Octets written, and how many of them the peer has acknowledged, from the first one on without a gap. The FIN
    /// counts as one.
    given: u64,
    acked: u64,
    /// The same, without FINs, of all streams of the connection together, those included that are gone.
    acked_all: u64,
    /// Octets of all streams that were sent and are not acknowledged; without FINs, and without what was reset.
    out_all: u64 = 0,
    /// Octets of the stream could go by the credit the peer gave this stream, and wait for their turn: behind streams
    /// of a higher priority, for the congestion window or for the connection's credit. Also where nothing is written
    /// because `Config.send_conn_cap` is reached.
    waits: bool,
    /// Counts how often that ended, and how often lost octets went again. `waits` before and after with the same
    /// number: the stream had no turn at all, or not one that was enough for what the peer lets it send.
    turns: u32,
};

/// Frames of one packet, at most. It bounds what one `Record` keeps alive: the state for packets in
/// flight is at most this many 32-octet entries for each packet the caller has not reported yet.
pub const max_frames_per_packet = 64;
/// Credit of the connection that is there for whoever reads, also when as much as may be lies unread for others.
const credit_kept = 16 << 10;
/// Octets a connection holds ready beyond what can go soon, all streams together, when its pool is pressed.
pub const ahead = 16 << 10;
/// Frames that a table keeps room for when nothing is in flight.
const idle_descs = 8;

/// A stream count above this cannot be written (§19.11).
const max_stream_count = 1 << 60;

pub const Config = struct {
    /// The connection window at first, and how far it may grow.
    max_data: u64 = 1 << 20,
    max_data_window: u64 = 16 << 20,
    /// The window of one stream at first: bidirectional ones we open, bidirectional ones the peer
    /// opens, and the peer's unidirectional ones.
    stream_data_bidi_local: u32 = 256 << 10,
    stream_data_bidi_remote: u32 = 256 << 10,
    stream_data_uni: u32 = 256 << 10,
    max_stream_window: u32 = 6 << 20,
    /// Streams the peer may have open at once.
    max_streams_bidi: u32 = 100,
    max_streams_uni: u32 = 3,
    /// Copied octets one stream holds at most, and all streams together. A stream holds up to two congestion windows where
    /// that is more than its cap and the peer's credit lets them go, so that a path with a large window can be filled;
    /// `send_conn_cap` bounds that too.
    send_stream_cap: u32 = 256 << 10,
    send_conn_cap: u64 = 4 << 20,
    /// What each stream may hold even when the others have filled `send_conn_cap` (less, and not every one, past
    /// `endpoint.Ceiling`'s allowance), so that streams the
    /// peer does not read cannot stop the rest: all together hold at most `send_conn_cap` and this for
    /// each open stream.
    send_stream_share: u32 = 16 << 10,
    /// Whether we say that a limit of the peer stops us (DATA_BLOCKED, STREAM_DATA_BLOCKED). RFC 9000 §4.1 only
    /// recommends it; off is for tests of a receiver, which must not depend on it.
    say_blocked: bool = true,

    /// With first windows that together fit into `most` unread octets: all of them smaller by the same factor, as whoever chose
    /// them may count on the streams' leaving room in the connection's. Null: they do already.
    pub fn within(c: Config, most: u64) ?Config {
        if (c.max_data <= most) return null;
        var less = c;
        less.max_data = most;
        inline for (.{ "stream_data_bidi_local", "stream_data_bidi_remote", "stream_data_uni" }) |name| {
            const x = @field(c, name);
            @field(less, name) = @intCast(@min(x, @max(1024, @as(u128, x) * most / c.max_data)));
        }
        return less;
    }
};

/// What closes the connection: a transport error and the type of the frame that caused it.
pub const Fault = struct { code: TransportError, frame_type: u62 };

pub const Event = union(enum) {
    /// The peer opened streams: take them with `acceptStream` until null.
    stream_opened: Dir,
    /// The peer raised our limit after `openStream` had failed.
    streams_available: Dir,
    readable: StreamId,
    /// More can be written after a short write.
    writable: StreamId,
    /// Everything, the FIN included, was acknowledged.
    stream_done: StreamId,
    stream_reset: struct { id: StreamId, code: u62 },
    /// The stream was reset with this code at the peer's request.
    stop_sending: struct { id: StreamId, code: u62 },
};

/// The frames of one packet, for the sent-packet table. Report each record that is not `empty`
/// exactly once, to `onAcked` or `onLost`; a second report is ignored.
pub const Record = struct {
    head: u32 = none,
    seq: u32 = 0,

    pub const empty: Record = .{};

    pub fn isEmpty(r: Record) bool {
        return r.head == none;
    }
};

pub const Written = struct { len: usize, record: Record };

pub const OpenError = error{ StreamLimit, OutOfMemory };
pub const ReadError = error{ UnknownStream, Reset };
pub const WriteError = error{ UnknownStream, Finished, Stopped, OutOfMemory };
pub const FinishError = error{ UnknownStream, Finished, Stopped };

const none = std.math.maxInt(u32);

const DescKind = enum(u8) {
    stream,
    reset_stream,
    stop_sending,
    max_data,
    max_stream_data,
    max_streams,
    data_blocked,
    stream_data_blocked,
    streams_blocked,
};

/// One frame of a packet in flight.
const Desc = struct {
    next: u32,
    /// Set on the first entry of a record, 0 everywhere else.
    seq: u32,
    kind: DescKind,
    fin: bool,
    len: u32,
    /// The stream, or for `max_streams` and `streams_blocked` the direction.
    id: u64,
    /// The offset of a STREAM frame, else the limit sent.
    value: u64,
};

/// `resend`: lost octets or a lone FIN, which need no connection credit. `ready`: new data.
const Where = enum(u2) { none, resend, ready };

const Flags = packed struct(u32) {
    recv_done: bool = false,
    send_done: bool = false,
    peer_reset: bool = false,
    stopped: bool = false,
    send_reset: bool = false,
    stopped_by_peer: bool = false,
    want_write: bool = false,
    /// STREAM_DATA_BLOCKED was sent for the current limit.
    blocked_sent: bool = false,
    ev_reset: bool = false,
    ev_stop: bool = false,
    ev_readable: bool = false,
    ev_writable: bool = false,
    ev_done: bool = false,
    in_ev: bool = false,
    ctl_reset: bool = false,
    ctl_stop: bool = false,
    ctl_window: bool = false,
    ctl_blocked: bool = false,
    in_ctl: bool = false,
    where: Where = .none,
    urgency: u3 = 3,
    incremental: bool = false,
    /// In the list of writers waiting for the connection's send cap.
    in_wait: bool = false,
    /// It holds octets past the connection's allowance: `Streams.past`.
    past: bool = false,
    /// Our STOP_SENDING was acknowledged.
    stop_acked: bool = false,
    /// The peer said it is blocked at the current limit.
    peer_blocked: bool = false,
    _pad: u3 = 0,

    fn hasEvent(f: Flags) bool {
        return f.ev_reset or f.ev_stop or f.ev_readable or f.ev_writable or f.ev_done;
    }

    fn hasCtl(f: Flags) bool {
        return f.ctl_reset or f.ctl_stop or f.ctl_window or f.ctl_blocked;
    }
};

const Link = struct { prev: ?*Stream = null, next: ?*Stream = null };

pub const Stream = struct {
    id: u64,
    flags: Flags = .{},
    /// `SendProgress.turns`.
    turns: u32 = 0,
    recv: RecvBuffer = .empty,
    window: flow.Window,
    send: SendBuffer = .empty,
    /// The peer's limit.
    send_max: u64,
    reset_code: u64 = 0,
    /// The code of our STOP_SENDING, or of the peer's RESET_STREAM.
    recv_code: u64 = 0,
    /// In a list of the scheduler, or in the heap of its level's sequential streams.
    sched: Link = .{},
    /// In that heap: the first of the streams under this one.
    sched_child: ?*Stream = null,
    ctl: Link = .{},
    ev_next: ?*Stream = null,
};

fn List(comptime field: []const u8) type {
    return struct {
        head: ?*Stream = null,
        tail: ?*Stream = null,

        const Self = @This();

        fn append(l: *Self, s: *Stream) void {
            l.insertAfter(l.tail, s);
        }

        /// After `at`, or at the front.
        fn insertAfter(l: *Self, at: ?*Stream, s: *Stream) void {
            const link = &@field(s, field);
            link.prev = at;
            link.next = if (at) |a| @field(a, field).next else l.head;
            if (at) |a| @field(a, field).next = s else l.head = s;
            if (link.next) |n| @field(n, field).prev = s else l.tail = s;
        }

        fn remove(l: *Self, s: *Stream) void {
            const link = &@field(s, field);
            if (link.prev) |p| @field(p, field).next = link.next else l.head = link.next;
            if (link.next) |n| @field(n, field).prev = link.prev else l.tail = link.prev;
            link.* = .{};
        }
    };
}

fn lowerId(a: *const Stream, b: *const Stream) bool {
    return a.id < b.id;
}

/// One urgency of the scheduler.
const Level = struct {
    /// Served first and in turn, whatever the connection's credit.
    resend: List("sched") = .{},
    incremental: List("sched") = .{},
    /// Lowest id first. A heap, not a list: the peer chooses the order in which streams become ready.
    sequential: ReadyHeap(Stream, lowerId) = .{},
    incremental_len: u32 = 0,
    /// Incremental frames since the last sequential one.
    since_sequential: u32 = 0,
};

/// The streams of one of the four types.
const Kind = struct {
    /// Those with state, by id.
    list: std.ArrayList(*Stream) = .empty,
    /// Streams opened so far: every number below is in `list`, closed, or (peer's only) untouched.
    next: u64 = 0,
    /// Peer's: numbers below were handed to the application. A number from here to `next` that is
    /// not in `list` is untouched; a number below that is not in `list` is closed.
    accept: u64 = 0,
    /// The limit: the peer's for our streams, the advertised one for theirs.
    max: u64 = 0,
    /// Peer's: streams fully closed.
    closed: u64 = 0,
    /// Peer's: `stream_opened` is owed; ours: `streams_available` is owed.
    event: bool = false,
    /// Ours: `openStream` failed at this limit.
    blocked: bool = false,
    /// Peer's: MAX_STREAMS is owed; ours: STREAMS_BLOCKED is owed.
    owed: bool = false,
};

pub const Streams = struct {
    /// What a stream may hold past the allowance of its connection (`Pool.allowance`), and how many streams at once. So the
    /// connection goes on whatever others hold, and a peer that takes nothing gets no more than that by it.
    const past_share = 4 << 10;
    pub const past_most = 3;

    pool: *Pool,
    side: Side,
    config: Config,
    /// Indexed by the two low bits of a stream id.
    kinds: [4]Kind = @splat(.{}),
    /// The peer's initial limits for a stream.
    peer_bidi_local: u64 = 0,
    peer_bidi_remote: u64 = 0,
    peer_uni: u64 = 0,

    /// What the peer may send in all, what it used up and what was given back.
    window: flow.Window,
    recv_high: u64 = 0,
    consumed: u64 = 0,
    max_data_owed: bool = false,
    /// The peer said it is blocked, and no update followed yet.
    peer_blocked: bool = false,

    send_max: u64 = 0,
    send_sent: u64 = 0,
    /// `SendProgress.acked_all`.
    send_acked: u64 = 0,
    /// `SendProgress.out_all`.
    out: u64 = 0,
    data_blocked_sent: bool = false,
    data_blocked_owed: bool = false,
    /// Copied octets held by all streams.
    held: u64 = 0,
    /// Octets written and not sent yet, and those of them for which their stream has no credit; borrowed ones too.
    unsent: u64 = 0,
    beyond: u64 = 0,
    /// The congestion window, for `reach`. Whoever sends sets it with `windowIs`.
    congestion_window: u64 = std.math.maxInt(u64),
    /// What the connection holds beside its streams, for `Pool.allowance`; whoever sets that keeps it.
    others: u64 = 0,
    /// Of that, what the owner holds of requests that wait, up to half of `credit_kept`: the peer gets so much less credit for more.
    waiting: u16 = 0,
    /// Streams with `Flags.past`, at most `past_most`.
    past: u8 = 0,

    levels: [8]Level = @splat(.{}),
    /// Urgencies with new data, and with octets to send again. New data stays in its place while
    /// the connection's credit is used up, so raising MAX_DATA costs nothing per stream.
    ready: u8 = 0,
    resend: u8 = 0,
    /// Writers waiting for room under `send_conn_cap`, the longest waiting first.
    /// Ids, each once (`in_wait`).
    waiters: std.ArrayList(u64) = .empty,
    tiny_fragments: u32 = 0,
    ctl: List("ctl") = .{},
    ev_head: ?*Stream = null,
    ev_tail: ?*Stream = null,

    descs: std.ArrayList(Desc) = .empty,
    desc_free: u32 = none,
    desc_live: u32 = 0,
    seq: u32 = 0,

    pub fn init(pool: *Pool, side: Side, config: Config) Streams {
        var c = config;
        // No limit can be written above 2^62-1.
        c.max_data = @min(c.max_data, std.math.maxInt(u62));
        c.max_data_window = @min(c.max_data_window, std.math.maxInt(u62));
        var s: Streams = .{ .pool = pool, .side = side, .config = c, .window = .init(c.max_data) };
        s.peerKind(.bidi).max = config.max_streams_bidi;
        s.peerKind(.uni).max = config.max_streams_uni;
        return s;
    }

    pub fn deinit(s: *Streams) void {
        const gpa = s.pool.gpa;
        for (&s.kinds) |*k| {
            for (k.list.items) |st| {
                st.recv.deinit(s.pool);
                st.send.deinit(s.pool);
                s.pool.release(Stream, @as(*[1]Stream, st));
            }
            k.list.deinit(gpa);
        }
        s.descs.deinit(gpa);
        s.waiters.deinit(gpa);
        s.* = undefined;
    }

    /// Writes what we allow into our transport parameters.
    pub fn transportParameters(s: *const Streams, p: *transport_params.Parameters) void {
        p.initial_max_data = @intCast(s.config.max_data);
        p.initial_max_stream_data_bidi_local = s.config.stream_data_bidi_local;
        p.initial_max_stream_data_bidi_remote = s.config.stream_data_bidi_remote;
        p.initial_max_stream_data_uni = s.config.stream_data_uni;
        p.initial_max_streams_bidi = s.config.max_streams_bidi;
        p.initial_max_streams_uni = s.config.max_streams_uni;
    }

    /// The peer's transport parameters. Limits only rise (0-RTT starts with remembered ones).
    pub fn setPeerLimits(s: *Streams, p: *const transport_params.Parameters) void {
        // "local" and "remote" are as the sender of the parameters sees them.
        s.peer_bidi_local = @max(s.peer_bidi_local, p.initial_max_stream_data_bidi_local);
        s.peer_bidi_remote = @max(s.peer_bidi_remote, p.initial_max_stream_data_bidi_remote);
        s.peer_uni = @max(s.peer_uni, p.initial_max_stream_data_uni);
        s.raiseMaxData(p.initial_max_data);
        s.raiseMaxStreams(.bidi, p.initial_max_streams_bidi);
        s.raiseMaxStreams(.uni, p.initial_max_streams_uni);
        for (&s.kinds) |*k| for (k.list.items) |st| {
            if (!s.hasSend(st.id)) continue;
            s.raiseStreamLimit(st, s.initialSendMax(st.id));
        };
    }

    // ── the table ──────────────────────────────────────────────────────────

    fn isLocal(s: *const Streams, id: u64) bool {
        return id & 1 == @backingInt(s.side);
    }

    fn hasRecv(s: *const Streams, id: u64) bool {
        return id & 2 == 0 or !s.isLocal(id);
    }

    fn hasSend(s: *const Streams, id: u64) bool {
        return id & 2 == 0 or s.isLocal(id);
    }

    fn localKind(s: *Streams, dir: Dir) *Kind {
        return &s.kinds[@as(usize, @backingInt(dir)) * 2 + @backingInt(s.side)];
    }

    fn peerKind(s: *Streams, dir: Dir) *Kind {
        return &s.kinds[@as(usize, @backingInt(dir)) * 2 + @backingInt(s.side.peer())];
    }

    fn initialSendMax(s: *const Streams, id: u64) u64 {
        if (!s.isLocal(id)) return s.peer_bidi_local;
        return if (id & 2 == 0) s.peer_bidi_remote else s.peer_uni;
    }

    fn position(list: []const *Stream, id: u64) usize {
        var lo: usize = 0;
        var hi: usize = list.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (list[mid].id < id) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    fn find(s: *const Streams, id: u64) ?*Stream {
        const list = s.kinds[@intCast(id & 3)].list.items;
        const i = position(list, id);
        return if (i < list.len and list[i].id == id) list[i] else null;
    }

    fn create(s: *Streams, id: u64) error{OutOfMemory}!*Stream {
        const gpa = s.pool.gpa;
        const list = &s.kinds[@intCast(id & 3)].list;
        try list.ensureUnusedCapacity(gpa, 1);
        const st = &(try s.pool.alloc(Stream, 1))[0];
        const size: u32 = if (s.isLocal(id))
            s.config.stream_data_bidi_local
        else if (id & 2 == 0)
            s.config.stream_data_bidi_remote
        else
            s.config.stream_data_uni;
        st.* = .{
            .id = id,
            .window = .init(if (s.hasRecv(id)) size else 0),
            .send_max = if (s.hasSend(id)) s.initialSendMax(id) else 0,
            .flags = .{ .recv_done = !s.hasRecv(id), .send_done = !s.hasSend(id) },
        };
        list.insertAssumeCapacity(position(list.items, id), st);
        return st;
    }

    const Lookup = union(enum) { stream: *Stream, closed, fault: TransportError };

    /// The one way from a frame of the peer to a stream: it checks the direction and the limit, and
    /// opens the stream and every lower one of its type.
    fn forFrame(s: *Streams, id: u64, want: enum { recv, send }) error{OutOfMemory}!Lookup {
        const local = s.isLocal(id);
        if (id & 2 != 0 and local == (want == .recv)) return .{ .fault = .stream_state_error };
        const k = &s.kinds[@intCast(id & 3)];
        const n = id >> 2;
        if (local) {
            if (n >= k.next) return .{ .fault = .stream_state_error };
        } else {
            if (n >= k.max) return .{ .fault = .stream_limit_error };
            if (n >= k.next) {
                k.next = n + 1;
                k.event = true;
                s.checkStreamCredit(if (id & 2 == 0) .bidi else .uni);
            }
        }
        if (s.find(id)) |st| return .{ .stream = st };
        if (local or n < k.accept) return .closed;
        return .{ .stream = try s.create(id) };
    }

    /// MAX_STREAMS is owed when a quarter of the concurrent number has closed since the last one, or
    /// when something closed and the peer has less than that left.
    fn checkStreamCredit(s: *Streams, dir: Dir) void {
        const k = s.peerKind(dir);
        const concurrent: u64 = if (dir == .bidi) s.config.max_streams_bidi else s.config.max_streams_uni;
        const gain = (k.closed + concurrent) -| k.max;
        if (gain == 0) return;
        const quarter = @max(1, concurrent / 4);
        if (gain >= quarter or k.max -| k.next < quarter) k.owed = true;
    }

    fn maybeReap(s: *Streams, st: *Stream) void {
        const f = st.flags;
        if (!f.recv_done or !f.send_done or f.in_ev) return;
        const k = &s.kinds[@intCast(st.id & 3)];
        const local = s.isLocal(st.id);
        if (!local and st.id >> 2 >= k.accept) return;
        const dir: Dir = if (st.id & 2 == 0) .bidi else .uni;
        s.unschedule(st);
        s.unwait(st);
        if (f.in_ctl) s.ctl.remove(st);
        s.comeBack(st);
        st.recv.deinit(s.pool);
        st.send.deinit(s.pool);
        _ = k.list.orderedRemove(position(k.list.items, st.id));
        s.pool.release(Stream, @as(*[1]Stream, st));
        if (!local) {
            k.closed += 1;
            s.checkStreamCredit(dir);
        }
    }

    // ── events and lists ───────────────────────────────────────────────────

    fn pushEvent(s: *Streams, st: *Stream) void {
        st.flags.in_ev = true;
        st.ev_next = null;
        if (s.ev_tail) |t| t.ev_next = st else s.ev_head = st;
        s.ev_tail = st;
    }

    fn raise(s: *Streams, st: *Stream, comptime which: enum { reset, stop, readable, writable, done }) void {
        var f = st.flags;
        @field(f, "ev_" ++ @tagName(which)) = true;
        st.flags = f;
        if (!f.in_ev) s.pushEvent(st);
    }

    fn queueCtl(s: *Streams, st: *Stream) void {
        if (st.flags.in_ctl) return;
        st.flags.in_ctl = true;
        s.ctl.append(st);
    }

    pub fn event(s: *Streams) ?Event {
        for ([_]Dir{ .bidi, .uni }) |dir| {
            const theirs = s.peerKind(dir);
            if (theirs.event) {
                theirs.event = false;
                return .{ .stream_opened = dir };
            }
            const ours = s.localKind(dir);
            if (ours.event) {
                ours.event = false;
                return .{ .streams_available = dir };
            }
        }
        while (s.ev_head) |st| {
            s.ev_head = st.ev_next;
            if (s.ev_head == null) s.ev_tail = null;
            var f = st.flags;
            f.in_ev = false;
            const id: StreamId = @fromBackingInt(@intCast(st.id));
            var out: ?Event = null;
            const was_reset = f.ev_reset;
            if (was_reset) {
                f.ev_reset = false;
                out = .{ .stream_reset = .{ .id = id, .code = @intCast(st.recv_code) } };
            } else if (f.ev_stop) {
                f.ev_stop = false;
                out = .{ .stop_sending = .{ .id = id, .code = @intCast(st.reset_code) } };
            } else if (f.ev_readable) {
                f.ev_readable = false;
                out = .{ .readable = id };
            } else if (f.ev_writable) {
                f.ev_writable = false;
                out = .{ .writable = id };
            } else if (f.ev_done) {
                f.ev_done = false;
                out = .{ .stream_done = id };
            }
            st.flags = f;
            // The application knows: nothing more to read.
            if (was_reset) s.recvDone(st);
            if (st.flags.hasEvent()) s.pushEvent(st) else s.maybeReap(st);
            if (out) |e| return e;
        }
        return null;
    }

    // ── the scheduler ──────────────────────────────────────────────────────

    fn unschedule(s: *Streams, st: *Stream) void {
        if (st.flags.where == .none) return;
        s.unlink(st);
        st.flags.where = .none;
    }

    /// Out of the list it is in. What `where` is then the caller says, together with what else changes in
    /// `flags`: a flag is written as one octet, and reading all of them right after that is slow.
    fn unlink(s: *Streams, st: *Stream) void {
        const l = &s.levels[st.flags.urgency];
        const bit = @as(u8, 1) << st.flags.urgency;
        switch (st.flags.where) {
            .none => {},
            .resend => {
                l.resend.remove(st);
                if (l.resend.head == null) s.resend &= ~bit;
            },
            .ready => {
                if (st.flags.incremental) {
                    l.incremental.remove(st);
                    l.incremental_len -= 1;
                } else l.sequential.remove(st);
                if (l.incremental.head == null and l.sequential.head == null) s.ready &= ~bit;
            },
        }
    }

    fn connCredit(s: *const Streams) u64 {
        return s.send_max - s.send_sent;
    }

    /// DATA_BLOCKED is owed once for a limit while new data waits for it.
    fn noteBlocked(s: *Streams) void {
        if (s.config.say_blocked and s.ready != 0 and s.connCredit() == 0 and !s.data_blocked_sent) s.data_blocked_owed = true;
    }

    /// Puts the stream where its state says. One already there keeps its place.
    fn updateSched(s: *Streams, st: *Stream) void {
        const where: Where = blk: {
            if (st.flags.send_done or st.flags.send_reset) break :blk .none;
            if (st.send.hasLost() or st.send.finAlone()) break :blk .resend;
            if (st.send.sent == st.send.end) break :blk .none;
            if (st.send.sent >= st.send_max) {
                if (s.config.say_blocked and !st.flags.blocked_sent) {
                    st.flags.ctl_blocked = true;
                    s.queueCtl(st);
                }
                break :blk .none;
            }
            break :blk .ready;
        };
        if (where != st.flags.where) {
            if (where == .none) st.turns +%= 1;
            s.unlink(st);
            const f = st.flags;
            st.flags.where = where;
            const l = &s.levels[f.urgency];
            const bit = @as(u8, 1) << f.urgency;
            switch (where) {
                .none => {},
                .resend => {
                    l.resend.append(st);
                    s.resend |= bit;
                },
                .ready => {
                    if (f.incremental) {
                        l.incremental.append(st);
                        l.incremental_len += 1;
                    } else l.sequential.insert(st);
                    s.ready |= bit;
                },
            }
        }
        s.noteBlocked();
    }

    /// The stream the next STREAM frame is taken from: the most urgent level with something that may
    /// be sent. In it what goes again comes first; then the incremental streams and the lowest
    /// sequential one take turns, the sequential group counting as one.
    fn pick(s: *Streams) ?*Stream {
        const due = s.resend | if (s.connCredit() != 0) s.ready else 0;
        if (due == 0) return null;
        const l = &s.levels[@ctz(due)];
        if (l.resend.head) |st| return st;
        const sequential = l.sequential.head orelse return l.incremental.head;
        if (l.incremental.head == null or l.since_sequential >= l.incremental_len) return sequential;
        return l.incremental.head;
    }

    fn served(s: *Streams, st: *Stream) void {
        const l = &s.levels[st.flags.urgency];
        if (st.flags.where == .resend) {
            l.resend.remove(st);
            l.resend.append(st);
        } else if (st.flags.incremental) {
            l.since_sequential +|= 1;
            l.incremental.remove(st);
            l.incremental.append(st);
        } else l.since_sequential = 0;
        s.updateSched(st);
    }

    // ── the application ────────────────────────────────────────────────────

    pub fn openStream(s: *Streams, dir: Dir) OpenError!StreamId {
        const k = s.localKind(dir);
        if (k.next >= k.max) {
            if (!k.blocked) {
                k.blocked = true;
                k.owed = true;
            }
            return error.StreamLimit;
        }
        const id = StreamId.init(s.side, dir, @intCast(k.next));
        _ = try s.create(@backingInt(id));
        k.next += 1;
        return id;
    }

    /// The next stream the peer opened, in order; null when there is none.
    pub fn acceptStream(s: *Streams, dir: Dir) error{OutOfMemory}!?StreamId {
        const k = s.peerKind(dir);
        if (k.accept >= k.next) return null;
        const id = StreamId.init(s.side.peer(), dir, @intCast(k.accept));
        const st = s.find(@backingInt(id)) orelse try s.create(@backingInt(id));
        k.accept += 1;
        s.maybeReap(st);
        return id;
    }

    /// Contiguous octets without a copy, valid until the next call. After `fin`, `consume` what was
    /// returned, 0 octets included.
    pub fn peek(s: *const Streams, id: StreamId) ReadError!Readable {
        const st = s.find(@backingInt(id)) orelse return error.UnknownStream;
        if (!s.hasRecv(st.id) or st.flags.stopped) return error.UnknownStream;
        if (st.flags.peer_reset) return error.Reset;
        return st.recv.readable(s.pool);
    }

    fn connConsumed(s: *Streams, n: u64) void {
        s.consumed += n;
        s.checkWindow();
    }

    /// After anything `Window.due` looks at has changed.
    fn checkWindow(s: *Streams) void {
        if (s.window.due(s.consumed, s.recv_high, s.peer_blocked, s.unreadMost())) s.max_data_owed = true;
    }

    /// `high` is the stream's `recv.high()`.
    fn checkStreamWindow(s: *Streams, st: *Stream, high: u64) void {
        if (!st.window.due(st.recv.read_off, high, st.flags.peer_blocked, s.streamMost())) return;
        if (st.flags.recv_done or st.flags.peer_reset or st.flags.stopped or st.recv.finalSize() != null) return;
        st.flags.ctl_window = true;
        s.queueCtl(st);
    }

    fn recvDone(s: *Streams, st: *Stream) void {
        _ = s;
        st.flags.recv_done = true;
        st.flags.ev_readable = false;
        st.flags.ctl_window = false;
        st.flags.ctl_stop = false;
    }

    /// Gives `n` octets back to flow control.
    pub fn consume(s: *Streams, id: StreamId, n: usize) void {
        const st = s.find(@backingInt(id)) orelse return;
        if (st.flags.recv_done or st.flags.peer_reset or st.flags.stopped) return;
        s.connConsumed(st.recv.consume(s.pool, n));
        if (st.recv.finalSize()) |final| {
            if (st.recv.read_off == final) {
                s.recvDone(st);
                s.maybeReap(st);
            }
        } else s.checkStreamWindow(st, st.recv.high());
    }

    fn writeTarget(s: *Streams, id: StreamId) WriteError!*Stream {
        const st = s.find(@backingInt(id)) orelse return error.UnknownStream;
        if (!s.hasSend(st.id)) return error.UnknownStream;
        if (st.flags.send_reset) return if (st.flags.stopped_by_peer) error.Stopped else error.Finished;
        if (st.send.fin) return error.Finished;
        return st;
    }

    /// Received octets that nobody read, gaps included.
    pub fn unread(s: *const Streams) u64 {
        return s.recv_high -| s.consumed;
    }

    /// Octets sent and not acknowledged, and received and not read.
    pub fn holds(s: *const Streams) u64 {
        return s.held + s.unread();
    }

    /// `Config.send_conn_cap`, or what is left of the allowance, which moves, or `reach`. A writer that waits need not be told
    /// when the allowance rises: either octets of the connection are under way, and their acknowledgement tells it, or it has no
    /// credit, and that tells it.
    fn connCap(s: *const Streams) u64 {
        const cap = @min(s.config.send_conn_cap, s.pool.allowance -| s.others -| s.unread());
        return if (s.pool.pressed) @min(cap, s.reach()) else cap;
    }

    /// What the connection holds at most when its pool is pressed: what is in flight, what the congestion window still takes
    /// and one window more, as far as the peer gives credit, and `ahead`. So a peer that takes nothing gets little to hold, and
    /// one that takes octets as they come has the next window ready.
    fn reach(s: *const Streams) u64 {
        const windows = 2 *| s.congestion_window;
        const credit = s.held + (s.connCredit() -| s.unsent);
        // Past the credit already: what is ahead of it counts.
        return @min(windows, credit) +| ahead -| (s.unsent -| s.connCredit());
    }

    /// Without its share.
    fn plainRoom(s: *const Streams, st: *const Stream) u64 {
        const all = s.connCap() -| s.held;
        if (!s.pool.pressed) return all;
        return @min(all, (st.send_max -| st.send.end) + (ahead -| s.beyond));
    }

    fn isTight(s: *const Streams) bool {
        return s.pool.pressed or s.connCap() < s.config.send_conn_cap;
    }

    fn room(s: *const Streams, st: *const Stream) u64 {
        const share: u64 = if (!s.isTight())
            s.config.send_stream_share
        else if (if (st.flags.past)
            // Others have their turn before it gets more.
            s.waiters.items.len > @intFromBool(st.flags.in_wait)
        else
            s.past == past_most) 0 else
            // Only for what its credit lets go, so a stream that nobody reads takes none of the few places.
            @min(past_share, st.send.held + (st.send_max -| st.send.end));
        return @min(s.streamCap(st) -| st.send.held, @max(s.plainRoom(st), share -| st.send.held));
    }

    /// What one stream holds at most: `Config.send_stream_cap`, or two congestion windows where that is more, as far as
    /// the peer's credit for the stream lets the octets go. With the fixed cap alone a stream on a path with a large
    /// window was its own bound (the cap in a round trip: 256 KiB at 300 ms are 7 Mbit/s whatever the link carries),
    /// and what an acknowledgement freed went out a piece at a time, in datagrams that were not full.
    /// `Config.send_conn_cap` and the pool's allowance hold for it as before: `room`.
    fn streamCap(s: *const Streams, st: *const Stream) u64 {
        const cap: u64 = s.config.send_stream_cap;
        // Nobody has said what the window is.
        if (s.congestion_window == std.math.maxInt(u64)) return cap;
        // A peer that does not read gets no more to hold than the cap.
        return @max(cap, @min(2 *| s.congestion_window, st.send.held +| (st.send_max -| st.send.end)));
    }

    /// The congestion window, whenever it may have changed.
    pub fn windowIs(s: *Streams, octets: u64) void {
        const grew = octets > s.congestion_window;
        s.congestion_window = octets;
        // Without pressure it gives nobody room.
        if (grew and s.pool.pressed) s.wakeConnWriters();
    }

    /// The pool is not pressed any more.
    pub fn relieved(s: *Streams) void {
        s.wakeConnWriters();
    }

    /// Somebody waits for room that all streams share.
    pub fn hasWaiters(s: *const Streams) bool {
        return s.waiters.items.len != 0;
    }

    fn wrote(s: *Streams, st: *Stream, n: u64) void {
        s.unsent += n;
        s.beyond += @min(n, st.send.end -| st.send_max);
    }

    /// It holds nothing past the allowance any more: another one may.
    fn comeBack(s: *Streams, st: *Stream) void {
        if (!st.flags.past) return;
        s.past -= 1;
        st.flags.past = false;
    }

    /// How far a window may grow.
    fn growth(s: *const Streams, most: u64) u64 {
        return @min(most, s.pool.allowance);
    }

    /// What waits at the owner now.
    pub fn waits(s: *Streams, octets: u64) void {
        s.waiting = @min(octets, credit_kept / 2);
    }

    /// Unread octets of the connection for which credit is given. Streams whose octets nobody reads yet may hold more than
    /// the allowance, since they were given their windows before; those that are read go on all the same.
    fn unreadMost(s: *const Streams) u64 {
        // Both are of the part laid aside.
        return @max(s.pool.allowance, s.unread() + credit_kept - s.waiting);
    }

    /// The same of one stream. Whoever reads it reads all of it, so a little is enough to go on.
    fn streamMost(s: *const Streams) u64 {
        return @max(s.pool.allowance, 2 * past_share);
    }

    /// Copies what fits under the send caps and returns how much, possibly 0; after a short write
    /// `writable` follows when more fits.
    pub fn write(s: *Streams, id: StreamId, bytes: []const u8) WriteError!usize {
        const st = try s.writeTarget(id);
        const fits = s.room(st);
        const plain = s.plainRoom(st);
        const tight = s.isTight();
        const end = st.send.end;
        // Out of memory part of the way: what was copied before stays.
        defer s.wrote(st, st.send.end - end);
        const n = try st.send.write(s.pool, bytes, @intCast(@min(fits, bytes.len)));
        s.held += n;
        // It had its turn.
        if (n != 0) s.unwait(st);
        if (!st.flags.past and tight and n > plain) {
            st.flags.past = true;
            s.past += 1;
        }
        // Short: at a cap, or out of memory part of the way. Either way `writable` follows.
        if (n < bytes.len) {
            st.flags.want_write = true;
            if (s.connCap() <= s.held or (tight and n == fits and st.send.held < s.streamCap(st))) s.wait(st);
        }
        s.updateSched(st);
        return n;
    }

    /// Queues without copying and returns how much was taken: all of it, unless the stream would pass
    /// 2^62-1 octets. `bytes` must stay unchanged until `release` is called, once for what was taken.
    pub fn writeBorrowed(s: *Streams, id: StreamId, bytes: []const u8, release: Release) WriteError!usize {
        const st = try s.writeTarget(id);
        const n: usize = @intCast(@min(bytes.len, std.math.maxInt(u62) - st.send.end));
        if (n == 0) return 0;
        try st.send.writeBorrowed(s.pool, bytes[0..n], release);
        s.wrote(st, n);
        s.updateSched(st);
        return n;
    }

    pub fn finish(s: *Streams, id: StreamId) FinishError!void {
        const st = s.find(@backingInt(id)) orelse return error.UnknownStream;
        if (!s.hasSend(st.id)) return error.UnknownStream;
        if (st.flags.send_reset) return if (st.flags.stopped_by_peer) error.Stopped else error.Finished;
        if (st.send.fin) return;
        st.send.fin = true;
        s.updateSched(st);
    }

    fn doReset(s: *Streams, st: *Stream, code: u62) void {
        st.flags.send_reset = true;
        st.flags.want_write = false;
        s.unwait(st);
        st.flags.ev_writable = false;
        st.flags.ctl_blocked = false;
        st.reset_code = code;
        s.unschedule(st);
        s.unsent -= st.send.end - st.send.sent;
        s.beyond -= st.send.end -| st.send_max;
        s.out -= st.send.sent - st.send.base;
        s.held -= st.send.abort(s.pool);
        s.comeBack(st);
        st.flags.ctl_reset = true;
        s.queueCtl(st);
        s.wakeConnWriters();
    }

    /// Gives up sending: RESET_STREAM. Ignored once everything was acknowledged.
    pub fn reset(s: *Streams, id: StreamId, code: u62) void {
        const st = s.find(@backingInt(id)) orelse return;
        if (st.flags.send_done or st.flags.send_reset) return;
        s.doReset(st, code);
    }

    /// Gives up reading: STOP_SENDING. What arrived is thrown away.
    pub fn stopSending(s: *Streams, id: StreamId, code: u62) void {
        const st = s.find(@backingInt(id)) orelse return;
        if (st.flags.recv_done or st.flags.stopped) return;
        if (st.flags.peer_reset) {
            st.flags.ev_reset = false;
            s.recvDone(st);
            return s.maybeReap(st);
        }
        st.flags.stopped = true;
        st.flags.ev_readable = false;
        st.flags.ctl_window = false;
        st.recv_code = code;
        const high = st.recv.high();
        // Every octet is here: the peer has nothing left to stop (RFC 9000 §3.5).
        const complete = st.recv.finalSize() == st.recv.ready_end;
        s.connConsumed(high - st.recv.read_off);
        st.recv.discard(s.pool, high, false);
        if (complete) {
            s.recvDone(st);
            return s.maybeReap(st);
        }
        st.flags.ctl_stop = true;
        s.queueCtl(st);
    }

    /// Null for a stream that is gone, was reset, or has no sending side.
    pub fn sendProgress(s: *const Streams, id: StreamId) ?SendProgress {
        const st = s.find(@backingInt(id)) orelse return null;
        if (!s.hasSend(st.id) or st.flags.send_reset) return null;
        const b = &st.send;
        return .{
            .given = b.end + @intFromBool(b.fin),
            .acked = b.base + @intFromBool(b.fin_acked),
            .acked_all = s.send_acked,
            .out_all = s.out,
            .waits = st.flags.where != .none or (st.flags.in_wait and b.sent < st.send_max),
            .turns = st.turns,
        };
    }

    pub fn setPriority(s: *Streams, id: StreamId, p: Priority) void {
        const st = s.find(@backingInt(id)) orelse return;
        if (!s.hasSend(st.id)) return;
        if (st.flags.urgency == p.urgency and st.flags.incremental == p.incremental) return;
        s.unschedule(st);
        st.flags.urgency = p.urgency;
        st.flags.incremental = p.incremental;
        s.updateSched(st);
    }

    // ── frames in ──────────────────────────────────────────────────────────

    /// One stream-related frame from an authenticated packet; other frames are ignored. A `Fault`
    /// closes the connection.
    /// `frame_type` is the type as received (`frame.Iterator.frameType`), for the fault.
    pub fn onFrame(s: *Streams, f: frame.Frame, frame_type: u62) error{OutOfMemory}!?Fault {
        const code: ?TransportError = switch (f) {
            .stream => |x| try s.onStream(x),
            .reset_stream => |x| try s.onReset(x),
            .stop_sending => |x| try s.onStop(x),
            .max_stream_data => |x| try s.onMaxStreamData(x),
            .stream_data_blocked => |x| switch (try s.forFrame(@backingInt(x.id), .recv)) {
                .fault => |c| c,
                .closed => null,
                .stream => |st| blk: {
                    if (x.limit == st.window.limit) {
                        st.flags.peer_blocked = true;
                        s.checkStreamWindow(st, st.recv.high());
                    }
                    break :blk null;
                },
            },
            .data_blocked => |v| blk: {
                if (v == s.window.limit) {
                    s.peer_blocked = true;
                    s.checkWindow();
                }
                break :blk null;
            },
            .max_data => |v| blk: {
                s.raiseMaxData(v);
                break :blk null;
            },
            .max_streams => |m| blk: {
                s.raiseMaxStreams(m.dir, m.max);
                break :blk null;
            },
            else => null,
        };
        const c = code orelse return null;
        return .{ .code = c, .frame_type = frame_type };
    }

    /// Octets up to `end` against the stream's and the connection's limit; returns how much of the
    /// connection's they use up anew.
    fn charge(s: *const Streams, st: *const Stream, end: u64) error{FlowControl}!u64 {
        if (end > st.window.limit) return error.FlowControl;
        const more = end -| st.recv.high();
        if (more > s.window.limit - s.recv_high) return error.FlowControl;
        return more;
    }

    fn onStream(s: *Streams, x: frame.Stream) error{OutOfMemory}!?TransportError {
        const st = switch (try s.forFrame(@backingInt(x.id), .recv)) {
            .stream => |st| st,
            .closed => return null,
            .fault => |c| return c,
        };
        const end = @as(u64, x.offset) + x.data.len;
        st.recv.checkFinal(end, x.fin) catch return .final_size_error;
        // No octet and no FIN: it may name no offset past the stream's limit and changes nothing,
        // so it uses none of the connection's.
        if (x.data.len == 0 and !x.fin) return if (end > st.window.limit) .flow_control_error else null;
        const more = s.charge(st, end) catch return .flow_control_error;
        if (st.flags.stopped or st.flags.peer_reset or st.flags.recv_done) {
            st.recv.discard(s.pool, end, x.fin);
            s.recv_high += more;
            s.connConsumed(more);
            // Stopped: the side ends once the size is known and the peer has our STOP_SENDING.
            if (!st.flags.recv_done and st.recv.finalSize() != null and st.flags.stop_acked) {
                s.recvDone(st);
                s.maybeReap(st);
            }
            return null;
        }
        const ready = st.recv.ready_end;
        const ended = st.recv.finalSize() == ready;
        const mark = st.recv.insert(s.pool, x.offset, x.data, x.fin, st.window.size) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.TooManyGaps => return .internal_error,
            error.FinalSize => return .final_size_error,
        };
        if (mark == .tiny_range) s.tiny_fragments +|= 1;
        s.recv_high += more;
        if (more != 0) {
            s.checkWindow();
            s.checkStreamWindow(st, end);
        }
        if (st.recv.ready_end != ready or (!ended and st.recv.finalSize() == st.recv.ready_end))
            s.raise(st, .readable);
        return null;
    }

    fn onReset(s: *Streams, x: frame.ResetStream) error{OutOfMemory}!?TransportError {
        const st = switch (try s.forFrame(@backingInt(x.id), .recv)) {
            .stream => |st| st,
            .closed => return null,
            .fault => |c| return c,
        };
        st.recv.checkFinal(x.final_size, true) catch return .final_size_error;
        const more = s.charge(st, x.final_size) catch return .flow_control_error;
        if (st.flags.recv_done or st.flags.peer_reset) return null;
        // Everything was read: the reset comes too late.
        if (st.recv.finalSize() == st.recv.read_off) return null;
        s.recv_high += more;
        s.connConsumed(x.final_size - st.recv.read_off);
        st.recv.discard(s.pool, x.final_size, true);
        if (st.flags.stopped) {
            s.recvDone(st);
            s.maybeReap(st);
            return null;
        }
        st.flags.peer_reset = true;
        st.flags.ev_readable = false;
        st.flags.ctl_window = false;
        st.recv_code = x.code;
        s.raise(st, .reset);
        return null;
    }

    fn onStop(s: *Streams, x: frame.StopSending) error{OutOfMemory}!?TransportError {
        const st = switch (try s.forFrame(@backingInt(x.id), .send)) {
            .stream => |st| st,
            .closed => return null,
            .fault => |c| return c,
        };
        if (st.flags.send_done or st.flags.send_reset) return null;
        st.flags.stopped_by_peer = true;
        s.doReset(st, x.code);
        s.raise(st, .stop);
        return null;
    }

    fn onMaxStreamData(s: *Streams, x: frame.MaxStreamData) error{OutOfMemory}!?TransportError {
        const st = switch (try s.forFrame(@backingInt(x.id), .send)) {
            .stream => |st| st,
            .closed => return null,
            .fault => |c| return c,
        };
        s.raiseStreamLimit(st, x.max);
        return null;
    }

    /// The peer's limit for one stream; a lower or equal one is ignored.
    fn raiseStreamLimit(s: *Streams, st: *Stream, max: u64) void {
        if (max <= st.send_max) return;
        const beyond = st.send.end -| st.send_max;
        st.send_max = max;
        s.beyond -= beyond - (st.send.end -| max);
        st.flags.blocked_sent = false;
        st.flags.ctl_blocked = false;
        s.updateSched(st);
        // Past its allowance the connection may have nothing under way whose acknowledgement would tell it.
        if (!s.isTight()) return;
        s.wake(st);
        s.wakeConnWriters();
    }

    fn raiseMaxData(s: *Streams, max: u64) void {
        if (max <= s.send_max) return;
        s.send_max = max;
        s.data_blocked_sent = false;
        s.data_blocked_owed = false;
        // Without pressure it gives nobody room, only what is written goes on, and its acknowledgement tells.
        if (s.pool.pressed) s.wakeConnWriters();
    }

    fn raiseMaxStreams(s: *Streams, dir: Dir, max: u64) void {
        const k = s.localKind(dir);
        if (max <= k.max) return;
        k.max = @min(max, max_stream_count);
        k.owed = false;
        if (k.blocked) {
            k.blocked = false;
            k.event = true;
        }
    }

    /// How many tiny fragments opened a new range since the last call: the connection charges them
    /// to its bucket of glitches.
    pub fn takeTinyFragments(s: *Streams) u32 {
        defer s.tiny_fragments = 0;
        return s.tiny_fragments;
    }

    // ── 0-RTT ──────────────────────────────────────────────────────────────

    /// The server rejected 0-RTT (RFC 9001 §4.6.2): every stream and every frame in flight is gone,
    /// borrowed pieces are released, and the limits are those of the handshake alone. Records from
    /// before are still reported, or not, at will: they match nothing.
    pub fn rejectEarlyData(s: *Streams, p: *const transport_params.Parameters) void {
        const pool = s.pool;
        const side = s.side;
        const config = s.config;
        const seq = s.seq;
        s.deinit();
        s.* = init(pool, side, config);
        s.seq = seq;
        s.setPeerLimits(p);
    }

    /// The server accepted 0-RTT: no limit may be below the one remembered (RFC 9000 §7.4.1), else
    /// the connection closes with PROTOCOL_VIOLATION.
    pub fn acceptEarlyData(s: *Streams, remembered: *const transport_params.Parameters, p: *const transport_params.Parameters) error{LimitReduced}!void {
        if (p.initial_max_data < remembered.initial_max_data or
            p.initial_max_stream_data_bidi_local < remembered.initial_max_stream_data_bidi_local or
            p.initial_max_stream_data_bidi_remote < remembered.initial_max_stream_data_bidi_remote or
            p.initial_max_stream_data_uni < remembered.initial_max_stream_data_uni or
            p.initial_max_streams_bidi < remembered.initial_max_streams_bidi or
            p.initial_max_streams_uni < remembered.initial_max_streams_uni) return error.LimitReduced;
        s.setPeerLimits(p);
    }

    // ── frames out ─────────────────────────────────────────────────────────

    const Packet = struct {
        buf: []u8,
        pos: usize = 0,
        head: u32 = none,
        tail: u32 = none,
        count: u32 = 0,
        oom: bool = false,
    };

    /// An entry for the next frame, taken before the frame is written. Null when the packet holds its
    /// share or there is no memory.
    fn reserve(s: *Streams, p: *Packet) ?u32 {
        if (p.count == max_frames_per_packet or p.oom) return null;
        if (s.desc_free != none) return s.desc_free;
        s.descs.append(s.pool.gpa, .{ .next = none, .seq = 0, .kind = .stream, .fin = false, .len = 0, .id = 0, .value = 0 }) catch {
            p.oom = true;
            return null;
        };
        s.desc_free = @intCast(s.descs.items.len - 1);
        return s.desc_free;
    }

    fn commit(s: *Streams, p: *Packet, i: u32, kind: DescKind, id: u64, value: u64, len: u32, fin: bool) void {
        s.desc_free = s.descs.items[i].next;
        s.desc_live += 1;
        s.descs.items[i] = .{ .next = none, .seq = 0, .kind = kind, .fin = fin, .len = len, .id = id, .value = value };
        if (p.head == none) p.head = i else s.descs.items[p.tail].next = i;
        p.tail = i;
        p.count += 1;
    }

    /// Writes one control frame if it fits.
    fn control(s: *Streams, p: *Packet, f: frame.Frame, kind: DescKind, id: u64, value: u64) bool {
        const i = s.reserve(p) orelse return false;
        const n = f.write(p.buf[p.pos..]) catch |err| switch (err) {
            error.BufferTooShort => return false,
            // Every value here is in range.
            error.Unencodable => unreachable,
        };
        p.pos += n;
        s.commit(p, i, kind, id, value, 0, false);
        return true;
    }

    fn writeConnection(s: *Streams, p: *Packet, now: u64, rtt: u64) void {
        if (s.max_data_owed) {
            if (s.window.due(s.consumed, s.recv_high, s.peer_blocked, s.unreadMost())) {
                _ = s.window.advance(s.consumed, now, rtt, s.growth(s.config.max_data_window), s.unreadMost());
                s.peer_blocked = false;
            }
            if (s.control(p, .{ .max_data = @intCast(s.window.limit) }, .max_data, 0, s.window.limit))
                s.max_data_owed = false;
        }
        for ([_]Dir{ .bidi, .uni }) |dir| {
            const d: u64 = @backingInt(dir);
            const theirs = s.peerKind(dir);
            if (theirs.owed) {
                const concurrent: u64 = if (dir == .bidi) s.config.max_streams_bidi else s.config.max_streams_uni;
                const max = @min(@max(theirs.max, theirs.closed + concurrent), max_stream_count);
                if (s.control(p, .{ .max_streams = .{ .dir = dir, .max = @intCast(max) } }, .max_streams, d, max)) {
                    theirs.max = max;
                    theirs.owed = false;
                }
            }
            const ours = s.localKind(dir);
            if (ours.owed and s.control(p, .{ .streams_blocked = .{ .dir = dir, .limit = @intCast(ours.max) } }, .streams_blocked, d, ours.max))
                ours.owed = false;
        }
        if (s.data_blocked_owed) {
            if (s.connCredit() != 0 or s.ready == 0) {
                s.data_blocked_owed = false;
            } else if (s.control(p, .{ .data_blocked = @intCast(s.send_max) }, .data_blocked, 0, s.send_max)) {
                s.data_blocked_owed = false;
                s.data_blocked_sent = true;
            }
        }
    }

    fn writeStreamControl(s: *Streams, p: *Packet, st: *Stream, now: u64, rtt: u64) bool {
        const id: StreamId = @fromBackingInt(@intCast(st.id));
        if (st.flags.ctl_reset) {
            const f: frame.Frame = .{ .reset_stream = .{ .id = id, .code = @intCast(st.reset_code), .final_size = @intCast(st.send.sent) } };
            if (!s.control(p, f, .reset_stream, st.id, 0)) return false;
            st.flags.ctl_reset = false;
        }
        if (st.flags.ctl_stop) {
            const f: frame.Frame = .{ .stop_sending = .{ .id = id, .code = @intCast(st.recv_code) } };
            if (!s.control(p, f, .stop_sending, st.id, 0)) return false;
            st.flags.ctl_stop = false;
        }
        if (st.flags.ctl_window) {
            if (st.recv.finalSize() == null) {
                if (st.window.due(st.recv.read_off, st.recv.high(), st.flags.peer_blocked, s.streamMost())) {
                    st.flags.peer_blocked = false;
                    _ = st.window.advance(st.recv.read_off, now, rtt, s.growth(s.config.max_stream_window), s.streamMost());
                    // The connection window keeps half as much again as the largest stream window.
                    const least = @min(st.window.size + st.window.size / 2, s.growth(s.config.max_data_window));
                    if (least > s.window.size) {
                        s.window.size = least;
                        s.window.limit = @max(s.window.limit, s.consumed + least);
                        s.max_data_owed = true;
                    }
                }
                const f: frame.Frame = .{ .max_stream_data = .{ .id = id, .max = @intCast(st.window.limit) } };
                if (!s.control(p, f, .max_stream_data, st.id, st.window.limit)) return false;
            }
            st.flags.ctl_window = false;
        }
        if (st.flags.ctl_blocked) {
            if (st.send.sent >= st.send_max and st.send.sent < st.send.end) {
                const f: frame.Frame = .{ .stream_data_blocked = .{ .id = id, .limit = @intCast(st.send_max) } };
                if (!s.control(p, f, .stream_data_blocked, st.id, st.send_max)) return false;
                st.flags.blocked_sent = true;
            }
            st.flags.ctl_blocked = false;
        }
        return true;
    }

    fn writeData(s: *Streams, p: *Packet) void {
        while (s.pick()) |st| {
            const i = s.reserve(p) orelse return;
            const id: StreamId = @fromBackingInt(@intCast(st.id));
            const offset: u62 = @intCast(st.send.nextOffset());
            const space = p.buf.len - p.pos;
            const most = frame.maxStreamData(space, id, offset, true) orelse return;
            // Null: no room for an octet of it.
            const next = st.send.next(most, @min(st.send_max, st.send.sent +| s.connCredit())) orelse return;
            const fresh = !st.send.hasLost();
            // `most` allowed for this header and these octets.
            const head = frame.writeStreamHeader(p.buf[p.pos..], id, offset, @intCast(next.len), next.fin) catch unreachable;
            st.send.copyOut(next.offset, p.buf[p.pos + head ..][0..@intCast(next.len)]);
            p.pos += head + @as(usize, @intCast(next.len));
            st.send.markSent(s.pool.gpa, next);
            if (fresh) {
                s.send_sent += next.len;
                s.out += next.len;
                s.unsent -= next.len;
            } else st.turns +%= 1;
            s.commit(p, i, .stream, st.id, next.offset, @intCast(next.len), next.fin);
            s.served(st);
        }
    }

    /// Fills `buf` with the frames that are due: flow control and stream control first, then data by
    /// priority. `now` and `rtt` (0: unknown) drive the window growth. `OutOfMemory` only when
    /// nothing at all could be written for lack of it.
    pub fn writeFrames(s: *Streams, buf: []u8, now: types.Instant, rtt: u64) error{OutOfMemory}!Written {
        var p: Packet = .{ .buf = buf };
        s.writeConnection(&p, now, rtt);
        while (s.ctl.head) |st| {
            if (!s.writeStreamControl(&p, st, now, rtt)) break;
            st.flags.in_ctl = false;
            s.ctl.remove(st);
        }
        s.writeData(&p);
        if (p.head == none) {
            if (p.oom) return error.OutOfMemory;
            return .{ .len = 0, .record = .empty };
        }
        s.seq +%= 1;
        if (s.seq == 0) s.seq = 1;
        s.descs.items[p.head].seq = s.seq;
        return .{ .len = p.pos, .record = .{ .head = p.head, .seq = s.seq } };
    }

    /// Is there anything `writeFrames` would write, given room?
    pub fn wantsWrite(s: *const Streams) bool {
        if (s.max_data_owed or s.data_blocked_owed or s.ctl.head != null or s.resend != 0) return true;
        if (s.ready != 0 and s.connCredit() != 0) return true;
        for (s.kinds) |k| if (k.owed) return true;
        return false;
    }

    // ── what became of a packet ────────────────────────────────────────────

    /// Puts the stream at the end of the writers waiting for the connection's cap, unless it waits.
    fn wait(s: *Streams, st: *Stream) void {
        if (st.flags.in_wait) return;
        // Without memory it is not listed: its own next acknowledgement still wakes it.
        s.waiters.append(s.pool.gpa, st.id) catch return;
        st.flags.in_wait = true;
    }

    fn unwait(s: *Streams, st: *Stream) void {
        if (!st.flags.in_wait) return;
        st.flags.in_wait = false;
        const i = std.mem.findScalar(u64, s.waiters.items, st.id).?;
        _ = s.waiters.orderedRemove(i);
    }

    /// Tells the writers waiting for the connection's cap, in the order they began to wait. They
    /// keep their places until they write something: then the one that took the room is last.
    fn wakeConnWriters(s: *Streams) void {
        if (s.held >= s.connCap() and (!s.isTight() or s.past == past_most)) return;
        for (s.waiters.items) |id| {
            const st = s.find(id).?;
            if (st.flags.want_write and s.room(st) != 0) {
                st.flags.want_write = false;
                s.raise(st, .writable);
            }
        }
    }

    fn wake(s: *Streams, st: *Stream) void {
        if (!st.flags.want_write) return;
        // A waiter has its turn in `wakeConnWriters`, except for its own share.
        if (st.flags.in_wait and (s.held < s.connCap() or s.isTight())) return;
        if (s.room(st) == 0) {
            if (s.held >= s.connCap() or s.isTight()) s.wait(st);
            return;
        }
        st.flags.want_write = false;
        s.raise(st, .writable);
    }

    fn acked(s: *Streams, d: Desc) error{OutOfMemory}!void {
        switch (d.kind) {
            .stream => {
                const st = s.find(d.id) orelse return;
                if (st.flags.send_reset or st.flags.send_done) return;
                const before = st.send.base;
                defer {
                    s.send_acked += st.send.base - before;
                    s.out -= st.send.base - before;
                }
                const freed = try st.send.onAcked(s.pool, d.value, d.len, d.fin);
                s.held -= freed;
                if (st.send.held == 0) s.comeBack(st);
                if (st.send.allAcked()) {
                    s.unwait(st);
                    s.unlink(st);
                    var f = st.flags;
                    f.send_done = true;
                    f.want_write = false;
                    f.ev_writable = false;
                    f.where = .none;
                    st.flags = f;
                    s.raise(st, .done);
                } else {
                    s.updateSched(st);
                    s.wake(st);
                }
                if (freed != 0) s.wakeConnWriters();
            },
            .stop_sending => {
                const st = s.find(d.id) orelse return;
                st.flags.stop_acked = true;
                if (st.flags.recv_done or st.recv.finalSize() == null) return;
                s.recvDone(st);
                s.maybeReap(st);
            },
            .reset_stream => {
                const st = s.find(d.id) orelse return;
                st.flags.send_done = true;
                st.flags.ctl_reset = false;
                s.maybeReap(st);
            },
            else => {},
        }
    }

    fn lost(s: *Streams, d: Desc) error{OutOfMemory}!void {
        switch (d.kind) {
            .stream => {
                const st = s.find(d.id) orelse return;
                if (st.flags.send_reset or st.flags.send_done) return;
                try st.send.onLost(s.pool.gpa, d.value, d.len, d.fin);
                s.updateSched(st);
            },
            .reset_stream => {
                const st = s.find(d.id) orelse return;
                if (st.flags.send_done) return;
                st.flags.ctl_reset = true;
                s.queueCtl(st);
            },
            .stop_sending => {
                const st = s.find(d.id) orelse return;
                if (st.flags.recv_done or st.flags.stop_acked) return;
                st.flags.ctl_stop = true;
                s.queueCtl(st);
            },
            .max_data => if (d.value == s.window.limit) {
                s.max_data_owed = true;
            },
            .max_stream_data => {
                const st = s.find(d.id) orelse return;
                if (st.flags.recv_done or st.flags.stopped or st.flags.peer_reset) return;
                if (d.value != st.window.limit or st.recv.finalSize() != null) return;
                st.flags.ctl_window = true;
                s.queueCtl(st);
            },
            .max_streams => {
                const k = s.peerKind(@fromBackingInt(@intCast(d.id)));
                if (d.value == k.max) k.owed = true;
            },
            .streams_blocked => {
                const k = s.localKind(@fromBackingInt(@intCast(d.id)));
                if (k.blocked and d.value == k.max) k.owed = true;
            },
            .data_blocked => if (d.value == s.send_max and s.connCredit() == 0) {
                s.data_blocked_owed = true;
            },
            .stream_data_blocked => {
                const st = s.find(d.id) orelse return;
                if (st.flags.send_reset or d.value != st.send_max) return;
                st.flags.ctl_blocked = true;
                s.queueCtl(st);
            },
        }
    }

    const Fate = enum { acked, lost, again };

    fn report(s: *Streams, record: Record, fate: Fate) error{OutOfMemory}!void {
        var i = record.head;
        if (i >= s.descs.items.len or record.seq == 0 or s.descs.items[i].seq != record.seq) return;
        var failed = false;
        while (i != none) {
            const d = s.descs.items[i];
            (if (fate == .acked) s.acked(d) else s.lost(d)) catch {
                failed = true;
            };
            if (fate != .again) {
                s.descs.items[i].seq = 0;
                s.descs.items[i].next = s.desc_free;
                s.desc_free = i;
                s.desc_live -= 1;
            }
            i = d.next;
        }
        // The table shrinks again when nothing is in flight.
        if (s.desc_live == 0 and s.descs.capacity > idle_descs) {
            s.descs.clearAndFree(s.pool.gpa);
            s.desc_free = none;
        }
        if (failed) return error.OutOfMemory;
    }

    /// The packet of this record arrived. After `OutOfMemory` close the connection.
    pub fn onAcked(s: *Streams, record: Record) error{OutOfMemory}!void {
        return s.report(record, .acked);
    }

    /// The packet of this record is declared lost: what still matters is sent again.
    pub fn onLost(s: *Streams, record: Record) error{OutOfMemory}!void {
        return s.report(record, .lost);
    }

    /// For a probe (RFC 9002 §6.2.4): send the contents again, keep the record.
    pub fn retransmit(s: *Streams, record: Record) error{OutOfMemory}!void {
        return s.report(record, .again);
    }
};
