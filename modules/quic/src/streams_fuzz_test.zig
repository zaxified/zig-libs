// SPDX-License-Identifier: MIT

//! Fuzz harnesses of the streams, run by testkit's driver under `QUIC_FUZZ` (`_ONLY` selects one).
//! - `quic-streams-frames`: random stream frames, valid and not, in random order with the
//!   application's calls between them, against a model that says which frame is a fault and which
//!   streams exist.
//! - `quic-streams-pair`: two ends joined by a queue that loses, duplicates and reorders packets and
//!   acknowledgements: every octet of a stream that was not reset or stopped arrives once and in
//!   order, every stream ends, all memory returns.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const frame = @import("frame.zig");
const streams_mod = @import("streams.zig");
const transport_params = @import("transport_params.zig");
const Pool = @import("pool.zig").Pool;
const Neighbours = @import("sim/neighbours.zig").Neighbours;
const TransportError = @import("error_code.zig").TransportError;
const Streams = streams_mod.Streams;
const Record = streams_mod.Record;
const StreamId = streams_mod.StreamId;
const fuzz_driver = testkit.fuzz.driver;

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

/// The octet of stream `id` at `offset`, so that any receiver can check what it reads.
fn octet(id: u64, offset: u64) u8 {
    return @truncate((offset *% 251) +% id *% 17 +% (offset >> 8));
}

fn fill(id: u64, offset: u64, out: []u8) void {
    for (out, 0..) |*b, i| b.* = octet(id, offset + i);
}

// ── quic-streams-frames ─────────────────────────────────────────────────────

const FrLabel = enum {
    state_error,
    limit_error,
    final_size_error,
    flow_stream,
    flow_conn,
    accepted,
    closed_stream,
    reaped,
    read,
    read_fin,
    stopped,
    reset_by_peer,
    reset_by_us,
    max_data,
    max_stream_data,
    max_streams,
};
const Fr = Marker(FrLabel);

/// Numbers per stream type and offsets per stream the frames are drawn from.
const numbers = 6;
const offsets = 300;

const Model = struct {
    const M = struct {
        have: [offsets]bool = @splat(false),
        high: u64 = 0,
        final: ?u64 = null,
        read: u64 = 0,
        limit: u64 = 200,
        state: bool = false,
        gone: bool = false,
        peer_reset: bool = false,
        stopped: bool = false,
        stop_acked: bool = false,
        recv_done: bool = false,
        send_done: bool = false,
    };

    s: [4][numbers]M = @splat(@splat(.{})),
    /// Opened so far and handed to the application, per type.
    next: [4]u64 = @splat(0),
    accept: [4]u64 = @splat(0),
    max: [4]u64 = @splat(0),
    conn_limit: u64 = 350,
    conn_high: u64 = 0,

    fn isLocal(t: usize) bool {
        return t & 1 == 1; // the harness is the server's peer: we test a server
    }

    fn hasRecv(t: usize) bool {
        return t & 2 == 0 or !isLocal(t);
    }

    fn hasSend(t: usize) bool {
        return t & 2 == 0 or isLocal(t);
    }

    fn open(m: *Model, t: usize, n: u64) void {
        while (m.next[t] <= n) : (m.next[t] += 1) {}
    }

    fn materialize(m: *Model, t: usize, n: usize) *M {
        const x = &m.s[t][n];
        if (!x.state) {
            x.state = true;
            x.recv_done = !hasRecv(t);
            x.send_done = !hasSend(t);
        }
        return x;
    }

    fn settle(m: *Model, t: usize, n: usize) void {
        const x = &m.s[t][n];
        if (!x.state or x.gone or !x.recv_done or !x.send_done) return;
        if (!isLocal(t) and n >= m.accept[t]) return;
        x.gone = true;
        Fr.mark(.reaped);
    }

    /// The fault a frame about stream `id` must give, before anything about its content.
    fn address(m: *Model, id: u64, sending: bool) ?TransportError {
        const t: usize = @intCast(id & 3);
        const n = id >> 2;
        if (sending and !hasSend(t)) return .stream_state_error;
        if (!sending and !hasRecv(t)) return .stream_state_error;
        if (isLocal(t)) {
            if (n >= m.next[t]) return .stream_state_error;
        } else {
            if (n >= m.max[t]) return .stream_limit_error;
            m.open(t, n);
        }
        return null;
    }

    fn content(m: *Model, x: *const M, end: u64, fin: bool, empty: bool) ?TransportError {
        if (x.final) |f| {
            if (end > f or (fin and end != f)) return .final_size_error;
        } else if (fin and end < x.high) return .final_size_error;
        if (end > x.limit) {
            Fr.mark(.flow_stream);
            return .flow_control_error;
        }
        if (empty) return null;
        if (end -| x.high > m.conn_limit - m.conn_high) {
            Fr.mark(.flow_conn);
            return .flow_control_error;
        }
        return null;
    }

    fn onStream(m: *Model, id: u64, off: u64, len: u64, fin: bool) ?TransportError {
        if (m.address(id, false)) |e| return e;
        const t: usize = @intCast(id & 3);
        if (m.s[t][@intCast(id >> 2)].gone) {
            Fr.mark(.closed_stream);
            return null;
        }
        const x = m.materialize(t, @intCast(id >> 2));
        const end = off + len;
        const empty = len == 0 and !fin;
        if (m.content(x, end, fin, empty)) |e| return e;
        if (empty) {
            m.settle(t, @intCast(id >> 2));
            return null;
        }
        m.conn_high += end -| x.high;
        x.high = @max(x.high, end);
        if (x.stopped or x.peer_reset or x.recv_done) {
            x.read = x.high;
            if (fin) x.final = end;
            if (x.stop_acked and x.final != null) x.recv_done = true;
        } else {
            @memset(x.have[@intCast(off)..@intCast(end)], true);
            if (fin) x.final = end;
        }
        m.settle(t, @intCast(id >> 2));
        return null;
    }

    fn onReset(m: *Model, id: u64, final: u64) ?TransportError {
        if (m.address(id, false)) |e| return e;
        const t: usize = @intCast(id & 3);
        if (m.s[t][@intCast(id >> 2)].gone) return null;
        const x = m.materialize(t, @intCast(id >> 2));
        if (m.content(x, final, true, false)) |e| return e;
        if (x.recv_done or x.peer_reset) return null;
        if (x.final != null and x.final.? == x.read) return null;
        Fr.mark(.reset_by_peer);
        m.conn_high += final - x.high;
        x.high = final;
        x.final = final;
        x.read = final;
        if (x.stopped) x.recv_done = true else x.peer_reset = true;
        m.settle(t, @intCast(id >> 2));
        return null;
    }

    /// STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED.
    fn onOther(m: *Model, id: u64, sending: bool, stop: bool) ?TransportError {
        if (m.address(id, sending)) |e| return e;
        const t: usize = @intCast(id & 3);
        if (m.s[t][@intCast(id >> 2)].gone) return null;
        const x = m.materialize(t, @intCast(id >> 2));
        if (stop and !x.send_done) x.send_done = true;
        m.settle(t, @intCast(id >> 2));
        return null;
    }
};

/// Writes until nothing is due, acknowledges at once, learns the advertised limits.
fn flush(s: *Streams, m: *Model) !void {
    var buf: [1500]u8 = undefined;
    var rounds: usize = 0;
    while (true) : (rounds += 1) {
        if (rounds > 100) return error.DoesNotEnd;
        const w = try s.writeFrames(&buf, 0, 0);
        if (w.len == 0) break;
        var it = frame.Iterator.init(buf[0..w.len]);
        while (try it.next()) |f| switch (f) {
            .max_data => |v| {
                if (v <= m.conn_limit) return error.LimitNotRaised;
                m.conn_limit = v;
                Fr.mark(.max_data);
            },
            .max_stream_data => |x| {
                const id = @backingInt(x.id);
                const st = &m.s[@intCast(id & 3)][@intCast(id >> 2)];
                if (x.max <= st.limit) return error.LimitNotRaised;
                st.limit = x.max;
                Fr.mark(.max_stream_data);
            },
            .max_streams => |x| {
                const t: usize = @as(usize, @backingInt(x.dir)) * 2;
                if (x.max <= m.max[t]) return error.LimitNotRaised;
                m.max[t] = x.max;
                Fr.mark(.max_streams);
            },
            else => {},
        };
        try s.onAcked(w.record);
    }
    // A STOP_SENDING and a FIN of ours that were written are acknowledged now.
    for (&m.s, 0..) |*kind, t| for (kind, 0..) |*x, n| {
        if (x.stopped and !x.stop_acked) {
            x.stop_acked = true;
            if (x.final != null) x.recv_done = true;
        }
        if (x.state and !x.gone) m.settle(t, n);
    };
}

fn drain(s: *Streams, m: *Model) !void {
    var events: usize = 0;
    while (s.event()) |e| : (events += 1) {
        if (events > 100) return error.EventsDoNotEnd;
        switch (e) {
            .stream_reset => |r| {
                const id = @backingInt(r.id);
                const x = &m.s[@intCast(id & 3)][@intCast(id >> 2)];
                if (!x.peer_reset or x.recv_done) return error.UnexpectedReset;
                x.recv_done = true;
                m.settle(@intCast(id & 3), @intCast(id >> 2));
            },
            else => {},
        }
    }
}

/// The table holds exactly the streams the model says have state and are not closed.
fn compareTable(s: *const Streams, m: *const Model) !void {
    for (0..4) |t| {
        var want: usize = 0;
        const list = s.kinds[t].list.items;
        for (0..numbers) |n| {
            const x = &m.s[t][n];
            if (!x.state or x.gone) continue;
            if (want >= list.len or list[want].id != n * 4 + t) return error.TableDiffers;
            want += 1;
        }
        if (want != list.len) return error.TableHasMore;
        if (s.kinds[t].next != m.next[t]) return error.NextDiffers;
    }
}

/// Mostly an id a frame may name, so that a run goes on; now and then any.
fn anyId(src: anytype, m: *const Model) u62 {
    if (src.index(16) != 0) {
        var t = src.index(4);
        // None of ours opened yet: one of the peer's instead, or most runs would end at once.
        if (Model.isLocal(t) and m.next[t] == 0) t ^= 1;
        const below: u64 = if (Model.isLocal(t)) m.next[t] else m.max[t];
        if (below != 0) return @intCast(src.index(@intCast(@min(below, numbers))) * 4 + t);
    }
    return @intCast(src.index(numbers) * 4 + src.index(4));
}

pub fn fuzzFrames(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var near: Neighbours = .init(gpa);
    defer near.deinit();
    var pool = Pool.init(near.allocator(), .{ .chunk_size = 1024, .max_free = 2 });
    defer pool.deinit();
    var s = Streams.init(&pool, .server, .{
        .max_data = 350,
        .stream_data_bidi_local = 200,
        .stream_data_bidi_remote = 200,
        .stream_data_uni = 200,
        .max_data_window = 350,
        .max_stream_window = 200,
        .max_streams_bidi = 3,
        .max_streams_uni = 2,
    });
    defer s.deinit();
    s.setPeerLimits(&.{ .initial_max_data = 10_000, .initial_max_stream_data_bidi_local = 1000, .initial_max_stream_data_bidi_remote = 1000, .initial_max_stream_data_uni = 1000, .initial_max_streams_bidi = 3, .initial_max_streams_uni = 3 });
    var m: Model = .{};
    m.max = .{ 3, 3, 2, 3 };
    var data: [offsets]u8 = undefined;

    const steps = 4 + src.index(80);
    for (0..steps) |_| {
        const id = anyId(src, &m);
        const t: usize = @intCast(id & 3);
        const n: usize = @intCast(id >> 2);
        const x = &m.s[t][n];
        const live = x.state and !x.gone;
        var want: ?TransportError = null;
        var got: ?streams_mod.Fault = null;
        switch (src.index(14)) {
            0...4 => {
                // Mostly near what is allowed: at the end of what arrived, inside the stream's limit.
                const wild = src.index(16) == 0;
                const off = if (wild) src.index(offsets) else @min(x.final orelse x.high, offsets - 1) -| src.index(40);
                const room = if (wild) offsets - off else @min(offsets, x.final orelse x.limit) -| off;
                const len = src.index(@min(room, 90) + 1);
                const fin = src.index(8) == 0 and (wild or off + len >= x.high);
                fill(id, off, data[0..len]);
                want = m.onStream(id, off, len, fin);
                got = try s.onFrame(.{ .stream = .{ .id = @fromBackingInt(id), .offset = @intCast(off), .data = data[0..len], .fin = fin } }, 8);
            },
            5 => {
                const final = if (src.index(8) != 0) x.final orelse @min(x.high + src.index(60), x.limit) else src.index(offsets);
                want = m.onReset(id, final);
                got = try s.onFrame(.{ .reset_stream = .{ .id = @fromBackingInt(id), .code = 3, .final_size = @intCast(final) } }, 8);
            },
            6 => {
                want = m.onOther(id, true, true);
                got = try s.onFrame(.{ .stop_sending = .{ .id = @fromBackingInt(id), .code = 4 } }, 8);
                // The reset it asks for is written and acknowledged.
                if (want == null and got == null) try flush(&s, &m);
            },
            7 => {
                if (src.value(bool)) {
                    want = m.onOther(id, true, false);
                    got = try s.onFrame(.{ .max_stream_data = .{ .id = @fromBackingInt(id), .max = src.value(u16) } }, 8);
                } else {
                    want = m.onOther(id, false, false);
                    got = try s.onFrame(.{ .stream_data_blocked = .{ .id = @fromBackingInt(id), .limit = src.value(u16) } }, 8);
                }
            },
            8 => {
                // Read what there is, or a part of it.
                if (live and Model.hasRecv(t) and !x.stopped and !x.peer_reset) {
                    var budget: usize = if (src.value(bool)) offsets else src.index(100);
                    while (true) {
                        const r = try s.peek(@fromBackingInt(id));
                        var ready = x.read;
                        while (ready < offsets and x.have[@intCast(ready)]) ready += 1;
                        if (r.bytes.len > ready - x.read or (r.bytes.len == 0) != (ready == x.read)) return error.WrongLength;
                        if (r.fin != (x.final != null and x.read + r.bytes.len == x.final.?)) return error.WrongFin;
                        for (r.bytes, 0..) |b, i| if (b != octet(id, x.read + i)) return error.WrongData;
                        const take = @min(budget, r.bytes.len);
                        s.consume(@fromBackingInt(id), take);
                        x.read += take;
                        budget -= take;
                        if (take != 0) Fr.mark(.read);
                        if (x.final != null and x.read == x.final.? and !x.recv_done) {
                            x.recv_done = true;
                            Fr.mark(.read_fin);
                            break;
                        }
                        if (take == 0) break;
                    }
                    m.settle(t, n);
                }
            },
            9 => {
                const dir: streams_mod.Dir = @fromBackingInt(@intCast(t >> 1));
                const theirs: usize = t & 2;
                const before = m.accept[theirs];
                const accepted = try s.acceptStream(dir);
                if (before < m.next[theirs]) {
                    if (accepted == null or @backingInt(accepted.?) != before * 4 + theirs) return error.WrongAccept;
                    _ = m.materialize(theirs, @intCast(before));
                    m.accept[theirs] = before + 1;
                    m.settle(theirs, @intCast(before));
                } else if (accepted != null) return error.AcceptedNothing;
            },
            10 => {
                if (live and Model.hasRecv(t) and !x.recv_done and !x.stopped) {
                    s.stopSending(@fromBackingInt(id), 5);
                    Fr.mark(.stopped);
                    if (x.peer_reset) x.recv_done = true else {
                        // Everything here: nothing to stop.
                        var ready = x.read;
                        while (ready < offsets and x.have[@intCast(ready)]) ready += 1;
                        x.read = x.high;
                        x.stopped = true;
                        if (x.final != null and ready == x.final.?) {
                            x.stop_acked = true;
                            x.recv_done = true;
                        }
                    }
                    m.settle(t, n);
                }
            },
            11 => {
                if (live and Model.hasSend(t)) {
                    if (src.value(bool)) {
                        s.reset(@fromBackingInt(id), 6);
                        Fr.mark(.reset_by_us);
                        x.send_done = true;
                    } else {
                        s.finish(@fromBackingInt(id)) catch |err| switch (err) {
                            error.Finished, error.Stopped => {},
                            error.UnknownStream => return err,
                        };
                    }
                    // The next flush acknowledges it.
                    try flush(&s, &m);
                    if (!x.send_done and !x.gone) x.send_done = true;
                    m.settle(t, n);
                }
            },
            12 => {
                const dir: streams_mod.Dir = if (src.value(bool)) .bidi else .uni;
                const local: usize = @as(usize, @backingInt(dir)) * 2 + 1;
                if (m.next[local] < 3) {
                    const opened = try s.openStream(dir);
                    if (@backingInt(opened) != m.next[local] * 4 + local) return error.WrongOpen;
                    _ = m.materialize(local, @intCast(m.next[local]));
                    m.next[local] += 1;
                } else try testing.expectError(error.StreamLimit, s.openStream(dir));
            },
            else => try flush(&s, &m),
        }
        if (want) |e| {
            switch (e) {
                .stream_state_error => Fr.mark(.state_error),
                .stream_limit_error => Fr.mark(.limit_error),
                .final_size_error => Fr.mark(.final_size_error),
                else => {},
            }
            if (got == null) return error.FaultMissed;
            if (got.?.code != e) return error.WrongFault;
            // The connection closes here.
            return;
        }
        if (got != null) return error.UnwantedFault;
        Fr.mark(.accepted);
        try drain(&s, &m);
        compareTable(&s, &m) catch |err| {
            for (s.kinds, 0..) |k, ty| for (k.list.items) |st| std.debug.print("table {d}: {d} {any}\n", .{ ty, st.id, st.flags });
            return err;
        };
        if (s.recv_high != m.conn_high) return error.ConnCountDiffers;
    }
}

// ── quic-streams-pair ───────────────────────────────────────────────────────

const PairLabel = enum { lost, duplicated, reordered, spurious, probe, short_write, borrowed, reset, stopped, complete, blocked, streams_limit };
const Pa = Marker(PairLabel);

const max_ids = 24;

const Half = struct {
    written: u64 = 0,
    read: u64 = 0,
    finished: bool = false,
    /// Reset by the writer or stopped by the reader: the octets need not arrive.
    cut: bool = false,
    saw_end: bool = false,
};

const Packet = struct {
    buf: [600]u8 = undefined,
    len: usize = 0,
    record: Record = .empty,
    from: u1 = 0,
    delivered: bool = false,
};

const End = struct {
    pool: Pool,
    s: Streams,
    /// Borrowed pieces handed in and given back.
    lent: usize = 0,
    returned: usize = 0,

    fn release(ctx: ?*anyopaque, bytes: []const u8) void {
        const e: *End = @ptrCast(@alignCast(ctx.?));
        _ = bytes;
        e.returned += 1;
    }
};

const Pair = struct {
    ends: [2]End,
    /// What flows from the end of the first index, by stream number: `flows[w][id]`.
    flows: [2][max_ids * 4]Half = @splat(@splat(.{})),
    flight: [32]Packet = @splat(.{}),
    n_flight: usize = 0,
};

/// What a stream carries in this harness: a function of the position, repeating so that borrowed
/// slices can point into one table.
fn pairOctet(id: u64, offset: u64) u8 {
    return @truncate((offset % 251) *% 7 +% id);
}

fn pairFill(id: u64, offset: u64, out: []u8) void {
    for (out, 0..) |*b, i| b.* = pairOctet(id, offset + i);
}

fn readSome(p: *Pair, side: u1, id: u64, budget: usize) !void {
    const e = &p.ends[side];
    const h = &p.flows[1 - side][@intCast(id)];
    var left = budget;
    while (true) {
        const r = e.s.peek(@fromBackingInt(@intCast(id))) catch |err| switch (err) {
            error.Reset, error.UnknownStream => return,
        };
        for (r.bytes, 0..) |b, i| if (b != pairOctet(id, h.read + i)) return error.WrongData;
        const take = @min(left, r.bytes.len);
        if (r.fin and take == r.bytes.len) {
            if (h.saw_end) return;
            h.saw_end = true;
        }
        e.s.consume(@fromBackingInt(@intCast(id)), take);
        h.read += take;
        left -= take;
        if (h.read > h.written) return error.MoreThanWritten;
        if (take == 0) return;
    }
}

fn writeSome(comptime S: type, src: *S, p: *Pair, side: u1, id: u64) !void {
    const e = &p.ends[side];
    const h = &p.flows[side][@intCast(id)];
    if (h.finished or h.cut) return;
    var buf: [700]u8 = undefined;
    const n = 1 + src.index(buf.len);
    pairFill(id, h.written, buf[0..n]);
    const took = e.s.write(@fromBackingInt(@intCast(id)), buf[0..n]) catch |err| switch (err) {
        error.Stopped, error.Finished, error.UnknownStream => return,
        error.OutOfMemory => return err,
    };
    h.written += took;
    if (took < n) Pa.mark(.short_write);
    // All together keep to the cap and a share each, and nobody is refused its share.
    const c = &e.s.config;
    var streams: u64 = 0;
    for (e.s.kinds) |k| for (k.list.items) |st| {
        streams += 1;
        if (st.id == id and took == 0 and st.send.held < @min(c.send_stream_share, c.send_stream_cap)) return error.ShareRefused;
    };
    if (e.s.held > c.send_conn_cap + streams * c.send_stream_share) return error.OverTheCap;
}

/// Octets the writer may lend: `pairOctet` repeats every 251, so one table per stream id serves.
var lend_table: [max_ids * 4][251 + 700]u8 = undefined;

fn lendSome(comptime S: type, src: *S, p: *Pair, side: u1, id: u64) !void {
    const e = &p.ends[side];
    const h = &p.flows[side][@intCast(id)];
    if (h.finished or h.cut) return;
    const start: usize = @intCast(h.written % 251);
    const n = 1 + src.index(700);
    const took = e.s.writeBorrowed(@fromBackingInt(@intCast(id)), lend_table[@intCast(id)][start..][0..n], .{ .ctx = e, .func = End.release }) catch |err| switch (err) {
        error.Stopped, error.Finished, error.UnknownStream => return,
        error.OutOfMemory => return err,
    };
    if (took != n) return error.BorrowNotWhole;
    e.lent += 1;
    h.written += took;
    Pa.mark(.borrowed);
}

fn finishStream(p: *Pair, side: u1, id: u64) !void {
    const h = &p.flows[side][@intCast(id)];
    if (h.finished or h.cut) return;
    p.ends[side].s.finish(@fromBackingInt(@intCast(id))) catch |err| switch (err) {
        error.Stopped, error.Finished, error.UnknownStream => return,
    };
    h.finished = true;
}

fn pairEvents(p: *Pair, side: u1) !void {
    const e = &p.ends[side];
    var count: usize = 0;
    while (e.s.event()) |ev| : (count += 1) {
        if (count > 1000) return error.EventsDoNotEnd;
        switch (ev) {
            .stream_opened => |dir| while (try e.s.acceptStream(dir)) |_| {},
            .stream_reset => |r| {
                if (!p.flows[1 - side][@intCast(@backingInt(r.id))].cut) return error.ResetNobodyAsked;
            },
            .stop_sending => |r| {
                p.flows[side][@intCast(@backingInt(r.id))].cut = true;
            },
            .stream_done => |id| if (!p.flows[side][@intCast(@backingInt(id))].finished) return error.DoneNotFinished,
            .streams_available => Pa.mark(.streams_limit),
            .readable, .writable => {},
        }
    }
}

fn sendPacket(p: *Pair, side: u1) !bool {
    if (p.n_flight == p.flight.len) return false;
    const pkt = &p.flight[p.n_flight];
    const w = try p.ends[side].s.writeFrames(&pkt.buf, 0, 0);
    if (w.len == 0) return false;
    pkt.len = w.len;
    pkt.record = w.record;
    pkt.from = side;
    pkt.delivered = false;
    var it = frame.Iterator.init(pkt.buf[0..w.len]);
    while (try it.next()) |f| switch (f) {
        .data_blocked, .stream_data_blocked => Pa.mark(.blocked),
        else => {},
    };
    p.n_flight += 1;
    return true;
}

fn deliver(p: *Pair, i: usize) !void {
    const pkt = &p.flight[i];
    const to: u1 = 1 - pkt.from;
    var it = frame.Iterator.init(pkt.buf[0..pkt.len]);
    while (try it.next()) |f| {
        if (try p.ends[to].s.onFrame(f, 8)) |fault| {
            std.debug.print("fault {t} on {t}\n", .{ fault.code, @as(frame.Kind, f) });
            return error.HonestPeerFaulted;
        }
    }
    pkt.delivered = true;
}

fn settlePacket(p: *Pair, i: usize, arrived: bool) !void {
    const pkt = p.flight[i];
    const s = &p.ends[pkt.from].s;
    if (arrived) try s.onAcked(pkt.record) else try s.onLost(pkt.record);
    p.n_flight -= 1;
    p.flight[i] = p.flight[p.n_flight];
}

fn pickId(comptime S: type, src: *S, p: *Pair, side: u1) ?u64 {
    var found: [max_ids * 4]u64 = undefined;
    var n: usize = 0;
    for (p.ends[side].s.kinds) |k| for (k.list.items) |st| {
        if (st.id < found.len) {
            found[n] = st.id;
            n += 1;
        }
    };
    return if (n == 0) null else found[src.index(n)];
}

pub fn fuzzPair(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    for (&lend_table, 0..) |*t, id| pairFill(id, 0, t);
    // The table is shared by the driver's threads, which all write the same octets.
    const p = try gpa.create(Pair);
    defer gpa.destroy(p);
    p.* = .{ .ends = undefined };
    const config: streams_mod.Config = .{
        .max_data = 2000 + src.index(4000),
        .max_data_window = 8000,
        .stream_data_bidi_local = @intCast(600 + src.index(1500)),
        .stream_data_bidi_remote = @intCast(600 + src.index(1500)),
        .stream_data_uni = @intCast(600 + src.index(1500)),
        .max_stream_window = 4000,
        .max_streams_bidi = @intCast(1 + src.index(5)),
        .max_streams_uni = @intCast(1 + src.index(4)),
        .send_stream_cap = @intCast(700 + src.index(3000)),
        .send_conn_cap = 1500 + src.index(6000),
        .send_stream_share = @intCast(src.index(900)),
    };
    // The chunks of one end lie directly behind one another, those of the other never.
    var near: Neighbours = .init(gpa);
    defer near.deinit();
    for (&p.ends, 0..) |*e, i| {
        e.pool = Pool.init(if (i == 0) near.allocator() else gpa, .{ .chunk_size = 1024, .max_free = 3 });
        e.s = Streams.init(&e.pool, @fromBackingInt(@intCast(i)), config);
        e.lent = 0;
        e.returned = 0;
    }
    defer for (&p.ends) |*e| {
        e.s.deinit();
        e.pool.deinit();
    };
    var params: transport_params.Parameters = .{};
    p.ends[0].s.transportParameters(&params);
    p.ends[1].s.setPeerLimits(&params);
    p.ends[1].s.transportParameters(&params);
    p.ends[0].s.setPeerLimits(&params);

    const steps = 50 + src.index(500);
    for (0..steps) |_| {
        const side: u1 = @intCast(src.index(2));
        const e = &p.ends[side];
        switch (src.index(16)) {
            0 => {
                const dir: streams_mod.Dir = if (src.value(bool)) .bidi else .uni;
                const kind = e.s.kinds[@as(usize, @backingInt(dir)) * 2 + side];
                if (kind.next < max_ids) _ = e.s.openStream(dir) catch |err| switch (err) {
                    error.StreamLimit => {},
                    error.OutOfMemory => return err,
                };
            },
            1, 2 => if (pickId(S, src, p, side)) |id| try writeSome(S, src, p, side, id),
            3 => if (pickId(S, src, p, side)) |id| try lendSome(S, src, p, side, id),
            4 => if (pickId(S, src, p, side)) |id| {
                if (src.value(bool)) try finishStream(p, side, id);
            },
            5 => if (pickId(S, src, p, side)) |id| try readSome(p, side, id, src.index(1500)),
            6 => if (src.index(4) == 0) {
                if (pickId(S, src, p, side)) |id| {
                    const has_send = id & 2 == 0 or id & 1 == side;
                    const has_recv = id & 2 == 0 or id & 1 != side;
                    if (src.value(bool) and has_send) {
                        e.s.reset(@fromBackingInt(@intCast(id)), 1);
                        p.flows[side][@intCast(id)].cut = true;
                        Pa.mark(.reset);
                    } else if (has_recv) {
                        e.s.stopSending(@fromBackingInt(@intCast(id)), 2);
                        p.flows[1 - side][@intCast(id)].cut = true;
                        Pa.mark(.stopped);
                    }
                }
            },
            7 => if (pickId(S, src, p, side)) |id| {
                e.s.setPriority(@fromBackingInt(@intCast(id)), .{ .urgency = @intCast(src.index(8)), .incremental = src.value(bool) });
            },
            8, 9, 10 => _ = try sendPacket(p, side),
            11, 12 => if (p.n_flight != 0) {
                const i = if (src.index(3) == 0) src.index(p.n_flight) else 0;
                if (i != 0) Pa.mark(.reordered);
                if (p.flight[i].delivered) Pa.mark(.duplicated);
                try deliver(p, i);
            },
            13 => if (p.n_flight != 0) {
                const i = src.index(p.n_flight);
                if (p.flight[i].delivered) try settlePacket(p, i, true);
            },
            14 => if (p.n_flight != 0) {
                const i = src.index(p.n_flight);
                if (p.flight[i].delivered) Pa.mark(.spurious) else Pa.mark(.lost);
                // The packet may still be delivered later: keep its octets, forget its record.
                const pkt = p.flight[i];
                try p.ends[pkt.from].s.onLost(pkt.record);
                p.flight[i].record = .empty;
                if (src.value(bool)) {
                    p.n_flight -= 1;
                    p.flight[i] = p.flight[p.n_flight];
                }
            },
            else => if (p.n_flight != 0) {
                const i = src.index(p.n_flight);
                try p.ends[p.flight[i].from].s.retransmit(p.flight[i].record);
                Pa.mark(.probe);
            },
        }
        try pairEvents(p, 0);
        try pairEvents(p, 1);
    }

    // No more loss: everything is finished, delivered and read.
    var rounds: usize = 0;
    while (true) : (rounds += 1) {
        if (rounds > 3000) return error.DoesNotComplete;
        var moved = false;
        for ([_]u1{ 0, 1 }) |side| {
            try pairEvents(p, side);
            var ids: [max_ids * 4]u64 = undefined;
            var n: usize = 0;
            for (p.ends[side].s.kinds) |k| for (k.list.items) |st| {
                ids[n] = st.id;
                n += 1;
            };
            for (ids[0..n]) |id| {
                try finishStream(p, side, id);
                if (id & 2 == 0 or id & 1 != side) try readSome(p, side, id, std.math.maxInt(usize));
            }
            while (try sendPacket(p, side)) moved = true;
        }
        while (p.n_flight != 0) {
            try deliver(p, 0);
            try settlePacket(p, 0, true);
            moved = true;
        }
        try pairEvents(p, 0);
        try pairEvents(p, 1);
        if (!moved and !p.ends[0].s.wantsWrite() and !p.ends[1].s.wantsWrite()) break;
    }
    for (&p.ends, 0..) |*e, side| {
        for (e.s.kinds) |k| for (k.list.items) |st| {
            // Only streams the other side never heard of may remain unaccepted.
            std.debug.print("left on {d}: {d} {any}\n", .{ side, st.id, st.flags });
            return error.StreamLeft;
        };
        if (e.s.held != 0) return error.HeldNotZero;
        if (e.pool.used != 0) return error.ChunksLeft;
        if (e.s.desc_live != 0) return error.DescriptorsLeft;
        if (e.lent != e.returned) return error.BorrowNotReturned;
        for (&p.flows[side]) |h| {
            if (h.cut) continue;
            if (h.read != h.written) return error.OctetsMissing;
            if (h.written != 0 or h.finished) Pa.mark(.complete);
        }
    }
}

/// A profile of the pair the random harness cannot afford: a window of megabytes, thousands of
/// packets in flight and 5 to 10 % of them lost, so that the receiver holds hundreds of ranges.
fn lossyPair(gpa: std.mem.Allocator, seed: u64) !void {
    const Flight = struct { buf: [1200]u8, len: usize, record: Record, arrives: bool };
    const total = 8 << 20;
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    const percent = 5 + random.uintLessThan(u32, 6);
    const config: streams_mod.Config = .{
        .max_data = 6 << 20,
        .stream_data_uni = 6 << 20,
        .send_stream_cap = total,
        .send_conn_cap = total,
    };
    var near: Neighbours = .init(gpa);
    defer near.deinit();
    var pools: [2]Pool = .{ Pool.init(near.allocator(), .{}), Pool.init(gpa, .{}) };
    defer for (&pools) |*p| p.deinit();
    var sender = Streams.init(&pools[0], .client, config);
    defer sender.deinit();
    var receiver = Streams.init(&pools[1], .server, config);
    defer receiver.deinit();
    var params: transport_params.Parameters = .{};
    receiver.transportParameters(&params);
    sender.setPeerLimits(&params);

    const id = try sender.openStream(.uni);
    const body = try gpa.alloc(u8, total);
    defer gpa.free(body);
    pairFill(2, 0, body);
    try std.testing.expectEqual(@as(usize, total), try sender.write(id, body));
    try sender.finish(id);

    const flight = try gpa.alloc(Flight, 4000);
    defer gpa.free(flight);
    var head: usize = 0;
    var count: usize = 0;
    var read: u64 = 0;
    var most: u32 = 0;
    var back: [1200]u8 = undefined;
    var rounds: usize = 0;
    while (read < total) : (rounds += 1) {
        if (rounds > 100_000) return error.DoesNotComplete;
        while (count < flight.len) {
            const p = &flight[(head + count) % flight.len];
            const w = try sender.writeFrames(&p.buf, 0, 0);
            if (w.len == 0) break;
            p.len = w.len;
            p.record = w.record;
            p.arrives = random.uintLessThan(u32, 100) >= percent;
            count += 1;
        }
        // The oldest packet: it arrives, or is declared lost.
        if (count != 0) {
            const p = &flight[head];
            head = (head + 1) % flight.len;
            count -= 1;
            if (p.arrives) {
                var it = frame.Iterator.init(p.buf[0..p.len]);
                while (try it.next()) |f| if (try receiver.onFrame(f, 8) != null) return error.HonestPeerFaulted;
                try sender.onAcked(p.record);
            } else try sender.onLost(p.record);
        }
        for (receiver.kinds) |k| for (k.list.items) |st| {
            most = @max(most, st.recv.ranges.count());
        };
        while (receiver.event()) |e| if (e == .stream_opened) {
            _ = try receiver.acceptStream(.uni);
        };
        while (sender.event()) |_| {}
        while (true) {
            const r = receiver.peek(id) catch break;
            for (r.bytes, 0..) |b, i| if (b != pairOctet(2, read + i)) return error.WrongData;
            if (r.bytes.len == 0) break;
            read += r.bytes.len;
            receiver.consume(id, r.bytes.len);
        }
        // The receiver's credit goes back, and is lost as often.
        const w = try receiver.writeFrames(&back, 0, 0);
        if (w.len != 0) {
            if (random.uintLessThan(u32, 100) >= percent) {
                var it = frame.Iterator.init(back[0..w.len]);
                while (try it.next()) |f| if (try sender.onFrame(f, 8) != null) return error.HonestPeerFaulted;
                try receiver.onAcked(w.record);
            } else try receiver.onLost(w.record);
        }
    }
    // Loss did leave gaps by the hundred.
    try std.testing.expect(most > 100);
}

test "stream pair profile: a window of megabytes and 5 to 10 % loss" {
    try lossyPair(std.testing.allocator, 1);
    try lossyPair(std.testing.allocator, 2);
}

test "fuzz driver: QUIC_FUZZ (stream frames)" {
    try fuzz_driver.run(fuzzFrames, .{ .prefix = "QUIC_FUZZ", .name = "quic-streams-frames" });
}
test "fuzz driver: QUIC_FUZZ (stream pair)" {
    try fuzz_driver.run(fuzzPair, .{ .prefix = "QUIC_FUZZ", .name = "quic-streams-pair" });
}
test "fuzz harness: stream frames, 1500 seeds, reaches every outcome" {
    try Fr.reach(fuzzFrames, "quic-streams-frames", 1500);
}
test "fuzz harness: stream pair, 300 seeds, reaches every outcome" {
    try Pa.reach(fuzzPair, "quic-streams-pair", 300);
}
