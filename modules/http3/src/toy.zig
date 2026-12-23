// SPDX-License-Identifier: MIT

//! Test only: a session small enough to read, written against the contract alone, and `run`, which
//! drives a pair of them over any transport. The same test function runs over both transports:
//! `inline for (.{ StreamsTransport, SocketModel }) |T|`.
//!
//! The protocol: every stream carries one message, a length of 4 octets and that many octets whose
//! values follow from the stream, so the reader checks each one. Each side opens one control stream
//! that never ends. The client opens a stream for each request of the `Plan`, the server answers on
//! it. A request may be cancelled by the client, refused by the server, or answered before it was
//! read. What becomes of a request follows from the plan alone, whatever the transport does.

const std = @import("std");
const transport = @import("transport.zig");
const EarlyData = @import("streams_transport.zig").EarlyData;
const StreamId = transport.StreamId;
const Side = transport.Side;
const Closed = transport.Closed;

pub const max_requests = 24;

/// Codes of RFC 9114 section 8.1.
pub const code = struct {
    pub const no_error = 0x100;
    pub const excessive_load = 0x107;
    pub const rejected = 0x10b;
    pub const cancelled = 0x10c;
};

pub const Request = struct {
    size: u32,
    reply: u32,
    action: enum { answer, cancel, refuse, answer_early } = .answer,
    /// The action happens once this many octets of the request were sent or read.
    at: u32 = 0,
    /// How the server's application reads the request: at once, a little in each turn, or only when
    /// every other request has been read (it waits for something that comes through the connection).
    reader: enum { prompt, slow, waits } = .prompt,
};

pub const Plan = struct {
    requests: []const Request,
    /// This side closes the connection after so many events.
    close: ?struct { side: Side, after: u32 } = null,
    early_data: EarlyData = .none,
    /// Turns before the handshake completes.
    handshake: u32 = 2,
    /// False: octets the application waits with stay in the transport, whatever its caps say.
    follow_rule: bool = true,
    /// Most octets the session keeps itself for one stream.
    hold: u32 = 4096,
    /// Octets a slow reader takes in one turn.
    slice: u32 = 100,

    // what the transport is made with
    stream_buffer: u32 = 2048,
    connection_buffer: u32 = 8192,
    max_streams_bidi: u16 = 100,
    luck: bool = true,
};

pub const Outcome = union(enum) {
    pending,
    /// The whole answer, every octet as it should be.
    complete,
    cancelled,
    reset: u62,
    /// The connection closed first.
    aborted,
};

pub const Report = struct {
    outcomes: [max_requests]Outcome = @splat(.pending),
    /// Nothing moved any more though something was still to be done.
    standstill: bool = false,
    closed: [2]?Closed = @splat(null),
    /// Over every event of both sides, in order.
    trace: u64 = 0,
    /// Requests whose head the server took while `earlyData` said true.
    early: u32 = 0,
    writes_short: u32 = 0,
    opens_refused: u32 = 0,
    /// Streams that gave octets after the close.
    read_after_close: u32 = 0,
    /// How often the server took octets aside instead of leaving them in the transport.
    held: u32 = 0,
    turns: u32 = 0,
};

const Message = struct {
    kind: enum(u8) { request, reply, control },
    index: u32,
    size: u32,

    fn total(m: Message) u64 {
        return @as(u64, m.size) + 4;
    }

    fn octet(m: Message, at: u64) u8 {
        if (at < 4) return @truncate(m.size >> @intCast(8 * (3 - at)));
        return @truncate(at *% 7 +% (at >> 8) *% 13 +% m.index *% 31 +% @backingInt(m.kind));
    }

    fn fill(m: Message, at: u64, out: []u8) []u8 {
        const n: usize = @intCast(@min(out.len, m.total() - at));
        for (out[0..n], at..) |*b, i| b.* = m.octet(i);
        return out[0..n];
    }
};

const Error = error{ OutOfMemory, WrongOctet, MessageCutShort, EventForNoStream, UnexpectedEvent, ShortBorrow, UsableAfterClose };

pub fn Session(comptime T: type) type {
    comptime transport.assertTransport(T);
    return struct {
        const Self = @This();
        const Stream = struct {
            request: ?u32,
            out: ?Message = null,
            sent: u64 = 0,
            finished: bool = false,
            out_over: bool = false,
            /// After a short write: `writable` has to come.
            waiting: bool = false,
            in: Message,
            got: u64 = 0,
            in_over: bool = false,
            readable: bool = false,
            hold: std.ArrayList(u8) = .empty,
            hold_fin: bool = false,
        };

        gpa: std.mem.Allocator,
        side: Side,
        plan: *const Plan,
        report: *Report,
        table: std.AutoArrayHashMapUnmanaged(StreamId, *Stream) = .empty,
        may_open: [2]bool = @splat(true),
        control_sent: bool = false,
        greeted: bool = false,
        next_request: u32 = 0,
        /// Server: requests that need no more reading.
        read: u32 = 0,
        events: u32 = 0,
        closing: bool = false,
        closed: bool = false,
        lent: usize = 0,

        fn deinit(s: *Self) void {
            s.dropAll();
            s.table.deinit(s.gpa);
        }

        fn dropAll(s: *Self) void {
            while (s.table.count() != 0) s.drop(s.table.keys()[s.table.count() - 1]);
        }

        fn drop(s: *Self, id: StreamId) void {
            const st = s.table.fetchSwapRemove(id).?.value;
            st.hold.deinit(s.gpa);
            s.gpa.destroy(st);
        }

        fn add(s: *Self, id: StreamId, st: Stream) error{OutOfMemory}!void {
            const p = try s.gpa.create(Stream);
            errdefer s.gpa.destroy(p);
            p.* = st;
            try s.table.put(s.gpa, id, p);
        }

        /// Forgets the stream when both directions are over: from here on its id is dead.
        fn settle(s: *Self, id: StreamId) void {
            const st = s.table.get(id) orelse return;
            if (st.in_over and st.out_over) s.drop(id);
        }

        fn done(s: *const Self) bool {
            if (!s.greeted) return false;
            for (s.table.values()) |st| if (st.request != null) return false;
            if (s.side == .server) return true;
            for (s.report.outcomes[0..s.plan.requests.len]) |o| if (o == .pending) return false;
            return true;
        }

        fn decide(s: *Self, st: *const Stream, outcome: Outcome) void {
            if (s.side == .server) return;
            const o = &s.report.outcomes[st.request orelse return];
            if (o.* == .pending) o.* = outcome;
        }

        fn handle(s: *Self, t: *T, e: transport.Event) Error!void {
            s.events += 1;
            switch (e) {
                .stream_opened => |dir| while (try t.acceptStream(dir)) |id| {
                    if (dir == .uni) {
                        try s.add(id, .{ .request = null, .out_over = true, .in = control(s.side.peer()) });
                    } else {
                        const i: u32 = @intCast(id.index());
                        try s.add(id, .{ .request = i, .in = .{ .kind = .request, .index = i, .size = s.plan.requests[i].size } });
                        s.report.early += @intFromBool(t.earlyData());
                    }
                },
                .streams_available => |dir| s.may_open[@backingInt(dir)] = true,
                .readable => |id| (s.table.get(id) orelse return error.EventForNoStream).readable = true,
                .writable => |id| (s.table.get(id) orelse return error.EventForNoStream).waiting = false,
                // Both may be on their way when we reset the stream: then it is gone here.
                .stream_done => |id| if (s.table.get(id)) |st| {
                    if (!st.finished) return error.UnexpectedEvent;
                    st.out_over = true;
                    s.settle(id);
                },
                .stop_sending => |x| if (s.table.get(x.id)) |st| {
                    st.out_over = true;
                    s.settle(x.id);
                },
                .stream_reset => |x| {
                    const st = s.table.get(x.id) orelse return error.EventForNoStream;
                    if (st.in_over) return error.UnexpectedEvent;
                    s.decide(st, .{ .reset = x.code });
                    s.endReading(st);
                    // Our direction is still open: only we can end it.
                    if (!st.out_over) t.reset(x.id, code.cancelled);
                    st.out_over = true;
                    s.settle(x.id);
                },
                .early_data_rejected => {
                    s.dropAll();
                    s.may_open = @splat(true);
                    s.control_sent = false;
                    s.greeted = false;
                    s.next_request = 0;
                    s.report.outcomes = @splat(.pending);
                },
                .closed => |c| {
                    s.report.closed[@backingInt(s.side)] = c;
                    s.closed = true;
                    // What came whole before the close still counts.
                    for (s.table.keys(), s.table.values()) |id, st| {
                        if (!st.in_over) {
                            const before = st.got;
                            if (st.hold.items.len == 0) _ = try s.take(t, id, st, std.math.maxInt(usize));
                            if (st.got != before) s.report.read_after_close += 1;
                        }
                        s.decide(st, .aborted);
                    }
                    if (t.write(StreamId.init(s.side, .uni, 0), "x")) |_| return error.UsableAfterClose else |_| {}
                    if (t.openStream(.bidi)) |_| return error.UsableAfterClose else |_| {}
                    if (t.event() != null) return error.UsableAfterClose;
                    s.dropAll();
                },
            }
        }

        fn control(side: Side) Message {
            return .{ .kind = .control, .index = @backingInt(side), .size = 40 };
        }

        /// One turn after the events. True when anything was done.
        fn work(s: *Self, t: *T) Error!bool {
            if (s.closed or s.closing) return false;
            if (s.plan.close) |c| if (c.side == s.side and s.events >= c.after) {
                t.close(code.no_error, "done");
                s.closing = true;
                return true;
            };
            var progress = try s.open(t);
            var i = s.table.count();
            while (i != 0) {
                i -= 1;
                const id = s.table.keys()[i];
                const st = s.table.values()[i];
                if (try s.receive(t, id, st)) progress = true;
                if (try s.send(t, id, st)) progress = true;
                s.settle(id);
            }
            return progress;
        }

        fn open(s: *Self, t: *T) Error!bool {
            var progress = false;
            if (!s.control_sent and s.may_open[1]) if (try s.tryOpen(t, .uni)) |id| {
                try s.add(id, .{ .request = null, .out = control(s.side), .in = undefined, .in_over = true });
                s.control_sent = true;
                progress = true;
            };
            if (s.side == .server) return progress;
            while (s.next_request < s.plan.requests.len and s.may_open[0]) {
                const id = try s.tryOpen(t, .bidi) orelse break;
                const i = s.next_request;
                const r = s.plan.requests[i];
                try s.add(id, .{
                    .request = i,
                    .out = .{ .kind = .request, .index = i, .size = r.size },
                    .in = .{ .kind = .reply, .index = i, .size = r.reply },
                });
                t.setPriority(id, .{ .urgency = @intCast(i % 8), .incremental = i % 3 == 0 });
                s.next_request += 1;
                progress = true;
            }
            return progress;
        }

        fn tryOpen(s: *Self, t: *T, dir: transport.Dir) Error!?StreamId {
            return t.openStream(dir) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StreamLimit => {
                    s.report.opens_refused += 1;
                    s.may_open[@backingInt(dir)] = false;
                    return null;
                },
                // Its event is on the way.
                error.Closed => return null,
            };
        }

        fn receive(s: *Self, t: *T, id: StreamId, st: *Stream) Error!bool {
            if (st.in_over) return false;
            const i = st.request orelse {
                return st.readable and try s.take(t, id, st, std.math.maxInt(usize));
            };
            const r = s.plan.requests[i];
            if (s.side == .client) return st.readable and try s.take(t, id, st, std.math.maxInt(usize));
            switch (r.reader) {
                .prompt => return st.readable and try s.take(t, id, st, std.math.maxInt(usize)),
                // Its octets stay in the transport, whatever that holds up: it needs nothing from
                // there to go on.
                .slow => return st.readable and try s.take(t, id, st, s.plan.slice),
                .waits => {
                    if (s.read + 1 < s.plan.requests.len) {
                        // The rule for a transport without back-pressure per stream: what we wait
                        // for has to pass, so these octets may not stay there.
                        if (T.caps.per_stream_backpressure or !s.plan.follow_rule or !st.readable) return false;
                        return s.takeAside(t, id, st);
                    }
                    if (st.hold.items.len != 0 or st.hold_fin) {
                        try s.check(st, st.hold.items);
                        st.hold.clearRetainingCapacity();
                        if (st.hold_fin) try s.whole(t, id, st);
                        return true;
                    }
                    return st.readable and try s.take(t, id, st, std.math.maxInt(usize));
                },
            }
        }

        /// Reads up to `most` octets. `readable` stays set when there may be more.
        fn take(s: *Self, t: *T, id: StreamId, st: *Stream, most: usize) Error!bool {
            var left = most;
            var progress = false;
            while (left != 0) {
                if (s.side == .server and st.request != null and !s.closed) {
                    const r = s.plan.requests[st.request.?];
                    if (st.got >= r.at) switch (r.action) {
                        .refuse, .answer_early => {
                            t.stopSending(id, if (r.action == .refuse) code.rejected else code.no_error);
                            s.endReading(st);
                            s.answer(t, id, st);
                            return true;
                        },
                        .answer, .cancel => {},
                    };
                }
                const got = t.peek(id) catch {
                    // Reset: the event says so. Unknown: only a close can do that to an open stream.
                    st.readable = false;
                    return progress;
                };
                if (got.bytes.len == 0 and !got.fin) {
                    st.readable = false;
                    return progress;
                }
                const n = @min(got.bytes.len, left);
                try s.check(st, got.bytes[0..n]);
                left -= n;
                t.consume(id, n);
                progress = true;
                if (got.fin and n == got.bytes.len) {
                    try s.whole(t, id, st);
                    return true;
                }
            }
            return progress;
        }

        /// Moves what arrived into our own memory, or gives the stream up when that is full.
        fn takeAside(s: *Self, t: *T, id: StreamId, st: *Stream) Error!bool {
            while (true) {
                const got = t.peek(id) catch return false;
                if (got.bytes.len == 0 and !got.fin) {
                    st.readable = false;
                    return true;
                }
                if (st.hold.items.len + got.bytes.len > s.plan.hold) {
                    t.stopSending(id, code.excessive_load);
                    s.endReading(st);
                    t.reset(id, code.excessive_load);
                    st.out_over = true;
                    return true;
                }
                try st.hold.appendSlice(s.gpa, got.bytes);
                s.report.held += 1;
                t.consume(id, got.bytes.len);
                if (got.fin) {
                    st.hold_fin = true;
                    st.readable = false;
                    return true;
                }
            }
        }

        fn check(s: *Self, st: *Stream, bytes: []const u8) Error!void {
            for (bytes, st.got..) |b, at| {
                if (at >= st.in.total() or b != st.in.octet(at)) return error.WrongOctet;
            }
            st.got += bytes.len;
            if (st.request == null and st.got == st.in.total()) s.greeted = true;
        }

        fn endReading(s: *Self, st: *Stream) void {
            st.in_over = true;
            st.readable = false;
            s.read += 1;
        }

        fn whole(s: *Self, t: *T, id: StreamId, st: *Stream) Error!void {
            if (st.got != st.in.total()) return error.MessageCutShort;
            s.endReading(st);
            s.decide(st, .complete);
            if (s.side == .server and !s.closed) s.answer(t, id, st);
        }

        fn answer(s: *Self, t: *T, id: StreamId, st: *Stream) void {
            const i = st.request.?;
            const r = s.plan.requests[i];
            if (st.out_over) return;
            if (r.action == .refuse) {
                t.reset(id, code.rejected);
                st.out_over = true;
            } else st.out = .{ .kind = .reply, .index = i, .size = r.reply };
        }

        fn send(s: *Self, t: *T, id: StreamId, st: *Stream) Error!bool {
            const m = st.out orelse return false;
            if (st.out_over or st.waiting or st.finished) return false;
            var progress = false;
            while (true) {
                if (s.side == .client) if (st.request) |i| {
                    const r = s.plan.requests[i];
                    if (r.action == .cancel and st.sent >= r.at) {
                        t.reset(id, code.cancelled);
                        t.stopSending(id, code.cancelled);
                        s.decide(st, .cancelled);
                        st.out_over = true;
                        st.in_over = true;
                        return true;
                    }
                };
                if (st.sent == m.total()) {
                    if (st.request == null) {
                        st.out = null; // a control stream does not end
                        return progress;
                    }
                    t.finish(id) catch return progress;
                    st.finished = true;
                    return true;
                }
                var chunk: [300]u8 = undefined;
                const bytes = m.fill(st.sent, &chunk);
                const n = s.pass(t, id, bytes, st.sent) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.ShortBorrow => return error.ShortBorrow,
                    // The event says why.
                    error.Stopped, error.UnknownStream, error.Finished => return progress,
                };
                st.sent += n;
                if (n != 0) progress = true;
                if (n < bytes.len) {
                    st.waiting = true;
                    s.report.writes_short += 1;
                    return progress;
                }
            }
        }

        /// Every other piece without a copy, where the transport can.
        fn pass(s: *Self, t: *T, id: StreamId, bytes: []const u8, at: u64) (transport.WriteError || error{ShortBorrow})!usize {
            if (T.caps.borrowed_write) if (at / 300 % 2 == 1) {
                const copy = try s.gpa.dupe(u8, bytes);
                errdefer s.gpa.free(copy);
                const n = try t.writeBorrowed(id, copy, .{ .ctx = s, .func = giveBack });
                if (n != copy.len) return error.ShortBorrow;
                s.lent += 1;
                return n;
            };
            return t.write(id, bytes);
        }

        fn giveBack(ctx: ?*anyopaque, bytes: []const u8) void {
            const s: *Self = @ptrCast(@alignCast(ctx.?));
            s.lent -= 1;
            s.gpa.free(bytes);
        }
    };
}

/// Runs the plan to its end. An error is a defect of the session or of the transport, or lack of
/// memory; a connection that closed or stands still is told in the report.
pub fn run(comptime T: type, gpa: std.mem.Allocator, seed: u64, plan: Plan) !Report {
    var report: Report = .{};
    var hash: std.hash.Wyhash = .init(0);
    var pair: T.Pair = undefined;
    var config: T.Config = .{
        .stream_buffer = plan.stream_buffer,
        .connection_buffer = plan.connection_buffer,
        .max_streams_bidi = plan.max_streams_bidi,
        .early_data = plan.early_data,
    };
    if (@hasField(T.Config, "luck")) config.luck = plan.luck;
    try pair.init(gpa, seed, config);
    var client: Session(T) = .{ .gpa = gpa, .side = .client, .plan = &plan, .report = &report };
    var server: Session(T) = .{ .gpa = gpa, .side = .server, .plan = &plan, .report = &report };
    {
        // The transport gives back what it borrowed, then the sessions go.
        defer {
            client.deinit();
            server.deinit();
        }
        defer pair.deinit();
        var handshake = plan.early_data != .none;
        while (true) {
            report.turns += 1;
            var progress = false;
            inline for (.{ .{ &client, &pair.client }, .{ &server, &pair.server } }) |end| {
                const s, const t = end;
                while (t.event()) |e| {
                    progress = true;
                    hash.update(@tagName(e));
                    switch (e) {
                        .readable, .writable, .stream_done => |id| hash.update(std.mem.asBytes(&@as(u64, @backingInt(id)))),
                        else => {},
                    }
                    try s.handle(t, e);
                    if (e == .closed) break;
                }
                if (try s.work(t)) progress = true;
            }
            if (pair.step()) progress = true;
            if (handshake and (!progress or report.turns >= plan.handshake)) {
                handshake = false;
                pair.completeHandshake();
                progress = true;
            }
            if (!progress) break;
            if (report.turns > 1_000_000) return error.NeverEnds;
        }
        const over = client.closed or server.closed;
        if (over and !(client.closed and server.closed)) return error.CloseNotSeen;
        report.standstill = !over and !(client.done() and server.done());
        inline for (.{ &pair.client, &pair.server }) |t| {
            if (t.misused()) |what| {
                std.debug.print("misuse: {s}\n", .{what});
                return error.Misuse;
            }
            // The two control streams are all that is left.
            if (!over and !report.standstill and t.live() != 2) return error.StreamsLeft;
        }
    }
    if (client.lent != 0 or server.lent != 0) return error.NotGivenBack;
    report.trace = hash.final();
    return report;
}
