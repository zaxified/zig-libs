// SPDX-License-Identifier: MIT

//! Test only: two ends over either test transport. An end is a session, or "raw": the transport
//! itself, with which a test writes what no session of ours would. What happens is written down.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const transport = @import("transport.zig");
const session = @import("session.zig");
const qpack = @import("qpack");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const SocketModel = @import("socket_model.zig").SocketModel;

pub const both = .{ StreamsTransport, SocketModel };
pub const StreamId = transport.StreamId;
pub const Side = transport.Side;
pub const Field = qpack.Field;

pub fn field(name: []const u8, value: []const u8) Field {
    return .{ .name = name, .value = value };
}

pub const get = [_]Field{ field(":method", "GET"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/") };
pub const post = [_]Field{ field(":method", "POST"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/up") };
pub const ok = [_]Field{field(":status", "200")};

/// A stream as one end saw it.
pub const Seen = struct {
    heads: u32 = 0,
    /// The datagrams of it, '|' behind each.
    datagrams: std.ArrayList(u8) = .empty,
    /// "name: value\n" of every head and trailer section.
    fields: std.ArrayList(u8) = .empty,
    body: std.ArrayList(u8) = .empty,
    head_end: bool = false,
    early: bool = false,
    trailers: bool = false,
    /// Where the trailers begin in `fields`.
    head_len: usize = 0,
    ended: bool = false,
    delivered: bool = false,
    writable: u32 = 0,
    too_large: bool = false,
    reset: ?u62 = null,
    stopped: ?u62 = null,
    abandoned: ?u62 = null,
    failed: ?u62 = null,
    fault: ?http.Server.RefusedError = null,

    fn deinit(s: *Seen, gpa: std.mem.Allocator) void {
        s.fields.deinit(gpa);
        s.body.deinit(gpa);
        s.datagrams.deinit(gpa);
    }
};

/// A stream as a raw end saw it.
pub const Raw = struct {
    octets: std.ArrayList(u8) = .empty,
    fin: bool = false,
    reset: ?u62 = null,
    stopped: ?u62 = null,
};

pub fn Harness(comptime T: type) type {
    return struct {
        const Self = @This();
        pub const Session = session.Session(T);

        pub const End = struct {
            session: ?Session = null,
            streams: std.AutoArrayHashMapUnmanaged(StreamId, Seen) = .empty,
            raw: std.AutoArrayHashMapUnmanaged(StreamId, Raw) = .empty,
            /// The names of the events, in order.
            log: std.ArrayList(u8) = .empty,
            /// `readBody` is called on `.body`, and again every turn with `slow`.
            read: bool = true,
            /// Octets read of one stream in one turn. 0: all.
            slow: usize = 0,
            /// A raw end leaves what arrives.
            deaf: bool = false,
            /// Somebody else drives this end.
            outside: bool = false,
            settings: ?session.PeerSettings = null,
            goaway: ?u62 = null,
            can_request: u32 = 0,
            rejected: bool = false,
            /// Of a session: cause and code. Of a raw end: cause.
            closed: ?transport.Closed = null,
            code: ?u62 = null,
        };

        gpa: std.mem.Allocator,
        pair: T.Pair,
        ends: [2]End,
        now: u64 = 0,
        /// How far one round takes the clock.
        tick: u64 = std.time.ns_per_ms,

        pub const Setup = struct {
            client: ?session.Limits = .{},
            server: ?session.Limits = .{},
            /// Gives the sessions another allocator than the harness.
            session_gpa: ?std.mem.Allocator = null,
            seed: u64 = 1,
            config: T.Config = .{},
        };

        pub fn init(h: *Self, gpa: std.mem.Allocator, setup: Setup) !void {
            h.gpa = gpa;
            h.now = 0;
            h.tick = std.time.ns_per_ms;
            h.ends = .{ .{}, .{} };
            try h.pair.init(gpa, setup.seed, setup.config);
            const inner = setup.session_gpa orelse gpa;
            if (setup.client) |l| h.ends[0].session = .init(inner, .client, l);
            if (setup.server) |l| h.ends[1].session = .init(inner, .server, l);
        }

        pub fn deinit(h: *Self) void {
            h.pair.deinit();
            for (&h.ends) |*e| {
                if (e.session) |*own| own.deinit();
                for (e.streams.values()) |*v| v.deinit(h.gpa);
                for (e.raw.values()) |*v| v.octets.deinit(h.gpa);
                e.streams.deinit(h.gpa);
                e.raw.deinit(h.gpa);
                e.log.deinit(h.gpa);
            }
        }

        pub fn end(h: *Self, side: Side) *End {
            return &h.ends[@backingInt(side)];
        }

        pub fn t(h: *Self, side: Side) *T {
            return if (side == .client) &h.pair.client else &h.pair.server;
        }

        pub fn ses(h: *Self, side: Side) *Session {
            return &h.ends[@backingInt(side)].session.?;
        }

        pub fn seen(h: *Self, side: Side, id: StreamId) *Seen {
            const got = h.end(side).streams.getOrPut(h.gpa, id) catch @panic("memory");
            if (!got.found_existing) got.value_ptr.* = .{};
            return got.value_ptr;
        }

        pub fn raw(h: *Self, side: Side, id: StreamId) *Raw {
            const got = h.end(side).raw.getOrPut(h.gpa, id) catch @panic("memory");
            if (!got.found_existing) got.value_ptr.* = .{};
            return got.value_ptr;
        }

        fn addFields(h: *Self, to: *std.ArrayList(u8), list: qpack.HeaderList) !void {
            for (list.fields) |f| {
                try to.appendSlice(h.gpa, f.name);
                try to.appendSlice(h.gpa, ": ");
                try to.appendSlice(h.gpa, f.value);
                try to.append(h.gpa, '\n');
            }
        }

        fn read(h: *Self, side: Side, id: StreamId) !bool {
            var buf: [700]u8 = undefined;
            const e = h.end(side);
            var left: usize = if (e.slow == 0) std.math.maxInt(usize) else e.slow;
            var progress = false;
            while (left != 0) {
                const n = h.ses(side).readBody(h.t(side), id, buf[0..@min(buf.len, left)], h.now) catch return progress;
                if (n == 0) break;
                try h.seen(side, id).body.appendSlice(h.gpa, buf[0..n]);
                left -= n;
                progress = true;
            }
            return progress;
        }

        fn take(h: *Self, side: Side, event: Session.Event) !void {
            const e = h.end(side);
            try e.log.appendSlice(h.gpa, @tagName(event));
            try e.log.append(h.gpa, ' ');
            switch (event) {
                .settings => |v| e.settings = v,
                .head => |v| {
                    var list = v.fields;
                    defer list.deinit(e.session.?.gpa);
                    const x = h.seen(side, v.id);
                    x.heads += 1;
                    x.head_end = v.end;
                    x.early = v.early;
                    try h.addFields(&x.fields, list);
                    x.head_len = x.fields.items.len;
                },
                .trailers => |v| {
                    var list = v.fields;
                    defer list.deinit(e.session.?.gpa);
                    const x = h.seen(side, v.id);
                    x.trailers = true;
                    try h.addFields(&x.fields, list);
                },
                .head_too_large => |id| h.seen(side, id).too_large = true,
                .body => |id| {
                    _ = h.seen(side, id);
                    if (e.read) _ = try h.read(side, id);
                },
                .end => |id| h.seen(side, id).ended = true,
                .writable => |id| h.seen(side, id).writable += 1,
                .delivered => |id| h.seen(side, id).delivered = true,
                .reset => |v| h.seen(side, v.id).reset = v.code,
                .stopped => |v| h.seen(side, v.id).stopped = v.code,
                .read_abandoned => |v| h.seen(side, v.id).abandoned = v.code,
                .failed => |v| h.seen(side, v.id).failed = v.code,
                .request_fault => |v| h.seen(side, v.id).fault = v.why,
                .can_request => e.can_request += 1,
                .datagram => |v| {
                    const x = h.seen(side, v.id);
                    try x.datagrams.appendSlice(h.gpa, v.payload);
                    try x.datagrams.append(h.gpa, '|');
                },
                .goaway => |v| e.goaway = v,
                .early_data_rejected => e.rejected = true,
                .closed => |v| {
                    e.closed = v.cause;
                    e.code = v.code;
                },
            }
        }

        fn rawEvent(h: *Self, side: Side, event: transport.Event) !void {
            const e = h.end(side);
            const q = h.t(side);
            switch (event) {
                .stream_opened => |dir| while (try q.acceptStream(dir)) |id| {
                    _ = h.raw(side, id);
                },
                .stream_reset => |v| h.raw(side, v.id).reset = v.code,
                .stop_sending => |v| h.raw(side, v.id).stopped = v.code,
                .closed => |c| e.closed = c,
                else => {},
            }
        }

        fn drain(h: *Self, side: Side) !bool {
            const e = h.end(side);
            if (e.deaf) return false;
            const q = h.t(side);
            var progress = false;
            for (e.raw.keys(), e.raw.values()) |id, *r| {
                while (!r.fin and r.reset == null) {
                    // Our own unidirectional stream has nothing to read.
                    if (id.dir() == .uni and id.initiator() == side) break;
                    const got = q.peek(id) catch break;
                    if (got.bytes.len == 0 and !got.fin) break;
                    try r.octets.appendSlice(h.gpa, got.bytes);
                    r.fin = got.fin;
                    q.consume(id, got.bytes.len);
                    progress = true;
                }
            }
            return progress;
        }

        /// One end takes what its transport has. False: nothing.
        pub fn serve(h: *Self, side: Side) !bool {
            const e = h.end(side);
            const q = h.t(side);
            if (e.outside) return false;
            var progress = false;
            if (e.session) |*own| {
                // Both loops until neither has anything: what the session consumed may let the
                // transport say more.
                var rounds: u32 = 0;
                var portion = false;
                while (rounds < 1000) : (rounds += 1) {
                    var more = false;
                    while (q.event()) |ev| {
                        more = true;
                        progress = true;
                        own.handle(q, ev, h.now);
                    }
                    if (!more and !portion and rounds != 0) break;
                    portion = false;
                    var told: u32 = 0;
                    while (own.next(q, h.now)) |ev| {
                        progress = true;
                        try h.take(side, ev);
                        // A session that tells the same again and again must not hang a test.
                        told += 1;
                        if (told > 10_000) return error.EventsNeverEnd;
                    }
                    if (e.read and e.slow != 0) {
                        // One portion a turn, after the events.
                        // By index: `seen` may move the map, also for an id it has.
                        if (rounds == 0) for (0..e.streams.count()) |i| {
                            if (try h.read(side, e.streams.keys()[i])) {
                                progress = true;
                                portion = true;
                            }
                        };
                    }
                }
            } else {
                while (q.event()) |ev| {
                    progress = true;
                    try h.rawEvent(side, ev);
                }
                if (try h.drain(side)) progress = true;
            }
            return progress;
        }

        /// One round of both ends. False: nothing moved.
        pub fn turn(h: *Self) !bool {
            var progress = false;
            h.now += h.tick;
            for ([_]Side{ .client, .server }) |side| {
                if (try h.serve(side)) progress = true;
            }
            if (h.pair.step()) progress = true;
            return progress;
        }

        pub fn run(h: *Self) !void {
            // Several idle turns: what one end did last reaches the other in the next.
            var idle: u32 = 0;
            for (0..200_000) |_| {
                idle = if (try h.turn()) 0 else idle + 1;
                if (idle == 3) return;
            }
            return error.NeverEnds;
        }

        /// Moves octets and serves one side only: the other side's session is not called.
        pub fn only(h: *Self, side: Side) !void {
            const q = h.t(side);
            for (0..100) |_| {
                _ = h.pair.step();
                if (h.end(side).session == null) {
                    while (q.event()) |ev| try h.rawEvent(side, ev);
                    _ = try h.drain(side);
                    continue;
                }
                while (q.event()) |ev| h.ses(side).handle(q, ev, h.now);
                var told: u32 = 0;
                while (h.ses(side).next(q, h.now)) |ev| {
                    try h.take(side, ev);
                    told += 1;
                    if (told > 10_000) return error.EventsNeverEnd;
                }
            }
        }

        /// Lets `ns` pass, then runs.
        pub fn wait(h: *Self, ns: u64) !void {
            h.now += ns;
            try h.run();
        }

        pub fn blameless(h: *Self) !void {
            for ([_]Side{ .client, .server }) |side| {
                if (h.t(side).misused()) |m| {
                    std.debug.print("misuse: {s}\n", .{m});
                    return error.Misuse;
                }
            }
        }

        /// A session sends all of `bytes`, as long as it takes.
        pub fn sendAll(h: *Self, side: Side, id: StreamId, bytes: []const u8, fin: bool) !void {
            var at: usize = 0;
            for (0..200_000) |_| {
                at += try h.ses(side).sendData(h.t(side), id, bytes[at..], fin, h.now);
                if (at == bytes.len) return;
                _ = try h.turn();
            }
            return error.NeverSends;
        }

        // ── a raw end ───────────────────────────────────────────────────────

        pub fn open(h: *Self, side: Side, dir: transport.Dir) !StreamId {
            const id = try h.t(side).openStream(dir);
            _ = h.raw(side, id);
            return id;
        }

        /// Writes all of `bytes`, running the ends as long as the transport does not take them. A
        /// stream that was stopped or a connection that closed takes what it takes.
        pub fn write(h: *Self, side: Side, id: StreamId, bytes: []const u8) !void {
            var at: usize = 0;
            var idle: u32 = 0;
            while (at < bytes.len) {
                const n = h.t(side).write(id, bytes[at..]) catch return;
                at += n;
                if (n != 0) idle = 0 else idle += 1;
                if (idle > 200) return;
                if (at < bytes.len) _ = try h.turn();
            }
        }

        pub fn finish(h: *Self, side: Side, id: StreamId) void {
            h.t(side).finish(id) catch {};
        }

        /// A unidirectional stream that begins with `bytes`.
        pub fn uni(h: *Self, side: Side, bytes: []const u8) !StreamId {
            const id = try h.open(side, .uni);
            try h.write(side, id, bytes);
            return id;
        }

        /// The control stream of a raw end, with empty SETTINGS.
        pub fn control(h: *Self, side: Side) !StreamId {
            return h.uni(side, "\x00\x04\x00");
        }
    };
}

/// A HEADERS frame of `fields`, the static table only.
pub fn headersFrame(out: *std.ArrayList(u8), gpa: std.mem.Allocator, fields: []const Field) !void {
    var encoder: qpack.Encoder = .init(gpa, .{ .policy = .static_only });
    defer encoder.deinit();
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var instructions: std.ArrayList(u8) = .empty;
    defer instructions.deinit(gpa);
    try encoder.encodeSection(0, fields, &body, &instructions);
    try frameOf(out, gpa, 0x01, body.items);
}

pub fn frameOf(out: *std.ArrayList(u8), gpa: std.mem.Allocator, frame_type: u62, payload: []const u8) !void {
    var header: [16]u8 = undefined;
    try out.appendSlice(gpa, @import("frame.zig").writeHeader(&header, frame_type, payload.len));
    try out.appendSlice(gpa, payload);
}
