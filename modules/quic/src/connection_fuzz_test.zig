// SPDX-License-Identifier: MIT

//! Fuzz harness for `connection` (`QUIC_FUZZ=<runs>[,<first seed>]`, see `fuzz_test.zig`):
//! - `quic-connection`: two ends with real TLS over a network that loses, repeats, reorders, cuts and
//!   damages, a clock that jumps, two applications, and in part of the runs a peer that puts frames of
//!   any kind behind its real keys, or an allocator that gives out. Both ends call `migrate`, `probe` and
//!   `abandonMigration` at any time. In part of them the client's address
//!   changes at any time, somebody copies its datagrams and sends them from elsewhere, and the path carries
//!   less than it did, or marks and bleaches ECN. After each step the sums of
//!   recovery agree, a server keeps to its limit for each address, memory stays in its bound
//!   and something is always waited for. While both ends are honest neither finds a fault in the other, every octet
//!   arrives as it was written, and after the last fault everything written arrives. At the end both
//!   are over, with one `closed` each.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const quic = @import("root.zig");
const Neighbours = @import("sim/neighbours.zig").Neighbours;
const real = @import("sim/real.zig");
const book = @import("sim/book.zig");
const duo = @import("sim/duo.zig");
const proof = @import("sim/proof.zig");
const Counting = @import("sim/rig.zig").Counting;
const connection = @import("connection.zig");
const frame = @import("frame.zig");
const keys = @import("keys.zig");
const api = @import("sim/api.zig");
const Address = quic.Address;
const Connection = connection.Connection;
const StreamId = quic.StreamId;
const ms = duo.ms;

const Label = enum {
    connected,
    resumed,
    early_accepted,
    early_rejected,
    hello_retry,
    client_auth,
    key_update,
    lost,
    repeated,
    reordered,
    damaged,
    noise,
    forged,
    all_arrived,
    lent,
    moved,
    moved_at_will,
    stray,
    copied,
    followed,
    path_validated,
    path_failed,
    path_refused,
    too_wide,
    larger,
    probe_lost,
    black_hole,
    marked,
    closed_here,
    idle_timeout,
    handshake_timeout,
    no_memory,
    flow_control_error,
    stream_limit_error,
    stream_state_error,
    final_size_error,
    frame_encoding_error,
    connection_id_limit_error,
    protocol_violation,
    crypto_buffer_exceeded,
    key_update_error,
    tls_alert,
    datagram_sent,
    datagram_refused,
    datagram_taken,
    migrated,
    migrate_refused,
    abandoned,
    migration_proved,
    migration_failed,
    looked,
    look_refused,
    look_proved,
    look_failed,
};
var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(l: Label) void {
    counts[@backingInt(l)] += 1;
    switch (l) {
        inline else => |x| fuzz_driver.hit(@tagName(x)),
    }
}

/// `QUIC_FUZZ_TRACE=1` with `QUIC_FUZZ_SHRINK=<seed>`: what the smallest input does.
fn trace(comptime fmt: []const u8, args: anytype) void {
    if (testkit.getEnv("QUIC_FUZZ_TRACE") != null) std.debug.print("    " ++ fmt ++ "\n", args);
}

/// More than any end may hold with the windows used here.
const max_live = 1 << 20;

fn octet(id: StreamId, at: u64) u8 {
    return @truncate(at *% 31 +% at / 256 +% @as(u64, @backingInt(id)) *% 7);
}

/// What one end wrote to and read from a stream.
const Track = struct {
    id: StreamId,
    written: u64 = 0,
    read: u64 = 0,
    /// What this end writes was reset, or the other does not want it: it does not have to arrive.
    cut_out: bool = false,
    /// The same for what it reads. The two directions end apart: an end that has nothing to say any more
    /// still reads, or it holds the credit of the connection.
    cut_in: bool = false,
    fin: bool = false,
};

const End = struct {
    tracks: [48]Track = undefined,
    n: usize = 0,
    closed: bool = false,

    fn track(e: *End, id: StreamId) ?*Track {
        for (e.tracks[0..e.n]) |*t| if (t.id == id) return t;
        if (e.n == e.tracks.len) return null;
        e.tracks[e.n] = .{ .id = id };
        e.n += 1;
        return &e.tracks[e.n - 1];
    }
};

/// Where the client is seen: three ports of one host, and three other hosts. What is sent there arrives
/// while it is the client's address.
const homes = [_]Address{ api.address(100, 50000), api.address(100, 50001), api.address(100, 50002), api.address(101, 50000), api.address(102, 50000), six(7, false) };
/// Whose address somebody else writes on datagrams. Nobody there ever answers.
const victims = [_]Address{ api.address(230, 4444), api.address(230, 4445), six(4444, false), six(4444, true) };

/// Of IPv6, or of IPv4 as a socket for both families writes it.
fn six(port: u16, mapped: bool) Address {
    var a: Address = .{ .ip6 = .{ .bytes = @splat(0), .port = port } };
    if (mapped) a.ip6.bytes[10..].* = .{ 0xff, 0xff, 192, 0, 2, 9 } else a.ip6.bytes[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
    return a;
}

/// Octets that came from one address, and that went there while it was not proved: of payloads, and with a factor
/// below 3 with their headers.
const Account = struct {
    in: u64 = 0,
    out: u64 = 0,
    /// The client was there and has read what only an address can answer that receives: a PATH_CHALLENGE, or a datagram of the
    /// handshake. What the server believes is not asked, or a proof it only imagines would pass.
    read: bool = false,
};

const Run = struct {
    d: *duo.Duo,
    ends: [2]End = .{ .{}, .{} },
    failing: [2]std.testing.FailingAllocator,
    count: [2]Counting,
    /// Frames of any kind are sent; the allocator may fail.
    hostile: bool,
    starving: bool,
    lent: usize = 0,
    accounts: [homes.len + victims.len]Account = @splat(.{}),
    /// `connection.Options.unproved_factor` of the server.
    factor: u8,
    /// The server's handshake was over once: from then on only a PATH_CHALLENGE asks.
    settled: bool = false,
    /// The client's address changes; its datagrams are copied.
    moving: bool = false,
    /// The label of the client's path before the step, as `migrate` was given it.
    label: Address = undefined,
    /// The largest UDP payload that passes.
    width: usize = 65535,
    ecn: enum { kept, bleached, some_marked, all_marked } = .kept,

    fn end(r: *Run, side: u1) *Connection {
        return r.d.ends[side].c;
    }

    /// Of IP and UDP, where they count.
    fn headers(r: *const Run, a: *const Address) u64 {
        return if (r.factor == 3) 0 else book.headers(a);
    }

    fn account(r: *Run, a: *const Address) !*Account {
        for (homes ++ victims, &r.accounts) |x, *y| if (x.eql(a)) return y;
        return error.UnknownAddress;
    }

    // ── the network ─────────────────────────────────────────────────────

    fn send(r: *Run, src: anytype, from: u1) !void {
        const d = r.d;
        const c = r.end(from);
        var rounds: usize = 0;
        while (try proof.transmit(c, d.now, d.out[0 .. 1200 * (1 + src.index(12))], @intCast(1 + src.index(12)))) |t| {
            if (t.len == 0 or t.segment_size > c.config.max_datagram or t.len > d.out.len) return error.BadTransmit;
            var at: usize = 0;
            while (at < t.len) : (at += t.segment_size) {
                const bytes = try d.gpa.dupe(u8, d.out[at..@min(t.len, at + t.segment_size)]);
                errdefer d.gpa.free(bytes);
                trace("{d} ms: {d} sends {d} octets, first {x}, to {f}", .{ d.now / ms, from, bytes.len, bytes[0], t.remote });
                try d.queue[from ^ 1].append(d.gpa, .{ .bytes = bytes, .ecn = t.ecn, .outside = if (from == 0) d.outside else t.remote });
            }
            if (from == 1) {
                const a = try r.account(&t.remote);
                r.settled = r.settled or c.state == .confirmed;
                if (!a.read) a.out += t.len + r.headers(&t.remote) * (std.math.divCeil(usize, t.len, t.segment_size) catch unreachable);
                if (a.out > r.factor * a.in) {
                    std.debug.print("{f}: {d} octets in, {d} out; the server is at {f} ({s}) and counts {d} and {d}, {t}\n", .{ t.remote, a.in, a.out, c.path.remote, if (c.path.validated) "proved" else "not proved", c.path.received, c.path.sent, c.state });
                    return error.Amplification;
                }
            }
            rounds += 1;
            if (rounds > 2000) return error.TransmitDoesNotEnd;
        }
    }

    /// `outside`: the address of the client on it.
    fn arrive(r: *Run, to: u1, bytes: []u8, outside: Address, ecn: quic.Ecn) !void {
        if (to == 1) (try r.account(&outside)).in += bytes.len + r.headers(&outside);
        trace("{d} ms: {d} gets {d} octets, first {x}, with the client at {f}", .{ r.d.now / ms, to, bytes.len, if (bytes.len == 0) 0 else bytes[0], outside });
        const e = &r.d.ends[to];
        // What was sent to the address of the path to return to comes in there.
        const own = if (to == 0 and r.former(&outside)) outside else e.c.path.local;
        e.receive(r.d.now, .{ .local = own, .remote = if (to == 1) outside else e.c.path.remote, .ecn = ecn, .bytes = bytes });
        try r.cids(to);
    }

    fn former(r: *Run, a: *const Address) bool {
        const c = r.end(0);
        const s = c.side_paths orelse return false;
        const p = &(s.slots[s.fallback orelse return false] orelse return false);
        return p.local.eql(a);
    }

    fn cids(r: *Run, side: u1) !void {
        // `Subject.receive` answered already.
        if (r.end(side).cidRequest()) |_| if (r.end(side).local_cid.len != 0) return error.CidRequestLeft;
    }

    /// One datagram on its way: arrives, twice, damaged, or not at all.
    fn deliver(r: *Run, src: anytype, to: u1, clean: bool) !void {
        const d = r.d;
        const q = &d.queue[to];
        if (q.items.len == 0) return;
        const i = if (clean or src.index(4) != 0) 0 else src.index(q.items.len);
        if (i != 0) mark(.reordered);
        const x = q.orderedRemove(i);
        defer d.gpa.free(x.bytes);
        if (to == 0 and !x.outside.eql(&d.outside) and !r.former(&x.outside)) return mark(.stray);
        const c = r.end(0);
        const question = r.questions();
        const packets = c.stats.packets_received;
        defer if (to == 0) r.hears(&x.outside, question, packets);
        if (x.bytes.len > r.width) return mark(.too_wide);
        const ecn: quic.Ecn = if (x.ecn == .not_ect) .not_ect else switch (r.ecn) {
            .kept => x.ecn,
            .bleached => .not_ect,
            .some_marked => if (src.index(4) == 0) .ce else x.ecn,
            .all_marked => .ce,
        };
        if (ecn == .ce) mark(.marked);
        // Somebody reads what the client sends, and is faster half the time.
        const copy: ?[]u8 = if (to == 1 and r.moving and src.index(12) == 0) try d.gpa.dupe(u8, x.bytes) else null;
        defer if (copy) |b| d.gpa.free(b);
        const first = src.value(bool);
        const as = r.anywhere(src);
        if (copy) |b| {
            mark(.copied);
            if (first) try r.arrive(to, b, as, ecn);
        }
        if (!clean) switch (src.index(16)) {
            0, 1 => return mark(.lost),
            2 => {
                mark(.repeated);
                const again = try d.gpa.dupe(u8, x.bytes);
                defer d.gpa.free(again);
                try r.arrive(to, again, x.outside, ecn);
            },
            3 => {
                mark(.damaged);
                if (src.index(2) == 0) return r.arrive(to, x.bytes[0..src.index(x.bytes.len + 1)], x.outside, ecn);
                x.bytes[src.index(if (src.index(2) == 0) 40 else x.bytes.len) % x.bytes.len] ^= src.valueRangeAtMost(u8, 1, 255);
            },
            else => {},
        };
        try r.arrive(to, x.bytes, x.outside, ecn);
        if (copy) |b| if (!first) try r.arrive(to, b, as, ecn);
    }

    /// The client got a datagram that the server had sent to `there`. Before it owed an answer to `question`.
    fn hears(r: *Run, there: *const Address, question: [2]?[8]u8, packets: u64) void {
        const a = r.account(there) catch return;
        const c = r.end(0);
        if (c.stats.packets_received != packets and !r.settled) a.read = true;
        for (r.questions(), question) |now, before| {
            const new = now orelse continue;
            if (before == null or !std.mem.eql(u8, &new, &before.?)) a.read = true;
        }
    }

    /// The questions that the client owes an answer to: on the path in use, and on the one it would return
    /// to, where a datagram sent to that path's address comes in (`arrive`).
    fn questions(r: *Run) [2]?[8]u8 {
        const c = r.end(0);
        var out: [2]?[8]u8 = .{ c.path.answer, null };
        if (c.side_paths) |s| if (s.fallback) |i| if (s.slots[i]) |*p| {
            out[1] = p.answer;
        };
        return out;
    }

    fn anywhere(r: *Run, src: anytype) Address {
        if (!r.moving) return r.d.outside;
        return if (src.index(4) == 0) homes[src.index(homes.len)] else victims[src.index(victims.len)];
    }

    /// The path becomes another one, or the client does.
    fn change(r: *Run, src: anytype) !void {
        switch (src.index(8)) {
            0 => r.width = 1200 + src.index(300),
            1 => r.width = 65535,
            2 => r.ecn = @fromBackingInt(src.value(u2)),
            4 => {
                // So fast that it is not followed any more.
                for (0..10) |i| {
                    r.d.outside = homes[i % homes.len];
                    const c = r.end(0);
                    if (!c.keys.has(.write, .application) or r.ends[0].closed or c.isOver()) break;
                    const bytes = r.d.forge(0, &.{.ping}, .{ .pad_to = 60 }) catch break;
                    try r.arrive(1, bytes, r.d.outside, .not_ect);
                }
                mark(.moved);
            },
            3 => {
                // By its own will: it also takes another connection ID of the server.
                const ids = &r.end(0).remote_ids;
                const before = ids.slots[ids.current].seq;
                const seq = ids.spare() orelse return;
                _ = ids.use(seq);
                _ = ids.giveUp(before);
                r.d.outside = homes[src.index(homes.len)];
                mark(.moved_at_will);
            },
            else => {
                // Mostly the port alone.
                r.d.outside = homes[src.index(if (src.index(3) == 0) homes.len else 3)];
                mark(.moved);
            },
        }
        trace("the client is at {f}, width {d}, ecn {t}", .{ r.d.outside, r.width, r.ecn });
    }

    /// `migrate` and `abandonMigration` of either end, at any time, with addresses old and new.
    fn migration(r: *Run, src: anytype, side: u1) void {
        const c = r.end(side);
        const to = if (src.index(4) == 0) c.path.local else homes[src.index(homes.len)];
        const now = r.d.now +| if (src.index(8) == 0) src.index(5000) * ms else 0;
        r.d.now = now;
        const what = src.index(4);
        if (what == 0) {
            if (c.abandonMigration(now)) mark(.abandoned);
        } else if (what == 1) {
            // A look before a move. Its question leaves by the one way there is here, so the server takes it for one of
            // the path it knows, and answers.
            if (c.probe(now, to)) mark(.looked) else |_| mark(.look_refused);
        } else if (c.migrate(now, to)) {
            mark(.migrated);
        } else |_| mark(.migrate_refused);
    }

    /// The client is where its path in use says, when that has changed.
    fn follow(r: *Run) void {
        const now = r.end(0).path.local;
        if (now.eql(&r.label)) return;
        r.label = now;
        r.d.outside = now;
    }

    fn noise(r: *Run, src: anytype, to: u1) !void {
        mark(.noise);
        var buf: [1300]u8 = undefined;
        const n = if (src.index(2) == 0) src.index(64) else src.index(buf.len);
        src.bytes(buf[0..n]);
        const c = r.end(to);
        // Addressed to it, most of the time.
        if (src.index(4) != 0 and n > 20) {
            const cid = c.local_cid.slice();
            if (buf[0] & 0x80 == 0) @memcpy(buf[1..][0..cid.len], cid) else {
                std.mem.writeInt(u32, buf[1..5], if (src.index(4) == 0) 0 else c.version.wire(), .big);
                buf[5] = @intCast(cid.len);
                @memcpy(buf[6..][0..cid.len], cid);
            }
        }
        if (n != 0) try r.arrive(to, buf[0..n], r.anywhere(src), .not_ect);
    }

    // ── time ────────────────────────────────────────────────────────────

    fn pass(r: *Run, src: anytype) !void {
        const d = r.d;
        switch (src.index(8)) {
            0 => d.now += src.valueRangeAtMost(u64, 0, if (src.index(20) == 0) 12_000 else 400) * ms,
            1, 2 => d.now += src.valueRangeAtMost(u64, 0, 30 * ms),
            else => {
                var next: u64 = d.now + 100 * ms;
                for (&d.ends) |*e| if (e.c.nextTimeout()) |t| {
                    next = @min(next, @max(t, d.now));
                };
                d.now = next;
            },
        }
        try r.fire();
    }

    /// Nothing goes wrong and nobody moves for `ns`. The accounts are kept.
    fn calm(r: *Run, src: anytype, ns: u64) !void {
        const moving = r.moving;
        r.moving = false;
        defer r.moving = moving;
        const d = r.d;
        const end_at = d.now + ns;
        while (true) {
            var busy = true;
            while (busy) {
                busy = false;
                for ([_]u1{ 0, 1 }) |from| {
                    try r.send(src, from);
                    while (d.queue[from ^ 1].items.len != 0) : (busy = true) try r.deliver(src, from ^ 1, true);
                }
            }
            if (d.now == end_at) return;
            var next = end_at;
            for (&d.ends) |*e| if (e.c.nextTimeout()) |t| {
                next = @min(next, @max(t, d.now));
            };
            d.now = next;
            try r.fire();
        }
    }

    fn fire(r: *Run) !void {
        for (&r.d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= r.d.now) {
            e.c.handleTimeout(r.d.now);
            // A fault found meanwhile asks for a `transmit`.
            if (e.c.nextTimeout()) |again| if (again <= r.d.now and !e.c.isOver()) return error.TimerNotInFuture;
        };
    }

    // ── the applications ────────────────────────────────────────────────

    fn released(ctx: ?*anyopaque, _: []const u8) void {
        const r: *Run = @ptrCast(@alignCast(ctx.?));
        r.lent -= 1;
    }

    const lendable: [700]u8 = blk: {
        @setEvalBranchQuota(10_000);
        var x: [700]u8 = undefined;
        for (&x, 0..) |*b, i| b.* = i * 3 % 251;
        break :blk x;
    };

    fn events(r: *Run, side: u1) !void {
        const c = r.end(side);
        const e = &r.ends[side];
        while (c.peekDatagram()) |got| {
            if (got.bytes.len > c.config.datagrams.max_frame_size) return error.DatagramTooLarge;
            mark(.datagram_taken);
            c.consumeDatagram();
        }
        while (c.notice()) |n| switch (n) {
            .connected => |x| {
                mark(.connected);
                if (!std.mem.eql(u8, x.alpn, "sim")) return error.WrongProtocol;
                if (x.early) mark(.early_accepted);
            },
            .migrated => |x| if (x.proved) mark(.migration_proved) else mark(.migration_failed),
            .probed => |x| if (x.proved) mark(.look_proved) else mark(.look_failed),
            else => {},
        };
        while (c.event()) |x| {
            trace("{d}: {t}", .{ side, x });
            if (e.closed) return error.EventAfterClosed;
            switch (x) {
                .early_data_rejected => {
                    mark(.early_rejected);
                    e.n = 0;
                },
                .stream_reset => |y| if (e.track(y.id)) |t| {
                    t.cut_in = true;
                },
                .stop_sending => |y| if (e.track(y.id)) |t| {
                    t.cut_out = true;
                },
                .closed => |y| {
                    e.closed = true;
                    try r.ending(side, y);
                },
                else => {},
            }
        }
        if (e.closed) return;
        for ([_]quic.Dir{ .bidi, .uni }) |dir| while (c.acceptStream(dir) catch null) |id| {
            _ = e.track(id);
        };
    }

    fn ending(r: *Run, side: u1, why: connection.Closed) !void {
        switch (why) {
            .idle_timeout => mark(.idle_timeout),
            .handshake_timeout => mark(.handshake_timeout),
            .local => |x| {
                if (x.space == .application) return mark(.closed_here);
                if (!r.hostile and !r.starving) {
                    std.debug.print("side {d} closed with {x} because of frame {?x}\n", .{ side, x.code, x.frame_type });
                    return error.FaultBetweenHonestEnds;
                }
                switch (@as(quic.TransportError, @fromBackingInt(x.code))) {
                    .internal_error => {
                        if (!r.starving) return error.InternalError;
                        mark(.no_memory);
                    },
                    inline .flow_control_error,
                    .stream_limit_error,
                    .stream_state_error,
                    .final_size_error,
                    .frame_encoding_error,
                    .connection_id_limit_error,
                    .protocol_violation,
                    .crypto_buffer_exceeded,
                    .key_update_error,
                    => |code| mark(@field(Label, @tagName(code))),
                    else => if (x.code >> 8 == 1) mark(.tls_alert),
                }
            },
            // The last is rare: only where no address was ever proved.
            .peer, .stateless_reset, .path_lost => {},
            .version_mismatch => return error.VersionMismatch,
            // Nobody calls `peerUnreachable` here.
            .peer_unreachable => return error.Unreachable,
        }
    }

    fn read(r: *Run, side: u1, t: *Track, most: usize) !void {
        const c = r.end(side);
        var left = most;
        while (left != 0) {
            const x = c.peek(t.id) catch return;
            const n = @min(x.bytes.len, left);
            if (!r.hostile) for (x.bytes[0..n], 0..) |b, i| {
                if (b != octet(t.id, t.read + i)) return error.WrongOctet;
            };
            if (n == 0 and !x.fin) return;
            c.consume(t.id, n);
            t.read += n;
            left -= n;
            if (x.fin and n == x.bytes.len) return;
        }
    }

    fn act(r: *Run, src: anytype, side: u1) !void {
        const c = r.end(side);
        const e = &r.ends[side];
        if (e.closed) return;
        if (src.index(5) == 0) {
            var buf: [1500]u8 = @splat(@truncate(src.index(256)));
            if (c.sendDatagram(buf[0..src.index(buf.len)])) {
                mark(.datagram_sent);
            } else |_| mark(.datagram_refused);
        }
        if (e.n == 0 or src.index(6) == 0) {
            const id = c.openStream(if (src.index(3) == 0) .uni else .bidi) catch return;
            trace("{d} opens {d}", .{ side, @backingInt(id) });
            _ = e.track(id);
            return;
        }
        const t = &e.tracks[src.index(e.n)];
        switch (src.index(20)) {
            0...6 => {
                var buf: [3000]u8 = undefined;
                const n = 1 + src.index(buf.len);
                for (buf[0..n], 0..) |*b, i| b.* = octet(t.id, t.written + i);
                const took = c.write(t.id, buf[0..n]) catch return;
                if (took > n) return error.TookTooMuch;
                trace("{d} writes {d} of {d} on {d}", .{ side, took, n, @backingInt(t.id) });
                t.written += took;
            },
            7...13 => try r.read(side, t, 1 + src.index(5000)),
            14, 15 => if (c.finish(t.id)) {
                t.fin = true;
            } else |_| {},
            16 => {
                c.reset(t.id, src.value(u32));
                t.cut_out = true;
                trace("{d} resets {d}", .{ side, @backingInt(t.id) });
            },
            17 => {
                c.stopSending(t.id, src.value(u32));
                t.cut_in = true;
                trace("{d} stops {d}", .{ side, @backingInt(t.id) });
            },
            18 => c.setPriority(t.id, .{ .urgency = src.value(u3), .incremental = src.value(bool) }),
            else => if (r.hostile) {
                // The octets are not those of the pattern.
                if (c.writeBorrowed(t.id, &lendable, .{ .ctx = r, .func = released })) |_| {
                    r.lent += 1;
                    mark(.lent);
                } else |_| {}
            },
        }
    }

    // ── the hostile peer ────────────────────────────────────────────────

    fn small(src: anytype) u62 {
        return switch (src.index(5)) {
            0 => src.value(u62) >> src.valueRangeAtMost(u6, 0, 61),
            1 => src.valueRangeAtMost(u62, 0, 70_000),
            else => src.valueRangeAtMost(u62, 0, 12),
        };
    }

    fn anyFrame(src: anytype, victim: *Connection, scratch: *[64]u8) frame.Frame {
        const id: StreamId = @fromBackingInt(small(src));
        const data = scratch[0..src.index(scratch.len)];
        src.bytes(data);
        return switch (src.index(23)) {
            0 => .ping,
            1, 2 => blk: {
                const next = victim.recovery.spaces[2].next;
                const largest: u62 = @truncate((next +| src.index(3)) -| (1 + src.index(4)));
                break :blk .{ .ack = .{ .largest = largest, .delay = small(src), .first_range = @truncate(@min(largest, small(src))) } };
            },
            3 => .{ .crypto = .{ .offset = @truncate(@as(u64, small(src))), .data = data } },
            4 => .{ .new_token = scratch[0 .. 1 + src.index(60)] },
            5, 6, 7 => .{ .stream = .{ .id = id, .offset = @min(small(src), std.math.maxInt(u62) - 64), .data = data, .fin = src.index(5) == 0 } },
            8 => .{ .reset_stream = .{ .id = id, .code = small(src), .final_size = small(src) } },
            9 => .{ .stop_sending = .{ .id = id, .code = small(src) } },
            10 => .{ .max_data = small(src) },
            11 => .{ .max_stream_data = .{ .id = id, .max = small(src) } },
            12 => .{ .max_streams = .{ .dir = if (src.value(bool)) .bidi else .uni, .max = @truncate(small(src) >> 2) } },
            13 => .{ .data_blocked = small(src) },
            14 => .{ .stream_data_blocked = .{ .id = id, .limit = small(src) } },
            15 => .{ .streams_blocked = .{ .dir = if (src.value(bool)) .bidi else .uni, .limit = @truncate(small(src) >> 2) } },
            16 => blk: {
                const seq = src.valueRangeAtMost(u62, 0, 12);
                for (scratch[0..8]) |*b| b.* = @truncate(seq);
                break :blk .{ .new_connection_id = .{ .sequence = seq, .retire_prior_to = if (src.index(2) == 0) 0 else src.valueRangeAtMost(u62, 0, seq), .cid = scratch[0..8], .reset_token = @splat(@truncate(seq)) } };
            },
            17 => .{ .retire_connection_id = src.valueRangeAtMost(u62, 0, 8) },
            18 => .{ .path_challenge = scratch[0..8].* },
            19 => .{ .path_response = scratch[0..8].* },
            20 => .handshake_done,
            22 => .{ .datagram = .{ .data = data, .last = false } },
            else => if (src.index(4) != 0) .ping else if (src.value(bool))
                .{ .connection_close = .{ .code = @fromBackingInt(small(src)), .reason = data } }
            else
                .{ .application_close = .{ .code = small(src), .reason = data } },
        };
    }

    fn attack(r: *Run, src: anytype, from: u1) !void {
        const c = r.end(from);
        const victim = r.end(from ^ 1);
        const level: keys.Level = if (c.keys.has(.write, .application) and src.index(8) != 0) .application else @fromBackingInt(src.value(u2));
        if (!c.keys.has(.write, level)) return;
        var frames: [6]frame.Frame = undefined;
        var scratch: [6][64]u8 = undefined;
        var n = src.index(frames.len + 1);
        for (frames[0..n], scratch[0..n]) |*f, *s| f.* = anyFrame(src, victim, s);
        // A stream that ends before what was already sent on it, and nothing else in the packet.
        const own = &r.ends[from];
        if (own.n != 0 and src.index(4) == 0) {
            n = 1;
            frames[0] = .ping;
            const t = &own.tracks[src.index(own.n)];
            if (t.written != 0) frames[0] = .{ .reset_stream = .{ .id = t.id, .code = 0, .final_size = @intCast(src.valueRangeAtMost(u64, 0, t.written - 1)) } };
        }
        var raw: [40]u8 = undefined;
        const extra = if (src.index(6) == 0) src.index(raw.len) else 0;
        src.bytes(raw[0..extra]);
        const next = c.recovery.spaces[@backingInt(level.space())].next;
        const overtaken = level == .application and src.index(10) == 0;
        const pn: ?u62 = if (overtaken) @truncate(next + 2 + src.index(40)) else switch (src.index(8)) {
            0 => @truncate(src.valueRangeAtMost(u64, 0, next)),
            1 => @truncate(next + src.index(40)),
            else => null,
        };
        const bytes = r.d.forge(from, frames[0..n], .{ .level = level, .raw = raw[0..extra], .pn = pn, .reserved = src.index(40) == 0, .pad_to = if (level == .initial) 1200 else 0 }) catch return;
        mark(.forged);
        const outside = if (src.index(4) == 0) r.anywhere(src) else r.d.outside;
        if (!overtaken) return r.arrive(from ^ 1, bytes, outside, .not_ect);
        // A key update nobody allowed, and this packet after the first of the new key.
        const late = try r.d.gpa.dupe(u8, bytes);
        defer r.d.gpa.free(late);
        c.keys.updateWrite();
        try r.arrive(from ^ 1, r.d.forge(from, &.{.ping}, .{ .pad_to = 60 }) catch return, outside, .not_ect);
        try r.arrive(from ^ 1, late, outside, .not_ect);
    }

    // ── after every step ────────────────────────────────────────────────

    fn check(r: *Run) !void {
        for (&r.d.ends, 0..) |*e, side| {
            const c = e.c;
            const sums = c.inspect();
            const seen = c.info();
            if (seen.max_datagram != c.max_datagram) return error.InfoDisagrees;
            _ = c.provedAddress();
            _ = c.holds();
            const oversize: [70_000]u8 = @splat(0);
            if (c.sendDatagram(&oversize)) |_| return error.DatagramTooLarge else |_| {}
            if (c.maxDatagramPayload()) |n| if (n > c.config.datagrams.send.octets) return error.DatagramTooLarge;
            for (r.ends[side].tracks[0..r.ends[side].n]) |*t| _ = c.sendProgress(t.id);
            _ = c.sendProgress(@fromBackingInt(std.math.maxInt(u62)));
            if (sums.bytes_in_flight != sums.sent_sum) return error.InFlightDisagrees;
            const d = &c.config.datagrams;
            if (c.datagram_in.len() > d.recv.count or c.datagram_in.octets > d.recv.octets or
                c.datagram_out.len() > d.send.count or c.datagram_out.octets > d.send.octets) return error.DatagramQueueOverBound;
            if (c.kept_count > connection.max_kept) return error.TooManyKept;
            if (c.nextTimeout() == null and !c.finished()) return error.NothingWaitedFor;
            if (r.count[side].live > max_live) return error.TooMuchMemory;
            if (c.own_live > c.own_rows.items.len) return error.RowsDisagree;
            if (c.max_datagram < 1200 or c.max_datagram > c.largest or c.recovery.current.max_datagram != c.max_datagram) return error.SizeDisagrees;
            // A client's two paths have the server's one address.
            if (side == 0) {
                if (c.side_paths) |s| if (s.fallback) |i| if (s.slots[i] == null) return error.NoFallback;
            } else if (c.side_paths) |s| {
                var used: usize = 0;
                for (&s.slots) |*slot| if (slot.*) |*p| {
                    used += 1;
                    if (p.remote.eql(&c.path.remote)) return error.AddressTwice;
                    if (c.remote_ids.cidOf(p.theirs) == null) return error.PathWithoutId;
                };
                if (used == 0) return error.EmptySide;
                if (s.fallback) |i| if (s.slots[i] == null) return error.NoFallback;
                if (c.recovery.other != null and s.fallback == null) return error.StateOfNoPath;
            } else if (c.recovery.other != null) return error.StateOfNoPath;
        }
    }
};

/// Both directions of every stream that nobody cut: what one wrote the other read.
fn arrived(r: *Run) !void {
    for (0..2) |side| for (r.ends[side].tracks[0..r.ends[side].n]) |*t| {
        if (t.cut_out or t.written == 0) continue;
        const other = r.ends[side ^ 1].track(t.id) orelse continue;
        if (other.cut_in) continue;
        if (other.read != t.written) {
            std.debug.print("stream {d}: {d} written, {d} read\n", .{ @backingInt(t.id), t.written, other.read });
            for (&r.d.ends) |*e| {
                const s = &e.c.streams;
                std.debug.print("unread {d} of a window of {d}, early {t}, credit {d} of {d}, ready {b}, resend {b}, live {d}, wants {}", .{ s.recv_high - s.consumed, s.window.size, e.c.early, s.send_sent, s.send_max, s.ready, s.resend, s.desc_live, s.wantsWrite() });
                for (&s.kinds) |*k| for (k.list.items) |st| std.debug.print("; {d}: sent {d}, end {d}, max {d}, got {d}", .{ st.id, st.send.sent, st.send.end, st.send_max, st.recv.high() });
                std.debug.print("\n  {t}, probes {any}, asked {d}, again {?d}, ends {?d}, budget {d}, path {any}\n", .{ e.c.state, e.c.probes, e.c.path.asked, e.c.validation.again_at, e.c.validation.ends_at, e.c.path.budget(), e.c.path });
            }
            return error.NotDelivered;
        }
    };
    mark(.all_arrived);
}

pub fn fuzzConnection(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const w: *real.World = try .create(gpa);
    defer w.destroy();
    const d = try gpa.create(duo.Duo);
    defer gpa.destroy(d);
    // The whole range first: a ranged draw gives its minimum for nearly every input of `--fuzz`.
    const first = src.value(u64);
    const window: u32 = @as(u32, 1024) << @intCast(first % 6);
    // From a bit the window does not use, so that the choices of an input stay where they were.
    const marks: @import("congestion.zig").Marks = if (first >> 40 & 1 == 0) .classic else .l4s;
    var client: real.Setup = .{
        .world = w,
        .version = if (src.index(4) == 0) .v2 else .v1,
        .client_auth = src.index(8) == 0,
        .client_cid_len = if (src.index(4) == 0) 0 else 8,
        .new_token = src.index(4) == 0,
        .config = .{
            .streams = .{
                .max_data = 2 * window,
                .max_data_window = 4 * window,
                .stream_data_bidi_local = window,
                .stream_data_bidi_remote = window,
                .stream_data_uni = window,
                .max_stream_window = 2 * window,
                .max_streams_bidi = src.valueRangeAtMost(u32, 0, 6),
                .max_streams_uni = src.valueRangeAtMost(u32, 0, 3),
                .send_stream_cap = window,
                .send_conn_cap = 2 * window,
                .send_stream_share = window / 8,
            },
            .idle_timeout_ms = 20_000,
            .handshake_timeout_ms = 10_000,
            .key_update_after = if (src.index(4) == 0) 1 + src.index(20) else 1 << 20,
            .glitch_burst = if (src.index(4) == 0) 5 else 10_000,
            .algorithm = ([_]@import("congestion.zig").Algorithm{ .new_reno, .cubic, .bbr })[src.index(3)],
            .marks = marks,
            .max_datagram = ([_]u16{ 1200, 1452, 1472, 1900 })[src.index(4)],
            .datagrams = .{
                .max_frame_size = ([_]u16{ 0, 100, 1300, 65535 })[src.index(4)],
                .send = .{ .octets = ([_]u32{ 200, 65536, 65536, 0 })[src.index(4)], .count = ([_]u16{ 8, 8, 8, 0 })[src.index(4)] },
                .recv = .{ .octets = 65536, .count = ([_]u16{ 2, 64 })[src.index(2)] },
            },
        },
    };
    // qlog with a peer that says anything: the writer has to take it.
    var scratch: [512]u8 = undefined;
    var nowhere: std.Io.Writer.Discarding = .init(&scratch);
    var writer: quic.qlog.Writer = .init(&nowhere.writer);
    if (src.index(4) == 0) client.config.qlog = writer.sink();
    if (client.client_auth) mark(.client_auth);
    var server = client;
    // `disable_active_migration`, so that `migrate` meets it.
    server.config.migration = src.index(8) != 0;
    server.retry_hello = src.index(8) == 0;
    if (server.retry_hello) mark(.hello_retry);
    server.unproved_factor = 1 + @as(u8, @intCast(src.index(3)));
    const seed = src.value(u32);
    if (src.index(3) == 0 and !server.retry_hello) {
        client.sessions = true;
        client.early = true;
        server.tickets = true;
        server.early = true;
        try d.init(gpa, .{ .seed = seed +% 77, .client = client, .server = server });
        defer d.deinit();
        try d.connect();
        w.now_ms += 1000;
        mark(.resumed);
    }
    if (client.early and src.index(3) == 0) server.early = false;

    const kind = src.index(8);
    // The chunks of one end lie directly behind one another, those of the other never.
    var near: Neighbours = .init(gpa);
    defer near.deinit();
    const under: [2]std.mem.Allocator = if (seed % 2 == 0) .{ near.allocator(), gpa } else .{ gpa, near.allocator() };
    var r: Run = .{
        .d = d,
        .failing = .{ .init(under[0], .{}), .init(under[1], .{}) },
        .count = undefined,
        .hostile = kind < 4,
        .starving = kind == 4,
        .moving = src.index(3) != 0,
        .factor = server.unproved_factor,
    };
    if (src.index(3) == 0) r.width = 1200 + src.index(300);
    for (&r.count, &r.failing) |*c, *f| c.* = .{ .child = f.allocator() };
    defer for (&r.count) |*c| c.deinit();
    try d.init(gpa, .{ .seed = seed, .client = client, .server = server, .allocators = .{ r.count[0].allocator(), r.count[1].allocator() } });
    var live = true;
    defer if (live) d.deinit();

    r.label = d.client().path.local;
    // Most runs begin where the handshake ends.
    if (src.index(4) != 0) try r.calm(src, 100 * ms);
    // What came of 0-RTT is heard before anything is asked of the streams.
    for ([_]u1{ 0, 1 }) |x| try r.events(x);
    // Few connections survive the first forged packet: some first come to have streams.
    const peace: usize = if (src.index(2) == 0) 0 else src.index(100);
    for (0..20 + src.index(200)) |step| {
        const side: u1 = @intCast(src.index(2));
        const c = r.end(side);
        if (r.starving and src.index(24) == 0) {
            const f = &r.failing[side];
            f.fail_index = f.alloc_index + src.index(3);
        }
        switch (src.index(26)) {
            24, 25 => r.migration(src, side),
            0...4 => {
                try r.send(src, side);
            },
            5...10 => for (0..1 + src.index(6)) |_| try r.deliver(src, side, false),
            11, 12, 13 => try r.pass(src),
            14...18 => try r.act(src, side),
            19 => try r.noise(src, side),
            20 => c.updateKeys(),
            21 => if (side == 1) c.sendNewToken("another token") catch {},
            22 => if (src.index(12) == 0) c.close(src.value(u32), "enough"),
            else => if (r.moving) try r.change(src),
        }
        if (r.hostile and step >= peace and src.index(3) == 0) try r.attack(src, side);
        for (&r.failing) |*f| f.fail_index = std.math.maxInt(usize);
        r.follow();
        for ([_]u1{ 0, 1 }) |x| try r.events(x);
        r.follow();
        try r.check();
    }
    if (d.client().stats.key_updates != 0) mark(.key_update);
    for (&d.ends) |*e| {
        const x = &e.c.stats;
        inline for (.{ .{ x.paths_followed, .followed }, .{ x.paths_validated, .path_validated }, .{ x.paths_failed, .path_failed }, .{ x.paths_refused, .path_refused }, .{ x.mtu_probes_lost, .probe_lost }, .{ x.mtu_black_holes, .black_hole } }) |y| if (y[0] != 0) mark(y[1]);
        if (e.c.max_datagram > 1200) mark(.larger);
    }

    // Nothing more goes wrong: what was written arrives.
    if (!r.hostile and !r.starving) {
        // However long that takes with the round trips there were: until neither end waits for an ACK.
        var quiet: usize = 0;
        for (0..2000) |_| {
            if (quiet == 3 or r.end(0).isOver() or r.end(1).isOver()) break;
            // A client that has nothing to say does not tell where it is. This one says something.
            if (!d.server().path.remote.eql(&d.outside) and d.client().state == .confirmed) {
                const bytes = try d.forge(0, &.{.ping}, .{ .pad_to = 60 });
                d.arrive(d.outside, bytes);
                quiet = 0;
            }
            try d.wait(200 * ms);
            r.follow();
            quiet += 1;
            for ([_]u1{ 0, 1 }) |x| {
                try r.events(x);
                if (r.ends[x].closed) break;
                for (r.ends[x].tracks[0..r.ends[x].n]) |*t| if (!t.cut_in) {
                    const before = t.read;
                    try r.read(x, t, std.math.maxInt(usize));
                    if (t.read != before) quiet = 0;
                };
                // Nor for an answer to a challenge.
                if (r.end(x).recovery.nextTimeout() != null or r.end(x).validation.ends_at != null) quiet = 0;
            }
        } else return error.NeverQuiet;
        if (!r.ends[0].closed and !r.ends[1].closed and !d.client().isOver() and !d.server().isOver() and
            d.client().state == .confirmed and d.server().state == .confirmed) try arrived(&r);
    }
    // Then nobody says anything, and it ends: by the idle timer, which is never under three probe timeouts
    // of whatever round trips there were.
    // Twice: what still arrives in the first wait may be the sample that makes the probe timeout long.
    for (0..2) |_| try d.wait(60_000 * ms + 8 * @max(d.client().recovery.probeTimeout(), d.server().recovery.probeTimeout()));
    for ([_]u1{ 0, 1 }) |x| {
        try r.events(x);
        if (!r.end(x).finished() or !r.ends[x].closed) return error.NeverOver;
        if (r.end(x).transmit(d.now, &d.out, 1) != null) return error.SpeaksAfterTheEnd;
    }
    live = false;
    d.deinit();
    if (r.lent != 0) return error.NotGivenBack;
}

fn smithConnection(_: void, smith: *std.testing.Smith) !void {
    try fuzzConnection(std.testing.Smith, smith, testing.allocator);
}

test "fuzz: two connections and everything that can happen to them" {
    try testing.fuzz({}, smithConnection, .{});
}

test "fuzz driver: QUIC_FUZZ (connection)" {
    try fuzz_driver.run(fuzzConnection, .{ .prefix = "QUIC_FUZZ", .name = "quic-connection" });
}

test "fuzz harness: connection, 400 seeds (250 in Debug), reaches every outcome" {
    counts = @splat(0);
    // The rarest label was first hit by seed 229 when this was counted (`final_size_error`, before `probe` was a step).
    const seeds: usize = if (@import("testkit").longForm("QUIC_FUZZ")) 400 else 250;
    for (0..seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzConnection(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("quic-connection seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: quic-connection label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
