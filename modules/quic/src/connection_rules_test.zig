// SPDX-License-Identifier: MIT

//! `connection.zig` again, rule by rule: what a guard keeps out, what a lost packet brings back, which
//! timer runs. Beside `connection_unit_test.zig`, whose tools it uses.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const duo = @import("sim/duo.zig");
const real = @import("sim/real.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const varint = @import("varint.zig");
const transport_params = @import("transport_params.zig");
const mtu = @import("connection_mtu.zig");
const connection = @import("connection.zig");
const inbound = @import("connection_receive.zig");
const unit = @import("connection_unit_test.zig");
const Bench = unit.Bench;
const State = unit.State;
const Connection = connection.Connection;
const Duo = duo.Duo;
const ms = duo.ms;
const plain = unit.plain;
const request = unit.request;

/// Both ends as far as the client's first datagram is read and the server's answer is on its way.
fn answered(client: real.Setup, server: ?real.Setup) !Bench {
    var b: Bench = try .init(client, server);
    errdefer b.deinit();
    _ = try b.d.send(0);
    try b.d.deliver(1);
    _ = try b.d.send(1);
    return b;
}

/// As `answered`, and the client has it, but has sent nothing yet.
fn heard(client: real.Setup, server: ?real.Setup) !Bench {
    var b = try answered(client, server);
    errdefer b.deinit();
    try b.d.deliver(0);
    try testing.expect(b.d.client().state == .connected);
    return b;
}

fn copyOf(bytes: []const u8) ![]u8 {
    return testing.allocator.dupe(u8, bytes);
}

/// Until recovery of `side` asks for a probe in `space`. Nothing else happens.
fn untilProbe(d: *Duo, side: u1, space: usize) !void {
    const c = d.ends[side].c;
    for (0..10) |_| {
        if (c.probes[space] != 0) return;
        d.now = @max(d.now, c.nextTimeout().?);
        c.handleTimeout(d.now);
    }
    return error.NoProbe;
}

/// One datagram of `from`, to the other end.
fn one(d: *Duo, from: u1) !void {
    const t = d.ends[from].c.transmit(d.now, &d.out, 1) orelse return error.NothingToSend;
    const bytes = try copyOf(d.out[0..t.len]);
    defer testing.allocator.free(bytes);
    d.hit(from ^ 1, bytes);
}

// ── the beginning ───────────────────────────────────────────────────────────

test "conn: what init takes and what it refuses" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const e = &b.d.ends[0];
    var cfg = e.held.setup.config;
    const seed: [32]u8 = @splat(0);
    var odd = seed;
    odd[16] = 1;
    const good: connection.Options = .{
        .now = b.d.now,
        .config = &cfg,
        .tls = .{ .client = &e.held.options },
        .pool = e.pool,
        .seed = &seed,
        .local = e.c.path.local,
        .remote = e.c.path.remote,
        .local_cid = e.c.local_cid,
        .original_dcid = e.c.original_dcid,
    };
    const c = try testing.allocator.create(Connection);
    defer testing.allocator.destroy(c);
    const token: [connection.max_token + 1]u8 = @splat('t');
    const reset: [16]u8 = @splat(1);
    for (0..8) |i| {
        var o = good;
        switch (i) {
            0 => o.original_dcid = try .init("7octets"),
            1 => o.address_validated = true,
            2 => o.retry_scid = o.local_cid,
            3 => o.reset_token = &reset,
            4 => o.token = &token,
            5 => o.given_up = .v1,
            6 => o.versions = &.{ .v1, .v2, .v1, .v2, .v1 },
            else => cfg.max_datagram = 1199,
        }
        try testing.expectError(error.InvalidConfig, c.init(o));
    }
    cfg.max_datagram = 1200;
    for ([_]*const [32]u8{ &seed, &odd }) |x| {
        var o = good;
        o.original_dcid = try .init("8 octets");
        o.token = token[0..connection.max_token];
        o.seed = x;
        try c.init(o);
        defer c.deinit();
        try testing.expectEqual(x == &odd, c.spin);
        // The token goes with the first Initial. A buffer of one datagram is enough.
        const t = c.transmit(b.d.now, b.d.out[0..1200], 64).?;
        try testing.expect(t.len == 1200 and t.segment_size == 1200);
        const p = (try packet.parse(b.d.out[0..t.len], .{ .short_dcid_len = 8, .grease_bit = true })).initial;
        try testing.expectEqualStrings(o.token, p.token);
    }
}

test "conn: the numbers that decide how the wire looks are SplitMix64's" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const c = b.d.client();
    c.random_state = 1234567;
    for ([_]u64{ 6457827717110365317, 3203168211198807973, 9817491932198370423, 4593380528125082431 }) |x| {
        try testing.expectEqual(x, c.random());
    }
}

/// A transport parameter nobody knows (RFC 9000 §18.1).
fn hasReserved(bytes: []const u8) !bool {
    var at: usize = 0;
    var found = false;
    while (at < bytes.len) {
        const id = try varint.read(bytes[at..]);
        const n = try varint.read(bytes[at + id.len ..]);
        at += id.len + n.len + @as(usize, @intCast(n.value));
        if (id.value % 31 == 27) found = true;
    }
    return found;
}

test "conn: our transport parameters: versions of each side, a reserved one if wanted" {
    for ([_]quic.Version{ .v1, .v2 }, [_]bool{ true, false }) |version, grease| {
        var x = plain;
        x.version = version;
        x.config.grease = grease;
        x.config.migration = grease;
        var b: Bench = try .init(x, null);
        defer b.deinit();
        for (&b.d.ends, [_]quic.Side{ .client, .server }) |*e, side| {
            const h = e.c.tls.?;
            const bytes = h.params[0..h.params_len];
            try testing.expectEqual(grease, try hasReserved(bytes));
            const p = try transport_params.parse(bytes, side);
            // The client may move if its server follows. A client follows nobody.
            try testing.expectEqual(side == .client or !x.config.migration, p.disable_active_migration);
            try testing.expectEqual(@as(u62, 2048), p.max_udp_payload_size);
            const v = p.version_information.?;
            try testing.expectEqual(version.wire(), v.chosen);
            var seen: [3]u32 = @splat(0);
            var n: usize = 0;
            var it = v.iterator();
            while (it.next()) |wire| : (n += 1) seen[n] = wire;
            const other: quic.Version = if (version == .v1) .v2 else .v1;
            const both: [3]u32 = .{ version.wire(), if (side == .server) other.wire() else 0, 0 };
            try testing.expectEqualSlices(u32, &both, &seen);
        }
    }
}

test "conn: a ticket's limits: no longer, no shorter, of the same form, none above ours" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const cfg = &b.d.ends[1].held.setup.config;
    const check = cfg.acceptEarly();
    const h = b.d.server().tls.?;
    var data = h.resumption;
    const n = h.resumption_len;
    try testing.expectEqual(@as(u8, 2), data[0]);
    try testing.expect(check.accept(check.ctx, data[0..n]));
    try testing.expect(!check.accept(check.ctx, data[0 .. n - 1]));
    try testing.expect(!check.accept(check.ctx, data[0 .. n + 1]));
    try testing.expect(!check.accept(check.ctx, ""));
    data[0] = 1;
    try testing.expect(!check.accept(check.ctx, data[0..n]));
    data[0] = 2;
    // Any of the seven numbers by one.
    var at: usize = 8;
    while (at < n) : (at += 8) {
        data[at] +%= 1;
        try testing.expect(data[at] == 0 or !check.accept(check.ctx, data[0..n]));
        data[at] -%= 1;
    }
    cfg.streams.max_data -= 1;
    try testing.expect(!check.accept(check.ctx, data[0..n]));
    cfg.streams.max_data += 2;
    try testing.expect(check.accept(check.ctx, data[0..n]));
}

test "conn: without a handshake deadline and an idle timeout nothing ends it" {
    var never = plain;
    never.config.handshake_timeout_ms = 0;
    never.config.idle_timeout_ms = 0;
    var b: Bench = try .init(never, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const from = d.now;
    while (d.now < from + 60_000 * ms) {
        _ = try d.send(0);
        d.lose(1);
        d.now = c.nextTimeout().?;
        c.handleTimeout(d.now);
    }
    try testing.expect(c.state == .handshaking);
    try d.wait(130_000 * ms);
    try d.connect();
    try d.wait(5_000 * ms);
    try testing.expect(c.nextTimeout() == null and d.server().nextTimeout() == null);
    try d.wait(3600_000 * ms);
    try testing.expect(c.state == .confirmed and d.server().state == .confirmed);
}

test "conn: the idle timeout is three probe timeouts at least" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const c = b.d.client();
    c.idle_timeout = ms;
    b.d.now += ms;
    try b.d.attack(1, &.{.ping}, .{ .pad_to = 60 });
    const until = b.d.now + 3 * c.recovery.probeTimeout();
    try testing.expect(until > b.d.now + 2 * ms);
    c.handleTimeout(until - 1);
    try testing.expect(!c.finished());
    c.handleTimeout(until);
    try testing.expect(c.finished() and c.closed == .idle_timeout);
}

test "conn: a peer that is asked for an answer and sends none ends the connection at the time given, three probe timeouts at the least" {
    // Longer than three probe timeouts; shorter; and with no idle timeout at all.
    const Case = struct { within: u64, idle: bool = true };
    for ([_]Case{ .{ .within = 5_000 * ms }, .{ .within = 1 }, .{ .within = 5_000 * ms, .idle = false } }) |case| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        if (!case.idle) c.idle_timeout = 0;
        try testing.expect(c.answer_by == null and !c.ping_owed);
        c.expectAnswer(d.now, case.within);
        try testing.expect(c.ping_owed);
        const until = d.now + @max(case.within, 3 * c.recovery.probeTimeout());
        try testing.expect(until < c.idle_from + 30_000 * ms and (case.within == 1) == (until < d.now + 5_000 * ms));
        try testing.expect(c.nextTimeout().? <= until);
        // The PING leaves and nothing comes back, whatever recovery sends after it.
        try testing.expectEqual(@as(usize, 1), try d.send(0));
        d.lose(1);
        c.handleTimeout(until - 1);
        try testing.expect(!c.finished());
        c.handleTimeout(until);
        try testing.expect(c.finished() and c.closed == .idle_timeout);
    }
}

test "conn: a peer that is asked for an answer and sends one keeps the connection, and the idle timeout is all that holds again" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    c.expectAnswer(d.now, 2_000 * ms);
    const first = c.answer_by.?;
    try testing.expectEqual(d.now + @max(2_000 * ms, 3 * c.recovery.probeTimeout()), first);
    // Asked once more for longer: the earlier end stays. For shorter: that one.
    c.expectAnswer(d.now, 60_000 * ms);
    try testing.expectEqual(first, c.answer_by.?);
    c.expectAnswer(d.now, 1);
    const second = @min(first, d.now + 3 * c.recovery.probeTimeout());
    try testing.expectEqual(second, c.answer_by.?);
    // The PING goes, and its acknowledgement comes when the peer's delay for one is over.
    // That delay is in every probe timeout, so three of them are not over by then.
    try d.wait(60 * ms);
    try testing.expect(d.now < second);
    try testing.expect(c.answer_by == null and !c.ping_owed);
    c.handleTimeout(first + 1);
    try testing.expect(!c.isOver());
    try testing.expectEqual(c.idle_from + 30_000 * ms, c.nextTimeout().?);
    // Of a connection that is over nothing is asked.
    c.close(0, "");
    c.expectAnswer(d.now, 1);
    try testing.expect(c.answer_by == null);
}

test "conn: what the peer sent before it was asked is no answer, though it is heard" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    c.expectAnswer(d.now, 2_000 * ms);
    const by = c.answer_by.?;
    // The PING is lost, and something of the peer that acknowledges nothing new comes in.
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    d.lose(1);
    d.now += 10 * ms;
    try d.attack(1, &.{.ping}, .{});
    try testing.expectEqual(d.now, c.idle_from);
    try testing.expectEqual(by, c.answer_by.?);
    // Nor does an acknowledgement of what went before the call.
    const before = c.answer_from - 1;
    try d.attack(1, &.{.{ .ack = .{ .largest = before, .delay = 0, .first_range = 0 } }}, .{});
    try testing.expectEqual(by, c.answer_by.?);
    c.handleTimeout(by);
    try testing.expect(c.finished() and c.closed == .idle_timeout);
}

test "conn: asked again before the answer, the acknowledgement of the first question is the answer, and the time counts from the call" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    // Some time after the last thing that happened here.
    d.now += 700 * ms;
    c.expectAnswer(d.now, 2_000 * ms);
    try testing.expectEqual(d.now + @max(2_000 * ms, 3 * c.recovery.probeTimeout()), c.answer_by.?);
    const first = c.answer_from;
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    d.lose(1);
    c.expectAnswer(d.now, 2_000 * ms);
    try testing.expectEqual(first, c.answer_from);
    try d.attack(1, &.{.{ .ack = .{ .largest = first, .delay = 0, .first_range = 0 } }}, .{});
    try testing.expect(c.answer_by == null);
}

test "conn: a peer that is given longer for its answer than the idle timeout has the idle timeout" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    c.expectAnswer(d.now, 120_000 * ms);
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    d.lose(1);
    const idle = c.idle_from + 30_000 * ms;
    try testing.expect(c.answer_by.? > idle);
    c.handleTimeout(idle - 1);
    try testing.expect(!c.finished());
    c.handleTimeout(idle);
    try testing.expect(c.finished() and c.closed == .idle_timeout);
}

test "conn: during the handshake nobody is asked for an answer" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const c = b.d.client();
    c.expectAnswer(b.d.now, 1);
    try testing.expect(c.answer_by == null and !c.ping_owed);
}

test "conn: the smaller idle timeout counts, whoever has it" {
    for ([_][2]u32{ .{ 4000, 9000 }, .{ 9000, 4000 }, .{ 0, 4000 }, .{ 4000, 0 } }) |x| {
        var one_ms = plain;
        one_ms.config.idle_timeout_ms = x[0];
        var two = plain;
        two.config.idle_timeout_ms = x[1];
        var b: Bench = try .connected(one_ms, two);
        defer b.deinit();
        try testing.expect(b.d.client().idle_timeout == 4000 * ms and b.d.server().idle_timeout == 4000 * ms);
    }
}

test "conn: when a connection that has to stay pings" {
    var alive = plain;
    alive.config.keep_alive_ms = 1000;
    var b: Bench = try .init(alive, plain);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    // Not before the handshake is confirmed.
    c.alive_at = 0;
    try testing.expect(c.nextTimeout().? > d.now);
    c.handleTimeout(d.now);
    try testing.expect(!c.ping_owed);
    c.alive_at = d.now;
    try d.connect();
    try d.wait(500 * ms);
    // From the last packet of the peer.
    d.now += 100 * ms;
    try d.attack(1, &.{.ping}, .{ .pad_to = 60 });
    try d.settle();
    d.now += 100 * ms;
    c.handleTimeout(d.now);
    try d.settle();
    try testing.expectEqual(c.alive_at + 1000 * ms, c.nextTimeout().?);
    try testing.expect(c.alive_at < d.now and c.alive_at + 200 * ms >= d.now);
    // While one is owed there is no other to wait for.
    c.ping_owed = true;
    try testing.expectEqual(c.idle_from + 30_000 * ms, c.nextTimeout().?);
    c.ping_owed = false;
    // Nobody answers: one ping, and the next a second later.
    d.now = c.nextTimeout().?;
    c.handleTimeout(d.now);
    try testing.expect(c.ping_owed);
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    d.lose(1);
    try testing.expect(c.nextTimeout().? > d.now and c.alive_at == d.now);
}

// ── packets that do not count ───────────────────────────────────────────────

/// 600 octets for `c` that nobody can read.
fn junkFor(c: *const Connection, buf: []u8) []u8 {
    @memset(buf, 0x55);
    buf[0] = 0x40;
    @memcpy(buf[1..9], c.local_cid.slice());
    return buf;
}

test "conn: kept packets are given back however the connection ends" {
    for (0..4) |i| {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        _ = try d.send(0);
        try d.deliver(1);
        var buf: [600]u8 = undefined;
        d.hit(0, junkFor(c, &buf));
        try testing.expectEqual(@as(u8, 1), c.kept_count);
        switch (i) {
            0 => c.close(1, ""),
            1 => try d.attack(1, &.{.{ .connection_close = .{ .code = .no_error } }}, .{ .level = .initial }),
            2 => c.handleTimeout(d.now + 10_000 * ms),
            // By `deinit`.
            else => continue,
        }
        try testing.expect(c.isOver());
        try testing.expectEqual(@as(u8, 0), c.kept_count);
    }
}

test "conn: a packet longer than a chunk is not kept" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const c = b.d.client();
    const size = b.d.ends[0].pool.chunk_size;
    const buf = try testing.allocator.alloc(u8, size + 1);
    defer testing.allocator.free(buf);
    b.d.hit(0, junkFor(c, buf));
    try testing.expect(c.kept_count == 0 and c.stats.dropped_no_keys == 1);
    b.d.hit(0, junkFor(c, buf[0..size]));
    try testing.expect(c.kept_count == 1 and c.stats.dropped_no_keys == 1);
}

/// A long header packet nobody has keys for, to `to`.
fn sealedLong(buf: []u8, kind: packet.LongType, dcid: []const u8, scid: []const u8) ![]u8 {
    @memset(buf, 0x55);
    const head = try packet.writeLong(buf, .{ .version = .v1, .type = kind, .dcid = dcid, .scid = scid, .pn = 1, .pn_len = 2 });
    try packet.setLength(buf, head, buf.len - head.len);
    return buf;
}

test "conn: 0-RTT without its keys: a client never keeps it, a server until the ClientHello" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    var buf: [100]u8 = undefined;
    d.hit(0, try sealedLong(&buf, .zero_rtt, c.local_cid.slice(), s.local_cid.slice()));
    try testing.expect(c.kept_count == 0 and c.stats.dropped_no_keys == 1);

    // Ahead of the ClientHello: 0-RTT, Handshake, 0-RTT, 1-RTT. This server takes no 0-RTT.
    for ([_]packet.LongType{ .zero_rtt, .handshake, .zero_rtt }, [_]quic.connection.Cid{ s.original_dcid, s.local_cid, s.original_dcid }, 1..) |kind, dcid, n| {
        const x = try sealedLong(buf[0 .. 90 + n], kind, dcid.slice(), c.local_cid.slice());
        d.hit(1, x);
        try testing.expectEqual(n, s.kept_count);
    }
    d.hit(1, junkFor(s, &buf));
    try testing.expectEqual(@as(u8, 4), s.kept_count);
    try testing.expectEqual(@as(u64, 0), s.stats.dropped_no_keys);
    _ = try d.send(0);
    try d.deliver(1);
    // The Handshake packet has been tried with the keys that came, the last one waits for its own.
    try testing.expectEqual(@as(u64, 2), s.stats.dropped_no_keys);
    try testing.expectEqual(@as(u64, 1), s.stats.dropped_refused);
    try testing.expect(s.kept_count == 1 and s.kept[0].level == .application);
    try d.connect();
    try testing.expect(s.kept_count == 0 and s.stats.dropped_refused == 2);
    // Handshake keys that are gone do not come again.
    d.hit(1, try sealedLong(&buf, .handshake, s.local_cid.slice(), c.local_cid.slice()));
    try testing.expect(s.kept_count == 0 and s.stats.dropped_no_keys == 3);
}

test "conn: packets in the reverse order are read once the first one is there" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try d.send(0);
    try d.deliver(1);
    try d.server().sendNewToken("a token");
    _ = try d.send(1);
    var pieces: [8][]u8 = undefined;
    var n: usize = 0;
    for (d.queue[0].items) |x| {
        var w: packet.Walker = .init(x.bytes, .{ .short_dcid_len = 8, .grease_bit = true });
        while (w.next()) |p| : (n += 1) pieces[n] = switch (p) {
            .initial, .handshake => |l| l.bytes,
            .short => |s| s.bytes,
            else => return error.Unexpected,
        };
    }
    defer d.lose(0);
    try testing.expect(n >= 3 and n <= 5);
    while (n != 0) {
        n -= 1;
        try testing.expect(c.state == .handshaking and c.notice() == null);
        // One datagram ahead of the keys the last one brings, in turn.
        d.hit(0, pieces[n]);
    }
    try testing.expect(c.state == .connected and c.kept_count == 0);
    try testing.expectEqualStrings("a token", c.received_token);
}

test "conn: long headers of a connection ID or version that is not this one's" {
    var b = try heard(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const Foreign = struct {
        fn expect(x: *Duo, to: u1, level: @import("keys.zig").Level) !void {
            const e = x.ends[to].c;
            const before: State = .of(e);
            const n = e.stats.dropped_foreign;
            try x.attack(to ^ 1, &.{.ping}, .{ .level = level, .pad_to = 1200 });
            try testing.expectEqual(n + 1, e.stats.dropped_foreign);
            try testing.expectEqual(@as(u64, 0), e.stats.dropped_refused);
            try testing.expectEqual(before, State.of(e));
        }
    };
    for ([_]u1{ 0, 1 }) |to| {
        const from = d.ends[to ^ 1].c;
        // Another source than the packets before, under the right keys.
        const cid = from.local_cid;
        from.local_cid.buf[0] ^= 1;
        try Foreign.expect(d, to, .initial);
        from.local_cid = cid;
        // A version we know, but not in this connection.
        from.version = .v2;
        try Foreign.expect(d, to, .initial);
        from.version = .v1;
        // To the connection ID the client made up: only its own Initial and 0-RTT packets go there.
        const there = from.remote_ids.slots[0].cid;
        from.remote_ids.slots[0].cid = c.original_dcid;
        try Foreign.expect(d, to, if (to == 0) .initial else .handshake);
        from.remote_ids.slots[0].cid = there;
    }
    try testing.expectEqualStrings(s.local_cid.slice(), c.remote_ids.cid().slice());
    try d.connect();
}

test "conn: after the end nothing is read, while draining nothing is processed" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const late = try copyOf(try d.forge(1, &.{.{ .path_challenge = @splat(1) }}, .{ .pad_to = 60 }));
    defer testing.allocator.free(late);
    const again = try copyOf(late);
    defer testing.allocator.free(again);
    c.close(5, "");
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.state == .draining);
    const got = s.stats;
    try d.attack(0, &.{.{ .path_challenge = @splat(1) }}, .{ .pad_to = 60 });
    try testing.expectEqual(got.packets_received, s.stats.packets_received);
    try testing.expectEqual(got.datagrams_received + 1, s.stats.datagrams_received);
    try testing.expect(s.path.answer == null);
    // A reset while we close ourselves: our own word stays.
    var reset: [40]u8 = @splat(0x47);
    reset[24..40].* = real.Subject.tokenOf(&s.local_cid);
    d.hit(0, &reset);
    try testing.expect(c.state == .draining and c.closed == .local);

    d.now = c.nextTimeout().?;
    c.handleTimeout(d.now);
    try testing.expect(c.finished());
    const before: State = .of(c);
    const stats = c.stats;
    d.hit(0, late);
    try testing.expectEqual(before, State.of(c));
    try testing.expectEqual(stats, c.stats);
    try testing.expectEqualSlices(u8, again, late);
}

test "conn: nothing behind a close is processed, in its packet or in its datagram" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const challenge: frame.Frame = .{ .path_challenge = @splat(3) };
    const close: frame.Frame = .{ .connection_close = .{ .code = .no_error } };
    try b.d.attack(0, &.{ close, challenge }, .{});
    try testing.expect(b.d.server().state == .draining and b.d.server().path.answer == null);

    var x = try heard(plain, null);
    defer x.deinit();
    const d = x.d;
    const c = d.client();
    var both: [400]u8 = undefined;
    const first = try d.forge(1, &.{close}, .{ .level = .handshake, .pad_to = 100 });
    const n = first.len;
    @memcpy(both[0..n], first);
    const second = try d.forge(1, &.{challenge}, .{ .pad_to = 60 });
    @memcpy(both[n..][0..second.len], second);
    const got = c.stats.packets_received;
    d.hit(0, both[0 .. n + second.len]);
    try testing.expectEqual(got + 1, c.stats.packets_received);
    try testing.expect(c.state == .draining and c.path.answer == null);
}

// ── the handshake's keys and data go ────────────────────────────────────────

test "conn: Initial keys go with the first Handshake packet, sent or received" {
    var b = try heard(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    // The server's Initial has acknowledged the ClientHello: its octets are free.
    try testing.expectEqual(@as(usize, 0), c.first_crypto.?[0].out.pieces.len);
    try testing.expect(c.keys.has(.write, .initial) and s.keys.has(.read, .initial));
    // No Finished yet, and all the same the address is proved.
    try d.attack(0, &.{.ping}, .{ .level = .handshake });
    try testing.expect(s.state == .handshaking and s.path.validated and !s.keys.has(.read, .initial));
    try testing.expectEqual(@as(usize, 0), s.first_crypto.?[0].out.pieces.len);
    _ = try d.send(0);
    try testing.expect(c.state == .connected and !c.keys.has(.write, .initial));
    try testing.expectEqual(@as(usize, 0), c.first_crypto.?[0].in.chunks.len);
    try d.connect();
    try testing.expect(c.first_crypto == null and s.first_crypto == null);
    // A server that confirms sooner than it can: nothing of the handshake stays behind either.
    var x = try heard(plain, null);
    defer x.deinit();
    try x.d.attack(1, &.{.handshake_done}, .{});
    try testing.expect(x.d.client().state == .confirmed);
    try testing.expect(x.d.client().keys.before == null and x.d.client().first_crypto == null);
}

test "conn: HANDSHAKE_DONE again says nothing" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    unit.drain(b.d.client());
    try b.d.attack(1, &.{.handshake_done}, .{ .pad_to = 60 });
    try testing.expect(b.d.client().state == .confirmed and b.d.client().notice() == null);
}

test "conn: more behind the message that ends the handshake, in a piece of its own" {
    // Chunks as long as the client's Finished: what is behind it is read separately.
    var n: usize = 0;
    for ([_]bool{ false, true }) |second| {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const d = b.d;
        if (second) d.ends[1].pool.chunk_size = @intCast(n);
        _ = try d.send(0);
        try d.deliver(1);
        _ = try d.send(1);
        try d.deliver(0);
        const out = &d.client().first_crypto.?[1].out;
        n = @intCast(out.end);
        if (!second) continue;
        var finished: [128]u8 = undefined;
        out.copyOut(0, finished[0..n]);
        finished[n] = 1;
        try d.attack(0, &.{.{ .crypto = .{ .offset = 0, .data = finished[0 .. n + 1] } }}, .{ .level = .handshake });
        try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(1));
    }
}

// ── what a lost packet brings back ──────────────────────────────────────────

test "conn: everything in a lost packet comes again, with the probe already" {
    for ([_]bool{ true, false }) |probe| {
        var b = try heard(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        const s = d.server();
        const id = try request(d, 10);
        _ = try d.send(0);
        try d.deliver(1);
        try testing.expect(s.state == .confirmed);
        try s.sendNewToken("a token");
        try testing.expectEqual(@as(usize, 6), try s.write(id, "answer"));
        // HANDSHAKE_DONE, three NEW_CONNECTION_ID, NEW_TOKEN and the answer.
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        d.lose(0);
        try testing.expect(!s.handshake_done_owed and !s.new_token_owed and s.local_ids.owed() == null);
        if (probe) {
            try untilProbe(d, 1, 2);
            try one(d, 1);
        } else try d.wait(3000 * ms);
        try testing.expect(c.state == .confirmed);
        try testing.expectEqualStrings("answer", (try c.peek(id)).bytes);
        try testing.expectEqualStrings("a token", c.received_token);
        for (&c.remote_ids.slots) |*slot| try testing.expect(slot.used);
        try testing.expect(!c.isOver());
        if (!probe) try testing.expect(s.stats.packets_lost != 0);
    }
}

test "conn: a probe carries new data, or else the oldest lost to sight, or else a PING" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    try d.wait(1000 * ms);
    const first = try request(d, 100);
    _ = try d.send(0);
    d.lose(1);
    try untilProbe(d, 0, 2);
    const second = try request(d, 50);
    try one(d, 0);
    try testing.expectEqual(@as(usize, 50), (try s.peek(second)).bytes.len);
    try testing.expectError(error.UnknownStream, s.peek(first));
    // The second probe has nothing new.
    try testing.expectEqual(@as(u8, 1), c.probes[2]);
    try one(d, 0);
    try testing.expectEqual(@as(usize, 100), (try s.peek(first)).bytes.len);
    try d.wait(3000 * ms);
    // Nothing in flight: a PING.
    c.probes[2] = 1;
    const got = s.stats.packets_received;
    try one(d, 0);
    try testing.expect(s.stats.packets_received == got + 1 and c.probes[2] == 0 and s.recovery.ackPending(.application));
}

test "conn: RETIRE_CONNECTION_ID that is lost comes again" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    try d.wait(1000 * ms);
    c.remote_ids.slots[1].used = false;
    c.remote_ids.slots[2].used = false;
    c.remote_ids.retiring[0] = .{ .state = .owed, .seq = 1 };
    c.remote_ids.retiring[1] = .{ .state = .owed, .seq = 2 };
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    d.lose(1);
    try d.wait(3000 * ms);
    for (c.remote_ids.retiring[0..2]) |r| try testing.expect(r.state == .free);
    for (&c.remote_ids.slots) |*slot| try testing.expect(slot.used);
}

test "conn: rows for our own frames are used again, and go with the last packet" {
    const Own = Connection.OwnFrames;
    for ([_]Own{ .{ .handshake_done = true }, .{ .new_token = true }, .{ .crypto_len = 1 }, .{ .cid_count = 1 }, .{ .retire_count = 1 } }) |x| {
        try testing.expect(!x.isEmpty());
    }
    try testing.expect((Own{}).isEmpty());
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const c = b.d.client();
    const told: Connection.Settled = .{ .c = c };
    const one_row = try c.addOwn(.{});
    const two = try c.addOwn(.{});
    try told.onAcked(.application, undefined, one_row);
    const three = try c.addOwn(.{});
    try testing.expectEqual(@as(usize, 2), c.own_rows.items.len);
    try told.onAcked(.application, undefined, two);
    try told.onAcked(.application, undefined, three);
    try testing.expect(c.own_rows.capacity == 0 and c.own_live == 0);
}

// ── sending ─────────────────────────────────────────────────────────────────

test "conn: both ends count the same datagrams, octets and packets" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const id = blk: {
        try d.connect();
        break :blk try request(d, 5000);
    };
    try d.client().finish(id);
    try d.wait(1000 * ms);
    d.client().close(3, "done");
    _ = try d.send(0);
    try d.deliver(1);
    for ([_]u1{ 0, 1 }) |i| {
        const ours = d.ends[i].c.stats;
        const theirs = d.ends[i ^ 1].c.stats;
        try testing.expect(ours.datagrams_sent > 2 and ours.packets_sent > 2);
        try testing.expectEqual(ours.datagrams_sent, theirs.datagrams_received);
        try testing.expectEqual(ours.octets_sent, theirs.octets_received);
        try testing.expectEqual(ours.packets_sent, theirs.packets_received);
    }
    // For the limit only what went before the proof is counted, and at a client nothing is.
    try testing.expect(d.server().path.sent != 0 and d.server().path.sent < d.server().stats.octets_sent);
    try testing.expectEqual(@as(u64, 0), d.client().path.sent);
}

test "conn: a single datagram is a segment of its own length" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    _ = try request(b.d, 10);
    const t = b.d.client().transmit(b.d.now, &b.d.out, 64).?;
    try testing.expect(t.len < 100 and t.segment_size == t.len);
    try testing.expect(b.d.client().transmit(b.d.now, &b.d.out, 0) == null);
}

test "conn: no more in flight than the congestion window, a PING neither" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try request(d, 100_000);
    for (0..2000) |_| {
        _ = try d.send(0);
        d.lose(1);
        if (c.recovery.path().windowFull()) break;
        d.now += 100 * std.time.ns_per_us;
    }
    try testing.expect(c.recovery.path().windowFull());
    const window = c.recovery.path().congestion.window();
    try testing.expect(c.inspect().bytes_in_flight < window + 1200 and window < 50_000);
    c.ping_owed = true;
    try testing.expectEqual(@as(usize, 0), try d.send(0));
    try testing.expect(c.ping_owed);
}

test "conn: an ACK goes once, and a pure receiver asks now and then whether it came" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    try d.wait(1000 * ms);
    const sent = &c.recovery.spaces[2].sent;
    try testing.expectEqual(@as(usize, 0), sent.len);
    var acks: usize = 0;
    c.silent = 0;
    while (sent.len == 0) : (if (acks > 40) return error.NeverAsked) {
        try d.attack(1, &.{.ping}, .{ .pad_to = 60 });
        try d.attack(1, &.{.ping}, .{ .pad_to = 60 });
        acks += try d.send(0);
        d.lose(1);
    }
    // Sixteen with nothing but an ACK, and one with a PING.
    try testing.expectEqual(@as(usize, 17), acks);
    try testing.expect(sent.at(0).flags.has_ack);
    // Nothing new to acknowledge.
    _ = try request(d, 10);
    _ = try d.send(0);
    try testing.expectEqual(@as(usize, 2), sent.len);
    try testing.expect(!sent.at(1).flags.has_ack);
    // And the count began again.
    for (0..4) |_| try d.attack(1, &.{.ping}, .{ .pad_to = 60 });
    _ = try d.send(0);
    try testing.expectEqual(@as(usize, 2), sent.len);
}

test "conn: what a full datagram is, and what is left small" {
    var many = plain;
    many.config.streams.max_streams_bidi = 1000;
    var b: Bench = try .connected(many, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    try d.wait(1000 * ms);
    for (1080..1190) |n| {
        // Alone: not an octet of padding.
        _ = try request(d, n);
        const t = c.transmit(d.now, &d.out, 1).?;
        try testing.expect(t.len <= n + 45);
        d.hit(1, d.out[0..t.len]);
        try d.wait(20 * ms);
        // With more behind it that does not fit any more: filled up, and the batch goes on.
        _ = try request(d, n);
        _ = try request(d, 3000);
        const u = c.transmit(d.now, &d.out, 64).?;
        try testing.expect(u.segment_size == 1200 and u.len > 2 * 1200);
        var at: usize = 0;
        while (at < u.len) : (at += 1200) d.hit(1, d.out[at..@min(at + 1200, u.len)]);
        try d.wait(200 * ms);
    }
}

test "conn: no packet is begun where little is left" {
    var small: usize = 0;
    var size: u16 = 1200;
    while (size < 1452) : (size += 1) {
        var x = plain;
        x.config.max_datagram = size;
        x.long_chain = true;
        var b: Bench = try .init(x, null);
        defer b.deinit();
        const d = b.d;
        mtu.use(d.server(), size);
        _ = try d.send(0);
        try d.deliver(1);
        const s = d.server();
        // The whole flight at once.
        s.path.validated = true;
        try s.sendNewToken("t");
        _ = try d.send(1);
        for (d.queue[0].items) |y| {
            var w: packet.Walker = .init(y.bytes, .{ .short_dcid_len = 8, .grease_bit = true });
            var at: usize = 0;
            while (w.next()) |p| {
                try testing.expect(size - at >= 128);
                at += switch (p) {
                    .initial, .handshake => |l| l.bytes.len,
                    .short => |l| l.bytes.len,
                    else => return error.Unexpected,
                };
            }
            small += @intFromBool(size - at < 128 and size - at >= 64);
        }
        try testing.expect(!s.isOver());
    }
    try testing.expect(small > 5);
}

test "conn: a probe goes past PINGs to the data behind them" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    try d.wait(1000 * ms);
    for (0..2) |_| {
        c.ping_owed = true;
        try testing.expectEqual(@as(usize, 1), try d.send(0));
    }
    const id = try request(d, 100);
    _ = try d.send(0);
    d.lose(1);
    try untilProbe(d, 0, 2);
    try one(d, 0);
    try testing.expectEqual(@as(usize, 100), (try d.server().peek(id)).bytes.len);
}

test "conn: a probe repeats two packets, not everything there is" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    try d.wait(1000 * ms);
    for (0..5) |_| {
        _ = try request(d, 1000);
        try testing.expectEqual(@as(usize, 1), try d.send(0));
    }
    d.lose(1);
    try untilProbe(d, 0, 2);
    // The window has room for all of it.
    try testing.expect(d.client().recovery.mayTransmit(d.now) == .octets);
    try testing.expectEqual(@as(usize, 2), try d.send(0));
}

/// Until data of `side` waits in `space` for the window, with nothing of the space in flight.
fn untilHeld(d: *Duo, side: u1, space: usize) !void {
    const c = d.ends[side].c;
    for (0..5) |_| {
        const s = &c.recovery.spaces[space];
        if (s.held) return testing.expectEqual(@as(usize, 0), s.eliciting);
        d.now = @max(d.now, c.nextTimeout() orelse break);
        c.handleTimeout(d.now);
        _ = try d.send(side);
    }
    return error.NotHeld;
}

test "conn: half a ServerHello lost behind a full window: probes, two for each timeout and within three times what came" {
    var setup = plain;
    setup.wide = true;
    setup.config.handshake_timeout_ms = 0;
    setup.config.idle_timeout_ms = 0;
    var b: Bench = try unit.resumed(setup, setup);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try request(d, 5000);
    _ = try d.send(0);
    d.now += 10 * ms;
    try d.deliver(1);
    // Answered before the handshake is over, with more than the window.
    try testing.expect(s.earlyData() and s.state == .handshaking);
    try testing.expectEqual(id, (try s.acceptStream(.bidi)).?);
    const answer: [15_000]u8 = @splat('a');
    try testing.expectEqual(answer.len, try s.write(id, &answer));
    _ = try d.send(1);
    testing.allocator.free(d.queue[0].orderedRemove(0).bytes);
    d.now += 10 * ms;
    try d.deliver(0);
    // The client has half a ServerHello, says so, and is silent from then on.
    _ = try d.send(0);
    d.now += 10 * ms;
    try d.deliver(1);
    try testing.expect(d.client().state == .handshaking);
    try untilHeld(d, 1, 0);
    d.lose(0);

    const start = d.now;
    const timeout = s.recovery.path().rtt.probeTimeout();
    var fired: u6 = 0;
    while (s.nextTimeout()) |t| {
        d.now = @max(d.now, t);
        s.handleTimeout(d.now);
        const n = try d.send(1);
        errdefer std.debug.print("{d} datagrams, {d} timeouts, {d} ms of {d} ms, sent {d}, received {d}\n", .{ n, fired, (d.now - start) / ms, timeout / ms, s.path.sent, s.path.received });
        d.lose(0);
        try testing.expect(n <= 2 and s.path.sent <= 3 * s.path.received);
        fired += @intFromBool(n != 0);
        // Of three timeouts two are of one space, and each waits twice as long as the one before.
        try testing.expect(fired < 3 or d.now - start >= timeout << (fired - 1));
        try testing.expect(fired < 40);
    }
    try testing.expect(fired >= 3);
    try testing.expect(s.path.budget() < 1200);
    // The client speaks again, and there it is with the next timeout, which is far away by now.
    try d.wait(2 * (timeout << fired));
    try testing.expectEqual(.confirmed, s.state);
    try testing.expectEqual(.confirmed, d.client().state);
}

test "conn: half a client certificate lost behind a full window" {
    var client = plain;
    client.wide = true;
    client.client_auth = true;
    client.long_chain = true;
    var server = plain;
    server.client_auth = true;
    var b = try heard(client, server);
    defer b.deinit();
    const d = b.d;
    _ = try request(d, 15_000);
    _ = try d.send(0);
    testing.allocator.free(d.queue[1].orderedRemove(0).bytes);
    d.now += 10 * ms;
    try d.deliver(1);
    // The server has the end of the certificate, and none of the data can be read.
    _ = try d.send(1);
    d.now += 10 * ms;
    try d.deliver(0);
    try testing.expect(d.server().state == .handshaking);
    try untilHeld(d, 0, 1);
    // Nobody but the client can go on, and the server has seen its Handshake packets.
    try testing.expect(d.client().recovery.peer_validated);
    try d.connect();
}

test "conn: a server that may send nothing has no probe timer" {
    var long = plain;
    long.long_chain = true;
    var b = try answered(long, null);
    defer b.deinit();
    const s = b.d.server();
    try testing.expect(s.path.budget() < 1200 and s.recovery.nextTimeout() == null);
    b.d.lose(0);
    try b.d.attack(0, &.{.ping}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expect(s.path.budget() >= 1200 and s.recovery.nextTimeout() != null);
}

test "conn: reset, stopSending and the priority of a stream reach the streams" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const first = try request(d, 1000);
    const second = try request(d, 1000);
    const third = try request(d, 1000);
    c.setPriority(third, .{ .urgency = 0 });
    try one(d, 0);
    try testing.expect((try s.peek(third)).bytes.len == 1000);
    try testing.expectError(error.UnknownStream, s.peek(second));
    try d.wait(100 * ms);
    c.reset(first, 7);
    c.stopSending(second, 8);
    try d.wait(100 * ms);
    while (try s.acceptStream(.bidi)) |_| {}
    try testing.expectError(error.Reset, s.peek(first));
    try testing.expectError(error.Stopped, s.write(second, "x"));
}

test "conn: what the peer's parameters say about ACKs, the fixed bit and the size of datagrams" {
    var slow = plain;
    slow.config.max_ack_delay_ms = 200;
    slow.config.grease = false;
    var large = plain;
    large.config.max_datagram = 1400;
    var b: Bench = try .connected(large, slow);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    try testing.expectEqual(@as(u64, 200 * ms), c.recovery.peer_ack_delay);
    // It wants to see the bit, and we take it either way.
    var clear: usize = 0;
    for ([_]u1{ 0, 1 }) |side| for (0..40) |_| {
        d.ends[side].c.ping_owed = true;
        const t = d.ends[side].c.transmit(d.now, &d.out, 1).?;
        const bit = d.out[0] & 0x40;
        try testing.expect(side == 1 or bit != 0);
        clear += @intFromBool(bit == 0);
        d.hit(side ^ 1, d.out[0..t.len]);
    };
    try testing.expect(clear > 5 and clear < 35);

    // The search ends there.
    var x: Bench = try .init(large, null);
    defer x.deinit();
    const e = x.d.client();
    const p: transport_params.Parameters = .{ .initial_source_connection_id = x.d.server().local_cid, .original_destination_connection_id = e.original_dcid, .max_udp_payload_size = 1300, .version_information = .{ .chosen = 1, .available = "\x00\x00\x00\x01" } };
    e.remote_ids.slots[0].cid = x.d.server().local_cid;
    var buf: [512]u8 = undefined;
    const n = try transport_params.write(&buf, &p, .server, null);
    const sink: inbound.Sink = .{ .c = e };
    sink.peerParameters(buf[0..n]);
    try testing.expect(e.largest == 1300 and e.max_datagram == 1200 and e.recovery.path().max_datagram == 1200);
}

test "conn: a stateless reset has 21 octets at least" {
    for ([_]usize{ 20, 21 }) |n| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        var buf: [21]u8 = @splat(0x47);
        buf[n - 16 ..][0..16].* = real.Subject.tokenOf(&b.d.server().local_cid);
        b.d.hit(0, buf[0..n]);
        try testing.expectEqual(n == 21, b.d.client().state == .draining);
    }
}

test "conn: handshake octets that find no memory end the connection" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const c = b.d.client();
    const pool = c.pool;
    const gpa = pool.gpa;
    const sink: inbound.Sink = .{ .c = c };
    const long: [5000]u8 = @splat('x');
    try testing.expectEqual(@as(u32, 0), pool.free_count);
    // When the first chunk is there and the next is not, nobody must think that all was taken.
    var at: usize = 0;
    while (true) : (at += 1) {
        var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = at });
        pool.gpa = failing.allocator();
        const r = sink.cryptoOut(.handshake, &long);
        pool.gpa = gpa;
        if (!failing.has_induced_failure) break try r;
        try testing.expectError(error.OutOfMemory, r);
    }
    try testing.expect(at >= 3);
}

test "conn: CRYPTO of a level that is over" {
    // Behind a gap when the keys of the next level come (RFC 9001 §4.1.3).
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    try d.attack(0, &.{.{ .crypto = .{ .offset = 5000, .data = "x" } }}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expect(!d.server().isOver());
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(1));

    // Later: again what was there is fine, a hole and one octet more is not.
    for ([_]u62{ 0, 5000 }) |offset| {
        var x = try answered(plain, null);
        defer x.deinit();
        try x.d.attack(0, &.{.{ .crypto = .{ .offset = offset, .data = "\x01" } }}, .{ .level = .initial, .pad_to = 1200 });
        try testing.expectEqual(@as(?quic.TransportError, if (offset == 0) null else .protocol_violation), x.d.fault(1));
    }
    // An empty frame says nothing, wherever it is.
    var y: Bench = try .connected(plain, null);
    defer y.deinit();
    try y.d.attack(1, &.{.{ .crypto = .{ .offset = 100_000, .data = "" } }}, .{ .pad_to = 60 });
    try testing.expect(!y.d.client().isOver());
}

test "conn: a server's Initial with a token is dropped" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    // RFC 9000 §17.2.2.
    for ([_][]const u8{ "tok", "" }) |token| {
        var made: [1200]u8 = @splat(0);
        const pn = try s.recovery.nextPacketNumber(.initial);
        const head = try packet.writeLong(&made, .{ .version = s.version, .type = .initial, .dcid = c.local_cid.slice(), .scid = s.local_cid.slice(), .token = token, .pn = pn, .pn_len = 4 });
        made[head.len] = 1;
        const payload = made.len - head.len - 16;
        try packet.setLength(&made, head, payload + 16);
        const n = try s.keys.seal(.initial, &made, head, payload, pn);
        d.hit(0, made[0..n]);
        try testing.expectEqual(token.len == 0, c.heard);
        try testing.expectEqual(@as(u64, 1), c.stats.dropped_foreign);
    }
}

test "conn: the longest token of a Retry leaves room for the ClientHello" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try d.send(0);
    d.lose(1);
    var buf: [1200]u8 = undefined;
    const token: [connection.max_retry_token]u8 = @splat('t');
    // As long as a connection ID can be.
    d.hit(0, try unit.retryFor(c, &buf, "twenty octets of cid", &token));
    try testing.expectEqualStrings(&token, c.token);
    const want = c.first_crypto.?[0].out.end;
    const sent = try d.send(0);
    try testing.expect(sent >= want / 105 and sent <= want / 80 + 1);
    for (d.queue[1].items) |x| {
        const p = (try packet.parse(x.bytes, .{ .short_dcid_len = 8, .grease_bit = true })).initial;
        try testing.expect(x.bytes.len == 1200 and p.token.len == token.len);
    }
    try testing.expect(!c.first_crypto.?[0].wants());
}

test "conn: time that is not enough for a useless frame counts for the next one" {
    var strict = plain;
    strict.config.glitch_burst = 20;
    strict.config.glitch_rate = 10;
    var b: Bench = try .connected(plain, strict);
    defer b.deinit();
    const d = b.d;
    const junk: frame.Frame = .{ .path_response = @splat(9) };
    for (0..20) |_| try d.attack(0, &.{junk}, .{});
    // 19 come back, 10 go.
    for (0..10) |_| {
        d.now += 190 * ms;
        try d.attack(0, &.{junk}, .{});
    }
    for (0..9) |_| try d.attack(0, &.{junk}, .{});
    try testing.expect(!d.server().isOver());
    try d.attack(0, &.{junk}, .{});
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(1));
}

test "conn: every number of Config at its ends is refused or works" {
    var refused: usize = 0;
    const Config = connection.Config;
    const Try = struct {
        fn one(cfg: Config, count: *usize) !void {
            var x = plain;
            x.config = cfg;
            var b = Bench.init(x, null) catch |err| {
                try testing.expectEqual(error.InvalidConfig, err);
                count.* += 1;
                return;
            };
            defer b.deinit();
            const d = b.d;
            try d.connect();
            if (d.client().openStream(.bidi)) |id| {
                _ = try d.client().write(id, "a request");
                try d.client().finish(id);
            } else |_| {}
            try d.attack(0, &.{ .{ .path_response = @splat(1) }, .{ .path_response = @splat(1) } }, .{});
            d.client().updateKeys();
            try d.wait(3000 * ms);
            d.client().close(1, "");
            // Three PTO, with the longest delay of an ACK there is.
            try d.wait(60_000 * ms);
            try testing.expect(d.client().finished() and d.server().finished());
        }
    };
    const ends = struct {
        fn all(comptime T: type, base: Config, field: *T, cfg: *Config, count: *usize) !void {
            inline for (@typeInfo(T).@"struct".field_names, @typeInfo(T).@"struct".field_types) |name, F| {
                const at = &@field(field, name);
                const I = switch (@typeInfo(F)) {
                    .int => F,
                    // An optional of anything but a number is left alone.
                    .optional => |o| if (@typeInfo(o.child) == .int) o.child else continue,
                    .@"struct" => {
                        try all(F, base, at, cfg, count);
                        continue;
                    },
                    else => continue,
                };
                for ([_]I{ 0, std.math.maxInt(I) }) |v| {
                    at.* = v;
                    errdefer std.debug.print("{s} = {d}\n", .{ name, v });
                    try Try.one(cfg.*, count);
                    cfg.* = base;
                }
            }
        }
    };
    var cfg: Config = .{};
    try ends.all(Config, .{}, &cfg, &cfg, &refused);
    // max_datagram, glitch_rate and the three limits of the handshake at both ends; max_data and its
    // window at the top; send_stream_cap at 0.
    try testing.expectEqual(@as(usize, 13), refused);
    // Two that nobody can write under.
    cfg.streams.send_conn_cap = 0;
    cfg.streams.send_stream_share = 0;
    try Try.one(cfg, &refused);
    try testing.expectEqual(@as(usize, 14), refused);
}

test "conn: a client's Initial with nothing but an ACK is padded, and in flight for it" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try d.send(0);
    d.lose(1);
    try testing.expectEqual(@as(u64, 1200), c.inspect().bytes_in_flight);
    try d.attack(1, &.{.ping}, .{ .level = .initial });
    const t = c.transmit(d.now, &d.out, 1).?;
    try testing.expectEqual(@as(usize, 1200), t.len);
    try testing.expectEqual(@as(u64, 2400), c.inspect().bytes_in_flight);
}

test "conn: a datagram is not filled up beyond what an unproved address may get" {
    var large = plain;
    large.config.max_datagram = 1400;
    var b: Bench = try .connected(large, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try request(d, 10);
    try d.wait(100 * ms);
    const data: [8000]u8 = @splat('d');
    _ = try s.write(id, &data);
    mtu.use(s, 1400);
    s.path.validated = false;
    s.path.received = 1000;
    s.path.sent = 3000 - 1350;
    const t = s.transmit(d.now, &d.out, 1).?;
    try testing.expect(t.len <= 1350 and t.len >= 1300);
}

test "conn: a NEW_TOKEN that does not fit waits, and is no token of an Initial" {
    // How much room the handshake leaves in its last datagram depends on their size.
    var waited: usize = 0;
    var size: u16 = 1200;
    while (size <= 1440) : (size += 20) {
        var x = plain;
        x.config.max_datagram = size;
        x.long_chain = true;
        var b: Bench = try .init(x, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        mtu.use(s, size);
        try testing.expectError(error.InvalidToken, s.sendNewToken(""));
        _ = try d.send(0);
        try d.deliver(1);
        try s.sendNewToken(&@as([connection.max_token]u8, @splat('t')));
        _ = try d.send(1);
        const first = try packet.parse(d.queue[0].items[0].bytes, .{ .short_dcid_len = 8, .grease_bit = true });
        try testing.expectEqual(@as(usize, 0), first.initial.token.len);
        // The rest, after more than the address may get before it is proved.
        try d.deliver(0);
        _ = try d.send(0);
        try d.deliver(1);
        try testing.expect(s.path.validated and s.state == .handshaking);
        _ = try d.send(1);
        // Where it did not fit it has a datagram of its own, and no packet of padding went before it.
        try testing.expect(!s.new_token_owed and s.recovery.spaces[2].next == 1);
        const last = d.queue[0].items[d.queue[0].items.len - 1].bytes;
        waited += @intFromBool(last[0] & 0x80 == 0);
        try d.connect();
        try testing.expectEqual(@as(usize, connection.max_token), d.client().received_token.len);
    }
    try testing.expect(waited != 0);
}

test "conn: a close goes out under every key there is, in one datagram" {
    // The very first datagram. It has to be 1200, so nothing goes into less.
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    b.d.client().close(1, "");
    try testing.expect(b.d.client().transmit(b.d.now, b.d.out[0..1000], 1) == null);
    try testing.expectEqual(@as(usize, 1200), b.d.client().transmit(b.d.now, b.d.out[0..1200], 1).?.len);

    var x = try heard(plain, null);
    defer x.deinit();
    const c = x.d.client();
    c.close(1, "");
    const sent = c.stats.octets_sent;
    const packets = c.stats.packets_sent;
    const t = c.transmit(x.d.now, &x.d.out, 1).?;
    try testing.expectEqual(@as(usize, 1200), t.len);
    try testing.expectEqual(sent + 1200, c.stats.octets_sent);
    // Initial, Handshake and 1-RTT.
    try testing.expectEqual(packets + 3, c.stats.packets_sent);
    const got = x.d.server().stats.packets_received;
    const bytes = try copyOf(x.d.out[0..t.len]);
    defer testing.allocator.free(bytes);
    x.d.hit(1, bytes);
    try testing.expect(x.d.server().state == .draining and x.d.server().stats.packets_received == got + 1);

    // Afterwards there is nothing to pad for.
    var y: Bench = try .connected(plain, null);
    defer y.deinit();
    y.d.client().close(1, "");
    try testing.expect(y.d.client().transmit(y.d.now, &y.d.out, 1).?.len < 100);
}

test "conn: a server's close goes into what an unproved address may still get" {
    var none: usize = 0;
    var least: usize = 1200;
    var most: usize = 0;
    for (0..300) |left| {
        var b = try answered(plain, null);
        defer b.deinit();
        const s = b.d.server();
        s.path.sent = s.path.received * 3 - left;
        s.close(1, "");
        const t = s.transmit(b.d.now, &b.d.out, 1) orelse {
            none += 1;
            continue;
        };
        try testing.expect(t.len <= left);
        least = @min(least, t.len);
        most = @max(most, t.len);
        try testing.expectEqual(left - t.len, s.path.budget());
    }
    // The shortest is one of 1-RTT, the longest all three: nothing is padded to 1200 here.
    try testing.expect(none == least and least < 40 and most > 100 and most < 200);
}

// ── keys ────────────────────────────────────────────────────────────────────

test "conn: a key update waits for the confirmation, and each is counted once at each end" {
    var b = try heard(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const id = try request(d, 10);
    c.updateKeys();
    _ = try d.send(0);
    d.lose(1);
    // Its first 1-RTT packet is acknowledged, but HANDSHAKE_DONE is not there.
    const last: u62 = @intCast(c.recovery.spaces[2].next - 1);
    try d.attack(1, &.{.{ .ack = .{ .largest = last, .delay = 0, .first_range = 0 } }}, .{});
    _ = try c.write(id, "more");
    _ = try d.send(0);
    try testing.expect(c.state == .connected and c.keys.write_phase == 0 and c.stats.key_updates == 0);
    try d.connect();
    _ = try c.write(id, "more");
    try d.wait(1000 * ms);
    try testing.expect(c.keys.write_phase == 1 and s.keys.write_phase == 1);
    try testing.expect(c.stats.key_updates == 1 and s.stats.key_updates == 1);
    // One call, one update, however long it lasts.
    for (0..5) |_| {
        c.ping_owed = true;
        try d.wait(1000 * ms);
    }
    try testing.expect(c.stats.key_updates == 1 and s.stats.key_updates == 1);
    // Both at once is one, too.
    c.ping_owed = true;
    s.ping_owed = true;
    try d.wait(100 * ms);
    c.updateKeys();
    s.updateKeys();
    c.ping_owed = true;
    s.ping_owed = true;
    _ = try d.send(0);
    _ = try d.send(1);
    try testing.expect(c.keys.write_phase == 0 and s.keys.write_phase == 0);
    try d.deliver(0);
    try d.deliver(1);
    try d.wait(100 * ms);
    try testing.expect(c.stats.key_updates == 2 and s.stats.key_updates == 2);
    try testing.expect(!c.update_wanted and !s.update_wanted);
    // By itself, when the AEAD takes no more, whatever the configuration says. Without AES in hardware
    // the client asked for ChaCha20-Poly1305, which has no such limit.
    const limit = c.keys.suite.confidentialityLimit() orelse return;
    d.ends[0].held.setup.config.key_update_after = std.math.maxInt(u64);
    try d.wait(3000 * ms);
    c.keys.sealed[3] = limit;
    c.ping_owed = true;
    try d.wait(1000 * ms);
    try testing.expect(!c.isOver() and c.stats.key_updates == 3);
}

test "conn: the key before stays its time, whatever else is due" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    d.client().keys.updateWrite();
    try d.attack(0, &.{.ping}, .{ .pad_to = 60 });
    const until = s.keys.deadline().?;
    s.handleTimeout(until - 1);
    try testing.expect(s.keys.other == .previous);
    s.handleTimeout(until);
    try testing.expect(s.keys.other == .next and s.keys.deadline() == null);
}

// ── after the end ───────────────────────────────────────────────────────────

test "conn: calls after the peer's close, and a fault after our own" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const id = try request(d, 100);
    const other = try request(d, 20);
    try d.wait(100 * ms);
    c.close(9, "bye");
    c.fail(.internal_error, null);
    try testing.expect(c.closed.local.space == .application and c.closed.local.code == 9);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expectError(error.UnknownStream, s.writeBorrowed(id, "x", .{}));
    try testing.expectError(error.UnknownStream, s.finish(id));
    s.setPriority(id, .{});
    s.reset(id, 1);
    // What had arrived is still there, for a while.
    try testing.expectEqual(id, (try s.acceptStream(.bidi)).?);
    try testing.expectEqual(@as(usize, 100), (try s.peek(id)).bytes.len);
    s.stopSending(id, 1);
    unit.drain(s);
    try testing.expect(s.event() == null and try s.acceptStream(.bidi) == null);
    try testing.expectEqual(@as(usize, 20), (try s.peek(other)).bytes.len);
    try testing.expectEqual(@as(usize, 0), try d.send(1));
}

test "conn: a close behind the peer's that nobody has heard of yet" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const id = try request(d, 100);
    try d.wait(100 * ms);
    unit.drain(s);
    _ = try c.write(id, "more");
    _ = try d.send(0);
    c.close(9, "bye");
    _ = try d.send(0);
    try d.deliver(1);
    // The streams are gone all the same, and the next event is the last one. It says who was first.
    s.close(4, "");
    try testing.expectError(error.UnknownStream, s.peek(id));
    try testing.expectEqual(@as(u62, 9), s.event().?.closed.peer.code);
    try testing.expect(s.event() == null and s.state == .draining);
    s.close(4, "");
    try testing.expect(s.event() == null);
}

test "conn: TLS that goes on while the connection closes changes nothing" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.peer_params != null);
    s.close(1, "");
    inbound.progress(s, .{ .done = true, .signature_needed = true });
    try testing.expect(s.state == .closing and s.notice() == null);

    const w = b.w;
    const x = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(x);
    try x.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w, .key_away = true } });
    defer x.deinit();
    _ = try x.send(0);
    try x.deliver(1);
    const t = x.server();
    const signature = try w.sign(t.signatureRequest().?.message);
    t.close(1, "");
    // Whoever signs may still read what he was asked for.
    _ = try x.send(1);
    t.provideSignature(&signature);
    try testing.expect(t.signatureRequest() != null and !t.keys.has(.write, .application));
}

test "conn: a handshake that ends early keeps nothing of TLS for the time after the close" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.state == .handshaking and s.tls != null and c.tls != null);
    s.close(1, "");
    try testing.expect(try d.send(1) != 0);
    try testing.expect(s.state == .closing and s.tls == null);
    // The same of the side that is told.
    try d.deliver(0);
    try testing.expect(c.state == .draining);
    try testing.expectEqual(@as(usize, 0), try d.send(0));
    try testing.expect(c.tls == null);
    try d.wait(10_000 * ms);
    try testing.expect(s.finished() and c.finished());
}

test "conn: a peer that acknowledges late by its own word does not make its closed connection stay for it" {
    var late = plain;
    late.config.max_ack_delay_ms = 16_383;
    for ([_]u1{ 0, 1 }) |closes| {
        var b: Bench = try .connected(late, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        try testing.expect(3 * s.recovery.probeTimeout() > 49_000 * ms);
        d.ends[closes].c.close(1, "");
        _ = try d.send(closes);
        if (closes == 0) try d.deliver(1);
        try testing.expect(if (closes == 0) s.state == .draining else s.state == .closing);
        const end = s.nextTimeout().?;
        try testing.expectEqual(d.now + connection.closing_most, end);
        s.handleTimeout(end - 1);
        try testing.expect(!s.finished());
        s.handleTimeout(end);
        try testing.expect(s.finished());
    }
}

// ── glitches ────────────────────────────────────────────────────────────────

test "conn: tiny pieces with holes between them cost a glitch each" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try d.attack(0, &.{ .{ .crypto = .{ .offset = 5000, .data = "x" } }, .{ .crypto = .{ .offset = 5010, .data = "x" } } }, .{ .level = .initial, .pad_to = 1200 });
    try testing.expectEqual(@as(u64, 2), s.stats.glitches);

    var y: Bench = try .connected(plain, null);
    defer y.deinit();
    const id: quic.StreamId = .init(.client, .bidi, 0);
    var many: [10]frame.Frame = undefined;
    for (&many, 1..) |*f, i| f.* = .{ .stream = .{ .id = id, .offset = @intCast(10 * i), .data = "x" } };
    try y.d.attack(0, &many, .{});
    try testing.expectEqual(@as(u64, 10), y.d.server().stats.glitches);
}

// ── 0-RTT ───────────────────────────────────────────────────────────────────

test "conn: 0-RTT keys: the client's go at the end of the handshake, the server's once, three PTO later" {
    var b: Bench = try unit.resumed(plain, plain);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    _ = try request(d, 100);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.early_until == null and s.keys.has(.read, .early));
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(c.state == .connected and !c.keys.has(.write, .early));
    d.now += ms;
    _ = try d.send(0);
    try d.deliver(1);
    const until = s.early_until.?;
    try testing.expectEqual(d.now + 3 * s.recovery.probeTimeout(), until);
    d.now += 5 * ms;
    try d.attack(0, &.{.ping}, .{ .pad_to = 60 });
    try testing.expectEqual(until, s.early_until.?);
    try d.connect();
    try testing.expect(c.keys.before == null);
    // The limits are announced once.
    while (s.notice()) |_| {}
    var available: usize = 0;
    while (s.event()) |e| available += @intFromBool(e == .streams_available);
    try testing.expectEqual(@as(usize, 2), available);

    // Without 0-RTT there is nothing to wait for.
    var x = try heard(plain, null);
    defer x.deinit();
    _ = try x.d.send(0);
    try x.d.deliver(1);
    try testing.expect(x.d.server().early_until == null and x.d.client().early_until == null);
}

test "conn: a HelloRetryRequest refuses 0-RTT at once" {
    var other = plain;
    other.retry_hello = true;
    var b: Bench = try unit.resumed(plain, other);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try request(d, 100);
    try testing.expect(c.keys.has(.write, .early));
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(c.state == .handshaking and c.early == .rejected and !c.keys.has(.write, .early));
    try testing.expectEqual(@as(usize, 0), c.recovery.spaces[2].sent.len);
    try d.connect();
    try testing.expect(c.notice().? == .connected and c.event().? == .early_data_rejected);
}

test "conn: a server that accepts 0-RTT may not take fewer connection IDs than it did" {
    var b: Bench = try unit.resumed(plain, plain);
    defer b.deinit();
    const d = b.d;
    _ = try request(d, 10);
    _ = try d.send(0);
    const s = d.server();
    var buf: [512]u8 = undefined;
    var p: transport_params.Parameters = .{ .initial_source_connection_id = s.local_cid, .original_destination_connection_id = s.original_dcid, .active_connection_id_limit = 3 };
    s.streams.transportParameters(&p);
    const n = try transport_params.write(&buf, &p, .server, null);
    try s.tls.?.engine.server.tls.setQuicTransportParameters(buf[0..n]);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(0));
}

test "conn: a server without a connection ID has no preferred address" {
    for ([_]bool{ false, true }) |preferred| {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const c = b.d.client();
        c.remote_ids.slots[0].cid = .{};
        const p: transport_params.Parameters = .{ .initial_source_connection_id = .{}, .original_destination_connection_id = c.original_dcid };
        var buf: [512]u8 = undefined;
        var n = try transport_params.write(&buf, &p, .server, null);
        if (preferred) {
            // Its number, 49 octets, and in them no addresses, a connection ID and its token.
            const raw = [_]u8{ 0x0d, 49 } ++ @as([24]u8, @splat(0)) ++ "\x08another8" ++ @as([16]u8, @splat(3));
            @memcpy(buf[n..][0..raw.len], raw);
            n += raw.len;
        }
        const sink: inbound.Sink = .{ .c = c };
        sink.peerParameters(buf[0..n]);
        try testing.expectEqual(@as(?quic.TransportError, if (preferred) .transport_parameter_error else null), b.d.fault(0));
    }
}

// ── trust ───────────────────────────────────────────────────────────────────

test "conn: no Retry once the server has spoken, no Version Negotiation after a Retry or for somebody else" {
    var buf: [1000]u8 = undefined;
    // Its Initial had only an ACK.
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const c = b.d.client();
    _ = try b.d.send(0);
    try b.d.attack(1, &.{.ping}, .{ .level = .initial });
    try testing.expect(c.heard);
    b.d.hit(0, try unit.retryFor(c, &buf, "retrycid", "the token"));
    try testing.expect(c.retry_scid == null and c.stats.dropped_foreign == 1);

    const wire = [_]u32{quic.Version.v2.wire()};
    for ([_]bool{ false, true }) |after_retry| {
        var x: Bench = try .init(plain, null);
        defer x.deinit();
        const e = x.d.client();
        _ = try x.d.send(0);
        x.d.lose(1);
        if (after_retry) x.d.hit(0, try unit.retryFor(e, &buf, "retrycid", "the token"));
        const to: []const u8 = if (after_retry) e.local_cid.slice() else "stranger";
        const n = try packet.writeVersionNegotiation(&buf, to, e.original_dcid.slice(), &wire, 3);
        x.d.hit(0, buf[0..n]);
        try testing.expect(!e.isOver() and e.stats.dropped_foreign == 1);
    }
}

test "conn: a word of the network that nobody is there ends a client that has heard nothing, and nobody else" {
    var buf: [1000]u8 = undefined;
    // Its first flight is out and nothing came back: over at once, nothing more to send, and told once.
    {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const c = b.d.client();
        _ = try b.d.send(0);
        b.d.lose(1);
        try testing.expect(c.peerUnreachable());
        try testing.expect(c.isOver() and c.closed == .peer_unreachable);
        try testing.expectEqual(@as(usize, 0), try b.d.send(0));
        var told: usize = 0;
        while (c.event()) |ev| told += @intFromBool(ev == .closed and ev.closed == .peer_unreachable);
        try testing.expectEqual(@as(usize, 1), told);
        try testing.expect(!c.peerUnreachable());
    }
    // The server has spoken, if only with an ACK; or a Retry came, so somebody is at that address.
    for ([_]bool{ false, true }) |after_retry| {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const c = b.d.client();
        _ = try b.d.send(0);
        if (after_retry) {
            b.d.lose(1);
            b.d.hit(0, try unit.retryFor(c, &buf, "retrycid", "the token"));
            try testing.expect(c.retry_scid != null and !c.heard);
        } else {
            try b.d.attack(1, &.{.ping}, .{ .level = .initial });
            try testing.expect(c.heard);
        }
        try testing.expect(!c.peerUnreachable());
        try testing.expect(!c.isOver());
    }
    // A server, before its client has said more, and both ends of a connection that is up.
    {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        // It has heard nothing either, but who it waits for is a client: ICMP about a client's address ends nothing.
        try testing.expect(!b.d.server().heard);
        try testing.expect(!b.d.server().peerUnreachable() and !b.d.server().isOver());
        _ = try b.d.send(0);
        try b.d.deliver(1);
        try testing.expect(!b.d.server().peerUnreachable() and !b.d.server().isOver());
    }
    {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        for ([_]*Connection{ b.d.client(), b.d.server() }) |c| try testing.expect(!c.peerUnreachable() and !c.isOver());
    }
}

test "conn: whoever has seen the first Initial can end a handshake, at either end" {
    // Why a copier who is always faster gets nothing new out of it that a server follows him: the keys
    // of Initial packets are made of a connection ID that everybody on the way can read (RFC 9001 §5.2).
    for ([_]u1{ 0, 1 }) |victim| {
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const d = b.d;
        _ = try d.send(0);
        try d.deliver(1);
        const c = d.ends[victim].c;
        try testing.expect(c.state == .handshaking);
        try d.attack(victim ^ 1, &.{.{ .connection_close = .{ .code = .no_error } }}, .{ .level = .initial, .pad_to = 1200 });
        try testing.expect(c.isOver());
    }
}

test "conn: a close after the peer's close was heard gives back what nobody will read" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const id = try request(d, 20_000);
    try d.wait(100 * ms);
    var released: usize = 0;
    const count = struct {
        fn release(ctx: ?*anyopaque, _: []const u8) void {
            const n: *usize = @ptrCast(@alignCast(ctx.?));
            n.* += 1;
        }
    };
    const borrowed: [3000]u8 = @splat('b');
    try testing.expectEqual(borrowed.len, try s.writeBorrowed(id, &borrowed, .{ .ctx = &released, .func = count.release }));
    const answer: [9000]u8 = @splat('a');
    _ = try s.write(id, &answer);
    c.close(9, "bye");
    _ = try d.send(0);
    try d.deliver(1);
    while (s.event()) |ev| if (ev == .closed) break;
    // Still there for whoever wants it, and held for it.
    try testing.expectEqual(@as(usize, 20_000), s.streams.unread());
    try testing.expect(s.holds() >= @sizeOf(Connection) + 20_000 + answer.len);
    try testing.expectEqual(@as(usize, 0), released);
    for (0..2) |_| {
        s.close(0, "");
        try testing.expectEqual(@as(u64, @sizeOf(Connection)), s.holds());
        try testing.expectEqual(@as(usize, 1), released);
        try testing.expectError(error.UnknownStream, s.peek(id));
        try testing.expect(s.event() == null and s.state == .draining);
        try testing.expectEqual(@as(usize, 0), try d.send(1));
    }
    try testing.expectEqual(@as(u62, 9), s.closed.peer.code);
}
