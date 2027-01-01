// SPDX-License-Identifier: MIT

//! `connection.zig` step by step: two ends whose datagrams the test moves, loses, repeats and writes
//! itself. Every bound of the connection is reached here once.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const duo = @import("sim/duo.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const connection = @import("connection.zig");
const handshake = @import("handshake.zig");
const quic_crypto = @import("quic-crypto");
const transport_params = @import("transport_params.zig");
const inbound = @import("connection_receive.zig");
const Duo = duo.Duo;
const Setup = real.Setup;
const World = real.World;
const Connection = connection.Connection;
const ms = duo.ms;

const unexpected_message: quic.TransportError = .fromAlert(10);

/// A world and two ends, on the heap because of the buffers.
pub const Bench = struct {
    w: *World,
    d: *Duo,

    pub fn init(client: Setup, server: ?Setup) !Bench {
        const w: *World = try .create(testing.allocator);
        errdefer w.destroy();
        const d = try testing.allocator.create(Duo);
        errdefer testing.allocator.destroy(d);
        var c = client;
        c.world = w;
        var s = server orelse client;
        s.world = w;
        try d.init(testing.allocator, .{ .client = c, .server = s });
        return .{ .w = w, .d = d };
    }

    pub fn connected(client: Setup, server: ?Setup) !Bench {
        var b: Bench = try .init(client, server);
        errdefer b.deinit();
        try b.d.connect();
        return b;
    }

    pub fn deinit(b: *Bench) void {
        b.d.deinit();
        testing.allocator.destroy(b.d);
        b.w.destroy();
    }
};

pub const plain: Setup = .{ .world = undefined };

pub fn drain(c: *Connection) void {
    while (c.notice()) |_| {}
    while (c.event()) |_| {}
}

/// Opens a stream at the client and writes `n` octets.
pub fn request(d: *Duo, n: usize) !quic.StreamId {
    const id = try d.client().openStream(.bidi);
    const chunk: [512]u8 = @splat('r');
    var left = n;
    while (left != 0) left -= try d.client().write(id, chunk[0..@min(left, chunk.len)]);
    return id;
}

// ── the handshake ───────────────────────────────────────────────────────────

test "conn: notices, then streams, in the order a session needs" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    try testing.expectError(error.StreamLimit, c.openStream(.bidi));
    try testing.expectEqualStrings("", c.alpn());
    try testing.expect(c.notice() == null and c.event() == null);
    try d.connect();
    const n = c.notice().?;
    try testing.expectEqualStrings("sim", n.connected.alpn);
    try testing.expect(!n.connected.resumed and !n.connected.early);
    try testing.expect(c.notice().? == .handshake_confirmed);
    try testing.expect(c.notice() == null);
    // For each direction with a limit above 0, asked for before or not.
    try testing.expectEqual(quic.Dir.bidi, c.event().?.streams_available);
    try testing.expectEqual(quic.Dir.uni, c.event().?.streams_available);
    // Once more for the one asked for too early.
    try testing.expectEqual(quic.Dir.bidi, c.event().?.streams_available);
    try testing.expect(c.event() == null);
    try testing.expect(!s.notice().?.connected.resumed and s.notice().? == .handshake_confirmed);
    try testing.expectEqual(quic.Dir.bidi, s.event().?.streams_available);
    try testing.expectEqualStrings("localhost", s.serverName());
    try testing.expectEqualStrings("sim", s.alpn());
    try testing.expect(s.peerCertificate() == null);
    // TLS and the early keys are gone at both ends.
    try testing.expect(c.tls == null and s.tls == null and c.keys.before == null and s.keys.before == null);
    try testing.expect(c.peer_params == null and s.peer_params == null);
    try testing.expectEqual(@as(usize, 0), c.own_rows.capacity + s.own_rows.capacity);
}

test "conn: a limit of 0 in one direction raises no streams_available for it" {
    var few = plain;
    few.config.streams.max_streams_uni = 0;
    var b: Bench = try .connected(plain, few);
    defer b.deinit();
    const c = b.d.client();
    while (c.notice()) |_| {}
    try testing.expectEqual(quic.Dir.bidi, c.event().?.streams_available);
    try testing.expect(c.event() == null);
    try testing.expectError(error.StreamLimit, c.openStream(.uni));
}

test "conn: a server hears a client certificate and gives it out" {
    var auth = plain;
    auth.client_auth = true;
    var b: Bench = try .connected(auth, null);
    defer b.deinit();
    try testing.expectEqualSlices(u8, b.w.client_chain[0], b.d.server().peerCertificate().?);
}

test "conn: the certificate's key is elsewhere, and its answer comes late, wrong or never" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]enum { right, wrong, never }{ .right, .wrong, .never }) |answer| {
        const d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w, .key_away = true } });
        defer d.deinit();
        const s = d.server();
        s.provideSignature("nobody asked");
        try testing.expect(s.signatureRequest() == null and !s.isOver());
        _ = try d.send(0);
        try d.deliver(1);
        try testing.expect(s.notice().? == .signature_needed);
        try testing.expectEqual(null, s.notice());
        // The client gets what there is, and it is not enough.
        try d.wait(300 * ms);
        try testing.expect(s.state == .handshaking and d.client().state == .handshaking);
        const wanted = s.signatureRequest().?;
        try testing.expectEqual(@as(u16, 0x0807), wanted.scheme);
        switch (answer) {
            .right => {
                s.provideSignature(&try w.sign(wanted.message));
                try testing.expectEqual(null, s.signatureRequest());
                try d.connect();
                s.provideSignature("again");
                try testing.expect(!s.isOver());
            },
            .wrong => {
                s.provideSignature(&@as([64]u8, @splat(7)));
                try testing.expectEqual(@as(?quic.TransportError, .fromAlert(80)), d.fault(1));
                s.provideSignature("too late");
            },
            .never => {
                try d.wait(10_000 * ms);
                try testing.expect(s.closed == .handshake_timeout and s.finished());
            },
        }
    }
}

test "conn: a key the server holds is signed with on another thread, and a signer that cannot sign ends that handshake" {
    const tlsserver = @import("tlsserver");
    const Elsewhere = struct {
        buf: [tlsserver.certverify.max_signature_len]u8 = undefined,
        len: usize = 0,

        fn run(x: *@This(), req: tlsserver.SignatureRequest) void {
            const made = tlsserver.certverify.signContent(@fromBackingInt(req.scheme), req.key.?, req.message, null, &x.buf) catch return;
            x.len = made.len;
        }
    };
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]bool{ true, false }) |signs| {
        const d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w, .key_elsewhere = true } });
        defer d.deinit();
        const s = d.server();
        // Nobody was asked.
        s.signatureFailed();
        try testing.expect(!s.isOver());
        _ = try d.send(0);
        try d.deliver(1);
        try testing.expect(s.notice().? == .signature_needed);
        try testing.expectEqual(null, s.notice());
        const wanted = s.signatureRequest().?;
        // The key of the configuration, where it lies.
        try testing.expect(wanted.key.?.ed25519 == &w.ed);
        if (signs) {
            var x: Elsewhere = .{};
            const t = try std.Thread.spawn(.{}, Elsewhere.run, .{ &x, wanted });
            t.join();
            try testing.expect(x.len != 0);
            s.provideSignature(x.buf[0..x.len]);
            try testing.expectEqual(null, s.signatureRequest());
            // The client checks the signature against the certificate.
            try d.connect();
            s.signatureFailed();
            try testing.expect(!s.isOver());
        } else {
            s.signatureFailed();
            try testing.expectEqual(@as(?quic.TransportError, .fromAlert(80)), d.fault(1));
            s.signatureFailed();
            s.provideSignature("too late");
            try testing.expectEqual(@as(?quic.TransportError, .fromAlert(80)), d.fault(1));
        }
    }
    // Without the option the same key signs in the handshake, and nothing is asked.
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w } });
    defer d.deinit();
    _ = try d.send(0);
    try d.deliver(1);
    while (d.server().notice()) |n| try testing.expect(n != .signature_needed);
    try testing.expectEqual(null, d.server().signatureRequest());
    try d.connect();
}

test "conn: the path of the server's chain is judged elsewhere, and its verdict is right, refuses, is another chain's, is none, or never comes" {
    const tlsclient = @import("tlsclient");
    const Elsewhere = struct {
        verdict: ?tlsclient.quic.ChainVerdict = null,

        fn run(x: *@This(), req: tlsclient.quic.ChainRequest) void {
            x.verdict = tlsclient.quic.checkChain(&req);
        }
    };
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]enum { right, right_then_closed, refuses, foreign, none, never }{ .right, .right_then_closed, .refuses, .foreign, .none, .never }) |answer| {
        const d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .client = .{ .world = w, .chain_elsewhere = true }, .server = .{ .world = w } });
        defer d.deinit();
        const c = d.client();
        const s = d.server();
        // Nobody was asked.
        c.chainFailed();
        try testing.expect(c.chainRequest() == null and !c.isOver());
        _ = try d.send(0);
        try d.deliver(1);
        _ = try d.send(1);
        try d.deliver(0);
        try testing.expect(c.notice().? == .chain_needed);
        try testing.expectEqual(null, c.notice());
        // The server has said all it had to and waits for the client's Finished; the client believes nothing of
        // it yet: no key of the application, no stream.
        try d.wait(300 * ms);
        try testing.expect(c.state == .handshaking and s.state == .handshaking);
        try testing.expect(!c.keys.has(.read, .application) and !c.keys.has(.write, .application));
        try testing.expectError(error.StreamLimit, c.openStream(.bidi));
        try testing.expectEqual(null, c.notice());
        const wanted = c.chainRequest().?;
        try testing.expectEqual(@as(usize, 1), wanted.chain().len);
        try testing.expectEqualSlices(u8, w.ck.chain[0], wanted.chain()[0]);
        var right: Elsewhere = .{};
        const t = try std.Thread.spawn(.{}, Elsewhere.run, .{ &right, wanted });
        t.join();
        var v = right.verdict.?;
        try testing.expectEqual(null, v.err);
        // A server judges no chain: a verdict given to it is nothing.
        s.provideChain(&v);
        s.chainFailed();
        try testing.expect(s.state == .handshaking and s.chainRequest() == null);
        switch (answer) {
            .right_then_closed => {
                // The answer is in and nothing is owed: when the connection ends before the handshake is
                // confirmed, what TLS held goes at the next turn, as without the option.
                c.provideChain(&v);
                try testing.expect(c.tls != null and c.chainRequest() == null);
                c.close(3, "");
                _ = try d.send(0);
                try testing.expect(c.tls == null);
            },
            .right => {
                c.provideChain(&v);
                try testing.expectEqual(null, c.chainRequest());
                try testing.expect(c.keys.has(.write, .application));
                try d.connect();
                try testing.expectEqualStrings("sim", c.notice().?.connected.alpn);
                // A second answer is none.
                c.provideChain(&v);
                c.chainFailed();
                try testing.expect(!c.isOver() and c.notice().? == .handshake_confirmed);
            },
            .refuses => {
                v.err = error.CertificateExpired;
                c.provideChain(&v);
                try testing.expectEqual(@as(?quic.TransportError, .fromAlert(45)), d.fault(0));
                v.err = null;
                c.provideChain(&v);
                try testing.expectEqual(@as(?quic.TransportError, .fromAlert(45)), d.fault(0));
            },
            .foreign => {
                v.of[0] ^= 1;
                c.provideChain(&v);
                try testing.expectEqual(@as(?quic.TransportError, .fromAlert(42)), d.fault(0));
            },
            .none => {
                c.chainFailed();
                try testing.expectEqual(@as(?quic.TransportError, .fromAlert(42)), d.fault(0));
                c.chainFailed();
                c.provideChain(&v);
                try testing.expectEqual(@as(?quic.TransportError, .fromAlert(42)), d.fault(0));
            },
            .never => {
                try d.wait(10_000 * ms);
                try testing.expect(c.closed == .handshake_timeout and c.finished());
                try testing.expectEqual(null, c.chainRequest());
                // Somebody may still be reading the chain: it stays where it was, until the answer or `deinit`.
                try testing.expect(c.tls != null);
                try testing.expectEqualSlices(u8, w.ck.chain[0], wanted.chain()[0]);
                if (d.now % 2 == 0) {
                    c.provideChain(&v);
                    try testing.expect(c.tls == null and c.closed == .handshake_timeout);
                }
            },
        }
        if (answer != .right and answer != .right_then_closed) {
            // No connection: the server never saw a Finished.
            try d.wait(300 * ms);
            try testing.expect(c.isOver() and s.state != .connected and s.state != .confirmed);
            while (c.notice()) |n| try testing.expect(n != .connected);
        }
    }
    // Without the option the chain is judged where it arrives, and nothing is asked.
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w } });
    defer d.deinit();
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expectEqual(null, d.client().chainRequest());
    try d.connect();
    while (d.client().notice()) |n| try testing.expect(n != .chain_needed);
}

test "conn: a server sends three times what it got and no more, close and timers included" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try testing.expect(try d.send(0) >= 1);
    // One datagram of the ClientHello, the rest is lost.
    const first = d.queue[1].items[0].bytes;
    try testing.expectEqual(@as(usize, 1200), first.len);
    d.hit(1, first);
    try testing.expect(!s.path.validated);
    var t: usize = 0;
    while (t < 40) : (t += 1) {
        while (s.transmit(d.now, &d.out, 64)) |x| try testing.expect(x.len > 0);
        d.now += 100 * ms;
        s.handleTimeout(d.now);
    }
    try testing.expect(s.stats.octets_sent <= 3600);
    // The credit counts once per datagram, however many packets it holds, and garbage pays too.
    var junk: [100]u8 = @splat(0x40);
    const before = s.path.received;
    d.hit(1, &junk);
    try testing.expectEqual(before + 100, s.path.received);
    s.close(7, "over");
    while (s.transmit(d.now, &d.out, 64)) |_| {}
    try testing.expect(s.stats.octets_sent <= 3 * s.path.received);
}

test "conn: three times holds within one batch of datagrams too" {
    var long = plain;
    long.long_chain = true;
    var b: Bench = try .init(plain, long);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    // The ClientHello was one datagram, the answer has five.
    try testing.expectEqual(@as(u64, 1200), s.path.received);
    const x = s.transmit(d.now, &d.out, 64).?;
    try testing.expect(x.len > 2400 and x.len <= 3600);
    try testing.expect(s.transmit(d.now, &d.out, 64) == null);
    try testing.expectEqual(@as(u64, x.len), s.path.sent);
    // The rest goes when it is paid for.
    s.path.received += 1200;
    try testing.expectEqual(@as(usize, 1200), s.transmit(d.now, &d.out, 1).?.len);
}

test "conn: a packet too short for header protection, with another behind it" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    // Its Initials are acknowledged, so a probe has nothing but a PING; its Handshake packets are not.
    const last: u62 = @intCast(s.recovery.spaces[0].next - 1);
    try d.attack(0, &.{.{ .ack = .{ .largest = last, .delay = 0, .first_range = last } }}, .{ .level = .initial, .pad_to = 1200 });
    s.probes = .{ 1, 1, 0 };
    const sent = s.stats.packets_sent;
    const x = s.transmit(d.now, &d.out, 1).?;
    try testing.expectEqual(sent + 2, s.stats.packets_sent);
    // Neither lies on the other.
    const c = d.client();
    const got = c.stats.packets_received;
    const copy = try testing.allocator.dupe(u8, d.out[0..x.len]);
    defer testing.allocator.free(copy);
    d.hit(0, copy);
    try testing.expectEqual(got + 2, c.stats.packets_received);
    try testing.expectEqual(@as(u64, 0), c.stats.dropped_refused);
}

test "conn: only a Handshake packet or a token proves the client's address" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(!s.path.validated);
    // Too early: another Initial, and Initial ACKs, prove nothing.
    d.now += ms;
    try d.attack(0, &.{.ping}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expect(!s.path.validated and s.keys.has(.read, .initial));
    _ = try d.send(1);
    try d.deliver(0);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.path.validated and !s.keys.has(.read, .initial));
}

test "conn: a small datagram with an Initial is as if it never came" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    const got = s.stats.packets_received;
    // A PING would be due an ACK.
    _ = try d.send(1);
    d.lose(0);
    try d.attack(0, &.{.ping}, .{ .level = .initial, .pad_to = 1199 });
    try testing.expectEqual(@as(u64, 1), s.stats.dropped_small);
    try testing.expectEqual(got, s.stats.packets_received);
    try testing.expect(!s.recovery.ackPending(.initial));
    try d.attack(0, &.{.ping}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expectEqual(got + 1, s.stats.packets_received);
}

test "conn: client Initials are padded, server ones when they ask for an ACK" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    for (0..4) |_| {
        for ([_]u1{ 0, 1 }) |from| {
            _ = try d.send(from);
            for (d.queue[from ^ 1].items) |x| {
                if (x.bytes[0] & 0x80 == 0) continue;
                const p = try packet.parse(x.bytes, .{ .short_dcid_len = 8, .grease_bit = true });
                if (p == .initial) try testing.expect(x.bytes.len >= 1200);
            }
            try d.deliver(from ^ 1);
        }
    }
}

test "conn: packets ahead of their keys are kept, four at most, and read when the keys come" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    // One datagram with an Initial, Handshake and 1-RTT packets: the last ones first.
    try testing.expectEqual(@as(usize, 1), d.queue[0].items.len);
    var parts: [3][]u8 = undefined;
    var n: usize = 0;
    var walk: packet.Walker = .init(d.queue[0].items[0].bytes, .{ .short_dcid_len = 8, .grease_bit = true });
    while (walk.next()) |p| : (n += 1) parts[n] = p.bytes();
    try testing.expect(n >= 2);
    while (n > 1) : (n -= 1) d.hit(0, parts[n - 1]);
    try testing.expect(c.kept_count >= 1 and !c.keys.has(.read, .handshake));
    // Row 17: more that nobody can read only counts.
    var junk: [600]u8 = undefined;
    for (0..10) |_| {
        @memset(&junk, 0x55);
        junk[0] = 0x40;
        @memcpy(junk[1..9], c.local_cid.slice());
        d.hit(0, &junk);
    }
    try testing.expectEqual(@as(u8, connection.max_kept), c.kept_count);
    try testing.expect(c.stats.dropped_no_keys >= 6);
    d.hit(0, parts[0]);
    d.lose(0);
    try testing.expectEqual(@as(u8, 0), c.kept_count);
    try testing.expect(c.state == .connected);
    try d.connect();
}

test "conn: the handshake deadline and the idle timer end it without a word" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    while (c.nextTimeout()) |t| {
        _ = try d.send(0);
        d.lose(1);
        d.now = t;
        c.handleTimeout(t);
        if (d.now > 60_000 * ms) return error.TestUnexpectedResult;
    }
    try testing.expectEqual(@as(u64, 11_000 * ms), d.now);
    try testing.expect(c.finished() and c.event().?.closed == .handshake_timeout);
    try testing.expect(c.event() == null and c.transmit(d.now, &d.out, 1) == null and c.nextTimeout() == null);

    var x: Bench = try .connected(plain, null);
    defer x.deinit();
    const from = x.d.now;
    try x.d.wait(29_000 * ms);
    try testing.expect(!x.d.client().finished());
    try x.d.wait(2_000 * ms);
    try testing.expect(x.d.client().finished() and x.d.server().finished());
    try testing.expect(x.d.now - from <= 31_000 * ms);
    drain(x.d.server());
    try testing.expect(x.d.server().closed == .idle_timeout);
}

test "conn: the idle timer starts again with the first question after an answer, not with every one" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const heard = c.idle_from;
    d.now += 10_000 * ms;
    const id = try request(d, 100);
    _ = try d.send(0);
    try testing.expectEqual(d.now, c.idle_from);
    try testing.expect(c.idle_from > heard);
    const asked = d.now;
    d.now += 100 * ms;
    _ = try c.write(id, "more");
    _ = try d.send(0);
    try testing.expectEqual(asked, c.idle_from);
}

test "conn: a connection that has to stay pings" {
    var alive = plain;
    alive.config.keep_alive_ms = 10_000;
    var b: Bench = try .connected(alive, plain);
    defer b.deinit();
    try b.d.wait(200_000 * ms);
    try testing.expect(!b.d.client().isOver() and !b.d.server().isOver());
}

test "conn: one that is kept alive pings within the idle timeout, and no longer when it is let go" {
    var b: Bench = try .connected(plain, plain);
    defer b.deinit();
    b.d.server().keepAlive(true);
    try b.d.wait(200_000 * ms);
    try testing.expect(!b.d.client().isOver() and !b.d.server().isOver());
    b.d.server().keepAlive(false);
    try b.d.wait(200_000 * ms);
    try testing.expect(b.d.server().isOver());
}

// ── what does not count ─────────────────────────────────────────────────────

/// The whole connection as octets, but for what may change: counters, and the credit of the path.
pub const State = struct {
    hash: u64,

    pub fn of(c: *const Connection) State {
        var copy = c.*;
        copy.stats = .{};
        copy.keys.refused = 0;
        copy.path.received = 0;
        return .{ .hash = std.hash.Wyhash.hash(0, std.mem.asBytes(&copy)) };
    }
};

test "conn: a packet that does not authenticate changes counters and nothing else" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const id = try request(d, 3000);
    _ = id;
    _ = try d.send(0);
    for ([_]u1{ 0, 1 }) |to| {
        const c = d.ends[to].c;
        const before: State = .of(c);
        const good = try testing.allocator.dupe(u8, try d.forge(to ^ 1, &.{ .ping, .{ .max_data = 1 << 30 } }, .{ .pad_to = 60 }));
        defer testing.allocator.free(good);
        // Every single bit of the packet, first octet to tag.
        for (0..good.len * 8) |bit| {
            const bytes = try testing.allocator.dupe(u8, good);
            defer testing.allocator.free(bytes);
            bytes[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            d.hit(to, bytes);
            try testing.expectEqual(before, State.of(c));
        }
        // Cut anywhere, and nothing at all.
        for (0..good.len) |n| {
            const bytes = try testing.allocator.dupe(u8, good[0..n]);
            defer testing.allocator.free(bytes);
            d.hit(to, bytes);
            try testing.expectEqual(before, State.of(c));
        }
        try testing.expect(c.stats.dropped_refused != 0 and c.stats.dropped_foreign != 0);
        // The same packet untouched is one, and twice is none.
        const twice = try testing.allocator.dupe(u8, good);
        defer testing.allocator.free(twice);
        d.hit(to, good);
        const after: State = .of(c);
        try testing.expect(after.hash != before.hash);
        d.hit(to, twice);
        try testing.expectEqual(after, State.of(c));
        try testing.expectEqual(@as(u64, 1), c.stats.dropped_duplicate);
    }
}

test "conn: a client drops a datagram from another address before any work" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const bytes = try d.forge(1, &.{.ping}, .{ .pad_to = 60 });
    const copy = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(copy);
    var other = c.path.remote;
    other.ip4.port += 1;
    const before: State = .of(c);
    const credit = c.path.received;
    c.receive(d.now, .{ .local = c.path.local, .remote = other, .bytes = bytes });
    try testing.expectEqual(before, State.of(c));
    try testing.expectEqual(credit, c.path.received);
    try testing.expectEqual(@as(u64, 1), c.stats.dropped_address);
    try testing.expect(c.transmit(d.now, &d.out, 1) == null);
    // Not even decrypted.
    try testing.expectEqualSlices(u8, copy, bytes);
}

// ── faults ──────────────────────────────────────────────────────────────────

const Fault = struct { frames: []const frame.Frame = &.{}, raw: []const u8 = "", from: u1 = 0, reserved: bool = false, code: quic.TransportError };

test "conn: what a peer must not send, and the code it gets" {
    const cid8 = "newcid88";
    for ([_]Fault{
        // No frame, an unknown one, a cut one, a type in two octets, a DATAGRAM.
        .{ .code = .protocol_violation },
        .{ .raw = "\x21\x00\x00\x00\x00", .code = .frame_encoding_error },
        .{ .raw = "\x01\x01\x01\x01\x06\x00", .code = .frame_encoding_error },
        .{ .raw = "\x40\x01\x00\x00\x00", .code = .protocol_violation },
        .{ .raw = "\x30\x00\x00\x00\x00", .code = .protocol_violation },
        .{ .frames = &.{.ping}, .raw = "\x00\x00\x00\x00", .reserved = true, .code = .protocol_violation },
        // From the wrong side.
        .{ .frames = &.{.handshake_done}, .raw = "\x00\x00\x00\x00", .code = .protocol_violation },
        .{ .frames = &.{.{ .new_token = "abc" }}, .raw = "\x00\x00", .code = .protocol_violation },
        // Acknowledged and never sent.
        .{ .frames = &.{.{ .ack = .{ .largest = 900, .delay = 0, .first_range = 0 } }}, .code = .protocol_violation },
        // Streams.
        .{ .frames = &.{.{ .stream = .{ .id = .init(.client, .bidi, 1 << 40), .data = "x" } }}, .code = .stream_limit_error },
        .{ .frames = &.{.{ .stream = .{ .id = .init(.server, .uni, 0), .data = "x" } }}, .code = .stream_state_error },
        // The one the packet came to, one never given.
        .{ .frames = &.{.{ .retire_connection_id = 0 }}, .raw = "\x00\x00", .code = .protocol_violation },
        .{ .frames = &.{.{ .retire_connection_id = 9 }}, .raw = "\x00\x00", .code = .protocol_violation },
        // Number 0 is another one.
        .{ .frames = &.{.{ .new_connection_id = .{ .sequence = 0, .retire_prior_to = 0, .cid = cid8, .reset_token = @splat(1) } }}, .code = .protocol_violation },
        // CRYPTO after the handshake: a client has nothing to say, a server only tickets.
        .{ .frames = &.{.{ .crypto = .{ .offset = 0, .data = "\x18\x00\x00\x01\x00" } }}, .code = unexpected_message },
        .{ .frames = &.{.{ .crypto = .{ .offset = 0, .data = "\x18\x00\x00\x01\x00" } }}, .from = 1, .code = unexpected_message },
        .{ .frames = &.{.{ .crypto = .{ .offset = connection.crypto_window_after, .data = "x" } }}, .from = 1, .code = .crypto_buffer_exceeded },
    }, 0..) |x, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        const to = x.from ^ 1;
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(to));
        try d.attack(x.from, x.frames, .{ .raw = x.raw, .reserved = x.reserved });
        try testing.expectEqual(@as(?quic.TransportError, x.code), d.fault(to));
        // The other one is told, and the frame is named if there is one.
        try d.wait(0);
        const other = d.ends[x.from].c;
        try testing.expectEqual(@as(u62, @backingInt(x.code)), other.closed.peer.code);
        try testing.expect(other.closed.peer.space == .transport);
    }
}

test "conn: connection IDs over the limit, and too many to retire" {
    for ([_]bool{ false, true }) |retiring| {
        var b: Bench = try .connected(plain, null);
        defer b.deinit();
        const d = b.d;
        // All the peer may give are there already.
        var seq: u62 = 10;
        var code: ?quic.TransportError = null;
        while (code == null and seq < 100) : (seq += 1) {
            var cid: [8]u8 = undefined;
            std.mem.writeInt(u64, &cid, seq, .big);
            const f: frame.Frame = .{ .new_connection_id = .{ .sequence = seq, .retire_prior_to = if (retiring) seq else 0, .cid = &cid, .reset_token = @splat(@truncate(seq)) } };
            try d.attack(0, &.{f}, .{});
            code = d.fault(1);
        }
        try testing.expectEqual(@as(?quic.TransportError, .connection_id_limit_error), code);
        // Four slots held numbers 0 to 3; every further one retires what was there before it.
        try testing.expectEqual(@as(u62, if (retiring) 16 else 11), seq);
    }
}

test "conn: useless frames empty a bucket that fills again" {
    var strict = plain;
    strict.config.glitch_burst = 20;
    strict.config.glitch_rate = 10;
    var b: Bench = try .connected(plain, strict);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const junk: frame.Frame = .{ .path_response = @splat(9) };
    for (0..20) |_| try d.attack(0, &.{junk}, .{});
    try testing.expect(!s.isOver());
    try testing.expectEqual(@as(u64, 20), s.stats.glitches);
    d.now += 1000 * ms;
    for (0..10) |_| try d.attack(0, &.{junk}, .{});
    try testing.expect(!s.isOver());
    try d.attack(0, &.{junk}, .{});
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(1));
}

test "conn: eight tickets are free, more cost a glitch each" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    // The server gave none, so its CRYPTO stream is at 0.
    try testing.expectEqual(@as(u64, 0), s.crypto.out.end);
    var at: u62 = 0;
    for (0..12) |i| {
        // Cut in the middle of the header and of the body.
        for ([_][]const u8{ "\x04\x00", "\x00\x05ab", "cde" }) |part| {
            try d.attack(1, &.{.{ .crypto = .{ .offset = at, .data = part } }}, .{ .pad_to = 50 });
            at += @intCast(part.len);
        }
        try testing.expectEqual(@as(u64, i + 1 -| 8), c.stats.glitches);
    }
    try testing.expect(!c.isOver());
    // Nothing of it is kept.
    try testing.expectEqual(@as(u32, 0), c.crypto.in.chunks.len);
}

/// A NewSessionTicket of an hour, its ticket "t"; `extensions` with their length in front.
fn ticketOf(comptime extensions: []const u8) []const u8 {
    const body = "\x00\x00\x0e\x10\x00\x00\x00\x00\x01n\x00\x01t" ++ extensions;
    return "\x04\x00\x00" ++ [_]u8{body.len} ++ body;
}

/// CRYPTO of the server in 1-RTT packets, five octets in each.
fn serverSays(d: *Duo, at: *u62, octets: []const u8) !void {
    var rest = octets;
    while (rest.len != 0) {
        const n = @min(rest.len, 5);
        try d.attack(1, &.{.{ .crypto = .{ .offset = at.*, .data = rest[0..n] } }}, .{ .pad_to = 50 });
        at.* += @intCast(n);
        rest = rest[n..];
    }
}

test "conn: a client that keeps sessions gives its TLS object back with the handshake confirmed, and keeps the tickets after it" {
    var setup = plain;
    setup.sessions = true;
    var b: Bench = try .connected(setup, plain);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const session = &b.w.sessions[0];
    try testing.expect(c.state == .confirmed and c.tls == null and c.ticket_reader != null);
    try testing.expect(@sizeOf(handshake.Tickets) <= 3456);
    try testing.expect(!session.usable);
    var at: u62 = 0;
    try serverSays(d, &at, comptime ticketOf("\x00\x00"));
    try testing.expect(session.usable);
    try testing.expectEqualStrings("t", session.ticket());
    try testing.expectEqual(@as(u32, 0), session.max_early_data);
    const first_ms = session.received_ms;
    // One that allows 0-RTT, five seconds later: dated by its arrival, with what 0-RTT needs beside it.
    d.now += 5 * std.time.ns_per_s;
    try serverSays(d, &at, comptime ticketOf("\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xff"));
    try testing.expectEqual(@as(u32, 0xffffffff), session.max_early_data);
    try testing.expectEqual(first_ms + 5000, session.received_ms);
    try testing.expectEqualStrings(c.alpn(), session.alpn());
    try testing.expect(session.transportParameters() != null);
    try testing.expectEqual(@as(u64, 0), c.stats.glitches);
    try testing.expect(!c.isOver());
    // RFC 9001 §4.6.1: any other early data size ends the connection, and the reader goes with the first `transmit` after it.
    try serverSays(d, &at, comptime ticketOf("\x00\x08\x00\x2a\x00\x04\x00\x00\x40\x00"));
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(0));
    try testing.expect(c.ticket_reader != null);
    _ = try d.send(0);
    try testing.expect(c.ticket_reader == null);
}

test "conn: a ticket that is half there when the handshake is confirmed is kept whole, and without a wall clock it has no date" {
    var setup = plain;
    setup.sessions = true;
    setup.no_wall_clock = true;
    var b: Bench = try .init(setup, plain);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(c.state == .connected and c.tls != null and c.ticket_reader == null);
    const ticket = comptime ticketOf("\x00\x00");
    try d.attack(1, &.{.{ .crypto = .{ .offset = 0, .data = ticket[0..7] } }}, .{ .pad_to = 50 });
    try d.settle();
    try testing.expect(c.state == .confirmed and c.tls == null and !b.w.sessions[0].usable);
    d.now += 3 * std.time.ns_per_s;
    try d.attack(1, &.{.{ .crypto = .{ .offset = 7, .data = ticket[7..] } }}, .{ .pad_to = 50 });
    try testing.expect(b.w.sessions[0].usable);
    try testing.expectEqualStrings("t", b.w.sessions[0].ticket());
    try testing.expectEqual(@as(i64, 0), b.w.sessions[0].received_ms);
}

test "conn: CRYPTO repeated after the handshake is acknowledged, new octets are not taken" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    // The client's Finished, kept from the server; its stream is the one the server will read.
    try testing.expect(d.client().state == .connected);
    const out = &d.client().first_crypto.?[1].out;
    var finished: [256]u8 = undefined;
    const n: usize = @intCast(out.end);
    out.copyOut(0, finished[0..n]);
    const f: frame.Frame = .{ .crypto = .{ .offset = 0, .data = finished[0..n] } };
    const more: frame.Frame = .{ .crypto = .{ .offset = @intCast(n), .data = "\x01" } };
    // The same packet: whole, and again in part. TLS is gone after the first frame.
    const again: frame.Frame = .{ .crypto = .{ .offset = 3, .data = finished[3..n] } };
    const last = try testing.allocator.dupe(u8, try d.forge(0, &.{ f, again }, .{ .level = .handshake }));
    defer testing.allocator.free(last);
    d.hit(1, last);
    try testing.expect(s.state == .confirmed and s.tls == null);

    var x: Bench = try .init(plain, null);
    defer x.deinit();
    _ = try x.d.send(0);
    try x.d.deliver(1);
    _ = try x.d.send(1);
    try x.d.deliver(0);
    const out2 = &x.d.client().first_crypto.?[1].out;
    out2.copyOut(0, finished[0..n]);
    try x.d.attack(0, &.{ f, more }, .{ .level = .handshake });
    try testing.expect(x.d.server().tls == null);
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), x.d.fault(1));
}

test "conn: CRYPTO past the window during the handshake" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const last = connection.crypto_window - 1;
    try d.attack(0, &.{.{ .crypto = .{ .offset = last, .data = "x" } }}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expect(!s.isOver());
    try d.attack(0, &.{.{ .crypto = .{ .offset = last + 1, .data = "x" } }}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expectEqual(@as(?quic.TransportError, .crypto_buffer_exceeded), d.fault(1));
    // A server that asks for certificates takes a longer message, and as much ahead.
    var auth = plain;
    auth.client_auth = true;
    var x: Bench = try .init(plain, auth);
    defer x.deinit();
    try x.d.attack(0, &.{.{ .crypto = .{ .offset = 20 * 1024 - 1, .data = "x" } }}, .{ .level = .initial, .pad_to = 1200 });
    try testing.expect(!x.d.server().isOver());
    // A client takes as much as the longest message of its TLS: a long certificate chain whose first
    // packet is late may come to more than the least.
    const longest = 24 * 1024;
    try testing.expectEqual(longest, d.client().tls.?.longest);
    try d.attack(1, &.{.{ .crypto = .{ .offset = longest - 1, .data = "x" } }}, .{ .level = .initial });
    try testing.expect(!d.client().isOver());
    try d.attack(1, &.{.{ .crypto = .{ .offset = longest, .data = "x" } }}, .{ .level = .initial });
    try testing.expectEqual(@as(?quic.TransportError, .crypto_buffer_exceeded), d.fault(0));
}

test "conn: transport parameters that do not match the packets" {
    const Case = struct { side: quic.Side, change: *const fn (p: *transport_params.Parameters) void, code: ?quic.TransportError };
    const Change = struct {
        fn none(_: *transport_params.Parameters) void {}
        fn noSource(p: *transport_params.Parameters) void {
            p.initial_source_connection_id = null;
        }
        fn otherSource(p: *transport_params.Parameters) void {
            p.initial_source_connection_id.?.buf[0] ^= 1;
        }
        fn noOriginal(p: *transport_params.Parameters) void {
            p.original_destination_connection_id = null;
        }
        fn otherOriginal(p: *transport_params.Parameters) void {
            p.original_destination_connection_id.?.len -= 1;
        }
        fn retry(p: *transport_params.Parameters) void {
            p.retry_source_connection_id = .{};
        }
        fn version(p: *transport_params.Parameters) void {
            p.version_information = .{ .chosen = 0x6b3343cf, .available = "\x6b\x33\x43\xcf" };
        }
        fn preferred(p: *transport_params.Parameters) void {
            p.preferred_address = .{ .cid = quic.Cid.init("another8") catch unreachable, .reset_token = @splat(3) };
        }
        fn preferredTwice(p: *transport_params.Parameters) void {
            p.preferred_address = .{ .cid = p.initial_source_connection_id.?, .reset_token = @splat(3) };
        }
    };
    var large = plain;
    large.config.max_datagram = 1400;
    large.config.idle_timeout_ms = 7000;
    for ([_]Case{
        .{ .side = .client, .change = Change.none, .code = null },
        .{ .side = .client, .change = Change.noSource, .code = .transport_parameter_error },
        .{ .side = .client, .change = Change.otherSource, .code = .transport_parameter_error },
        .{ .side = .client, .change = Change.noOriginal, .code = .transport_parameter_error },
        .{ .side = .client, .change = Change.otherOriginal, .code = .transport_parameter_error },
        .{ .side = .client, .change = Change.retry, .code = .transport_parameter_error },
        .{ .side = .client, .change = Change.version, .code = .version_negotiation_error },
        .{ .side = .client, .change = Change.preferred, .code = null },
        .{ .side = .client, .change = Change.preferredTwice, .code = .transport_parameter_error },
        .{ .side = .server, .change = Change.none, .code = null },
        .{ .side = .server, .change = Change.noSource, .code = .transport_parameter_error },
        .{ .side = .server, .change = Change.otherSource, .code = .transport_parameter_error },
        .{ .side = .server, .change = Change.version, .code = .version_negotiation_error },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var b: Bench = try .init(large, plain);
        defer b.deinit();
        const side = @backingInt(case.side);
        const c = b.d.ends[side].c;
        const them = b.d.ends[side ^ 1].c;
        if (case.side == .client) c.remote_ids.slots[0].cid = them.local_cid;
        var p: transport_params.Parameters = .{ .initial_source_connection_id = them.local_cid, .max_idle_timeout_ms = 5000, .max_udp_payload_size = 1300, .active_connection_id_limit = 3, .stateless_reset_token = null };
        if (case.side == .client) {
            p.original_destination_connection_id = c.original_dcid;
            p.stateless_reset_token = @splat(8);
        }
        case.change(&p);
        var buf: [512]u8 = undefined;
        const n = try transport_params.write(&buf, &p, case.side.peer(), null);
        const sink: inbound.Sink = .{ .c = c };
        sink.peerParameters(buf[0..n]);
        try testing.expectEqual(case.code, b.d.fault(side));
        if (case.code != null) continue;
        try testing.expectEqual(@as(u64, 5000 * ms), c.idle_timeout);
        try testing.expectEqual(@as(u16, if (case.side == .client) 1300 else 1200), c.largest);
        try testing.expectEqual(@as(u62, 3), c.peer_active_cids);
        if (case.side == .client) try testing.expect(c.remote_ids.isResetToken(&@splat(8)));
        try testing.expectEqual(i == 7, c.remote_ids.slots[1].used);
    }
}

// ── paths, tokens, connection IDs ───────────────────────────────────────────

test "conn: one PATH_RESPONSE, for the newest PATH_CHALLENGE, in a full datagram" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    var many: [40]frame.Frame = undefined;
    for (&many, 0..) |*f, i| f.* = .{ .path_challenge = @splat(@intCast(i)) };
    try d.attack(0, &many, .{});
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expectEqual(@as(usize, 1200), d.queue[0].items[0].bytes.len);
    try testing.expect(d.server().path.answer == null);
    const c = d.client();
    try d.deliver(0);
    // A client that challenged nobody: the answer is a glitch there.
    try testing.expectEqual(@as(u64, 1), c.stats.glitches);
}

test "conn: connection IDs are handed out, retired and replaced" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    // Four at each end, by NEW_CONNECTION_ID.
    for ([_]*Connection{ c, s }) |x| {
        for (&x.remote_ids.slots) |*slot| try testing.expect(slot.used and slot.token != null or slot.seq == 0 and slot.used);
        try testing.expect(x.cidRequest() == null);
    }
    // The client goes on to another one; the server is asked for a fresh one, sent, and told.
    const old = c.remote_ids.cid().*;
    c.remote_ids.current = 1;
    c.remote_ids.slots[0].used = false;
    c.remote_ids.retiring[0] = .{ .state = .owed, .seq = 0 };
    _ = try d.send(0);
    d.lose(1);
    // Lost once: sent again.
    try d.wait(2000 * ms);
    try testing.expect(c.remote_ids.retiring[0].state == .free);
    try testing.expect(s.local_ids.find(old.slice()) == null);
    try testing.expect(c.remote_ids.slots[0].used and c.remote_ids.slots[0].seq == 4);
    try testing.expect(!c.isOver() and !s.isOver());
}

test "conn: each connection ID the peer retires past sixteen a round trip costs a glitch" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    var seq: u62 = 1;
    while (seq < 40) : (seq += 1) {
        // The wrapper of the server answers each with a new one.
        try d.attack(0, &.{.{ .retire_connection_id = seq }}, .{ .raw = "\x00\x00" });
        try testing.expectEqual(@as(u64, seq -| 16), s.stats.glitches);
    }
    try testing.expect(!s.isOver());
    // A round trip later the count starts again.
    d.now += 2 * s.recovery.path().rtt.smoothed;
    const before = s.stats.glitches;
    while (seq < 56) : (seq += 1) try d.attack(0, &.{.{ .retire_connection_id = seq }}, .{ .raw = "\x00\x00" });
    try testing.expectEqual(before, s.stats.glitches);
}

test "conn: a token for the next connection, the newest one, not one that is too long" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    drain(c);
    try testing.expectError(error.InvalidToken, c.sendNewToken("client"));
    try testing.expectError(error.InvalidToken, d.server().sendNewToken(&@as([connection.max_token + 1]u8, @splat(1))));
    try d.server().sendNewToken("first");
    _ = try d.send(1);
    d.lose(0);
    try d.server().sendNewToken("second");
    try d.wait(2000 * ms);
    try testing.expectEqualStrings("second", c.notice().?.new_token);
    try testing.expect(c.notice() == null);
    try d.attack(1, &.{.{ .new_token = &@as([connection.max_token + 1]u8, @splat(1)) }}, .{});
    try testing.expect(c.notice() == null and !c.isOver());
}

// ── keys ────────────────────────────────────────────────────────────────────

test "conn: a key update of either side, again and again, and one at the same time" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const id = try request(d, 100);
    try d.wait(100 * ms);
    for (0..4) |i| {
        const phase = c.keys.write_phase;
        if (i % 2 == 0) c.updateKeys() else s.updateKeys();
        if (i == 2) s.updateKeys();
        _ = try c.write(id, "x");
        try d.wait(50 * ms);
        s.ping_owed = true;
        c.ping_owed = true;
        // Long enough for the old read keys to go.
        try d.wait(3000 * ms);
        try testing.expect(c.keys.write_phase != phase);
        try testing.expectEqual(c.keys.write_phase, s.keys.write_phase);
        try testing.expectEqual(c.keys.write_phase, c.keys.read_phase);
        try testing.expect(c.keys.other == .next and s.keys.other == .next);
        try testing.expect(!c.isOver() and !s.isOver());
    }
}

test "conn: packets sealed before a key update are read after it, for three PTO" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const late = try testing.allocator.dupe(u8, try d.forge(0, &.{.ping}, .{ .pad_to = 60 }));
    defer testing.allocator.free(late);
    const later = try testing.allocator.dupe(u8, try d.forge(0, &.{.ping}, .{ .pad_to = 60 }));
    defer testing.allocator.free(later);
    c.keys.updateWrite();
    try d.attack(0, &.{.ping}, .{ .pad_to = 60 });
    try testing.expect(s.keys.read_phase == 1 and s.keys.other == .previous);
    const got = s.stats.packets_received;
    d.hit(1, late);
    try testing.expectEqual(got + 1, s.stats.packets_received);
    const until = s.keys.deadline().?;
    try testing.expect(until > d.now);
    d.now = until;
    s.handleTimeout(d.now);
    d.hit(1, later);
    try testing.expectEqual(got + 1, s.stats.packets_received);
    try testing.expect(!s.isOver());
}

test "conn: an old key for a newer number is a key update error" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const next = try c.recovery.nextPacketNumber(.application);
    const old = try testing.allocator.dupe(u8, try d.forge(0, &.{.ping}, .{ .pad_to = 60, .pn = next + 50 }));
    defer testing.allocator.free(old);
    c.keys.updateWrite();
    try d.attack(0, &.{.ping}, .{ .pad_to = 60 });
    d.hit(1, old);
    try testing.expectEqual(@as(?quic.TransportError, .key_update_error), d.fault(1));
}

test "conn: the limits of the AEAD: our key changes in time or the connection ends" {
    // By our own count.
    var often = plain;
    often.config.key_update_after = 5;
    var b: Bench = try .connected(often, null);
    defer b.deinit();
    const d = b.d;
    const id = try request(d, 100);
    for (0..60) |_| {
        _ = try d.client().write(id, "y");
        try d.wait(500 * ms);
    }
    try testing.expect(d.client().stats.key_updates >= 4 and !d.client().isOver());
    try testing.expect(d.client().keys.sealed[3] < 40);

    // The suite's limit, with no ACK that would allow an update.
    var x: Bench = try .connected(plain, null);
    defer x.deinit();
    const c = x.d.client();
    // Without AES in hardware the client asked for ChaCha20-Poly1305, which has no such limit.
    try c.keys.install(.write, .application, .aes_128_gcm_sha256, &@as([32]u8, @splat(7)));
    c.keys.sealed[3] = (1 << 23) - 64;
    c.keys.write_from = std.math.maxInt(u62);
    _ = try request(x.d, 10);
    try testing.expectEqual(@as(usize, 1), try x.d.send(0));
    try testing.expectEqual(@as(?quic.TransportError, .aead_limit_reached), x.d.fault(0));

    // Forgeries.
    var y: Bench = try .connected(plain, null);
    defer y.deinit();
    y.d.server().keys.refused = y.d.server().keys.suite.integrityLimit();
    const bytes = try y.d.forge(0, &.{.ping}, .{ .pad_to = 60 });
    bytes[bytes.len - 1] ^= 1;
    y.d.hit(1, bytes);
    try testing.expectEqual(@as(?quic.TransportError, .aead_limit_reached), y.d.fault(1));
}

// ── closing ─────────────────────────────────────────────────────────────────

test "conn: our own close: the streams are gone at once, one last event, three PTO" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    const id = try request(d, 100);
    try d.wait(100 * ms);
    try testing.expectEqual(@as(usize, 100), (try s.peek(id)).bytes.len);
    c.close(77, "that is all");
    c.close(78, "twice");
    try testing.expectError(error.UnknownStream, c.peek(id));
    try testing.expectError(error.UnknownStream, c.write(id, "x"));
    try testing.expectError(error.UnknownStream, c.writeBorrowed(id, "x", .{}));
    try testing.expectError(error.UnknownStream, c.finish(id));
    try testing.expectError(error.Closed, c.openStream(.bidi));
    while (c.notice()) |_| {}
    const e = c.event().?.closed.local;
    try testing.expect(e.space == .application and e.code == 77);
    try testing.expectEqualStrings("that is all", e.reason);
    try testing.expect(c.event() == null and try c.acceptStream(.bidi) == null);
    // Due at once, and then for three PTO.
    try testing.expect(c.nextTimeout().? <= d.now);
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    const end = c.nextTimeout().?;
    try testing.expectEqual(d.now + 3 * c.recovery.probeTimeout(), end);
    try d.deliver(1);
    try testing.expect(s.state == .draining and try d.send(1) == 0);
    // The peer still reads what had arrived, then hears of the close; it can do nothing else.
    try testing.expectEqual(@as(usize, 100), (try s.peek(id)).bytes.len);
    s.consume(id, 100);
    try testing.expectError(error.UnknownStream, s.write(id, "x"));
    while (s.notice()) |_| {}
    var last: ?connection.Event = null;
    while (s.event()) |x| last = x;
    try testing.expect(last.?.closed.peer.space == .application and last.?.closed.peer.code == 77);
    try testing.expectEqualStrings("that is all", last.?.closed.peer.reason);
    d.now = end;
    c.handleTimeout(d.now);
    s.handleTimeout(d.now);
    try testing.expect(c.finished() and s.finished());
    try testing.expect(c.nextTimeout() == null);
}

test "conn: while closing, answers get rarer, and the peer's close ends them" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    c.close(1, "");
    try testing.expectEqual(@as(usize, 1), try d.send(0));
    d.lose(1);
    var answers: usize = 0;
    for (0..64) |_| {
        try d.attack(1, &.{.ping}, .{ .pad_to = 40 });
        answers += try d.send(0);
    }
    // At packets 1, 2, 4, 8, 16, 32 and 64.
    try testing.expectEqual(@as(usize, 7), answers);
    // Garbage gets none.
    var junk: [60]u8 = @splat(0x41);
    d.hit(0, &junk);
    try testing.expectEqual(@as(usize, 0), try d.send(0));
    try d.attack(1, &.{.{ .connection_close = .{ .code = .no_error } }}, .{ .pad_to = 40 });
    try testing.expect(c.state == .draining);
    try testing.expect(c.closed == .local);
    try testing.expectEqual(@as(usize, 0), try d.send(0));
}

test "conn: an application's close before 1-RTT says nothing of the application" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    _ = try d.send(0);
    try d.deliver(1);
    d.server().close(1234, "secret of the application");
    _ = try d.send(1);
    try d.deliver(0);
    const c = d.client();
    try testing.expect(c.state == .draining);
    try testing.expectEqual(@as(u62, 0x0c), c.closed.peer.code);
    try testing.expect(c.closed.peer.space == .transport and c.closed.peer.reason.len == 0);
}

test "conn: closing ends though the close can never leave" {
    // A server without credit, and only its timer is called.
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    s.path.sent = 3 * s.path.received;
    s.close(0, "");
    try testing.expect(s.nextTimeout().? <= d.now);
    s.handleTimeout(d.now);
    const end = s.nextTimeout().?;
    try testing.expect(end > d.now);
    try testing.expect(s.transmit(d.now, &d.out, 1) == null);
    s.handleTimeout(end - 1);
    try testing.expect(!s.finished());
    s.handleTimeout(end);
    try testing.expect(s.finished());

    // One that is never given a buffer, or too small a one.
    var x: Bench = try .init(plain, null);
    defer x.deinit();
    const c = x.d.client();
    c.close(0, "");
    try testing.expect(c.transmit(x.d.now, x.d.out[0..10], 1) == null);
    const until = c.nextTimeout().?;
    try testing.expect(until > x.d.now);
    c.handleTimeout(until);
    try testing.expect(c.finished());
}

test "conn: a stateless reset drains, one of nobody's does nothing" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    var reset: [40]u8 = @splat(0x47);
    d.hit(0, &reset);
    try testing.expect(!c.isOver());
    reset = @splat(0x47);
    reset[24..40].* = real.Subject.tokenOf(&d.server().local_cid);
    // Too short to be one, and with a long header.
    var short: [20]u8 = reset[20..40].*;
    short[0] = 0x40;
    d.hit(0, &short);
    var long = reset;
    long[0] = 0xc0;
    d.hit(0, &long);
    try testing.expect(!c.isOver());
    d.hit(0, &reset);
    try testing.expect(c.state == .draining and c.closed == .stateless_reset);
    try testing.expect(!c.finished() and try d.send(0) == 0);
    d.now = c.nextTimeout().?;
    c.handleTimeout(d.now);
    try testing.expect(c.finished());
}

// ── what a client takes on trust ────────────────────────────────────────────

/// A Retry for the first Initial of `c`, with a tag.
pub fn retryFor(c: *Connection, buf: []u8, scid: []const u8, token: []const u8) ![]u8 {
    const n = try packet.writeRetry(buf, c.version, c.local_cid.slice(), scid, token, 5);
    const tag = try quic_crypto.computeRetryTag(c.version, c.original_dcid.slice(), buf[0..n]);
    @memcpy(buf[n..][0..16], &tag);
    return buf[0 .. n + 16];
}

test "conn: Retry: once, with its tag, and the Initial again with token and number going on" {
    var b: Bench = try .init(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    var buf: [1500]u8 = undefined;
    _ = try d.send(0);
    d.lose(1);
    const before: State = .of(c);
    const flipped = try retryFor(c, &buf, "retrycid", "the token");
    flipped[flipped.len - 1] ^= 1;
    d.hit(0, flipped);
    // The same connection ID as before, an unknown destination, a token nobody keeps.
    d.hit(0, try retryFor(c, &buf, c.original_dcid.slice(), "the token"));
    const cid = c.local_cid;
    c.local_cid.buf[0] ^= 1;
    const other = try retryFor(c, &buf, "retrycid", "the token");
    c.local_cid = cid;
    d.hit(0, other);
    d.hit(0, try retryFor(c, &buf, "retrycid", &@as([connection.max_retry_token + 1]u8, @splat(7))));
    try testing.expectEqual(before, State.of(c));
    try testing.expect(c.stats.dropped_refused == 1 and c.stats.dropped_foreign == 3);
    // Of an earlier connection: given back.
    c.token = try c.gpa.dupe(u8, "an old token");
    d.hit(0, try retryFor(c, &buf, "retrycid", "the token"));
    try testing.expectEqualStrings("retrycid", c.retry_scid.?.slice());
    // New keys, counted from the start.
    try testing.expectEqual(@as(u64, 0), c.keys.sealed[0]);
    try testing.expectEqualStrings("the token", c.token);
    // A second one is late.
    d.hit(0, try retryFor(c, &buf, "again---", "another"));
    try testing.expectEqualStrings("the token", c.token);
    try testing.expect(try d.send(0) != 0);
    const p = (try packet.parse(d.queue[1].items[0].bytes, .{ .short_dcid_len = 8 })).initial;
    try testing.expectEqualStrings("the token", p.token);
    try testing.expectEqualStrings("retrycid", p.dcid);
    try testing.expect((try c.recovery.nextPacketNumber(.initial)) >= 2);
}

test "conn: a handshake after a Retry, with the address proved by the token" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    const setup: Setup = .{ .world = w };
    try d.init(testing.allocator, .{ .client = setup });
    defer d.deinit();
    const c = d.client();
    var buf: [1000]u8 = undefined;
    _ = try d.send(0);
    d.lose(1);
    d.hit(0, try retryFor(c, &buf, "retrycid", "the token"));
    // The endpoint makes the server's connection only now.
    d.ends[1].deinit();
    var after = setup;
    after.retry_scid = try .init("retrycid");
    d.setups[1] = after;
    d.ends[1] = try .init(testing.allocator, .{ .side = .server, .local = c.path.remote, .remote = c.path.local, .seed = 1, .now = d.now, .ctx = &d.setups[1] });
    try testing.expect(d.server().path.validated);
    try d.connect();
}

test "conn: Version Negotiation: only the first answer, never with our own version" {
    const wire = [_]u32{ 0x1a2a3a4a, quic.Version.v2.wire() };
    var buf: [200]u8 = undefined;
    for ([_]struct { list: []const u32, taken: bool, other: ?quic.Version = null, given_up: ?quic.Version = null, late: bool = false, scid: ?[]const u8 = null }{
        .{ .list = &wire, .taken = true, .other = .v2 },
        .{ .list = &.{0x1a2a3a4a}, .taken = true },
        .{ .list = &wire, .taken = true, .given_up = .v2 },
        .{ .list = &.{ quic.Version.v2.wire(), quic.Version.v1.wire() }, .taken = false },
        .{ .list = &wire, .taken = false, .scid = "notthis1" },
        .{ .list = &wire, .taken = false, .late = true },
    }, 0..) |x, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var b: Bench = try .init(plain, null);
        defer b.deinit();
        const d = b.d;
        const c = d.client();
        c.given_up = x.given_up;
        _ = try d.send(0);
        if (x.late) {
            try d.deliver(1);
            _ = try d.send(1);
            try d.deliver(0);
        }
        const n = try packet.writeVersionNegotiation(&buf, c.local_cid.slice(), x.scid orelse c.original_dcid.slice(), x.list, 3);
        d.hit(0, buf[0..n]);
        try testing.expectEqual(x.taken, c.finished());
        if (x.taken) try testing.expectEqual(x.other, c.event().?.closed.version_mismatch);
    }
}

test "conn: a client that gave a version up wants to hear that the server does not have it" {
    // Our server has both, so a Version Negotiation that said otherwise was a lie.
    var second = plain;
    second.version = .v2;
    var b: Bench = try .init(second, null);
    defer b.deinit();
    const d = b.d;
    d.client().given_up = .v1;
    _ = try d.wait(100 * ms);
    try testing.expectEqual(@as(?quic.TransportError, .version_negotiation_error), d.fault(0));
}

test "conn: after Version Negotiation a server of version 1 may say nothing about versions" {
    const Case = struct { version: quic.Version, given_up: quic.Version, code: ?quic.TransportError };
    for ([_]Case{
        // RFC 9368 §8: as if it had said "version 1, and only that".
        .{ .version = .v1, .given_up = .v2, .code = null },
        .{ .version = .v1, .given_up = .v1, .code = .version_negotiation_error },
        // §4.
        .{ .version = .v2, .given_up = .v1, .code = .version_negotiation_error },
    }) |x| {
        var other = plain;
        other.version = x.version;
        var b: Bench = try .init(other, null);
        defer b.deinit();
        const c = b.d.client();
        const theirs = b.d.server().local_cid;
        c.remote_ids.slots[0].cid = theirs;
        c.given_up = x.given_up;
        const p: transport_params.Parameters = .{ .initial_source_connection_id = theirs, .original_destination_connection_id = c.original_dcid };
        var buf: [512]u8 = undefined;
        const n = try transport_params.write(&buf, &p, .server, null);
        const sink: inbound.Sink = .{ .c = c };
        sink.peerParameters(buf[0..n]);
        try testing.expectEqual(x.code, b.d.fault(0));
    }
}

test "conn: an unknown version, another version and a stranger's packet only count" {
    var b: Bench = try .connected(plain, null);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    var buf: [1200]u8 = @splat(0);
    for ([_]u32{ 0x1a2a3a4a, quic.Version.v2.wire() }, 1..) |wire, i| {
        buf[0] = 0xc0;
        std.mem.writeInt(u32, buf[1..5], wire, .big);
        buf[5] = 8;
        @memcpy(buf[6..14], c.local_cid.slice());
        buf[14] = 0;
        // Token length 0, then a Length.
        buf[15] = if (wire == quic.Version.v2.wire()) 0x40 else 0;
        buf[16] = 100;
        const before: State = .of(c);
        const n = c.stats.dropped_foreign;
        d.hit(0, &buf);
        try testing.expectEqual(before, State.of(c));
        try testing.expect(c.stats.dropped_foreign > n or i == 2);
    }
}

// ── 0-RTT ───────────────────────────────────────────────────────────────────

/// Two ends, the client with a session of `first`.
pub fn resumed(first: Setup, second: Setup) !Bench {
    var c = first;
    c.sessions = true;
    c.early = true;
    var s = first;
    s.tickets = true;
    s.early = true;
    var b: Bench = try .connected(c, s);
    errdefer b.deinit();
    s = second;
    s.tickets = true;
    s.early = true;
    try reconnect(&b, c, s);
    return b;
}

/// Two new ends in the same world: the client has the session of the last ones.
fn reconnect(b: *Bench, client: Setup, server: Setup) !void {
    var c = client;
    c.world = b.w;
    var s = server;
    s.world = b.w;
    b.d.deinit();
    // For `deinit` if this fails.
    errdefer b.d.init(testing.allocator, .{ .client = .{ .world = b.w } }) catch unreachable;
    try b.d.init(testing.allocator, .{ .seed = 2, .client = c, .server = s });
}

test "conn: the age of a ticket counts from its arrival, however long after the start" {
    const Case = struct { late_s: u32, clock: bool };
    for ([_]Case{ .{ .late_s = 0, .clock = true }, .{ .late_s = 5, .clock = true }, .{ .late_s = 600, .clock = true }, .{ .late_s = 600, .clock = false } }) |case| {
        var c = plain;
        c.sessions = true;
        c.early = true;
        c.no_wall_clock = !case.clock;
        c.config.handshake_timeout_ms = 0;
        c.config.idle_timeout_ms = 0;
        var s = c;
        s.sessions = false;
        s.tickets = true;
        var b: Bench = try .init(c, s);
        defer b.deinit();
        const start = b.w.now_ms;
        _ = try b.d.send(0);
        try b.d.deliver(1);
        _ = try b.d.send(1);
        try b.d.deliver(0);
        // The client's Finished is on its way for so long, and the tickets answer it.
        _ = try b.d.send(0);
        b.d.now += @as(u64, case.late_s) * std.time.ns_per_s;
        b.w.now_ms += @as(i64, case.late_s) * 1000;
        try b.d.settle();
        try testing.expect(b.w.sessions[0].usable);
        // With no wall clock there is no age: 0 now, as at the start of the next connection.
        try testing.expectEqual(if (case.clock) start + @as(i64, case.late_s) * 1000 else 0, b.w.sessions[0].received_ms);
        b.w.now_ms += 3000;
        try reconnect(&b, c, s);
        _ = try b.d.send(0);
        try b.d.deliver(1);
        // What the ClientHello says, less what the server counts.
        try testing.expectEqual(@as(?i64, if (case.clock) 0 else -3), b.d.server().tls.?.engine.server.tls.ticketAgeSkew());
        try testing.expect(b.d.server().earlyData());
    }
}

test "conn: 0-RTT data is read before the handshake is over, by a server that says so" {
    var b: Bench = try resumed(plain, plain);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    const s = d.server();
    try testing.expect(c.earlyData() and !s.earlyData());
    try testing.expectEqualStrings("sim", c.alpn());
    try testing.expect(c.event().? == .streams_available);
    const id = try request(d, 700);
    try c.finish(id);
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(s.earlyData() and s.state == .handshaking);
    // The streams come before `connected` here, and only here.
    try testing.expect(s.notice() == null);
    try testing.expectEqualStrings("sim", s.alpn());
    try testing.expect(s.event().? == .streams_available and s.event().? == .streams_available);
    try testing.expectEqual(quic.Dir.bidi, s.event().?.stream_opened);
    try testing.expectEqual(id, (try s.acceptStream(.bidi)).?);
    try testing.expectEqual(@as(usize, 700), (try s.peek(id)).bytes.len);
    // And answered at once, in 1-RTT.
    try testing.expectEqual(@as(usize, 6), try s.write(id, "answer"));
    try s.finish(id);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(c.state == .connected and !c.earlyData());
    try testing.expectEqualStrings("answer", (try c.peek(id)).bytes);
    try d.connect();
    try testing.expect(!s.earlyData() and s.early == .accepted);
    for ([_]*Connection{ c, s }) |x| {
        const n = x.notice().?.connected;
        try testing.expect(n.resumed and n.early);
    }
    // The limits of a client are known once.
    while (s.event()) |e| try testing.expect(e != .streams_available);
    // Three PTO after the first 1-RTT packet the keys go.
    try d.wait(3000 * ms);
    try testing.expect(!s.keys.has(.read, .early) and s.keys.before == null);
}

test "conn: 0-RTT that overtakes the ClientHello is kept for it" {
    var b: Bench = try resumed(plain, plain);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try request(d, 300);
    _ = try d.send(0);
    // The packets of the client's datagrams, 0-RTT first.
    var early: usize = 0;
    for ([_]bool{ true, false }) |first| for (d.queue[1].items) |x| {
        var w: packet.Walker = .init(x.bytes, .{ .short_dcid_len = 8, .grease_bit = true });
        while (w.next()) |p| if ((p == .zero_rtt) == first) {
            early += @intFromBool(first);
            // Alone, but the Initial has to be in a full datagram.
            if (first) d.hit(1, p.bytes()) else {
                var full: [1200]u8 = @splat(0);
                @memcpy(full[0..p.bytes().len], p.bytes());
                d.hit(1, &full);
            }
        };
    };
    d.lose(1);
    try testing.expect(early >= 1);
    try testing.expectEqual(id, (try s.acceptStream(.bidi)).?);
    try testing.expectEqual(@as(usize, 300), (try s.peek(id)).bytes.len);
    try testing.expectEqual(@as(u8, 0), s.kept_count);
}

test "conn: 0-RTT refused: every stream is gone, the ids start again, limits are announced again" {
    var less = plain;
    less.config.streams.max_streams_bidi = 7;
    var b: Bench = try resumed(plain, less);
    defer b.deinit();
    const d = b.d;
    const c = d.client();
    while (c.event()) |_| {}
    const id = try request(d, 5000);
    try d.connect();
    try testing.expect(c.early == .rejected and d.server().early == .none);
    // The session was taken up all the same.
    for ([_]*Connection{ c, d.server() }) |x| {
        const n = x.notice().?.connected;
        try testing.expect(n.resumed and !n.early);
    }
    try testing.expect(c.event().? == .early_data_rejected);
    try testing.expectError(error.UnknownStream, c.peek(id));
    try testing.expectEqual(quic.Dir.bidi, c.event().?.streams_available);
    try testing.expectEqual(quic.Dir.uni, c.event().?.streams_available);
    try testing.expectEqual(id, try c.openStream(.bidi));
    try testing.expect(try d.server().acceptStream(.bidi) == null);
    try testing.expectEqual(@as(u64, 0), c.inspect().bytes_in_flight);
    for (0..6) |_| _ = try c.openStream(.bidi);
    try testing.expectError(error.StreamLimit, c.openStream(.bidi));
}

test "conn: a ticket the server cannot open is a whole handshake, and both ends say so" {
    var b: Bench = try resumed(plain, plain);
    defer b.deinit();
    const d = b.d;
    try testing.expect(d.client().early == .offered);
    b.w.ring = .init();
    b.w.ring.rotate(1, &@as([32]u8, @splat(0x34)), @divTrunc(b.w.now_ms, 1000));
    try d.connect();
    for ([_]*Connection{ d.client(), d.server() }) |x| {
        const n = x.notice().?.connected;
        try testing.expect(!n.resumed and !n.early);
    }
    try testing.expect(d.client().early == .rejected);
}

test "conn: a server that accepts 0-RTT may not allow less than it did" {
    var b: Bench = try resumed(plain, plain);
    defer b.deinit();
    const d = b.d;
    _ = try request(d, 10);
    _ = try d.send(0);
    // Its own check is what `acceptEarly` does; here the limits change behind it.
    d.setups[1].config.streams.max_streams_bidi = 100;
    const s = d.server();
    s.streams.config.max_streams_bidi = 1;
    var buf: [512]u8 = undefined;
    var p: transport_params.Parameters = .{ .initial_source_connection_id = s.local_cid, .original_destination_connection_id = s.original_dcid };
    s.streams.transportParameters(&p);
    const n = try transport_params.write(&buf, &p, .server, null);
    try s.tls.?.engine.server.tls.setQuicTransportParameters(buf[0..n]);
    try d.deliver(1);
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), d.fault(0));
}
