// SPDX-License-Identifier: MIT

//! What a session on offer is asked instead of its chain's signatures
//! (`Client.storedChainValid`, `verify.recordedPath`). Every session here
//! comes from a full handshake with `tlsserver`, over QUIC and over TCP: an
//! entry filled by hand has no path record and takes the other way. The TLS
//! 1.2 ones are the TCP session dressed as one, for `tlsserver` has no TLS
//! 1.2 (`interop_test.zig` has the record of a genuine one).

const std = @import("std");
const tls = std.crypto.tls;
const mem = std.mem;
const testing = std.testing;
const Certificate = std.crypto.Certificate;
const Client = @import("Client.zig");
const ech = @import("ech.zig");
const quic = @import("quic.zig");
const session = @import("session.zig");
const verify = @import("verify.zig");
const qt = @import("quic_test.zig");
const der = @import("testkit").der;
const World = qt.World;
const Peer = qt.Peer;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const host = "good.example.test";
const other_host = "other.example.test";
/// `World`'s clock at the full handshake.
const t0 = qt.base_s;
const year = 365 * 24 * 3600;

// ── certificates ───────────────────────────────────────────────────────────

const Window = struct { from: i64 = -year, until: i64 = year };

/// A writer of P-256 certificates.
const Gen = struct {
    a: mem.Allocator,
    serial: u8 = 1,

    fn seq(g: *Gen, parts: []const []const u8) ![]const u8 {
        return der.tlv(g.a, 0x30, parts);
    }

    fn name(g: *Gen, cn: []const u8) ![]const u8 {
        const atv = try g.seq(&.{ "\x06\x03\x55\x04\x03", try der.tlv(g.a, 0x0c, &.{cn}) });
        return g.seq(&.{try der.tlv(g.a, 0x31, &.{atv})});
    }

    fn time(g: *Gen, offset: i64) ![]const u8 {
        const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(t0 + offset) };
        const yd = es.getEpochDay().calculateYearDay();
        const md = yd.calculateMonthDay();
        const ds = es.getDaySeconds();
        const s = try g.a.print("{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
            yd.year % 100,        md.month.numeric(),      md.day_index + 1,
            ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
        });
        return der.tlv(g.a, 0x17, &.{s});
    }

    fn ext(g: *Gen, oid: []const u8, critical: bool, value: []const u8) ![]const u8 {
        return g.seq(&.{ oid, if (critical) "\x01\x01\xff" else "", try der.tlv(g.a, 0x04, &.{value}) });
    }

    const Spec = struct {
        subject: []const u8,
        issuer: []const u8,
        key: *const Ecdsa.KeyPair,
        signer: *const Ecdsa.KeyPair,
        ca: bool,
        window: Window = .{},
        /// nameConstraints: this dNSName is excluded.
        excluded: ?[]const u8 = null,
    };

    fn cert(g: *Gen, s: Spec) ![]const u8 {
        const alg = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
        const point = s.key.public_key.toUncompressedSec1();
        const spki = try g.seq(&.{
            "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07",
            try der.tlv(g.a, 0x03, &.{ "\x00", &point }),
        });
        var exts: [3][]const u8 = @splat("");
        if (s.ca) {
            exts[0] = try g.ext("\x06\x03\x55\x1d\x13", true, "\x30\x03\x01\x01\xff"); // cA
            exts[1] = try g.ext("\x06\x03\x55\x1d\x0f", true, "\x03\x02\x01\x06"); // keyCertSign, cRLSign
        } else exts[0] = try g.ext("\x06\x03\x55\x1d\x11", false, try g.seq(&.{try der.tlv(g.a, 0x82, &.{host})}));
        if (s.excluded) |dns| {
            const subtree = try g.seq(&.{try der.tlv(g.a, 0x82, &.{dns})});
            exts[2] = try g.ext("\x06\x03\x55\x1d\x1e", true, try g.seq(&.{try der.tlv(g.a, 0xa1, &.{subtree})}));
        }
        const tbs = try g.seq(&.{
            "\xa0\x03\x02\x01\x02",
            &.{ 0x02, 0x01, g.serial },
            alg,
            try g.name(s.issuer),
            try g.seq(&.{ try g.time(s.window.from), try g.time(s.window.until) }),
            try g.name(s.subject),
            spki,
            try der.tlv(g.a, 0xa3, &.{try g.seq(&exts)}),
        });
        g.serial += 1;
        const sig = try s.signer.sign(tbs, null);
        var sig_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        return g.seq(&.{ tbs, alg, try der.tlv(g.a, 0x03, &.{ "\x00", sig.toDer(&sig_buf) }) });
    }
};

fn keyOf(seed: u8) Ecdsa.KeyPair {
    return Ecdsa.KeyPair.generateDeterministic(@splat(seed)) catch unreachable;
}

const root_key = 1;
const inter_key = 2;
const leaf_key = 3;

// ── a world with sessions in it ────────────────────────────────────────────

const Transport = enum { quic, tls13, tls12 };

const Made = struct {
    arena: std.heap.ArenaAllocator,
    g: Gen,
    w: *World,
    root: []const u8,
    /// What the server sends.
    sent: []const []const u8,
    storage: [2]session.ClientSession,
    /// The entries as the full handshakes left them.
    primed: [2]session.ClientSession,
    cache: session.SessionCache,
    none: Certificate.Bundle,

    const Setup = struct {
        root: Window = .{},
        inter: Window = .{},
        leaf: Window = .{},
        /// An expired certificate of nobody's path, sent last.
        stray: bool = false,
        /// Before the intermediate another one of its name and key, which
        /// excludes the host: the first path found is refused as a whole.
        refused: bool = false,
        /// One certificate, by its own key, under `.ca = .self_signed`.
        self_signed: bool = false,
    };

    fn create(s: Setup) !*Made {
        const m = try testing.allocator.create(Made);
        errdefer testing.allocator.destroy(m);
        m.arena = .init(testing.allocator);
        errdefer m.arena.deinit();
        const a = m.arena.allocator();
        m.g = .{ .a = a };
        m.none = .empty;
        const rk = keyOf(root_key);
        const ik = keyOf(inter_key);
        const lk = keyOf(leaf_key);
        m.root = try m.g.cert(.{ .subject = "root", .issuer = "root", .key = &rk, .signer = &rk, .ca = true, .window = s.root });
        const inter = try m.g.cert(.{ .subject = "inter", .issuer = "root", .key = &ik, .signer = &rk, .ca = true, .window = s.inter });
        const leaf = try m.g.cert(.{ .subject = "leaf", .issuer = if (s.self_signed) "leaf" else "inter", .key = &lk, .signer = if (s.self_signed) &lk else &ik, .ca = false, .window = s.leaf });
        const stray = try m.g.cert(.{ .subject = "stray", .issuer = "nobody", .key = &ik, .signer = &ik, .ca = true, .window = .{ .until = -1 } });
        const refused = try m.g.cert(.{ .subject = "inter", .issuer = "root", .key = &ik, .signer = &rk, .ca = true, .excluded = host });
        const all = try a.dupe([]const u8, if (s.refused) &.{ leaf, refused, inter } else &.{ leaf, inter, stray });
        m.sent = all[0..if (s.self_signed) 1 else if (s.stray or s.refused) 3 else 2];

        m.w = try .create(testing.allocator);
        errdefer m.w.destroy();
        m.w.bundle.deinit(testing.allocator);
        m.w.bundle = try bundleOf(m.root);

        m.cache = .init(&m.storage, null);
        const setup: qt.ServerSetup = .{ .suites = &.{.aes_128_gcm_sha256}, .tickets = true, .early = true };
        {
            const p: *Peer = try .create(m.w, setup);
            defer p.destroy();
            m.certify(p, &lk.secret_key);
            const e = qt.entropyOf(500);
            var o = m.w.options(&e);
            o.session_cache = &m.cache;
            if (s.self_signed) o.ca = .self_signed;
            var c: quic.QuicClient = undefined;
            _ = try qt.connect(&c, p, &o, .whole);
            c.deinit();
        }
        {
            const t: *qt.TcpPair = try .create(m.w, setup, 501);
            defer t.destroy();
            m.certify(t.p, &lk.secret_key);
            if (s.self_signed) t.ca = .self_signed;
            try t.connect(&m.cache);
        }
        m.primed = m.storage;
        for (&m.primed) |*e| {
            try testing.expect(e.usable);
            try testing.expectEqual(m.sent.len, e.chain_count);
            try testing.expectEqual(@as(u8, if (s.self_signed) 1 else 2), e.path.len);
        }
        return m;
    }

    fn certify(m: *Made, p: *Peer, key: *const Ecdsa.SecretKey) void {
        p.ck = .{ .chain = m.sent, .key = .{ .ecdsa_p256 = key } };
    }

    fn destroy(m: *Made) void {
        m.cache.deinit();
        m.w.destroy();
        m.arena.deinit();
        testing.allocator.destroy(m);
    }

    fn entry(m: *Made, t: Transport) *session.ClientSession {
        return m.cache.findKind(if (t == .quic) .quic else .tcp, host).?;
    }

    /// The session of `t` as its full handshake left it. For TLS 1.2 the TCP
    /// one with what such a session has besides the chain.
    fn prime(m: *Made, t: Transport) *session.ClientSession {
        m.storage = m.primed;
        const e = m.entry(t);
        if (t == .tls12) {
            e.version12 = true;
            e.suite12 = 0xc02b; // ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            e.ems12 = true;
        }
        return e;
    }

    const Ask = struct {
        /// Seconds after the full handshake.
        at: i64 = 1,
        bundle: ?*Certificate.Bundle = null,
        anchors: []const []const u8 = &.{},
        self_signed: bool = false,
        host: []const u8 = host,
    };
    const Answer = struct {
        offered: bool,
        /// The chain's signatures were verified this many times for it.
        checks: usize,
        /// QUIC: early data keys were made.
        early: bool,
    };

    /// Start a connection and look at its ClientHello.
    fn ask(m: *Made, t: Transport, q: Ask) !Answer {
        const e = qt.entropyOf(502);
        var o = m.w.options(&e);
        if (q.bundle) |b| o.ca.bundle.bundle = b;
        if (q.self_signed) o.ca = .self_signed;
        o.host = .{ .explicit = q.host };
        o.anchors = q.anchors;
        o.session_cache = &m.cache;
        o.realtime_now = .{ .nanoseconds = @as(i96, t0 + q.at) * std.time.ns_per_s };
        o.early_data = true;
        const before = verify.signature_checks.load(.monotonic);
        var a: Answer = .{ .offered = undefined, .checks = undefined, .early = false };
        if (t == .quic) {
            var c: quic.QuicClient = undefined;
            try c.initInto(&o, qt.buffers(&o));
            defer c.deinit();
            a.offered = ech.findExt(c.output().?.data, 41) != null;
            a.early = c.have_early;
            try testing.expectEqual(a.early, c.secret(.write, .early) != null);
            try testing.expectEqual(a.early, ech.findExt(c.output().?.data, 42) != null);
        } else {
            var in: [Client.min_buffer_len]u8 = undefined;
            var reader: std.Io.Reader = .fixed(&in);
            reader.end = 0; // the server says nothing
            var out: [Client.min_buffer_len]u8 = undefined;
            var writer: std.Io.Writer = .fixed(&out);
            var rb: [Client.min_buffer_len]u8 = undefined;
            var wb: [Client.min_buffer_len]u8 = undefined;
            var client: Client = undefined;
            try testing.expectError(error.TlsConnectionTruncated, Client.initInto(&client, &reader, &writer, .{
                .host = o.host,
                .ca = o.ca,
                .anchors = o.anchors,
                .read_buffer = &rb,
                .write_buffer = &wb,
                .entropy = &e,
                .realtime_now = o.realtime_now,
                .session_cache = &m.cache,
            }));
            const msg = writer.buffered()[5..];
            a.offered = if (t == .tls13)
                ech.findExt(msg, 41) != null
            else
                ech.findExt(msg, 35).?.len != 0;
        }
        a.checks = verify.signature_checks.load(.monotonic) - before;
        return a;
    }

    /// Not offered, and the session gone.
    fn expectRefused(m: *Made, t: Transport, q: Ask) !void {
        errdefer std.debug.print("{t}, {any}\n", .{ t, q.at });
        const a = try m.ask(t, q);
        try testing.expect(!a.offered and !a.early);
        try testing.expect(m.cache.findKind(if (t == .quic) .quic else .tcp, q.host) == null);
    }

    fn expectOffered(m: *Made, t: Transport, q: Ask, checks: usize) !void {
        errdefer std.debug.print("{t}, {any}\n", .{ t, q.at });
        const a = try m.ask(t, q);
        try testing.expect(a.offered);
        try testing.expectEqual(t == .quic, a.early);
        try testing.expectEqual(checks, a.checks);
    }
};

fn bundleOf(root: []const u8) !Certificate.Bundle {
    var b: Certificate.Bundle = .empty;
    errdefer b.deinit(testing.allocator);
    try b.bytes.appendSlice(testing.allocator, root);
    try b.parseCert(testing.allocator, 0, t0);
    try testing.expectEqual(@as(usize, 1), b.map.count());
    return b;
}

const transports = std.enums.values(Transport);

/// A change to the last octet of a certificate is one to its signature.
fn breakSignature(e: *session.ClientSession, i: usize) void {
    var at: usize = 0;
    for (e.chain_lens[0 .. i + 1]) |n| at += n;
    e.chain_buf[at - 1] ^= 1;
}

// ── tests ──────────────────────────────────────────────────────────────────

test "offer: the path recorded is the one accepted, not the one refused before it" {
    const m: *Made = try .create(.{ .refused = true });
    defer m.destroy();
    for (transports) |t| {
        const e = m.prime(t);
        try testing.expectEqualSlices(u8, &.{ 0, 2 }, e.path.idx[0..e.path.len]);
        try m.expectOffered(t, .{}, 0);
        // Without a record the search meets both paths again.
        m.prime(t).path = .{};
        try m.expectOffered(t, .{}, 1);
        if (t == .tls12) continue; // a TLS 1.2 session goes with the connection that failed
        const again = m.entry(t).path;
        try testing.expectEqualSlices(u8, &.{ 0, 2 }, again.idx[0..again.len]);
    }
}

test "offer: a session with its path recorded verifies no signature; one without is verified in full, once, and recorded" {
    const m: *Made = try .create(.{});
    defer m.destroy();
    for (transports) |t| {
        errdefer std.debug.print("{t}\n", .{t});
        _ = m.prime(t);
        try m.expectOffered(t, .{}, 0);
        // An entry filled by hand.
        const e = m.prime(t);
        const want = e.path;
        e.path = .{};
        try m.expectOffered(t, .{}, 1);
        if (t == .tls12) continue; // a TLS 1.2 session goes with the connection that failed
        const got = m.entry(t).path;
        try testing.expectEqualSlices(u8, want.idx[0..want.len], got.idx[0..got.len]);
        try testing.expectEqual(want.anchor_len, got.anchor_len);
        try testing.expectEqual(want.anchor_sha256, got.anchor_sha256);
        try testing.expectEqual(want.valid_from_s, got.valid_from_s);
        try testing.expectEqual(want.valid_until_s, got.valid_until_s);
        try m.expectOffered(t, .{}, 0);
    }
    // Without a record the signatures count: an issuer's, or the leaf's.
    for (transports) |t| for (0..2) |i| {
        const e = m.prime(t);
        e.path = .{};
        breakSignature(e, i);
        try m.expectRefused(t, .{});
    };
}

test "offer: the recorded trust anchor must be among the caller's now -- removed, another store, given as an extra anchor" {
    const m: *Made = try .create(.{});
    defer m.destroy();
    const k = keyOf(9);
    var foreign = try bundleOf(try m.g.cert(.{ .subject = "foreign", .issuer = "foreign", .key = &k, .signer = &k, .ca = true }));
    defer foreign.deinit(testing.allocator);
    for (transports) |t| {
        _ = m.prime(t);
        try m.expectRefused(t, .{ .bundle = &m.none });
        _ = m.prime(t);
        try m.expectRefused(t, .{ .bundle = &foreign });
        _ = m.prime(t);
        try m.expectRefused(t, .{ .bundle = &m.none, .anchors = &.{foreign.bytes.items} });
        _ = m.prime(t);
        try m.expectOffered(t, .{ .bundle = &m.none, .anchors = &.{ foreign.bytes.items, m.root } }, 0);
    }
}

test "offer: a root replaced by another certificate of its name and key is judged anew" {
    const m: *Made = try .create(.{});
    defer m.destroy();
    const rk = keyOf(root_key);
    const again: Gen.Spec = .{ .subject = "root", .issuer = "root", .key = &rk, .signer = &rk, .ca = true };
    var strict = again;
    strict.excluded = host;
    var narrower = try bundleOf(try m.g.cert(strict));
    defer narrower.deinit(testing.allocator);
    // As long as the first (a signature's length varies): only the digest
    // tells them apart.
    const twin = for (0..100) |_| {
        const c = try m.g.cert(again);
        if (c.len == m.root.len) break c;
    } else return error.TestUnexpectedResult;
    var reissued = try bundleOf(twin);
    defer reissued.deinit(testing.allocator);
    for (transports) |t| {
        // It excludes the host.
        _ = m.prime(t);
        try m.expectRefused(t, .{ .bundle = &narrower });
        // It allows it: offered after a full verification, and recorded.
        _ = m.prime(t);
        try m.expectOffered(t, .{ .bundle = &reissued }, 1);
        if (t == .tls12) continue;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(twin, &digest, .{});
        try testing.expectEqual(digest, m.entry(t).path.anchor_sha256);
        try m.expectOffered(t, .{ .bundle = &reissued }, 0);
    }
}

test "offer: the clock must be inside the validity of every certificate of the path, the root included, to the second" {
    const from = -1000;
    const until = 1000;
    const Case = struct { setup: Made.Setup, first: i64 = from, last: i64 = until };
    const cases = [_]Case{
        .{ .setup = .{ .inter = .{ .until = until } } },
        .{ .setup = .{ .root = .{ .until = until } } },
        .{ .setup = .{ .leaf = .{ .from = from } } },
        .{ .setup = .{ .inter = .{ .from = from } } },
        .{ .setup = .{ .root = .{ .from = from } } },
    };
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const m: *Made = try .create(c.setup);
        defer m.destroy();
        const ends = c.setup.leaf.until == year and (c.setup.inter.until == until or c.setup.root.until == until);
        for (transports) |t| {
            const inside: i64 = if (ends) until else from;
            const outside: i64 = if (ends) until + 1 else from - 1;
            // A clock set back is no ticket from the future: that is another
            // check's (`ClientSession.fresh`).
            const received = (t0 + from - 10) * 1000;
            m.prime(t).received_ms = received;
            try m.expectOffered(t, .{ .at = inside }, 0);
            m.prime(t).received_ms = received;
            try m.expectRefused(t, .{ .at = outside });
        }
    }
}

test "offer: a certificate the server sent beside the path does not count, expired as it is" {
    const m: *Made = try .create(.{ .stray = true });
    defer m.destroy();
    for (transports) |t| {
        _ = m.prime(t);
        try m.expectOffered(t, .{}, 0);
    }
}

test "offer: a recorded session is not offered for a name its leaf does not have, nor under another kind of verification" {
    const m: *Made = try .create(.{});
    defer m.destroy();
    for (transports) |t| {
        const e = m.prime(t);
        @memcpy(e.key_buf[0..other_host.len], other_host);
        e.key_len = other_host.len;
        try m.expectRefused(t, .{ .host = other_host });
        _ = m.prime(t);
        try testing.expect(!(try m.ask(t, .{ .self_signed = true })).offered);
        // Another client's session still.
        try testing.expect(m.cache.findKind(if (t == .quic) .quic else .tcp, host) != null);
    }
}

test "offer: a self-signed certificate -- recorded, inside its validity to the second" {
    const m: *Made = try .create(.{ .self_signed = true, .leaf = .{ .from = -1000, .until = 1000 } });
    defer m.destroy();
    for (transports) |t| {
        const Case = struct { at: i64, offered: bool };
        for ([_]Case{
            .{ .at = -1001, .offered = false },
            .{ .at = -1000, .offered = true },
            .{ .at = 1000, .offered = true },
            .{ .at = 1001, .offered = false },
        }) |c| {
            const e = m.prime(t);
            e.received_ms = (t0 - 1010) * 1000;
            // The older guard, on the leaf's notAfter alone, out of the way.
            e.leaf_not_after_s = std.math.maxInt(i64);
            const q: Made.Ask = .{ .at = c.at, .self_signed = true };
            if (c.offered) try m.expectOffered(t, q, 0) else try m.expectRefused(t, q);
        }
        // Without a record: verified, recorded.
        m.prime(t).path = .{};
        try m.expectOffered(t, .{ .self_signed = true }, 1);
        if (t != .tls12) try m.expectOffered(t, .{ .self_signed = true }, 0);
        const e = m.prime(t);
        e.path = .{};
        breakSignature(e, 0);
        try m.expectRefused(t, .{ .self_signed = true });
    }
}

const Pin = struct {
    calls: usize = 0,
    refuse: bool = false,
    path: [4][]const u8 = undefined,
    path_len: usize = 0,
    resumed: bool = false,

    fn verify(ctx: ?*anyopaque, ci: *const Client.ConnectionInfo) anyerror!void {
        const p: *Pin = @ptrCast(@alignCast(ctx.?));
        p.calls += 1;
        p.resumed = ci.did_resume;
        p.path_len = ci.verifiedChain().len;
        @memcpy(p.path[0..p.path_len], ci.verifiedChain());
        if (p.refuse) return error.Pinned;
    }
};

test "resumption: the view has the path of the full handshake, the root taken at the offer; the caller's own check sees it and may refuse; no signature is verified" {
    const m: *Made = try .create(.{ .stray = true });
    defer m.destroy();
    const lk = keyOf(leaf_key);
    const setup: qt.ServerSetup = .{ .suites = &.{.aes_128_gcm_sha256}, .tickets = true };
    for ([_]bool{ false, true }) |refuse| for ([_]Transport{ .quic, .tls13 }) |t| {
        errdefer std.debug.print("{t}, refuse {}\n", .{ t, refuse });
        _ = m.prime(t);
        var pin: Pin = .{ .refuse = refuse };
        var info_buf: [16 * 1024]u8 = undefined;
        var info: Client.ConnectionInfo = .init(&info_buf);
        const before = verify.signature_checks.load(.monotonic);
        if (t == .quic) {
            const p: *Peer = try .create(m.w, setup);
            defer p.destroy();
            m.certify(p, &lk.secret_key);
            const e = qt.entropyOf(510);
            var o = m.w.options(&e);
            o.session_cache = &m.cache;
            o.connection_info = &info;
            o.verify_connection = .{ .context = &pin, .verify = Pin.verify };
            var c: quic.QuicClient = undefined;
            defer c.deinit();
            try c.initInto(&o, qt.buffers(&o));
            // The bundle changes once the offer is made: too late for it.
            const kept = m.w.bundle;
            m.w.bundle = .empty;
            defer m.w.bundle = kept;
            var seen: qt.Seen = .{};
            const r = qt.drive(&c, &p.server, .whole, &seen);
            if (refuse) try testing.expectError(error.TlsConnectionRejected, r) else try r;
        } else {
            const p: *qt.TcpPair = try .create(m.w, setup, 511);
            defer p.destroy();
            m.certify(p.p, &lk.secret_key);
            p.verify_connection = .{ .context = &pin, .verify = Pin.verify };
            const r = p.connect(&m.cache);
            if (refuse) try testing.expectError(error.TlsConnectionRejected, r) else try r;
            // Its own storage goes with it.
            for (pin.path[0..pin.path_len]) |*x| x.* = try m.g.a.dupe(u8, x.*);
        }
        try testing.expectEqual(@as(usize, 1), pin.calls);
        try testing.expect(pin.resumed);
        try testing.expectEqual(before, verify.signature_checks.load(.monotonic));
        try testing.expectEqual(@as(usize, 3), pin.path_len);
        for ([_][]const u8{ m.sent[0], m.sent[1], m.root }, pin.path[0..3]) |want, got| try testing.expectEqualSlices(u8, want, got);
    };
}

test "resumption of a self-signed session: the view has its certificate and no path; no signature is verified" {
    const m: *Made = try .create(.{ .self_signed = true });
    defer m.destroy();
    const lk = keyOf(leaf_key);
    const setup: qt.ServerSetup = .{ .suites = &.{.aes_128_gcm_sha256}, .tickets = true };
    for ([_]Transport{ .quic, .tls13 }) |t| {
        errdefer std.debug.print("{t}\n", .{t});
        _ = m.prime(t);
        const before = verify.signature_checks.load(.monotonic);
        if (t == .quic) {
            const p: *Peer = try .create(m.w, setup);
            defer p.destroy();
            m.certify(p, &lk.secret_key);
            var info_buf: [16 * 1024]u8 = undefined;
            var info: Client.ConnectionInfo = .init(&info_buf);
            const e = qt.entropyOf(520);
            var o = m.w.options(&e);
            o.ca = .self_signed;
            o.session_cache = &m.cache;
            o.connection_info = &info;
            var c: quic.QuicClient = undefined;
            _ = try qt.connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expect(c.didResume() and info.did_resume);
            try testing.expectEqual(@as(usize, 1), info.peerCertificates().len);
            try testing.expectEqualSlices(u8, m.sent[0], info.peerCertificates()[0]);
            try testing.expectEqual(@as(usize, 0), info.verifiedChain().len);
        } else {
            const p: *qt.TcpPair = try .create(m.w, setup, 521);
            defer p.destroy();
            m.certify(p.p, &lk.secret_key);
            p.ca = .self_signed;
            try p.connect(&m.cache); // looks at the view
            try testing.expect(p.info.did_resume);
        }
        try testing.expectEqual(before, verify.signature_checks.load(.monotonic));
    }
}
