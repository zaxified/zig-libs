// SPDX-License-Identifier: MIT

//! TLS 1.2 session resumption (RFC 5077 tickets, RFC 5246 §7.3 abbreviated
//! handshake), against a synthetic resuming server.
//!
//! The server side of a resumption needs no certificate and no signature:
//! ServerHello (echoing the client's session_id), an optional
//! NewSessionTicket, ChangeCipherSpec, and a Finished keyed from the master
//! secret the cache entry holds. So these tests prime a `SessionCache` entry
//! by hand (the master secret, the ticket, a chain), compute the server's
//! flight with the PRF from `std.crypto.tls`, and check the client's output
//! (its ClientHello, its Finished) against the same computation. The full
//! handshake that creates such an entry, and a real server's behaviour, are
//! `tools/interop.zig`'s cases against Go's crypto/tls (`resume-12*`).
//!
//! Go's behaviour these follow (handshake_client.go, go1.26: loadSession,
//! processServerHello, readSessionTicket, saveSessionTicket) is summarised in
//! SPEC.md's Backlog entry for this feature.

const std = @import("std");
const testing = std.testing;
const Client = @import("Client.zig");
const hello = @import("hello.zig");

const tls = std.crypto.tls;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aead = std.crypto.aead.aes_gcm.Aes128Gcm;

const host = "srv.test";
const suite_ecdhe_rsa_aes128gcm: u16 = 0xc02f;
const master: [48]u8 = blk: {
    var m: [48]u8 = undefined;
    for (&m, 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);
    break :blk m;
};
const server_random: [32]u8 = @splat(0x55);

fn entropy() [Client.Options.entropy_len]u8 {
    var e: [Client.Options.entropy_len]u8 = undefined;
    for (&e, 0..) |*b, i| b.* = @truncate(i *% 37 +% 11);
    return e;
}

fn clientRandom() [32]u8 {
    return entropy()[0..32].*;
}

fn sessionId() [32]u8 {
    return entropy()[32..64].*;
}

// ── cache priming ──────────────────────────────────────────────────────────

const good_host = "good.example.test";
/// Inside every fixture's validity window (2026-09-25); `far` is past 2036.
const now_fixture: i64 = 1_790_300_000;
const far: i64 = 2_200_000_000;

fn pemToDer(pem: []const u8, out: []u8) ![]const u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const a = (std.mem.find(u8, pem, begin) orelse return error.NoPem) + begin.len;
    const b = std.mem.findPos(u8, pem, a, "-----END CERTIFICATE-----") orelse return error.NoPem;
    return out[0..try std.base64.standard.decoderWithIgnore(" \t\r\n").decode(out, pem[a..b])];
}

/// A bundle holding the fixture root (empty: none).
fn rootBundle(gpa: std.mem.Allocator, with_root: bool) !std.crypto.Certificate.Bundle {
    var bundle: std.crypto.Certificate.Bundle = .empty;
    errdefer bundle.deinit(gpa);
    if (!with_root) return bundle;
    var buf: [4096]u8 = undefined;
    const der = try pemToDer(@embedFile("testdata/root.pem"), &buf);
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, 0);
    return bundle;
}

const Prime = struct {
    /// The fixture chain (leaf, intermediate) for `good_host`, made under a
    /// bundle, instead of placeholder bytes under no verification.
    real_chain: bool = false,
    /// A TLS 1.3 entry (a PSK ticket) instead of a TLS 1.2 one.
    v13: bool = false,
    received_s: i64 = now_fixture,
    ticket: []const u8 = "OLD-TICKET",
    suite: u16 = suite_ecdhe_rsa_aes128gcm,
    ems: bool = true,
    not_after_s: i64 = std.math.maxInt(i64),
    tls12: bool = true,
    /// The cache key (default: `good_host` with a real chain, else `host`).
    key: ?[]const u8 = null,
    chain: Chain = .auto,
    ver: ?@TypeOf(@as(Client.ClientSession, .{}).verification) = null,

    const Chain = enum { auto, selfsigned, leaf_only, none, pq_selfsigned, pq_expired, pq_forged };
};

fn prime(cache: *Client.SessionCache, p: Prime) *Client.ClientSession {
    const e = cache.reserve(p.key orelse if (p.real_chain) good_host else host).?;
    e.wipe();
    e.verification = .no_verification;
    e.leaf_not_after_s = p.not_after_s;
    if (p.real_chain) {
        var b1: [4096]u8 = undefined;
        var b2: [4096]u8 = undefined;
        const leaf = pemToDer(@embedFile("testdata/leaf.pem"), &b1) catch unreachable;
        const inter = pemToDer(@embedFile("testdata/inter.pem"), &b2) catch unreachable;
        _ = e.setChain(&.{ leaf, inter });
        e.verification = .bundle;
    } else _ = e.setChain(&.{ "leaf-der", "inter-der" });
    {
        var b1: [4096]u8 = undefined;
        var b2: [4096]u8 = undefined;
        var b3: [8192]u8 = undefined;
        switch (p.chain) {
            .auto => {},
            .pq_selfsigned => _ = e.setChain(&.{pemToDer(@embedFile("testdata/pq-selfsigned.pem"), &b3) catch unreachable}),
            .pq_expired => _ = e.setChain(&.{pemToDer(@embedFile("testdata/pq-selfsigned-expired.pem"), &b3) catch unreachable}),
            .pq_forged => _ = e.setChain(&.{pemToDer(@embedFile("testdata/pq-selfsigned-forged.pem"), &b3) catch unreachable}),
            .selfsigned => _ = e.setChain(&.{pemToDer(@embedFile("testdata/selfsigned.pem"), &b1) catch unreachable}),
            .leaf_only => _ = e.setChain(&.{pemToDer(@embedFile("testdata/leaf.pem"), &b2) catch unreachable}),
            .none => e.chain_count = 0,
        }
        if (p.ver) |v| e.verification = v;
    }
    if (p.v13) {
        e.hash = .sha256;
        @memcpy(e.ticket_buf[0..p.ticket.len], p.ticket);
        e.ticket_len = @intCast(p.ticket.len);
        e.ticket_lifetime_s = 3600;
        e.received_ms = p.received_s * 1000;
        e.usable = true;
    } else if (p.tls12) {
        @memcpy(e.resumption_secret[0..48], &master);
        @memcpy(e.ticket_buf[0..p.ticket.len], p.ticket);
        e.ticket_len = @intCast(p.ticket.len);
        e.ticket_lifetime_s = 3600;
        e.version12 = true;
        e.suite12 = p.suite;
        e.ems12 = p.ems;
        e.group12 = 0x0017;
        e.usable = true;
    }
    return e;
}

// ── running the client ─────────────────────────────────────────────────────

var in_buf: [Client.min_buffer_len]u8 = undefined;
var read_buf: [Client.min_buffer_len]u8 = undefined;
var write_buf: [Client.min_buffer_len]u8 = undefined;
var out_buf: [Client.min_buffer_len]u8 = undefined;
var sink: Client = undefined;

/// A buffering sink: what `output` holds is not "sent" until it is flushed.
const BufSink = struct {
    w: Writer,
    got: [8192]u8 = undefined,
    n: usize = 0,
    /// Another connection takes the entry of `host` once the hello is out.
    taken_over: ?*Client.SessionCache = null,

    fn append(s: *BufSink, b: []const u8) void {
        @memcpy(s.got[s.n..][0..b.len], b);
        s.n += b.len;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const s: *BufSink = @fieldParentPtr("w", w);
        if (s.taken_over) |cache| {
            cache.reserve(host).?.wipe();
            s.taken_over = null;
        }
        s.append(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            s.append(d);
            n += d.len;
        }
        for (0..splat) |_| s.append(data[data.len - 1]);
        return n + data[data.len - 1].len * splat;
    }
};
var bsink: BufSink = undefined;
var info_storage: [16 * 1024]u8 = undefined;
var info: Client.ConnectionInfo = undefined;

const Cfg = struct {
    min_version: tls.ProtocolVersion = .tls_1_2,
    now_s: i64 = 0,
    ems: bool = true,
    cache: ?*Client.SessionCache,
    /// Verify against this bundle, for `good_host` (else: no verification, `host`).
    bundle: ?*std.crypto.Certificate.Bundle = null,
    /// Trust the server's own certificate (`.self_signed`), for `good_host`.
    self_signed: bool = false,
    /// `.host = .no_verification`: no server name, so no cache key.
    no_host: bool = false,
    host: ?[]const u8 = null,
    verify: ?Client.VerifyConnection = null,
    /// `output` buffers until flushed (the default is a fixed writer, where
    /// buffered and sent are the same).
    buffered: bool = false,
    taken_over: bool = false,
};

const Result = struct {
    err: ?anyerror,
    /// What the client wrote.
    out: []const u8,
};

fn run(server: []const u8, cfg: Cfg) Result {
    @memcpy(in_buf[0..server.len], server);
    var reader = Reader.fixed(&in_buf);
    reader.end = server.len;
    var fw = Writer.fixed(&out_buf);
    bsink = .{ .w = .{ .buffer = &out_buf, .vtable = &.{ .drain = BufSink.drain } }, .taken_over = if (cfg.taken_over) cfg.cache else null };
    const output: *Writer = if (cfg.buffered) &bsink.w else &fw;
    info = .init(&info_storage);
    const e = entropy();
    var lock: std.Io.RwLock = .init;
    const opts: Client.Options = .{
        .host = if (cfg.no_host) .no_verification else .{ .explicit = cfg.host orelse if (cfg.bundle != null or cfg.self_signed) good_host else host },
        .verify_connection = cfg.verify,
        .ca = if (cfg.self_signed) .self_signed else if (cfg.bundle) |b| .{ .bundle = .{ .gpa = testing.allocator, .io = testing.io, .lock = &lock, .bundle = b } } else .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &e,
        .realtime_now = .{ .nanoseconds = cfg.now_s * std.time.ns_per_s },
        .connection_info = &info,
        .min_version = cfg.min_version,
        .extended_master_secret = cfg.ems,
        .session_cache = cfg.cache,
    };
    var err: ?anyerror = null;
    Client.initInto(&sink, &reader, output, opts) catch |x| {
        err = x;
    };
    return .{ .err = err, .out = if (cfg.buffered) bsink.got[0..bsink.n] else fw.buffered() };
}

/// The ClientHello handshake message `run` writes first (record header
/// stripped), copied into `buf`, for a cache primed with `p` (null: no cache).
fn clientHello(buf: *[2048]u8, p: ?Prime, cfg_in: Cfg) ![]const u8 {
    var storage: [2]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var cfg = cfg_in;
    if (p) |pp| {
        _ = prime(&cache, pp);
        cfg.cache = &cache;
    }
    const r = run("", cfg);
    try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
    try testing.expectEqual(@as(u8, 22), r.out[0]);
    const len = std.mem.readInt(u16, r.out[3..5], .big);
    @memcpy(buf[0..len], r.out[5..][0..len]);
    return buf[0..len];
}

/// The body of extension `t` in the ClientHello message `m`, or null.
fn findExt(m: []const u8, t: u16) ?[]const u8 {
    var i: usize = 4 + 2 + 32 + 1 + 32;
    i += 2 + std.mem.readInt(u16, m[i..][0..2], .big); // cipher suites
    i += 2; // compression
    const end = i + 2 + std.mem.readInt(u16, m[i..][0..2], .big);
    i += 2;
    while (i < end) {
        const len = std.mem.readInt(u16, m[i + 2 ..][0..2], .big);
        if (std.mem.readInt(u16, m[i..][0..2], .big) == t) return m[i + 4 ..][0..len];
        i += 4 + len;
    }
    return null;
}

// ── the synthetic server ───────────────────────────────────────────────────

const Srv = struct {
    /// Echo the client's session_id (resume) or answer with another.
    echo: bool = true,
    suite: u16 = suite_ecdhe_rsa_aes128gcm,
    ems: bool = true,
    /// The SessionTicket extension in the ServerHello.
    ticket_ext: bool = true,
    /// A NewSessionTicket after the ServerHello: null none, "" a withdrawal.
    ticket: ?[]const u8 = "NEW-TICKET",
    /// Send the ChangeCipherSpec + Finished at all.
    finish: bool = true,
    tamper_finished: bool = false,
    /// A NewSessionTicket as the very first message after the ServerHello
    /// even though the extension was not announced.
    unannounced_ticket: bool = false,
    /// One octet after the Finished's verify_data (inside its length).
    finished_trailing: bool = false,
    /// A second NewSessionTicket right after the first.
    second_ticket: bool = false,
};

fn prf(label: []const u8, seed: []const []const u8, comptime n: usize) [n]u8 {
    var parts: [4][]const u8 = undefined;
    parts[0] = label;
    for (seed, 1..) |s, i| parts[i] = s;
    return tls.hmacExpandLabel(HmacSha256, &master, parts[0 .. 1 + seed.len], n);
}

fn putHs(w: *Writer, typ: tls.HandshakeType, body: []const u8) []const u8 {
    const start = w.end;
    w.writeByte(@backingInt(typ)) catch unreachable;
    w.writeInt(u24, @intCast(body.len), .big) catch unreachable;
    w.writeAll(body) catch unreachable;
    return w.buffer[start..w.end];
}

fn putPlainRecord(w: *Writer, ct: tls.ContentType, body: []const u8) void {
    w.writeByte(@backingInt(ct)) catch unreachable;
    w.writeAll(&.{ 3, 3 }) catch unreachable;
    w.writeInt(u16, @intCast(body.len), .big) catch unreachable;
    w.writeAll(body) catch unreachable;
}

/// Everything the server sends, given the ClientHello message it saw. The
/// returned slice is in `buf`; `th` is left with the transcript through the
/// server's Finished (what the client's own Finished is computed over).
fn buildServer(buf: []u8, ch: []const u8, s: Srv, th: *Sha256) []const u8 {
    var w = Writer.fixed(buf);
    var scratch: [2560]u8 = undefined;
    var sw = Writer.fixed(&scratch);
    th.* = Sha256.init(.{});
    th.update(ch);

    // ServerHello
    var body: [256]u8 = undefined;
    var bw = Writer.fixed(&body);
    bw.writeAll(&.{ 3, 3 }) catch unreachable;
    bw.writeAll(&server_random) catch unreachable;
    bw.writeByte(32) catch unreachable;
    const sid: [32]u8 = if (s.echo) sessionId() else @splat(0xee);
    bw.writeAll(&sid) catch unreachable;
    bw.writeInt(u16, s.suite, .big) catch unreachable;
    bw.writeByte(0) catch unreachable;
    var exts: [32]u8 = undefined;
    var ew = Writer.fixed(&exts);
    if (s.ems) ew.writeAll(&.{ 0, 23, 0, 0 }) catch unreachable;
    if (s.ticket_ext) ew.writeAll(&.{ 0, 35, 0, 0 }) catch unreachable;
    bw.writeInt(u16, @intCast(ew.end), .big) catch unreachable;
    bw.writeAll(ew.buffered()) catch unreachable;
    const sh = putHs(&sw, .server_hello, bw.buffered());
    th.update(sh);
    putPlainRecord(&w, .handshake, sh);

    var nst_buf: [2400]u8 = undefined;
    if (s.ticket) |t| if (s.ticket_ext or s.unannounced_ticket) {
        var nw = Writer.fixed(&nst_buf);
        nw.writeInt(u32, 7200, .big) catch unreachable;
        nw.writeInt(u16, @intCast(t.len), .big) catch unreachable;
        nw.writeAll(t) catch unreachable;
        var sw2 = Writer.fixed(scratch[sw.end..]);
        const m = putHs(&sw2, .new_session_ticket, nw.buffered());
        th.update(m);
        putPlainRecord(&w, .handshake, m);
    };
    if (s.second_ticket) {
        var nw = Writer.fixed(&nst_buf);
        nw.writeInt(u32, 7200, .big) catch unreachable;
        nw.writeInt(u16, 3, .big) catch unreachable;
        nw.writeAll("TWO") catch unreachable;
        var sw3 = Writer.fixed(scratch[sw.end + 2200 ..]);
        const m = putHs(&sw3, .new_session_ticket, nw.buffered());
        th.update(m);
        putPlainRecord(&w, .handshake, m);
    }
    if (!s.finish) return w.buffered();

    putPlainRecord(&w, .change_cipher_spec, &.{1});
    // Finished, AES-128-GCM under the server write key.
    const hash = th.peek();
    const kb = prf("key expansion", &.{ &server_random, &clientRandom() }, 48);
    var verify = prf("server finished", &.{&hash}, 12);
    if (s.tamper_finished) verify[3] ^= 1;
    var fin: [17]u8 = undefined;
    const fin_len: usize = if (s.finished_trailing) 17 else 16;
    fin[0] = 20;
    std.mem.writeInt(u24, fin[1..4], @intCast(fin_len - 4), .big);
    @memcpy(fin[4..16], &verify);
    fin[16] = 0xAA;
    const explicit: [8]u8 = @splat(0);
    var nonce: [12]u8 = undefined;
    @memcpy(nonce[0..4], kb[36..40]); // server_write_IV
    @memcpy(nonce[4..], &explicit);
    var ad: [13]u8 = explicit ++ [_]u8{ 22, 3, 3, 0, 16 };
    ad[12] = @intCast(fin_len);
    var rec: [8 + 17 + 16]u8 = undefined;
    @memcpy(rec[0..8], &explicit);
    Aead.encrypt(rec[8..][0..fin_len], rec[8 + fin_len ..][0..16], fin[0..fin_len], &ad, nonce, kb[16..32].*);
    putPlainRecord(&w, .handshake, rec[0 .. 8 + fin_len + 16]);
    // The client's Finished covers the server's, as the server sent it.
    var fin_true: [16]u8 = fin[0..16].*;
    @memcpy(fin_true[4..], &prf("server finished", &.{&hash}, 12));
    th.update(&fin_true);
    return w.buffered();
}

/// Check the client's output after its ClientHello: ChangeCipherSpec, then
/// the Finished record under the client write key, verify_data as the PRF
/// over the transcript `th`.
fn expectClientFinished(out: []const u8, ch_len: usize, th: *Sha256) !void {
    const rest = out[5 + ch_len ..];
    try testing.expectEqualSlices(u8, &.{ 20, 3, 3, 0, 1, 1 }, rest[0..6]);
    const rec = rest[6..];
    try testing.expectEqual(@as(usize, 5 + 8 + 16 + 16), rec.len);
    try testing.expectEqualSlices(u8, &.{ 22, 3, 3, 0, 40 }, rec[0..5]);
    const kb = prf("key expansion", &.{ &server_random, &clientRandom() }, 48);
    var nonce: [12]u8 = undefined;
    @memcpy(nonce[0..4], kb[32..36]); // client_write_IV
    @memcpy(nonce[4..], rec[5..13]);
    const seq0: [8]u8 = @splat(0);
    const ad = seq0 ++ [_]u8{ 22, 3, 3 } ++ [_]u8{ 0, 16 };
    var pt: [16]u8 = undefined;
    try Aead.decrypt(&pt, rec[13..29], rec[29..45].*, &ad, nonce, kb[0..16].*);
    try testing.expectEqual(@as(u8, 20), pt[0]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 12 }, pt[1..4]);
    const hash = th.peek();
    const want = prf("client finished", &.{&hash}, 12);
    try testing.expectEqualSlices(u8, &want, pt[4..16]);
}

var srv_buf: [4096]u8 = undefined;

fn newCache(storage: []Client.ClientSession) Client.SessionCache {
    return .init(storage, null);
}

// ── tests ──────────────────────────────────────────────────────────────────

fn expectDropped(cache: *Client.SessionCache) !void {
    try testing.expect(cache.find(host) == null);
}

test "offer: the cached ticket goes out in the SessionTicket extension; the random session_id is the marker" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    try testing.expectEqualStrings("OLD-TICKET", findExt(ch, hello.ext_session_ticket).?);
    try testing.expectEqualSlices(u8, &sessionId(), ch[4 + 2 + 32 + 1 ..][0..32]);
    try testing.expect(findExt(ch, hello.ext_extended_master_secret) != null);
    // A TLS 1.2 entry is never also a TLS 1.3 PSK (pre_shared_key, 41).
    try testing.expect(findExt(ch, 41) == null);
}

test "offer: no cache, TLS 1.3 only: no extension; a cache without a TLS 1.2 session: an empty one (Go: 'I accept tickets')" {
    var buf: [2048]u8 = undefined;
    try testing.expect(findExt(try clientHello(&buf, null, .{ .cache = null }), hello.ext_session_ticket) == null);
    try testing.expect(findExt(try clientHello(&buf, .{}, .{ .cache = null, .min_version = .tls_1_3 }), hello.ext_session_ticket) == null);
    const ch = try clientHello(&buf, .{ .tls12 = false }, .{ .cache = null });
    try testing.expectEqual(@as(usize, 0), findExt(ch, hello.ext_session_ticket).?.len);
}

test "offer: a session whose suite is no longer offered is not offered, and stays cached; one past its leaf's notAfter is deleted" {
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{ .suite = 0x1234 });
    var r = run("", .{ .cache = &cache });
    try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
    try testing.expectEqual(@as(usize, 0), findExt(r.out[5..], hello.ext_session_ticket).?.len);
    // Not offered, so not the thing that failed: still there.
    try testing.expect(cache.find(host) != null);

    _ = prime(&cache, .{ .not_after_s = 100 });
    r = run("", .{ .cache = &cache, .now_s = 200 });
    try testing.expectEqual(@as(usize, 0), findExt(r.out[5..], hello.ext_session_ticket).?.len);
    try expectDropped(&cache);
}

test "resume: abbreviated handshake -- server Finished first, ours verified against the PRF; did_resume; the new ticket replaces the old" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const e = prime(&cache, .{});
    const gen = e.generation;
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{}, &th);
    const r = run(server, .{ .cache = &cache, .now_s = 1234 });
    try testing.expect(r.err == null);
    try expectClientFinished(r.out, ch.len, &th);
    // Our Finished was record 0: the next record we send must not reuse its nonce.
    try testing.expectEqual(@as(u64, 1), sink.write_seq);
    try testing.expectEqual(@as(i64, 1_234_000), e.received_ms);
    for (e.resumption_secret[48..]) |b| try testing.expectEqual(@as(u8, 0), b);
    try testing.expectEqual(@as(?tls.NamedGroup, .secp256r1), info.negotiated_group);
    try testing.expect(sink.did_resume);
    try testing.expect(info.did_resume);
    try testing.expectEqual(tls.ProtocolVersion.tls_1_2, info.version);
    try testing.expectEqual(@as(u16, suite_ecdhe_rsa_aes128gcm), @backingInt(info.cipher_suite));
    try testing.expect(info.extended_master_secret);
    try testing.expectEqual(@as(usize, 2), info.peerCertificates().len);
    try testing.expectEqualStrings("leaf-der", info.peerCertificates()[0]);
    // The entry: new ticket and lifetime hint, same master secret, same generation.
    try testing.expectEqualStrings("NEW-TICKET", e.ticket());
    try testing.expectEqual(@as(u32, 7200), e.ticket_lifetime_s);
    try testing.expectEqual(gen, e.generation);
    try testing.expect(e.usable and e.version12);
    try testing.expectEqualSlices(u8, &master, e.resumption_secret[0..48]);
    try testing.expectEqual(@as(u8, 2), e.chain_count);
    // The application stream is keyed: a second resumption from the new ticket offers it.
    const ch2 = try clientHello(&buf, .{ .ticket = "NEW-TICKET" }, .{ .cache = null });
    try testing.expectEqualStrings("NEW-TICKET", findExt(ch2, hello.ext_session_ticket).?);
}

test "resume: a server that sends no new ticket leaves the entry as it was" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const e = prime(&cache, .{});
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket_ext = false, .ticket = null }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expect(r.err == null);
    try expectClientFinished(r.out, ch.len, &th);
    try testing.expect(sink.did_resume);
    try testing.expectEqualStrings("OLD-TICKET", e.ticket());
}

test "resume: a zero-length NewSessionTicket (RFC 5077 §3.3 withdrawal) drops the cache entry" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket = "" }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expect(r.err == null);
    try testing.expect(sink.did_resume);
    try expectDropped(&cache);
}

test "decline: a server that does not echo the session_id gets a full handshake; a failure then drops the stale ticket (Go: Put(key, nil))" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    // The ServerHello only: the client now waits for a Certificate that never comes.
    const server = buildServer(&srv_buf, ch, .{ .echo = false, .ticket_ext = false, .ticket = null, .finish = false }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
    // Nothing but the ClientHello was written: no Finished of a resumption.
    try testing.expectEqual(5 + ch.len, r.out.len);
    try expectDropped(&cache);
}

test "mismatches abort and drop the entry: suite, and the server dropping the extended master secret (RFC 7627 §5.3)" {
    var buf: [2048]u8 = undefined;
    const Case = struct { p: Prime, s: Srv };
    const cases = [_]Case{
        .{ .p = .{}, .s = .{ .suite = 0xc030 } }, // another suite the client offers
        .{ .p = .{}, .s = .{ .ems = false } }, // the session had EMS, the server's answer has none
        // (The other way round, a session without EMS and an answer with it, cannot
        // happen: such an entry is not offered while this hello asks for EMS.)
    };
    for (cases) |c| {
        const ch = try clientHello(&buf, c.p, .{ .cache = null });
        var storage: [2]Client.ClientSession = undefined;
        var cache = newCache(&storage);
        defer cache.deinit();
        _ = prime(&cache, c.p);
        var th: Sha256 = undefined;
        const server = buildServer(&srv_buf, ch, c.s, &th);
        const r = run(server, .{ .cache = &cache });
        try testing.expectEqual(error.TlsIllegalParameter, r.err.?);
        try expectDropped(&cache);
    }
}

test "an echoed session_id with no session offered is illegal_parameter (Go: the TLS 1.3 compatibility id echoed in 1.2)" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{ .tls12 = false }, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{ .tls12 = false });
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket = null }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expectEqual(error.TlsIllegalParameter, r.err.?);
}

test "a ticket nobody asked for: ServerHello extension without our offer is illegal_parameter; a NewSessionTicket without the extension, unexpected_message" {
    var buf: [2048]u8 = undefined;
    // No cache: the extension was not offered.
    const ch = try clientHello(&buf, null, .{ .cache = null });
    var th: Sha256 = undefined;
    var server = buildServer(&srv_buf, ch, .{ .echo = false, .finish = false }, &th);
    try testing.expectEqual(error.TlsIllegalParameter, run(server, .{ .cache = null }).err.?);

    const ch2 = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    server = buildServer(&srv_buf, ch2, .{ .ticket_ext = false, .unannounced_ticket = true }, &th);
    try testing.expectEqual(error.TlsUnexpectedMessage, run(server, .{ .cache = &cache }).err.?);
    try expectDropped(&cache);
}

test "an announced ticket must precede the ChangeCipherSpec (RFC 5077 §3.3; Go reads it first)" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket = null }, &th);
    try testing.expectEqual(error.TlsUnexpectedMessage, run(server, .{ .cache = &cache }).err.?);
    try expectDropped(&cache);
}

test "a wrong server Finished is decrypt_error and drops the entry; nothing of ours is sent" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .tamper_finished = true }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expectEqual(error.TlsDecryptError, r.err.?);
    try testing.expectEqual(5 + ch.len, r.out.len);
    try expectDropped(&cache);
}

test "a NewSessionTicket that is malformed is decode_error" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    // The ServerHello, then a NewSessionTicket whose length field overruns its body.
    const sh_only = buildServer(&srv_buf, ch, .{ .ticket = null, .finish = false }, &th);
    const bad = [_]u8{ 22, 3, 3, 0, 11, 4, 0, 0, 7, 0, 0, 0, 1, 0, 9, 'x' };
    @memcpy(srv_buf[sh_only.len..][0..bad.len], &bad);
    try testing.expectEqual(error.TlsDecodeError, run(srv_buf[0 .. sh_only.len + bad.len], .{ .cache = &cache }).err.?);
}

test "offer time: the stored chain is verified again under the CURRENT roots and clock (Go loadSession / anyValidVerifiedChain), TLS 1.2 and 1.3" {
    const gpa = testing.allocator;
    var good = try rootBundle(gpa, true);
    defer good.deinit(gpa);
    var none = try rootBundle(gpa, false);
    defer none.deinit(gpa);
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const psk: u16 = 41; // pre_shared_key
    const Case = struct { p: Prime, bundle: *std.crypto.Certificate.Bundle, now_s: i64, offered: bool };
    const cases = [_]Case{
        .{ .p = .{ .real_chain = true }, .bundle = &good, .now_s = now_fixture, .offered = true },
        .{ .p = .{ .real_chain = true }, .bundle = &none, .now_s = now_fixture, .offered = false }, // the CA was removed
        .{ .p = .{ .real_chain = true }, .bundle = &good, .now_s = far, .offered = false }, // intermediate (and root, leaf) expired
        .{ .p = .{ .real_chain = true, .v13 = true }, .bundle = &good, .now_s = now_fixture, .offered = true },
        .{ .p = .{ .real_chain = true, .v13 = true }, .bundle = &none, .now_s = now_fixture, .offered = false },
        .{ .p = .{ .real_chain = true, .v13 = true, .received_s = far }, .bundle = &good, .now_s = far, .offered = false },
    };
    for (cases) |c| {
        _ = prime(&cache, c.p);
        const r = run("", .{ .cache = &cache, .bundle = c.bundle, .now_s = c.now_s });
        try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
        const msg = r.out[5..];
        if (c.p.v13) {
            try testing.expectEqual(c.offered, findExt(msg, psk) != null);
        } else if (c.offered) {
            try testing.expectEqualStrings("OLD-TICKET", findExt(msg, hello.ext_session_ticket).?);
        } else {
            try testing.expectEqual(@as(usize, 0), findExt(msg, hello.ext_session_ticket).?.len);
        }
        // Offered then failed: a TLS 1.2 offer is dropped by the failure (Go);
        // not offered: dropped by the check.
        try testing.expectEqual(c.p.v13 and c.offered, cache.find(good_host) != null);
    }
}

test "offer: a session whose extended-master-secret use differs from this hello's is not offered (and stays cached)" {
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{ .ems = true });
    const r = run("", .{ .cache = &cache, .ems = false });
    try testing.expectEqual(@as(usize, 0), findExt(r.out[5..], hello.ext_session_ticket).?.len);
    try testing.expect(cache.find(host) != null);
}

test "a NewSessionTicket over max_ticket_len drops the entry, also on a resumption" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    const big: [2049]u8 = @splat('T');
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket = &big }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expect(r.err == null);
    try testing.expect(sink.did_resume);
    try expectDropped(&cache);
}

test "a server Finished with an octet after its verify_data is decode_error (RFC 5246 §7.4.9)" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .finished_trailing = true }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expectEqual(error.TlsDecodeError, r.err.?);
    try testing.expectEqual(5 + ch.len, r.out.len);
}

test "an echoed session_id with no cache at all is refused, as Go refuses it (RFC 8446 §4.1.2 compatibility id in a 1.2 answer)" {
    // go1.26 handshake_client.go, clientHandshakeState.handshake(): `hs.session == nil &&
    // hs.hello.sessionId != nil && bytes.Equal(hs.hello.sessionId, hs.serverHello.sessionId)`
    // -> alertIllegalParameter, "server echoed TLS 1.3 compatibility session ID in TLS 1.2".
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, null, .{ .cache = null });
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket_ext = false, .ticket = null, .finish = false }, &th);
    try testing.expectEqual(error.TlsIllegalParameter, run(server, .{ .cache = null }).err.?);
}

// ── review additions (mutation delta run 2026-11-13) ──────────────────────

const HookCtx = struct {
    cache: *Client.SessionCache,
    /// Replace the entry as another connection would (a new generation).
    bump: bool = false,
    refuse: bool = false,
    calls: usize = 0,
    saw_resume: bool = false,
    chain_len: usize = 0,
    version: tls.ProtocolVersion = .tls_1_3,

    fn verify(ctx: ?*anyopaque, ci: *const Client.ConnectionInfo) anyerror!void {
        const h: *HookCtx = @ptrCast(@alignCast(ctx.?));
        h.calls += 1;
        h.saw_resume = ci.did_resume;
        h.chain_len = ci.peerCertificates().len;
        h.version = ci.version;
        if (h.bump) _ = h.cache.reserve(host);
        if (h.refuse) return error.Pinned;
    }
};

test "resume: the verification hook runs on a resumption (kept chain, did_resume); refusing aborts before our Finished and drops the entry" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    for ([_]bool{ false, true }) |refuse| {
        _ = prime(&cache, .{});
        var h: HookCtx = .{ .cache = &cache, .refuse = refuse };
        var th: Sha256 = undefined;
        const server = buildServer(&srv_buf, ch, .{}, &th);
        const r = run(server, .{ .cache = &cache, .verify = .{ .context = &h, .verify = HookCtx.verify } });
        try testing.expectEqual(@as(usize, 1), h.calls);
        try testing.expect(h.saw_resume);
        try testing.expectEqual(@as(usize, 2), h.chain_len);
        try testing.expectEqual(tls.ProtocolVersion.tls_1_2, h.version);
        if (refuse) {
            try testing.expectEqual(error.TlsConnectionRejected, r.err.?);
            try testing.expectEqual(5 + ch.len, r.out.len);
            try expectDropped(&cache);
        } else {
            try testing.expect(r.err == null);
            try expectClientFinished(r.out, ch.len, &th);
        }
    }
}

test "resume: an entry another connection replaced meanwhile is neither overwritten by our ticket nor dropped by our failure" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    for ([_]bool{ false, true }) |refuse| {
        const e = prime(&cache, .{});
        const gen = e.generation;
        var h: HookCtx = .{ .cache = &cache, .bump = true, .refuse = refuse };
        var th: Sha256 = undefined;
        const server = buildServer(&srv_buf, ch, .{}, &th);
        const r = run(server, .{ .cache = &cache, .verify = .{ .context = &h, .verify = HookCtx.verify } });
        try testing.expect(e.generation != gen);
        // Neither way the other connection's entry is touched.
        try testing.expect(cache.find(host) != null);
        try testing.expectEqualStrings("OLD-TICKET", e.ticket());
        try testing.expect(e.usable);
        try testing.expectEqual(refuse, r.err != null);
    }
}

test "resume: another connection has the entry before the server answers -- the resumption goes on, with the chain in its view (review 2026-12-23)" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const e = prime(&cache, .{});
    const gen = e.generation;
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{}, &th);
    const r = run(server, .{ .cache = &cache, .buffered = true, .taken_over = true });
    try testing.expectEqual(@as(?anyerror, null), r.err);
    try expectClientFinished(r.out, ch.len, &th);
    try testing.expect(info.did_resume);
    try testing.expectEqual(@as(usize, 2), info.peerCertificates().len);
    try testing.expectEqualStrings("leaf-der", info.peerCertificates()[0]);
    try testing.expectEqualStrings("inter-der", info.peerCertificates()[1]);
    // The entry is the other connection's, empty as it left it.
    try testing.expect(e.generation != gen and !e.usable);
}

test "resume: a NewSessionTicket of exactly max_ticket_len is kept" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const e = prime(&cache, .{});
    const exact: [2048]u8 = @splat('T');
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{ .ticket = &exact }, &th);
    const r = run(server, .{ .cache = &cache });
    try testing.expect(r.err == null);
    try testing.expectEqual(@as(u16, 2048), e.ticket_len);
    try testing.expectEqualSlices(u8, &exact, e.ticket());
    try testing.expect(e.usable);
}

test "resume: the exporter of a resumed session is RFC 5705 over the cached master secret with EMS, and unavailable without (RFC 7627 §4)" {
    var buf: [2048]u8 = undefined;
    var out: [32]u8 = undefined;
    {
        const ch = try clientHello(&buf, .{}, .{ .cache = null });
        var storage: [2]Client.ClientSession = undefined;
        var cache = newCache(&storage);
        defer cache.deinit();
        _ = prime(&cache, .{});
        var th: Sha256 = undefined;
        const server = buildServer(&srv_buf, ch, .{}, &th);
        try testing.expect(run(server, .{ .cache = &cache }).err == null);
        try sink.exportKeyingMaterial("EXPERIMENTAL", null, &out);
        const want = prf("EXPERIMENTAL", &.{ &clientRandom(), &server_random }, 32);
        try testing.expectEqualSlices(u8, &want, &out);
    }
    {
        const ch = try clientHello(&buf, .{ .ems = false }, .{ .cache = null, .ems = false });
        var storage: [2]Client.ClientSession = undefined;
        var cache = newCache(&storage);
        defer cache.deinit();
        _ = prime(&cache, .{ .ems = false });
        var th: Sha256 = undefined;
        const server = buildServer(&srv_buf, ch, .{ .ems = false }, &th);
        try testing.expect(run(server, .{ .cache = &cache, .ems = false }).err == null);
        try testing.expectError(error.ExporterUnavailable, sink.exportKeyingMaterial("EXPERIMENTAL", null, &out));
    }
}

test "NewSessionTicket placement: not before the Certificate, not twice; a ChangeCipherSpec early in a full handshake is not a missing ticket" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    var th: Sha256 = undefined;
    // A ticket right after a ServerHello that did not resume (no Certificate yet).
    _ = prime(&cache, .{});
    var server = buildServer(&srv_buf, ch, .{ .echo = false, .ticket = "X", .finish = false }, &th);
    try testing.expectEqual(error.TlsUnexpectedMessage, run(server, .{ .cache = &cache }).err.?);
    // Two.
    _ = prime(&cache, .{});
    server = buildServer(&srv_buf, ch, .{ .second_ticket = true }, &th);
    try testing.expectEqual(error.TlsUnexpectedMessage, run(server, .{ .cache = &cache }).err.?);
    // A ChangeCipherSpec straight after a full handshake's ServerHello, ticket announced:
    // ignored (the Certificate is awaited), not "ticket missing".
    _ = prime(&cache, .{});
    server = buildServer(&srv_buf, ch, .{ .echo = false, .ticket = null, .finish = false }, &th);
    @memcpy(srv_buf[server.len..][0..6], &[_]u8{ 20, 3, 3, 0, 1, 1 });
    try testing.expectEqual(error.TlsConnectionTruncated, run(srv_buf[0 .. server.len + 6], .{ .cache = &cache }).err.?);
}

test "offer: no server name, no cache key: no ticket extension at all" {
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const r = run("", .{ .cache = &cache, .no_host = true });
    try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
    try testing.expect(findExt(r.out[5..], hello.ext_session_ticket) == null);
}

test "offer: a session made without verification is not offered under a bundle and stays; one for a name its leaf does not cover, or kept with no chain, is deleted" {
    const gpa = testing.allocator;
    var good = try rootBundle(gpa, true);
    defer good.deinit(gpa);
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const other = "other.example.test";
    const Case = struct { p: Prime, key: []const u8, kept: bool };
    const cases = [_]Case{
        .{ .p = .{ .key = good_host }, .key = good_host, .kept = true }, // placeholder chain, no_verification
        .{ .p = .{ .real_chain = true, .key = other }, .key = other, .kept = false }, // leaf is for good_host
        .{ .p = .{ .real_chain = true, .chain = .none }, .key = good_host, .kept = false },
    };
    for (cases) |c| {
        _ = prime(&cache, c.p);
        const r = run("", .{ .cache = &cache, .bundle = &good, .now_s = now_fixture, .host = c.key });
        try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
        try testing.expectEqual(@as(usize, 0), findExt(r.out[5..], hello.ext_session_ticket).?.len);
        try testing.expectEqual(c.kept, cache.find(c.key) != null);
        _ = cache.drop(c.key);
    }
}

test "offer under .self_signed: the kept leaf must verify against itself, within its validity" {
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const Case = struct { p: Prime, now_s: i64, offered: bool };
    const cases = [_]Case{
        .{ .p = .{ .key = good_host, .chain = .selfsigned, .ver = .self_signed }, .now_s = now_fixture, .offered = true },
        .{ .p = .{ .key = good_host, .chain = .leaf_only, .ver = .self_signed }, .now_s = now_fixture, .offered = false }, // signed by another
        .{ .p = .{ .key = good_host, .chain = .selfsigned, .ver = .self_signed }, .now_s = far, .offered = false }, // expired
    };
    for (cases) |c| {
        _ = prime(&cache, c.p);
        const r = run("", .{ .cache = &cache, .self_signed = true, .now_s = c.now_s });
        try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
        const ext = findExt(r.out[5..], hello.ext_session_ticket).?;
        try testing.expectEqual(c.offered, ext.len != 0);
        _ = cache.drop(good_host);
    }
}

test "offer under .self_signed (2026-12-10): a kept ML-DSA leaf std cannot read is verified by x509, not refused for being unreadable" {
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    // 2027-01-15: inside pq-selfsigned.pem's window (from 2026-12-09), past pq-selfsigned-expired.pem's (2020-01-01).
    const now_pq: i64 = 1_800_000_000;
    const Case = struct { chain: Prime.Chain, now_s: i64, offered: bool };
    const cases = [_]Case{
        .{ .chain = .pq_selfsigned, .now_s = now_pq, .offered = true },
        .{ .chain = .pq_selfsigned, .now_s = now_fixture, .offered = false }, // not yet valid
        .{ .chain = .pq_expired, .now_s = now_pq, .offered = false },
        .{ .chain = .pq_forged, .now_s = now_pq, .offered = false }, // signed by another key
    };
    for (cases) |c| {
        _ = prime(&cache, .{ .key = good_host, .chain = c.chain, .ver = .self_signed });
        const r = run("", .{ .cache = &cache, .self_signed = true, .now_s = c.now_s });
        try testing.expectEqual(error.TlsConnectionTruncated, r.err.?);
        const ext = findExt(r.out[5..], hello.ext_session_ticket).?;
        try testing.expectEqual(c.offered, ext.len != 0);
        _ = cache.drop(good_host);
    }
}

test "offer: every TLS 1.2 suite this client offers can be resumed, and no value spanning two list entries can" {
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    const suites = [_]u16{ 0xc02f, 0xc030, 0xcca8, 0xc02b, 0xc02c, 0xcca9 };
    for (suites) |sv| {
        _ = prime(&cache, .{ .suite = sv });
        const r = run("", .{ .cache = &cache });
        try testing.expectEqualStrings("OLD-TICKET", findExt(r.out[5..], hello.ext_session_ticket).?);
        _ = cache.drop(host);
    }
    // Adjacent entries c0 2b c0 2c / c0 2c cc a9 read at an odd offset.
    for ([_]u16{ 0x2bc0, 0x2ccc, 0xc02b -% 0x100 }) |sv| {
        _ = prime(&cache, .{ .suite = sv });
        const r = run("", .{ .cache = &cache });
        try testing.expectEqual(@as(usize, 0), findExt(r.out[5..], hello.ext_session_ticket).?.len);
        _ = cache.drop(host);
    }
}

test "resume: our ChangeCipherSpec and Finished are flushed before init returns (a server that speaks first would wait for them)" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    _ = prime(&cache, .{});
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{}, &th);
    const r = run(server, .{ .cache = &cache, .buffered = true });
    try testing.expect(r.err == null);
    try expectClientFinished(r.out, ch.len, &th);
}

// ── dead stack: a TLS 1.2 resumed handshake ────────────────────────────────

var probe_storage: [2]Client.ClientSession = undefined;
var probe_cache: Client.SessionCache = undefined;
var probe_server: []const u8 = "";
var probe_err: ?anyerror = null;

noinline fn probeResume() void {
    _ = prime(&probe_cache, .{});
    probe_err = run(probe_server, .{ .cache = &probe_cache, .now_s = 1234 }).err;
}

test "STACKPROBE: no master secret or key block on the dead stack after a TLS 1.2 resumed Client.init" {
    const sp = @import("testkit").stackprobe;
    try sp.skipUnlessOptimized();
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var th: Sha256 = undefined;
    probe_server = buildServer(&srv_buf, ch, .{}, &th);
    probe_cache = newCache(&probe_storage);
    defer probe_cache.deinit();
    // Reach: the abbreviated handshake completes.
    probeResume();
    try testing.expectEqual(@as(?anyerror, null), probe_err);
    try testing.expect(sink.did_resume);
    const kb = prf("key expansion", &.{ &server_random, &clientRandom() }, 48);
    const P = sp.Probe(.{ .window = 512 * 1024 });
    // Residue below the burn's top (the body outgrowing `burn.init_burn`)
    // or a needle anywhere fails the run.
    _ = try P.run("Client.init TLS 1.2 resumption", probeResume, .{}, &.{ &master, &kb }, .{});
    try testing.expectEqual(@as(?anyerror, null), probe_err);
}

/// `server` with its first record (the ServerHello) cut into two records
/// after `at` octets of its body, and `between` (whole records) in the gap.
fn splitFirst(out: []u8, server: []const u8, at: usize, between: []const u8) []const u8 {
    const len = std.mem.readInt(u16, server[3..5], .big);
    var w = Writer.fixed(out);
    putPlainRecord(&w, .handshake, server[5..][0..at]);
    w.writeAll(between) catch unreachable;
    putPlainRecord(&w, .handshake, server[5 + at ..][0 .. len - at]);
    w.writeAll(server[5 + len ..]) catch unreachable;
    return w.buffered();
}

test "a ServerHello split across two records is joined (std lost the first part); a record of another type between them is unexpected_message" {
    var buf: [2048]u8 = undefined;
    const ch = try clientHello(&buf, .{}, .{ .cache = null });
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{}, &th);
    var split_buf: [4200]u8 = undefined;
    for ([_]usize{ 1, 3, 4, 10, 40 }) |at| {
        errdefer std.debug.print("split at {d}\n", .{at});
        var storage: [2]Client.ClientSession = undefined;
        var cache = newCache(&storage);
        defer cache.deinit();
        _ = prime(&cache, .{});
        const r = run(splitFirst(&split_buf, server, at, ""), .{ .cache = &cache, .now_s = 1234 });
        try testing.expect(r.err == null);
        try expectClientFinished(r.out, ch.len, &th);
        try testing.expect(sink.did_resume);
    }
    // A ChangeCipherSpec or an alert between the parts (RFC 8446 §5.1, RFC
    // 5246 §6.2.1: handshake messages are not interleaved with other types).
    const ccs = [_]u8{ 20, 3, 3, 0, 1, 1 };
    const alert = [_]u8{ 21, 3, 3, 0, 2, 1, 0 };
    for ([_][]const u8{ &ccs, &alert }) |between| {
        var storage: [2]Client.ClientSession = undefined;
        var cache = newCache(&storage);
        defer cache.deinit();
        _ = prime(&cache, .{});
        const r = run(splitFirst(&split_buf, server, 10, between), .{ .cache = &cache, .now_s = 1234 });
        try testing.expectEqual(error.TlsUnexpectedMessage, r.err.?);
    }
}

// ── mutation 2026-12-03: Options.anchors at every verification site ────────

/// `run` under `.bundle` verification with `Options.anchors` (the fixture
/// host, `good_host`), and a bundle `bundle`.
fn runAnchored(server: []const u8, cache: ?*Client.SessionCache, bundle: *std.crypto.Certificate.Bundle, anchors: []const []const u8) Result {
    return runAnchoredInfo(server, cache, bundle, anchors, true);
}

/// `runAnchored`, with `Options.connection_info` set or not (the chain is
/// verified on two paths: one keeps the path for the info, one does not).
fn runAnchoredInfo(server: []const u8, cache: ?*Client.SessionCache, bundle: *std.crypto.Certificate.Bundle, anchors: []const []const u8, with_info: bool) Result {
    @memcpy(in_buf[0..server.len], server);
    var reader = Reader.fixed(&in_buf);
    reader.end = server.len;
    var fw = Writer.fixed(&out_buf);
    info = .init(&info_storage);
    const e = entropy();
    var lock: std.Io.RwLock = .init;
    const opts: Client.Options = .{
        .host = .{ .explicit = good_host },
        .ca = .{ .bundle = .{ .gpa = testing.allocator, .io = testing.io, .lock = &lock, .bundle = bundle } },
        .anchors = anchors,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &e,
        .realtime_now = .{ .nanoseconds = now_fixture * std.time.ns_per_s },
        .connection_info = if (with_info) &info else null,
        .min_version = .tls_1_2,
        .session_cache = cache,
    };
    var err: ?anyerror = null;
    Client.initInto(&sink, &reader, &fw, opts) catch |x| {
        err = x;
    };
    return .{ .err = err, .out = fw.buffered() };
}

test "mutation 2026-12-03: Options.anchors judge the server's chain in a full TLS 1.2 handshake (an empty bundle, the root as an anchor)" {
    try fullHandshakeAnchored(true);
    try fullHandshakeAnchored(false);
}

fn fullHandshakeAnchored(with_info: bool) !void {
    const gpa = testing.allocator;
    var none = try rootBundle(gpa, false);
    defer none.deinit(gpa);
    var b_root: [4096]u8 = undefined;
    var b_leaf: [4096]u8 = undefined;
    var b_inter: [4096]u8 = undefined;
    const root = try pemToDer(@embedFile("testdata/root.pem"), &b_root);
    const leaf = try pemToDer(@embedFile("testdata/leaf.pem"), &b_leaf);
    const inter = try pemToDer(@embedFile("testdata/inter.pem"), &b_inter);
    // ServerHello, then a Certificate message (leaf, intermediate).
    var th: Sha256 = undefined;
    var sh_buf: [1024]u8 = undefined;
    const sh = buildServer(&sh_buf, "", .{ .echo = false, .ticket_ext = false, .ticket = null, .finish = false }, &th);
    var body: [8192]u8 = undefined;
    var bw = Writer.fixed(&body);
    bw.writeInt(u24, @intCast(3 + leaf.len + 3 + inter.len), .big) catch unreachable;
    for ([_][]const u8{ leaf, inter }) |der| {
        bw.writeInt(u24, @intCast(der.len), .big) catch unreachable;
        bw.writeAll(der) catch unreachable;
    }
    var msg_buf: [8192]u8 = undefined;
    var mw = Writer.fixed(&msg_buf);
    const cert_msg = putHs(&mw, .certificate, bw.buffered());
    var all: [8192 + 1024]u8 = undefined;
    var aw = Writer.fixed(&all);
    aw.writeAll(sh) catch unreachable;
    putPlainRecord(&aw, .handshake, cert_msg);
    // The anchor passes the chain; the next message is missing.
    const ok = runAnchoredInfo(aw.buffered(), null, &none, &.{root}, with_info);
    try testing.expectEqual(error.TlsConnectionTruncated, ok.err.?);
    // No anchor, no root: the chain is refused.
    const bad = runAnchoredInfo(aw.buffered(), null, &none, &.{}, with_info);
    try testing.expectEqual(error.TlsCertificateNotVerified, bad.err.?);
}

test "mutation 2026-12-03: Options.anchors are trusted when a stored chain is re-checked at offer time and on a resumption" {
    const gpa = testing.allocator;
    var none = try rootBundle(gpa, false);
    defer none.deinit(gpa);
    var b_root: [4096]u8 = undefined;
    const root = try pemToDer(@embedFile("testdata/root.pem"), &b_root);
    var storage: [2]Client.ClientSession = undefined;
    var cache = newCache(&storage);
    defer cache.deinit();
    // Offer time (`storedChainValid`): the ticket goes out under the anchor, not without it.
    _ = prime(&cache, .{ .real_chain = true });
    const r1 = runAnchored("", &cache, &none, &.{root});
    try testing.expectEqual(error.TlsConnectionTruncated, r1.err.?);
    var ch_buf: [2048]u8 = undefined;
    const ch_len = std.mem.readInt(u16, r1.out[3..5], .big);
    @memcpy(ch_buf[0..ch_len], r1.out[5..][0..ch_len]);
    const ch = ch_buf[0..ch_len];
    try testing.expectEqualStrings("OLD-TICKET", findExt(ch, hello.ext_session_ticket).?);
    _ = prime(&cache, .{ .real_chain = true });
    const r2 = runAnchored("", &cache, &none, &.{});
    try testing.expectEqual(@as(usize, 0), findExt(r2.out[5..], hello.ext_session_ticket).?.len);
    // The resumption itself, with the anchor in its view.
    _ = prime(&cache, .{ .real_chain = true });
    var th: Sha256 = undefined;
    const server = buildServer(&srv_buf, ch, .{}, &th);
    const r3 = runAnchored(server, &cache, &none, &.{root});
    try testing.expect(r3.err == null);
    try testing.expect(info.did_resume);
    try testing.expectEqualSlices(u8, root, info.verifiedChain()[2]);
    try expectClientFinished(r3.out, ch.len, &th);
}
