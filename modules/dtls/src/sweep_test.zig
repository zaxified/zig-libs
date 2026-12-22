// SPDX-License-Identifier: MIT

//! No-panic sweep 2026-12-22: one test per confirmed finding. Every test
//! name starts with `sweep:` (filter `-Dtest-filter=sweep`). Each drives a
//! pub entry point with a value a caller or a peer can hand it and expects an
//! error or a saturated result where the code used to trip an `assert`, an
//! `unreachable`, an out-of-range slice or an integer overflow.

const std = @import("std");
const testing = std.testing;
const record = @import("record.zig");
const record12 = @import("record12.zig");
const handshake = @import("handshake.zig");
const flight = @import("flight.zig");
const aead = @import("aead.zig");
const conn13 = @import("Connection.zig");
const C12 = @import("Connection12.zig").Connection12;

var sweep_csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x5e)));
fn ent() conn13.Entropy {
    return .{ .seeded_for_test = sweep_csprng.random() };
}

/// `Fragmenter.next` returns an optional, or since the sweep an error union
/// of one; the tests read both shapes the same way.
fn nextFragment(f: *handshake.Fragmenter, max: usize, out: []u8) !?[]const u8 {
    const r = f.next(max, out);
    return if (@typeInfo(@TypeOf(r)) == .error_union) try r else r;
}

test "sweep: RetransmitTimer saturates at the top of the clock instead of overflowing" {
    var t = flight.RetransmitTimer.init(1000, 60_000);
    t.arm(std.math.maxInt(u64) - 10);
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), t.deadline_ms);
    try testing.expect(t.isExpired(std.math.maxInt(u64)));
    t.onTimeout(std.math.maxInt(u64));
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), t.deadline_ms);

    // A timeout configured past half the u64 range: the doubling saturates,
    // the cap decides.
    var big = flight.RetransmitTimer.init(std.math.maxInt(u64) / 2 + 1, std.math.maxInt(u64));
    big.onTimeout(0);
    try testing.expectEqual(std.math.maxInt(u64), big.current_timeout_ms);
}

test "sweep: Fragmenter refuses a zero fragment size, a short buffer and a body past u24" {
    var out: [64]u8 = undefined;
    const body = "0123456789";

    // A zero `max_fragment_len` never advanced `pos`: a caller looping until
    // null never finished.
    var f0 = handshake.Fragmenter.init(1, 0, body);
    if (nextFragment(&f0, 0, &out)) |_| return error.TestExpectedError else |_| {}

    // `out` smaller than a header plus the fragment.
    var f1 = handshake.Fragmenter.init(1, 0, body);
    if (nextFragment(&f1, 10, out[0..20])) |_| return error.TestExpectedError else |_| {}

    // A body one past the u24 length field (never dereferenced).
    const p: [*]const u8 = @ptrFromInt(0x1000);
    var f2 = handshake.Fragmenter.init(1, 0, p[0..(1 << 24)]);
    if (nextFragment(&f2, 10, &out)) |_| return error.TestExpectedError else |_| {}
}

test "sweep: Reassembler over mismatched buffer and bitmap uses the smaller capacity" {
    var buf: [16]u8 = undefined;
    var seen: [8]bool = undefined;
    var r = handshake.Reassembler.init(&buf, &seen);
    const hdr_big: handshake.HandshakeHeader = .{ .msg_type = 1, .length = 12, .message_seq = 0, .fragment_offset = 0, .fragment_length = 12 };
    try testing.expectError(error.BufferTooSmall, r.feed(hdr_big, "0123456789ab"));
    const hdr_ok: handshake.HandshakeHeader = .{ .msg_type = 1, .length = 8, .message_seq = 0, .fragment_offset = 0, .fragment_length = 8 };
    const done = try r.feed(hdr_ok, "01234567");
    try testing.expectEqualStrings("01234567", done.?);
}

test "sweep: sequence-number masks refuse a key or a sequence field of the wrong length" {
    var sample: [16]u8 = @splat(7);
    var seq: [2]u8 = .{ 1, 2 };
    var long_seq: [17]u8 = @splat(0);
    const key32: [32]u8 = @splat(1);
    // AES: neither 16 nor 32 bytes (the unreachable arm).
    if (aead.encryptSequenceNumberAes(key32[0..24], &sample, &seq)) |_| return error.TestExpectedError else |_| {}
    if (aead.decryptSequenceNumberAes(key32[0..0], &sample, &seq)) |_| return error.TestExpectedError else |_| {}
    // A sequence field longer than the 16-byte mask.
    if (aead.encryptSequenceNumberAes(key32[0..16], &sample, &long_seq)) |_| return error.TestExpectedError else |_| {}
    // ChaCha20: the key is exactly 32 bytes.
    if (aead.encryptSequenceNumberChaCha20(key32[0..16], &sample, &seq)) |_| return error.TestExpectedError else |_| {}
    if (aead.encryptSequenceNumberChaCha20(&key32, &sample, &long_seq)) |_| return error.TestExpectedError else |_| {}
    // The prepared-context form.
    const aesct = @import("aesct");
    var ctx: aesct.Aes128.EncryptCtx = undefined;
    aesct.Aes128.initEncInto(&ctx, key32[0..16]);
    if (aead.encryptSequenceNumberAesCtx(aesct.Aes128.EncryptCtx, &ctx, &sample, &long_seq)) |_| return error.TestExpectedError else |_| {}
    // The valid shapes still work.
    try aead.encryptSequenceNumberAes(key32[0..16], &sample, &seq);
    try aead.encryptSequenceNumberChaCha20(&key32, &sample, &seq);
}

var big_fragment: [70_000]u8 = @splat(0);
var big_out: [70_000]u8 = undefined;

test "sweep: record12 open and openCid refuse a fragment past the u16 length range and a hand-built long CID" {
    const keys: record12.DirKeys = .{ .bulk = .chacha20_poly1305, .key = @splat(0x11), .iv = @splat(0x22) };
    const hdr: record.PlaintextHeader = .{ .content_type = 23, .epoch = 1, .sequence_number = 1, .length = 0 };
    // 70000 bytes of fragment: the additional data cannot name that length.
    if (record12.open(&keys, hdr, &big_fragment, &big_out)) |_| return error.TestExpectedError else |_| {}
    const cid_hdr: record12.CidHeader = .{ .epoch = 1, .sequence_number = 1, .cid = "ab", .length = 0 };
    if (record12.openCid(&keys, cid_hdr, &big_fragment, &big_out)) |_| return error.TestExpectedError else |_| {}
    // A CidHeader built by hand with a CID longer than `max_cid_len`.
    const long_cid: [40]u8 = @splat(9);
    const bad_hdr: record12.CidHeader = .{ .epoch = 1, .sequence_number = 1, .cid = &long_cid, .length = 0 };
    if (record12.openCid(&keys, bad_hdr, big_fragment[0..64], &big_out)) |_| return error.TestExpectedError else |_| {}
}

test "sweep: record decoders take a huge negotiated CID length as an error" {
    const huge = std.math.maxInt(usize);
    try testing.expectError(error.BufferTooShort, record.decodeUnified(&.{ 0x30, 0, 0, 0 }, huge));
    // A `tls12_cid` record with a CID length no datagram can hold: the
    // whole input comes back as one datagram, no overflow.
    var rec: [20]u8 = @splat(0);
    rec[0] = 25;
    const split = record.nextDatagramCid(&rec, 100, huge);
    try testing.expectEqual(@as(usize, 20), split.datagram.len);
}

fn insecureClient() conn13.Config {
    return .{ .role = .client, .key_exchange = .cert_dhe_insecure_unauthenticated, .cipher_suites = &.{.aes_128_gcm_sha256} };
}

fn handTicket() conn13.SessionTicket {
    return .{
        .suite = .aes_128_gcm_sha256,
        .psk = @splat(3),
        .ticket = @splat(4),
        .ticket_len = 16,
        .ticket_age_add = 0,
        .lifetime_s = 3600,
        .received_at_s = 0,
        .max_early_data = 0,
    };
}

test "sweep: a client ticket age at the i64 limits does not overflow" {
    var t = handTicket();
    t.received_at_s = std.math.minInt(i64);
    var cfg = insecureClient();
    cfg.resumption = &t;
    cfg.now_sec = 5;
    var c = try conn13.Connection.clientInit(cfg);
    defer c.deinit();
    var out: [4096]u8 = undefined;
    _ = try c.startHandshake(ent(), 0, &out);
}

test "sweep: a hand-built session ticket longer than max_ticket_len is a config error" {
    var t = handTicket();
    t.ticket_len = conn13.max_ticket_len + 1;
    var cfg = insecureClient();
    cfg.resumption = &t;
    if (conn13.Connection.clientInit(cfg)) |c| {
        var cc = c;
        defer cc.deinit();
        var out: [4096]u8 = undefined;
        // The pre-sweep engine sliced `ticket[0..ticket_len]` here.
        _ = cc.startHandshake(ent(), 0, &out) catch {};
        return error.TestExpectedError;
    } else |_| {}

    var t12: conn13.SessionTicket12 = .{
        .suite = .psk_with_aes_128_gcm_sha256,
        .master = @splat(1),
        .ems = true,
        .ticket = @splat(2),
        .ticket_len = conn13.max_ticket_len + 1,
        .lifetime_hint_s = 0,
        .received_at_s = 0,
    };
    var cfg12: conn13.Config = .{ .role = .client, .versions = &.{.dtls12}, .psk_identity = "id", .psk = "a 1.2 pre-shared key", .cipher_suites12 = &.{.psk_with_aes_128_gcm_sha256} };
    cfg12.resumption12 = &t12;
    if (C12.clientInit(cfg12)) |c| {
        var cc = c;
        defer cc.deinit();
        var out: [4096]u8 = undefined;
        _ = cc.startHandshake(ent(), 0, &out) catch {};
        return error.TestExpectedError;
    } else |_| {}
}

test "sweep: the accepted edge of each guard still works" {
    // Fragmenter: `out` exactly header plus fragment.
    var exact: [handshake.header_len + 10]u8 = undefined;
    var f = handshake.Fragmenter.init(1, 0, "0123456789");
    const got = (try nextFragment(&f, 10, &exact)).?;
    try testing.expectEqual(@as(usize, exact.len), got.len);

    // Reassembler with the bitmap larger than the buffer.
    var buf8: [8]u8 = undefined;
    var seen16: [16]bool = undefined;
    var r = handshake.Reassembler.init(&buf8, &seen16);
    const hdr12: handshake.HandshakeHeader = .{ .msg_type = 1, .length = 12, .message_seq = 0, .fragment_offset = 0, .fragment_length = 12 };
    try testing.expectError(error.BufferTooSmall, r.feed(hdr12, "0123456789ab"));

    // A 16-byte sequence field is the longest the masks take.
    var sample: [16]u8 = @splat(7);
    var seq16: [16]u8 = @splat(0);
    const key32: [32]u8 = @splat(1);
    try aead.encryptSequenceNumberAes(key32[0..16], &sample, &seq16);
    try aead.encryptSequenceNumberAes(&key32, &sample, &seq16);
    try aead.encryptSequenceNumberChaCha20(&key32, &sample, &seq16);
    const aesct = @import("aesct");
    var ctx: aesct.Aes128.EncryptCtx = undefined;
    aesct.Aes128.initEncInto(&ctx, key32[0..16]);
    try aead.encryptSequenceNumberAesCtx(aesct.Aes128.EncryptCtx, &ctx, &sample, &seq16);

    // A ticket of exactly `max_ticket_len` is accepted.
    var t = handTicket();
    t.ticket_len = conn13.max_ticket_len;
    var cfg = insecureClient();
    cfg.resumption = &t;
    var c = try conn13.Connection.clientInit(cfg);
    c.deinit();
    var t12: conn13.SessionTicket12 = .{
        .suite = .psk_with_aes_128_gcm_sha256,
        .master = @splat(1),
        .ems = true,
        .ticket = @splat(2),
        .ticket_len = conn13.max_ticket_len,
        .lifetime_hint_s = 0,
        .received_at_s = 0,
    };
    var cfg12: conn13.Config = .{ .role = .client, .versions = &.{.dtls12}, .psk_identity = "id", .psk = "a 1.2 pre-shared key", .cipher_suites12 = &.{.psk_with_aes_128_gcm_sha256} };
    cfg12.resumption12 = &t12;
    var c12 = try C12.clientInit(cfg12);
    c12.deinit();

    // A CID of `max_cid_len` bytes round-trips; its header length saturates.
    const keys: record12.DirKeys = .{ .bulk = .chacha20_poly1305, .key = @splat(0x11), .iv = @splat(0x22) };
    const cid: [record12.max_cid_len]u8 = @splat(5);
    var rec: [128]u8 = undefined;
    const sealed = try record12.sealCid(&keys, 1, 9, 23, "hi", &cid, &rec);
    const hdr = try record12.decodeCidHeader(sealed, cid.len);
    var out: [64]u8 = undefined;
    const opened = try record12.openCid(&keys, hdr, sealed[record12.CidHeader.len(cid.len)..], &out);
    try testing.expectEqualStrings("hi", opened.plaintext);
    try testing.expectEqual(std.math.maxInt(usize), record12.CidHeader.len(std.math.maxInt(usize)));
}

var max_pt: [65535]u8 = @splat(0x61);
var max_ct: [65535 + 16]u8 = undefined;

test "sweep: record12 open takes a plaintext of exactly 65535 bytes" {
    const ChaCha = @import("chachapoly").ChaCha20Poly1305;
    const keys: record12.DirKeys = .{ .bulk = .chacha20_poly1305, .key = @splat(0x11), .iv = @splat(0x22) };
    var rn: [8]u8 = undefined;
    std.mem.writeInt(u64, &rn, (@as(u64, 1) << 48) | 1, .big);
    var nonce = keys.iv;
    for (0..8) |i| nonce[4 + i] ^= rn[i];
    var ad: [13]u8 = undefined;
    ad[0..8].* = rn;
    ad[8] = 23;
    ad[9..11].* = record.legacy_version_dtls12;
    std.mem.writeInt(u16, ad[11..13], 65535, .big);
    var tag: [16]u8 = undefined;
    ChaCha.encrypt(max_ct[0..65535], &tag, &max_pt, &ad, nonce, keys.key);
    max_ct[65535..][0..16].* = tag;
    const hdr: record.PlaintextHeader = .{ .content_type = 23, .epoch = 1, .sequence_number = 1, .length = 0 };
    const got = try record12.open(&keys, hdr, &max_ct, &big_out);
    try testing.expectEqual(@as(usize, 65535), got.len);
}
