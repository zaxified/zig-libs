// SPDX-License-Identifier: MIT
//! Tests of the `Suite` generalisation, in the dark-tests aggregator of
//! `root.zig`: two Olm/OMEMO-SHAPED suites (AES-256-CBC + HMAC-SHA256 with a
//! test-local `mac_input`), the two receive models, the init-from-chain
//! constructors, the version-2 state codec. The default suite's behaviour is
//! pinned by the (unchanged) tests in `ratchet.zig`, `interop_vectors.zig`,
//! `end_to_end_test.zig` and the fuzz/stackprobe files.
//!
//! These are shaped like Olm and OMEMO, not the profiles: the wire framing is
//! the profile's (the future `olm`/`omemo` modules), so no cross-implementation
//! byte is claimed here — every expected value below is derived independently
//! with `std` in the test body, never copied out of the engine.

const std = @import("std");
const testing = std.testing;
const rat = @import("ratchet.zig");

const X25519 = std.crypto.dh.X25519;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const Aes256 = std.crypto.core.aes.Aes256;

/// The authenticated bytes of the test profile: `0x03 ‖ dh ‖ pn(LE4) ‖ n(LE4) ‖
/// ciphertext` (Olm-ish; `pn` is included so a header rewrite is caught).
pub fn macInput(
    allocator: std.mem.Allocator,
    header: rat.Header,
    ciphertext: []const u8,
) std.mem.Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, 1 + 32 + 4 + 4 + ciphertext.len);
    out[0] = 0x03;
    out[1..33].* = header.dh;
    std.mem.writeInt(u32, out[33..37], header.pn, .little);
    std.mem.writeInt(u32, out[37..41], header.n, .little);
    @memcpy(out[41..], ciphertext);
    return out;
}

/// Olm-shaped: `OLM_RATCHET`, `OLM_KEYS`, 8-byte MAC, empty AD, vodozemac's
/// chain limits (5 chains, 40 keys per chain, gap 2000).
pub const olm_like: rat.Suite = .{
    .name = "test/olm-shaped/v1",
    .kdf_rk_info = "OLM_RATCHET",
    .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OLM_KEYS", .mac_length = 8 } },
    .ad_length = 0,
    .receive = .{ .chains = .{ .max_chains = 5, .max_keys_per_chain = 40, .max_gap = 2000 } },
    .mac_input = macInput,
};

/// OMEMO-shaped: `OMEMO Root Chain`, `OMEMO Message Key Material`, 16-byte MAC,
/// 64-byte AD, Signal's skipped-key model.
pub const omemo_like: rat.Suite = .{
    .name = "test/omemo-shaped/v1",
    .kdf_rk_info = "OMEMO Root Chain",
    .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OMEMO Message Key Material", .mac_length = 16 } },
    .ad_length = 64,
    .receive = .{ .spec = .{ .max_skip = 1000, .max_skip_store = 2000 } },
    .mac_input = macInput,
};

pub const Olm = rat.Session(olm_like);
pub const Omemo = rat.Session(omemo_like);

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

fn Pair(comptime T: type) type {
    return struct {
        alice: T,
        bob: T,

        fn deinit(p: *@This()) void {
            p.alice.deinit(testing.allocator);
            p.bob.deinit(testing.allocator);
        }
    };
}

/// Both sides seeded the Olm way: the key agreement yields `R0 ‖ C0`, Alice owns
/// `T0`, Bob learns `T0`.
pub fn seedChain(comptime T: type, io: std.Io) !Pair(T) {
    var rk: [32]u8 = undefined;
    var ck: [32]u8 = undefined;
    io.random(&rk);
    io.random(&ck);
    var ad: [T.ad_length]u8 = undefined;
    io.random(&ad);
    const kp = X25519.KeyPair.generate(io);
    var p: Pair(T) = undefined;
    T.initSenderFromChain(&rk, &ck, ad, &kp, &p.alice);
    try T.initReceiverFromChain(&rk, &ck, ad, kp.public_key, io, &p.bob);
    return p;
}

/// Both sides seeded the Signal way (`SK`, `AD`, Bob's ratchet key).
fn seedSignal(comptime T: type, io: std.Io) !Pair(T) {
    var sk: [32]u8 = undefined;
    var ad: [T.ad_length]u8 = undefined;
    io.random(&sk);
    io.random(&ad);
    const bob_kp = X25519.KeyPair.generate(io);
    var p: Pair(T) = undefined;
    try T.initAlice(&sk, ad, bob_kp.public_key, io, &p.alice);
    T.initBob(&sk, ad, &bob_kp, &p.bob);
    return p;
}

fn sendRecv(tx: anytype, rx: anytype, pt: []const u8, io: std.Io) !void {
    const a = testing.allocator;
    var m = try tx.encrypt(a, pt);
    defer m.deinit(a);
    const got = try rx.decrypt(a, m.header, m.ciphertext, m.mac, io);
    defer a.free(got);
    try testing.expectEqualSlices(u8, pt, got);
}

fn snapshot(s: anytype) ![]u8 {
    const buf = try testing.allocator.alloc(u8, s.encodedLength());
    errdefer testing.allocator.free(buf);
    _ = try s.toBytes(buf);
    return buf;
}

fn freeSecret(buf: []u8) void {
    std.crypto.secureZero(u8, buf);
    testing.allocator.free(buf);
}

/// `expectError` + the state is byte-for-byte what it was (`.chains` encodings
/// are deterministic).
fn expectRefusedUnchanged(
    comptime err: anyerror,
    s: anytype,
    m: rat.Message,
    mac: []const u8,
    io: std.Io,
) !void {
    const before = try snapshot(s);
    defer freeSecret(before);
    try testing.expectError(err, s.decrypt(testing.allocator, m.header, m.ciphertext, mac, io));
    const after = try snapshot(s);
    defer freeSecret(after);
    try testing.expectEqualSlices(u8, before, after);
}

// ── round trips, both constructors, both receive models ─────────────────

test "olm-shaped: init-from-chain sessions talk both ways over many ratchet turns" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedChain(Olm, io);
    defer p.deinit();

    // The receiver can reply at once (eager sending ratchet); the sender cannot
    // be answered before it has spoken, but it can speak first.
    try sendRecv(&p.alice, &p.bob, "a0", io);
    try sendRecv(&p.alice, &p.bob, "a1", io);
    try sendRecv(&p.bob, &p.alice, "b0", io);
    try sendRecv(&p.bob, &p.alice, "b1", io);
    for (0..12) |_| {
        try sendRecv(&p.alice, &p.bob, "ping", io);
        try sendRecv(&p.bob, &p.alice, "pong", io);
    }
    try sendRecv(&p.alice, &p.bob, "", io); // empty plaintext = one padding block
    try sendRecv(&p.bob, &p.alice, "0123456789abcdef", io); // block-aligned: a full pad block
    // Only the newest 5 chains are kept.
    try testing.expect(p.bob.chain_count == 5 and p.alice.chain_count == 5);
    // The sender (Alice) has no chain before her first receive; Bob had one from the start.
    var fresh = try seedChain(Olm, io);
    defer fresh.deinit();
    try testing.expectEqual(@as(u32, 0), fresh.alice.chain_count);
    try testing.expectEqual(@as(u32, 1), fresh.bob.chain_count);
    try testing.expect(fresh.alice.dhr == null and fresh.alice.cks != null);
    try testing.expect(fresh.bob.dhr != null and fresh.bob.cks != null and fresh.bob.ckr == null);
}

test "omemo-shaped: both constructors, spec receive model, both directions" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{ seedChain, seedSignal }) |seed| {
        var p = try seed(Omemo, io);
        defer p.deinit();
        try sendRecv(&p.alice, &p.bob, "a0", io);
        try sendRecv(&p.bob, &p.alice, "b0", io);
        try sendRecv(&p.bob, &p.alice, "b1", io);
        try sendRecv(&p.alice, &p.bob, "a1", io);
        for (0..8) |_| {
            try sendRecv(&p.bob, &p.alice, "ping", io);
            try sendRecv(&p.alice, &p.bob, "pong", io);
        }
        try testing.expectEqual(@as(usize, 0), p.alice.mkskipped.count());
        try testing.expectEqual(@as(usize, 0), p.bob.mkskipped.count());
    }
}

test "omemo-shaped: the associated data is authenticated" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedSignal(Omemo, io);
    defer p.deinit();
    var m = try p.alice.encrypt(a, "bound to AD");
    defer m.deinit(a);
    var bad = p.bob;
    bad.ad[63] ^= 1;
    try testing.expectError(error.MessageAuthenticationFailed, bad.decrypt(a, m.header, m.ciphertext, m.mac, io));
    const got = try p.bob.decrypt(a, m.header, m.ciphertext, m.mac, io);
    a.free(got);
}

test "omemo-shaped: out of order across a ratchet boundary (spec model)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Omemo, io);
    defer p.deinit();
    try sendRecv(&p.alice, &p.bob, "a0", io);
    try sendRecv(&p.bob, &p.alice, "b0", io);
    var a1 = try p.alice.encrypt(a, "a1");
    defer a1.deinit(a);
    var a2 = try p.alice.encrypt(a, "a2");
    defer a2.deinit(a);
    const p2 = try p.bob.decrypt(a, a2.header, a2.ciphertext, a2.mac, io);
    defer a.free(p2);
    try testing.expectEqualSlices(u8, "a2", p2);
    try testing.expectEqual(@as(usize, 1), p.bob.mkskipped.count());
    const p1 = try p.bob.decrypt(a, a1.header, a1.ciphertext, a1.mac, io);
    defer a.free(p1);
    try testing.expectEqualSlices(u8, "a1", p1);
    try testing.expectEqual(@as(usize, 0), p.bob.mkskipped.count());
}

// ── the `.chains` receive model: accept / reject behaviour ───────────────

test "chains: out of order within a chain, in any order" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    var ms: [5]rat.Message = undefined;
    for (&ms, 0..) |*m, i| m.* = try p.alice.encrypt(a, &[_]u8{ 'm', '0' + @as(u8, @intCast(i)) });
    defer for (ms) |m| m.deinit(a);
    for ([_]usize{ 4, 2, 0, 1, 3 }) |i| {
        const got = try p.bob.decrypt(a, ms[i].header, ms[i].ciphertext, ms[i].mac, io);
        defer a.free(got);
        try testing.expectEqualSlices(u8, &[_]u8{ 'm', '0' + @as(u8, @intCast(i)) }, got);
    }
    try testing.expectEqual(@as(u32, 0), p.bob.chains[0].nkeys); // every skipped key consumed
    try testing.expectEqual(@as(u32, 5), p.bob.chains[0].n);
}

test "chains: reject paths leave the state byte-for-byte unchanged" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    try sendRecv(&p.alice, &p.bob, "warm up", io);
    try sendRecv(&p.bob, &p.alice, "and a second chain", io);
    var m = try p.alice.encrypt(a, "the real one");
    defer m.deinit(a);

    // A bad MAC: every byte of it, then truncated, empty and over-long.
    const mac = try a.dupe(u8, m.mac);
    defer a.free(mac);
    for (0..mac.len) |i| {
        mac[i] ^= 0x80;
        try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, m, mac, io);
        mac[i] ^= 0x80;
    }
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, m, m.mac[0 .. m.mac.len - 1], io);
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, m, m.mac[0..0], io);
    const longer = try a.alloc(u8, m.mac.len + 1);
    defer a.free(longer);
    @memcpy(longer[0..m.mac.len], m.mac);
    longer[m.mac.len] = 0;
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, m, longer, io);

    // A flipped ciphertext bit, a shortened ciphertext, a rewritten header.
    var ct = try a.dupe(u8, m.ciphertext);
    defer a.free(ct);
    ct[3] ^= 1;
    var tampered = m;
    tampered.ciphertext = ct;
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, tampered, m.mac, io);
    tampered.ciphertext = m.ciphertext[0 .. m.ciphertext.len - 16];
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, tampered, m.mac, io);
    tampered = m;
    tampered.header.pn +%= 1;
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, tampered, m.mac, io);
    tampered = m;
    tampered.header.n += 1; // inside the gap: skips a key, then fails the MAC
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, tampered, m.mac, io);
    // A ratchet key that is not a chain of ours: a DH step, then a failed MAC.
    tampered = m;
    tampered.header.dh[5] ^= 1;
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, tampered, m.mac, io);
    // A low-order ratchet key refuses the DH.
    tampered = m;
    tampered.header.dh = @splat(0);
    try expectRefusedUnchanged(error.KeyAgreementFailed, &p.bob, tampered, m.mac, io);
    // n = 0xFFFFFFFF is never a message.
    tampered = m;
    tampered.header.n = std.math.maxInt(u32);
    try expectRefusedUnchanged(error.MessageKeyNotAvailable, &p.bob, tampered, m.mac, io);

    // The genuine message still opens, once; a replay is not available.
    const got = try p.bob.decrypt(a, m.header, m.ciphertext, m.mac, io);
    a.free(got);
    try expectRefusedUnchanged(error.MessageKeyNotAvailable, &p.bob, m, m.mac, io);
}

test "chains: a stored key is consumed once, and a tampered replay does not consume it" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    var m0 = try p.alice.encrypt(a, "m0");
    defer m0.deinit(a);
    var m1 = try p.alice.encrypt(a, "m1");
    defer m1.deinit(a);
    a.free(try p.bob.decrypt(a, m1.header, m1.ciphertext, m1.mac, io)); // m0's key is stored
    try testing.expectEqual(@as(u32, 1), p.bob.chains[0].nkeys);
    var bad = m0;
    var mac: [8]u8 = @splat(0);
    bad.mac = &mac;
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, bad, bad.mac, io);
    try testing.expectEqual(@as(u32, 1), p.bob.chains[0].nkeys);
    a.free(try p.bob.decrypt(a, m0.header, m0.ciphertext, m0.mac, io));
    try testing.expectEqual(@as(u32, 0), p.bob.chains[0].nkeys);
    try expectRefusedUnchanged(error.MessageKeyNotAvailable, &p.bob, m0, m0.mac, io);
}

test "chains: max_gap and max_keys_per_chain (vodozemac receiver_chain.rs)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();

    const keep = [_]usize{ 1959, 1960, 1999, 2000, 2001 };
    var kept: [keep.len]rat.Message = undefined;
    var nkept: usize = 0;
    defer for (kept[0..nkept]) |m| m.deinit(a);
    for (0..2002) |i| {
        const m = try p.alice.encrypt(a, "x");
        if (std.mem.indexOfScalar(usize, &keep, i) != null) {
            kept[nkept] = m;
            nkept += 1;
        } else m.deinit(a);
    }
    const m1959, const m1960, const m1999, const m2000, const m2001 = kept;

    // 2001 - 0 > 2000: refused before any derivation; 2000 - 0 is the largest gap.
    try expectRefusedUnchanged(error.TooManySkippedMessages, &p.bob, m2001, m2001.mac, io);
    a.free(try p.bob.decrypt(a, m2000.header, m2000.ciphertext, m2000.mac, io));
    try testing.expectEqual(@as(u32, 2001), p.bob.chains[0].n);
    // Of the 2000 skipped keys only the last 40 (1960..1999) are retained.
    try testing.expectEqual(@as(u32, 40), p.bob.chains[0].nkeys);
    try expectRefusedUnchanged(error.MessageKeyNotAvailable, &p.bob, m1959, m1959.mac, io);
    a.free(try p.bob.decrypt(a, m1960.header, m1960.ciphertext, m1960.mac, io));
    a.free(try p.bob.decrypt(a, m1999.header, m1999.ciphertext, m1999.mac, io));
    try testing.expectEqual(@as(u32, 38), p.bob.chains[0].nkeys);
    // 2001 is now one ahead: fine.
    a.free(try p.bob.decrypt(a, m2001.header, m2001.ciphertext, m2001.mac, io));

    // The same gap rule for a message on a NEW chain.
    try sendRecv(&p.bob, &p.alice, "reply", io);
    var last: rat.Message = undefined;
    for (0..2002) |i| {
        if (i == 2001) {
            last = try p.alice.encrypt(a, "x");
        } else (try p.alice.encrypt(a, "x")).deinit(a);
    }
    defer last.deinit(a);
    try expectRefusedUnchanged(error.TooManySkippedMessages, &p.bob, last, last.mac, io);
}

test "chains: a sixth chain evicts the oldest; its messages are refused, the others kept" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();

    var held: [6]rat.Message = undefined;
    var nheld: usize = 0;
    defer for (held[0..nheld]) |m| m.deinit(a);
    for (0..6) |_| {
        held[nheld] = try p.alice.encrypt(a, "held back"); // index 0 of a new chain, never delivered yet
        nheld += 1;
        try sendRecv(&p.alice, &p.bob, "delivered", io); // index 1: Bob stores index 0's key
        try sendRecv(&p.bob, &p.alice, "reply", io); // Alice ratchets for her next chain
    }
    try testing.expectEqual(@as(u32, 5), p.bob.chain_count);
    // The first chain is gone: its key is an unknown ratchet key now, so the
    // message fails authentication after a (discarded) DH step.
    try expectRefusedUnchanged(error.MessageAuthenticationFailed, &p.bob, held[0], held[0].mac, io);
    for (held[1..]) |m| {
        const got = try p.bob.decrypt(a, m.header, m.ciphertext, m.mac, io);
        a.free(got);
        try expectRefusedUnchanged(error.MessageKeyNotAvailable, &p.bob, m, m.mac, io);
    }
    // A fresh chain after the evictions still works.
    try sendRecv(&p.alice, &p.bob, "still talking", io);
}

// ── the key derivation, checked against an independent computation ──────

const fixed_rk: [32]u8 = @splat(0x11);
const fixed_ck: [32]u8 = @splat(0x22);
const fixed_seed: [32]u8 = @splat(0x33);

const Independent = struct {
    mk: [32]u8,
    enc: [32]u8,
    auth: [32]u8,
    iv: [16]u8,

    fn derive(ck: [32]u8, comptime info: []const u8) Independent {
        var r: Independent = undefined;
        Hmac.create(&r.mk, "\x01", &ck);
        const zero_salt: [32]u8 = @splat(0);
        const prk = Hkdf.extract(&zero_salt, &r.mk);
        var okm: [80]u8 = undefined;
        Hkdf.expand(&okm, info, prk);
        r.enc = okm[0..32].*;
        r.auth = okm[32..64].*;
        r.iv = okm[64..80].*;
        return r;
    }

    /// AES-256-CBC by hand over whole blocks.
    fn cbcEncrypt(self: Independent, pt_blocks: []const u8, out: []u8) void {
        const ctx = Aes256.initEnc(self.enc);
        var prev = self.iv;
        var i: usize = 0;
        while (i < pt_blocks.len) : (i += 16) {
            var x: [16]u8 = undefined;
            for (&x, pt_blocks[i..][0..16], prev) |*d, s, v| d.* = s ^ v;
            ctx.encrypt(&prev, &x);
            out[i..][0..16].* = prev;
        }
    }

    fn mac(self: Independent, dh: [32]u8, pn: u32, n: u32, ct: []const u8, comptime len: usize) [len]u8 {
        var h = Hmac.init(&self.auth);
        h.update(&[_]u8{0x03});
        h.update(&dh);
        var le: [4]u8 = undefined;
        std.mem.writeInt(u32, &le, pn, .little);
        h.update(&le);
        std.mem.writeInt(u32, &le, n, .little);
        h.update(&le);
        h.update(ct);
        var full: [32]u8 = undefined;
        h.final(&full);
        return full[0..len].*;
    }
};

test "cbc-hmac: message key, CBC ciphertext and MAC match an independent computation" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    const kp = X25519.KeyPair.generateDeterministic(fixed_seed);
    var alice: Olm = undefined;
    Olm.initSenderFromChain(&fixed_rk, &fixed_ck, .{}, &kp, &alice);
    defer alice.deinit(a);

    const pt = "independent check of the olm-shaped suite"; // 41 bytes: 7 bytes of 0x07
    var m = try alice.encrypt(a, pt);
    defer m.deinit(a);

    const ind = Independent.derive(fixed_ck, "OLM_KEYS");
    var padded: [48]u8 = undefined;
    @memcpy(padded[0..pt.len], pt);
    @memset(padded[pt.len..], 7);
    var want_ct: [48]u8 = undefined;
    ind.cbcEncrypt(&padded, &want_ct);
    try testing.expectEqualSlices(u8, &want_ct, m.ciphertext);
    const want_mac = ind.mac(kp.public_key, 0, 0, &want_ct, 8);
    try testing.expectEqualSlices(u8, &want_mac, m.mac);
    try testing.expectEqualSlices(u8, &kp.public_key, &m.header.dh);
    try testing.expectEqual(@as(u32, 0), m.header.n);

    // The chain advanced by HMAC(CK, 0x02).
    var next: [32]u8 = undefined;
    Hmac.create(&next, "\x02", &fixed_ck);
    try testing.expectEqualSlices(u8, &next, &alice.cks.?);

    // …and the OMEMO-shaped suite derives with its own info and MAC length.
    var omemo: Omemo = undefined;
    const ad: [64]u8 = @splat(0x5A);
    Omemo.initSenderFromChain(&fixed_rk, &fixed_ck, ad, &kp, &omemo);
    defer omemo.deinit(a);
    var m2 = try omemo.encrypt(a, "");
    defer m2.deinit(a);
    const ind2 = Independent.derive(fixed_ck, "OMEMO Message Key Material");
    const block: [16]u8 = @splat(16);
    var want_ct2: [16]u8 = undefined;
    ind2.cbcEncrypt(&block, &want_ct2);
    try testing.expectEqualSlices(u8, &want_ct2, m2.ciphertext);
    // AD ‖ mac_input: the MAC key covers the 64 AD bytes first.
    var h = Hmac.init(&ind2.auth);
    h.update(&ad);
    h.update(&[_]u8{0x03});
    h.update(&kp.public_key);
    h.update(&[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 });
    h.update(&want_ct2);
    var full: [32]u8 = undefined;
    h.final(&full);
    try testing.expectEqualSlices(u8, full[0..16], m2.mac);
    _ = io;
}

test "init-from-chain: the receiver's root and sending chain are KDF_RK(rk, DH(DHs, remote)) (independent)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const kp = X25519.KeyPair.generateDeterministic(fixed_seed);
    var bob: Olm = undefined;
    try Olm.initReceiverFromChain(&fixed_rk, &fixed_ck, .{}, kp.public_key, io, &bob);
    defer bob.deinit(testing.allocator);

    const dh = try X25519.scalarmult(bob.dhs.secret_key, kp.public_key);
    const prk = Hkdf.extract(&fixed_rk, &dh);
    var okm: [64]u8 = undefined;
    Hkdf.expand(&okm, "OLM_RATCHET", prk);
    try testing.expectEqualSlices(u8, okm[0..32], &bob.rk);
    try testing.expectEqualSlices(u8, okm[32..], &bob.cks.?);
    try testing.expectEqualSlices(u8, &kp.public_key, &bob.dhr.?);
    try testing.expectEqualSlices(u8, &fixed_ck, &bob.chains[0].ck);
    try testing.expectEqualSlices(u8, &kp.public_key, &bob.chains[0].dh);

    // The spec-model receiver keeps the chain in CKr instead.
    var omemo: Omemo = undefined;
    try Omemo.initReceiverFromChain(&fixed_rk, &fixed_ck, @splat(1), kp.public_key, io, &omemo);
    defer omemo.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, &fixed_ck, &omemo.ckr.?);
    try testing.expectEqual(@as(u32, 0), omemo.chain_count);
}

test "cbc-hmac: a valid MAC over a malformed ciphertext is refused without touching the state" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    const kp = X25519.KeyPair.generateDeterministic(fixed_seed);
    var bob: Olm = undefined;
    try Olm.initReceiverFromChain(&fixed_rk, &fixed_ck, .{}, kp.public_key, io, &bob);
    defer bob.deinit(a);

    const ind = Independent.derive(fixed_ck, "OLM_KEYS");
    const header: rat.Header = .{ .dh = kp.public_key, .pn = 0, .n = 0 };

    // Blocks whose padding is invalid: pad byte 0, pad byte > 16, inconsistent pad bytes.
    var bad_blocks: [3][16]u8 = undefined;
    bad_blocks[0] = @splat(0);
    bad_blocks[1] = @splat(0x11);
    bad_blocks[2] = @splat(0x41);
    bad_blocks[2][14] = 0x02;
    bad_blocks[2][15] = 0x03; // claims 3, the byte before says 2
    for (bad_blocks) |blk| {
        var ct: [16]u8 = undefined;
        ind.cbcEncrypt(&blk, &ct);
        const mac = ind.mac(kp.public_key, 0, 0, &ct, 8);
        const m: rat.Message = .{ .header = header, .ciphertext = &ct, .mac = &mac };
        try expectRefusedUnchanged(error.MessageAuthenticationFailed, &bob, m, &mac, io);
    }
    // Not a whole number of blocks, and empty.
    for ([_]usize{ 0, 1, 15, 17, 31 }) |len| {
        var raw: [31]u8 = @splat(0x77);
        const mac = ind.mac(kp.public_key, 0, 0, raw[0..len], 8);
        const m: rat.Message = .{ .header = header, .ciphertext = raw[0..len], .mac = &mac };
        try expectRefusedUnchanged(error.MessageAuthenticationFailed, &bob, m, &mac, io);
    }
    // A well-formed one with the same key material is accepted (the forger is right).
    var padded: [16]u8 = @splat(0x0A);
    @memcpy(padded[0..6], "hello!");
    var ct: [16]u8 = undefined;
    ind.cbcEncrypt(&padded, &ct);
    const mac = ind.mac(kp.public_key, 0, 0, &ct, 8);
    const got = try bob.decrypt(a, header, &ct, &mac, io);
    defer a.free(got);
    try testing.expectEqualSlices(u8, "hello!", got);
}

// ── the state codec of non-default suites ───────────────────────────────

fn tagOf(comptime name: []const u8) [8]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(name, &h, .{});
    return h[0..8].*;
}

/// A mid-conversation Olm-shaped pair holding several chains and skipped keys.
fn busyOlm(io: std.Io) !Pair(Olm) {
    var p = try seedChain(Olm, io);
    errdefer p.deinit();
    const a = testing.allocator;
    for (0..3) |_| {
        var held = try p.alice.encrypt(a, "held");
        held.deinit(a);
        try sendRecv(&p.alice, &p.bob, "delivered", io);
        var h2 = try p.bob.encrypt(a, "held");
        h2.deinit(a);
        try sendRecv(&p.bob, &p.alice, "delivered", io);
    }
    try testing.expect(p.bob.chain_count >= 3 and p.bob.chains[0].nkeys > 0);
    return p;
}

test "codec: the default suite keeps version 1 and its size; other suites are version 2 with a name tag" {
    try testing.expectEqual(@as(u8, 1), rat.State.format_version);
    try testing.expectEqual(@as(usize, 136242), rat.State.max_encoded_length);
    try testing.expectEqual(@as(u8, 2), Olm.format_version);
    try testing.expectEqual(@as(u8, 2), Omemo.format_version);
    try testing.expectEqual(@as(usize, 10 + 32 + 32 + 0 + 12 + 4 + 96 + 5 * (72 + 40 * 36)), Olm.max_encoded_length);
    try testing.expectEqual(@as(usize, 10 + 32 + 32 + 64 + 12 + 4 + 96 + 2000 * 68), Omemo.max_encoded_length);

    // The default state's bytes, assembled independently: version, flags, DH
    // secret, RK, AD, three counters, a zero skipped count.
    const sk: [32]u8 = @splat(0x44);
    const ad: [64]u8 = @splat(0x55);
    const kp = X25519.KeyPair.generateDeterministic(fixed_seed);
    var bob: rat.State = undefined;
    rat.State.initBob(&sk, ad, &kp, &bob);
    defer bob.deinit(testing.allocator);
    var buf: [146]u8 = undefined;
    const got = try bob.toBytes(&buf);
    var want: [146]u8 = @splat(0);
    want[0] = 1;
    want[1] = 0;
    want[2..34].* = kp.secret_key;
    want[34..66].* = sk;
    want[66..130].* = ad;
    try testing.expectEqualSlices(u8, &want, got);
}

test "codec: an Olm-shaped state round-trips and re-encodes identically; the tag is SHA-256(name)[0..8]" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try busyOlm(io);
    defer p.deinit();

    const bytes = try snapshot(&p.bob);
    defer freeSecret(bytes);
    try testing.expect(bytes.len <= Olm.max_encoded_length);
    try testing.expectEqual(@as(u8, 2), bytes[0]);
    try testing.expectEqualSlices(u8, &tagOf(olm_like.name), bytes[1..9]);

    var back: Olm = undefined;
    try Olm.fromBytes(a, bytes, &back);
    defer back.deinit(a);
    const again = try snapshot(&back);
    defer freeSecret(again);
    try testing.expectEqualSlices(u8, bytes, again);
    try testing.expectEqualSlices(u8, &p.bob.dhs.public_key, &back.dhs.public_key);

    // The restored side continues the conversation, including a delayed message.
    const alice_bytes = try snapshot(&p.alice);
    defer freeSecret(alice_bytes);
    var alice2: Olm = undefined;
    try Olm.fromBytes(a, alice_bytes, &alice2);
    defer alice2.deinit(a);
    try sendRecv(&alice2, &back, "after restore", io);
    try sendRecv(&back, &alice2, "and back", io);
    try sendRecv(&alice2, &back, "once more", io);
}

test "codec: an Omemo-shaped (spec model) state round-trips with its skipped keys" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Omemo, io);
    defer p.deinit();
    try sendRecv(&p.alice, &p.bob, "first", io);
    try testing.expectEqual(@as(usize, 0), p.bob.mkskipped.count());
    var m0 = try p.alice.encrypt(a, "m0"); // n = 1, held back
    defer m0.deinit(a);
    var m2 = try p.alice.encrypt(a, "m2"); // n = 2, held back
    defer m2.deinit(a);
    var m3 = try p.alice.encrypt(a, "m3"); // n = 3, delivered: n = 1 and 2 are skipped
    defer m3.deinit(a);
    a.free(try p.bob.decrypt(a, m3.header, m3.ciphertext, m3.mac, io));
    try testing.expectEqual(@as(usize, 2), p.bob.mkskipped.count());

    const bytes = try snapshot(&p.bob);
    defer freeSecret(bytes);
    try testing.expectEqualSlices(u8, &tagOf(omemo_like.name), bytes[1..9]);
    var back: Omemo = undefined;
    try Omemo.fromBytes(a, bytes, &back);
    defer back.deinit(a);
    try testing.expectEqual(@as(usize, 2), back.mkskipped.count());
    for ([_]rat.Message{ m0, m2 }) |m| {
        const got = try back.decrypt(a, m.header, m.ciphertext, m.mac, io);
        a.free(got);
    }
}

test "codec: every truncation, trailing byte, tag byte, version and cross-suite load is refused" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try busyOlm(io);
    defer p.deinit();
    const good = try snapshot(&p.bob);
    defer freeSecret(good);
    var sink: Olm = undefined;

    for (0..good.len) |len| try testing.expectError(error.InvalidState, Olm.fromBytes(a, good[0..len], &sink));
    const bad = try a.dupe(u8, good);
    defer freeSecret(bad);
    for (0..256) |v| {
        if (v == Olm.format_version) continue;
        bad[0] = @intCast(v);
        try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    }
    bad[0] = Olm.format_version;
    for (1..9) |i| {
        bad[i] ^= 0x01;
        try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
        bad[i] ^= 0x01;
    }
    const longer = try a.alloc(u8, good.len + 1);
    defer freeSecret(longer);
    @memcpy(longer[0..good.len], good);
    longer[good.len] = 0;
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, longer, &sink));

    // Reserved flag bits, and a `CKr` in the chains model.
    for (3..8) |bit| {
        bad[9] = good[9] | (@as(u8, 1) << @intCast(bit));
        try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    }
    bad[9] = good[9];

    // The same bytes under another suite, and under the default state.
    var osink: Omemo = undefined;
    try testing.expectError(error.InvalidState, Omemo.fromBytes(a, good, &osink));
    var def: rat.State = undefined;
    try testing.expectError(error.InvalidState, rat.State.fromBytes(a, good, &def));
    var omemo = try seedChain(Omemo, io);
    defer omemo.deinit();
    const ob = try snapshot(&omemo.bob);
    defer freeSecret(ob);
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, ob, &sink));
    var sig = try seedSignal(rat.State, io);
    defer sig.deinit();
    const db = try snapshot(&sig.bob);
    defer freeSecret(db);
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, db, &sink));
    try testing.expectError(error.InvalidState, Omemo.fromBytes(a, db, &osink));

    // The unmodified copy still decodes (the failures above were each their own).
    try Olm.fromBytes(a, bad, &sink);
    sink.deinit(a);
}

test "codec: chain-structure damage is refused (count, nkeys, key index, duplicates, DHr link)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try busyOlm(io);
    defer p.deinit();
    const good = try snapshot(&p.bob);
    defer freeSecret(good);
    const bad = try a.dupe(u8, good);
    defer freeSecret(bad);
    var sink: Olm = undefined;

    // Layout: version(1) tag(8) flags(1) dhs(32) rk(32) ad(0) counters(12), then
    // dhr and cks (Bob has both, no ckr), the chain count, then the chains.
    try testing.expectEqual(@as(u8, 3), good[9]); // dhr | cks
    const count_at = 10 + 32 + 32 + 12 + 64;
    const count = std.mem.readInt(u32, good[count_at..][0..4], .little);
    try testing.expect(count >= 3);
    for ([_]u32{ 0, count - 1, count + 1, 6, 0xffff_ffff }) |c| {
        std.mem.writeInt(u32, bad[count_at..][0..4], c, .little);
        try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    }
    std.mem.writeInt(u32, bad[count_at..][0..4], count, .little);

    const c0 = count_at + 4; // chain 0: dh(32) ck(32) n(4) nkeys(4) keys…
    const n0 = std.mem.readInt(u32, good[c0 + 64 ..][0..4], .little);
    const nk0 = std.mem.readInt(u32, good[c0 + 68 ..][0..4], .little);
    try testing.expect(nk0 > 0 and n0 > 0);
    // nkeys over the cap.
    std.mem.writeInt(u32, bad[c0 + 68 ..][0..4], 41, .little);
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    std.mem.writeInt(u32, bad[c0 + 68 ..][0..4], nk0, .little);
    // A stored key index at/after `n` is not a skipped key.
    std.mem.writeInt(u32, bad[c0 + 72 ..][0..4], n0, .little);
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    @memcpy(bad[c0 + 72 ..][0..4], good[c0 + 72 ..][0..4]);
    // Chain 1 repeats chain 0's ratchet key.
    const c1 = c0 + 72 + nk0 * 36;
    @memcpy(bad[c1..][0..32], good[c0..][0..32]);
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    @memcpy(bad[c1..][0..32], good[c1..][0..32]);
    // DHr is not the newest chain's key.
    bad[10 + 32 + 32 + 12] ^= 1;
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, bad, &sink));
    bad[10 + 32 + 32 + 12] ^= 1;
    try Olm.fromBytes(a, bad, &sink);
    sink.deinit(a);
}

test "codec: a decode that fails halfway frees everything (allocation failures, spec model)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedChain(Omemo, io);
    defer p.deinit();
    var m0 = try p.alice.encrypt(testing.allocator, "a");
    defer m0.deinit(testing.allocator);
    var m1 = try p.alice.encrypt(testing.allocator, "b");
    defer m1.deinit(testing.allocator);
    testing.allocator.free(try p.bob.decrypt(testing.allocator, m1.header, m1.ciphertext, m1.mac, io));
    const good = try snapshot(&p.bob);
    defer freeSecret(good);
    const Probe = struct {
        fn run(al: std.mem.Allocator, bytes: []const u8) !void {
            var st: Omemo = undefined;
            try Omemo.fromBytes(al, bytes, &st);
            st.deinit(al);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Probe.run, .{good});
}

// ── suite validation ────────────────────────────────────────────────────

test "default_suite is what State is" {
    try testing.expect(rat.State == rat.Session(rat.default_suite));
    try testing.expectEqualStrings("zig-libs/signal/ratchet/rk/v1", rat.default_suite.kdf_rk_info);
    try testing.expectEqual(@as(usize, 64), rat.default_suite.ad_length);
    try testing.expectEqual(@as(u32, 1000), rat.default_suite.receive.spec.max_skip);
    try testing.expectEqual(@as(usize, 2000), rat.default_suite.receive.spec.max_skip_store);
    // A message of the default suite has no MAC.
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(rat.State, io);
    defer p.deinit();
    var m = try p.alice.encrypt(testing.allocator, "x");
    defer m.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), m.mac.len);
    try testing.expectEqual(@as(usize, 1 + 16), m.ciphertext.len);
}

fn roundTripAndTalk(comptime T: type, io: std.Io) !void {
    const a = testing.allocator;
    var p = try seedChain(T, io);
    defer p.deinit();
    // Alice is a fresh chain-seeded sender: CKs, no DHr, no receiving chain.
    try testing.expect(p.alice.cks != null and p.alice.dhr == null);
    const before = try snapshot(&p.alice);
    defer freeSecret(before);
    var restored: T = undefined;
    try T.fromBytes(a, before, &restored);
    {
        errdefer restored.deinit(a);
        const again = try snapshot(&restored);
        defer freeSecret(again);
        try testing.expectEqualSlices(u8, before, again);
    }
    // The decoded session is the same session: it sends, receives the first
    // reply (the DH ratchet step) and keeps going. `p` now owns it.
    p.alice.deinit(a);
    p.alice = restored;
    const has_mac = T.config.protection == .aes256cbc_hmac_sha256;
    for (0..3) |_| {
        inline for (.{ true, false }) |a_to_b| {
            const tx = if (a_to_b) &p.alice else &p.bob;
            const rx = if (a_to_b) &p.bob else &p.alice;
            var m = try tx.encrypt(a, "chain-seeded");
            defer m.deinit(a);
            const got = if (has_mac)
                try rx.decrypt(a, m.header, m.ciphertext, m.mac, io)
            else
                try rx.decrypt(a, m.header, m.ciphertext, io);
            defer a.free(got);
            try testing.expectEqualStrings("chain-seeded", got);
        }
    }
}

test "codec: a fresh init-from-chain sender (CKs without DHr) round-trips and still converses (version 2 and default version 1)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    try roundTripAndTalk(Olm, io);
    try roundTripAndTalk(Omemo, io);
    try roundTripAndTalk(rat.State, io);
}

test "codec: a receiving chain without DHr is still refused" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(rat.State, io);
    defer p.deinit();
    p.bob.ckr = @splat(7); // Bob after initBob has no DHr
    const bytes = try snapshot(&p.bob);
    defer freeSecret(bytes);
    var out: rat.State = undefined;
    try testing.expectError(error.InvalidState, rat.State.fromBytes(testing.allocator, bytes, &out));
}

// ── `.spec` with `evict_oldest` (XEP-0384 §4.3 FIFO; python-doubleratchet) ──

/// OMEMO-shaped with a tiny FIFO store, so eviction is reachable in a test.
const fifo_like: rat.Suite = .{
    .name = "test/omemo-shaped-fifo/v1",
    .kdf_rk_info = "OMEMO Root Chain",
    .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OMEMO Message Key Material", .mac_length = 16 } },
    .ad_length = 64,
    .receive = .{ .spec = .{ .max_skip = 10, .max_skip_store = 4, .evict_oldest = true } },
    .mac_input = macInput,
};
const Fifo = rat.Session(fifo_like);

fn sendN(tx: *Fifo, comptime n: usize) ![n]rat.Message {
    var out: [n]rat.Message = undefined;
    var made: usize = 0;
    errdefer for (out[0..made]) |m| m.deinit(testing.allocator);
    while (made < n) : (made += 1) out[made] = try tx.encrypt(testing.allocator, "fifo");
    return out;
}

fn opens(rx: *Fifo, m: rat.Message, io: std.Io) bool {
    const got = rx.decrypt(testing.allocator, m.header, m.ciphertext, m.mac, io) catch return false;
    testing.allocator.free(got);
    return true;
}

test "evict_oldest: one jump past the store keeps only the newest max_skip_store keys" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(Fifo, io);
    defer p.deinit();
    const ms = try sendN(&p.alice, 7);
    defer for (ms) |m| m.deinit(testing.allocator);
    try testing.expect(opens(&p.bob, ms[6], io)); // skips m0..m5: six keys, store holds four
    try testing.expectEqual(@as(usize, 4), p.bob.mkskipped.count());
    try testing.expect(!opens(&p.bob, ms[0], io));
    try testing.expect(!opens(&p.bob, ms[1], io));
    for (ms[2..6]) |m| try testing.expect(opens(&p.bob, m, io));
    try testing.expectEqual(@as(usize, 0), p.bob.mkskipped.count());
}

test "evict_oldest: eviction follows insertion order across calls, and survives the codec" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(Fifo, io);
    defer p.deinit();
    const ms = try sendN(&p.alice, 10);
    defer for (ms) |m| m.deinit(testing.allocator);
    try testing.expect(opens(&p.bob, ms[3], io)); // stores m0, m1, m2
    try testing.expect(opens(&p.bob, ms[1], io)); // consumes m1 → order m0, m2
    try testing.expect(opens(&p.bob, ms[7], io)); // adds m4, m5, m6 → five: evicts m0
    try testing.expectEqual(@as(usize, 4), p.bob.mkskipped.count());

    // The order is part of the encoding: a restored session evicts the same key next.
    const bytes = try snapshot(&p.bob);
    defer freeSecret(bytes);
    var back: Fifo = undefined;
    try Fifo.fromBytes(testing.allocator, bytes, &back);
    defer back.deinit(testing.allocator);
    const again = try snapshot(&back);
    defer freeSecret(again);
    try testing.expectEqualSlices(u8, bytes, again);

    // m9 adds m8: the oldest is now m2, in both the original and the restored state.
    try testing.expect(opens(&p.bob, ms[9], io));
    try testing.expect(opens(&back, ms[9], io));
    for ([_]*Fifo{ &p.bob, &back }) |s| {
        try testing.expect(!opens(s, ms[0], io));
        try testing.expect(!opens(s, ms[2], io));
        for ([_]usize{ 4, 5, 6, 8 }) |i| try testing.expect(opens(s, ms[i], io));
        try testing.expectEqual(@as(usize, 0), s.mkskipped.count());
        try testing.expectEqual(@as(usize, 0), s.skip_order.items.len);
    }
}

test "evict_oldest: max_skip per call still refuses, and a refusal mutates nothing" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(Fifo, io);
    defer p.deinit();
    const ms = try sendN(&p.alice, 12);
    defer for (ms) |m| m.deinit(testing.allocator);
    const before = try snapshot(&p.bob);
    defer freeSecret(before);
    try testing.expectError(error.TooManySkippedMessages, p.bob.decrypt(testing.allocator, ms[11].header, ms[11].ciphertext, ms[11].mac, io));
    const after = try snapshot(&p.bob);
    defer freeSecret(after);
    try testing.expectEqualSlices(u8, before, after);
}

// ── No message key survives in memory the session freed (review 2026-12-06) ──

/// Debug and ReleaseSafe poison a removed hash-map slot and every freed block
/// themselves (`undefined` = 0xAA, `Allocator.free` memsets before the vtable
/// sees it); ReleaseFast does neither, so these tests bite there (CI's
/// ReleaseFast lane) — checked 2026-12-06 by restoring the old `fetchRemove`.
/// Wraps `testing.allocator`, keeps a copy of every block at the moment it is
/// freed, and refuses in-place moves (`remap`) so every release passes `free`.
const FreedCopies = struct {
    copies: std.ArrayList([]u8) = .empty,

    fn allocator(self: *FreedCopies) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(_: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        return testing.allocator.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        return n <= m.len and testing.allocator.rawResize(m, a, n, ra);
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *FreedCopies = @ptrCast(@alignCast(ctx));
        const copy = testing.allocator.dupe(u8, m) catch @panic("test OOM");
        self.copies.append(testing.allocator, copy) catch @panic("test OOM");
        testing.allocator.rawFree(m, a, ra);
    }
    fn deinit(self: *FreedCopies) void {
        for (self.copies.items) |c| testing.allocator.free(c);
        self.copies.deinit(testing.allocator);
    }
    fn holds(self: *const FreedCopies, secret: *const [32]u8) bool {
        for (self.copies.items) |c| if (std.mem.indexOf(u8, c, secret) != null) return true;
        return false;
    }
};

fn wipeCheck(comptime T: type) !void {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(T, io);
    defer p.alice.deinit(testing.allocator);
    var fc: FreedCopies = .{};
    defer fc.deinit();
    const fa = fc.allocator();
    var seen: std.ArrayList([32]u8) = .empty;
    defer seen.deinit(testing.allocator);

    var ms: [40]rat.Message = undefined;
    var made: usize = 0;
    defer for (ms[0..made]) |m| m.deinit(testing.allocator);
    while (made < ms.len) : (made += 1) ms[made] = try p.alice.encrypt(testing.allocator, "wipe");

    // 10 keys stored, then 28 more: the pending buffer and the table both grow
    // while live keys sit in them; then every stored key is consumed.
    const order = [_]usize{ 10, 39 } ++ blk: {
        var rest: [38]usize = undefined;
        var j: usize = 0;
        for (0..39) |i| if (i != 10) {
            rest[j] = i;
            j += 1;
        };
        break :blk rest;
    };
    for (order) |i| {
        const m = ms[i];
        const res = if (comptime T == rat.State)
            p.bob.decrypt(fa, m.header, m.ciphertext, io)
        else
            p.bob.decrypt(fa, m.header, m.ciphertext, m.mac, io);
        const pt = res catch |e| switch (e) {
            error.MessageKeyNotAvailable => continue, // evicted (evict_oldest suite)
            else => return e,
        };
        fa.free(pt);
        var it = p.bob.mkskipped.valueIterator();
        while (it.next()) |mk| try seen.append(testing.allocator, mk.*);
    }
    try testing.expectEqual(@as(usize, 0), p.bob.mkskipped.count());
    p.bob.deinit(fa);
    try testing.expect(seen.items.len >= 38);
    for (seen.items) |*mk| try testing.expect(!fc.holds(mk));
}

test "no stored message key is left in freed memory (default suite: growth, consumption)" {
    try wipeCheck(rat.State);
}

/// Room for the 28-key jump, a store of 20: the second batch evicts eight.
const fifo_wide: rat.Suite = .{
    .name = "test/omemo-shaped-fifo-wide/v1",
    .kdf_rk_info = "OMEMO Root Chain",
    .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OMEMO Message Key Material", .mac_length = 16 } },
    .ad_length = 64,
    .receive = .{ .spec = .{ .max_skip = 64, .max_skip_store = 20, .evict_oldest = true } },
    .mac_input = macInput,
};

test "no stored message key is left in freed memory (evict_oldest suite: eviction too)" {
    try wipeCheck(rat.Session(fifo_wide));
}

test "encrypt refuses to send n = 0xFFFFFFFF (ChainExhausted), state unchanged" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(rat.State, io);
    defer p.deinit();
    p.alice.ns = std.math.maxInt(u32);
    const before = try snapshot(&p.alice);
    defer freeSecret(before);
    try testing.expectError(error.ChainExhausted, p.alice.encrypt(testing.allocator, "x"));
    const after = try snapshot(&p.alice);
    defer freeSecret(after);
    try testing.expectEqualSlices(u8, before, after);
}

// ── mutation audit 2026-12-06: behaviour the earlier suite left unobserved ──

test "chains: a later jump pushes onto a FULL per-chain store and evicts the oldest key, not the newest" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();

    var msgs: [43]rat.Message = undefined;
    for (&msgs) |*m| m.* = try p.alice.encrypt(a, "x");
    defer for (msgs) |m| m.deinit(a);

    // message 40: keys 0..39 are stored (a full store of 40), the chain is at 41
    a.free(try p.bob.decrypt(a, msgs[40].header, msgs[40].ciphertext, msgs[40].mac, io));
    try testing.expectEqual(@as(u32, 40), p.bob.chains[0].nkeys);
    // message 42 pushes key 41 into the full store: key 0 goes, 1..39 and 41 stay
    a.free(try p.bob.decrypt(a, msgs[42].header, msgs[42].ciphertext, msgs[42].mac, io));
    try testing.expectEqual(@as(u32, 40), p.bob.chains[0].nkeys);
    try expectRefusedUnchanged(error.MessageKeyNotAvailable, &p.bob, msgs[0], msgs[0].mac, io);
    for ([_]usize{ 1, 39, 41 }) |i| {
        const pt = try p.bob.decrypt(a, msgs[i].header, msgs[i].ciphertext, msgs[i].mac, io);
        a.free(pt);
    }
}

test "chains: a saved state keeps every chain's key, counter and stored message keys (decrypts after a reload)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();

    var msgs: [6]rat.Message = undefined;
    for (&msgs, 0..) |*m, i| m.* = try p.alice.encrypt(a, &[_]u8{@intCast('a' + i)});
    defer for (msgs) |m| m.deinit(a);
    a.free(try p.bob.decrypt(a, msgs[3].header, msgs[3].ciphertext, msgs[3].mac, io));

    // the buffer is pre-filled with a pattern so an unwritten field cannot read as zero
    const buf = try a.alloc(u8, p.bob.encodedLength());
    defer freeSecret(buf);
    @memset(buf, 0xCC);
    _ = try p.bob.toBytes(buf);
    var loaded: Olm = undefined;
    try Olm.fromBytes(a, buf, &loaded);
    defer loaded.deinit(a);

    const next = try loaded.decrypt(a, msgs[4].header, msgs[4].ciphertext, msgs[4].mac, io);
    defer a.free(next);
    try testing.expectEqualStrings("e", next);
    const old = try loaded.decrypt(a, msgs[1].header, msgs[1].ciphertext, msgs[1].mac, io);
    defer a.free(old);
    try testing.expectEqualStrings("b", old);
}

test "codec (.chains): hostile encodings are refused (a CKr, too many chains, too many keys, a repeated key index)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    const enc = try snapshot(&p.bob);
    defer freeSecret(enc);

    // The single chain (no stored keys) is the tail: count(4) || head(72).
    const head_len: usize = 32 + 32 + 4 + 4;
    const count_off = enc.len - 4 - head_len;
    try testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, enc[count_off..][0..4], .little));
    const flags_off: usize = 1 + 8;

    var out: Olm = undefined;
    // (a) a receiving chain key in a model whose chains carry their own
    var with_ckr = try a.alloc(u8, enc.len + 32);
    defer a.free(with_ckr);
    @memcpy(with_ckr[0..count_off], enc[0..count_off]);
    @memset(with_ckr[count_off..][0..32], 0x77);
    @memcpy(with_ckr[count_off + 32 ..], enc[count_off..]);
    with_ckr[flags_off] |= 4;
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, with_ckr, &out));

    // (b) six chains where the suite allows five (all well formed otherwise)
    var six = try a.alloc(u8, enc.len + 5 * head_len);
    defer a.free(six);
    @memcpy(six[0..enc.len], enc);
    std.mem.writeInt(u32, six[count_off..][0..4], 6, .little);
    for (0..5) |i| {
        const h = six[enc.len + i * head_len ..][0..head_len];
        @memset(h, 0);
        @memset(h[0..32], @intCast(0x40 + i)); // distinct remote keys
    }
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, six, &out));

    // (c) 41 stored keys where the suite keeps 40 (chain at n = 100, indices 0..40)
    const entry_len: usize = 4 + 32;
    var many = try a.alloc(u8, enc.len + 41 * entry_len);
    defer a.free(many);
    @memcpy(many[0..enc.len], enc);
    const head_off = count_off + 4;
    std.mem.writeInt(u32, many[head_off + 64 ..][0..4], 100, .little);
    std.mem.writeInt(u32, many[head_off + 68 ..][0..4], 41, .little);
    for (0..41) |i| {
        const e = many[enc.len + i * entry_len ..][0..entry_len];
        std.mem.writeInt(u32, e[0..4], @intCast(i), .little);
        @memset(e[4..], 0x11);
    }
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, many, &out));

    // (d) two stored keys with the same index
    var dup = try a.alloc(u8, enc.len + 2 * entry_len);
    defer a.free(dup);
    @memcpy(dup[0..enc.len], enc);
    std.mem.writeInt(u32, dup[head_off + 64 ..][0..4], 5, .little);
    std.mem.writeInt(u32, dup[head_off + 68 ..][0..4], 2, .little);
    for (0..2) |i| {
        const e = dup[enc.len + i * entry_len ..][0..entry_len];
        std.mem.writeInt(u32, e[0..4], 1, .little);
        @memset(e[4..], 0x22);
    }
    try testing.expectError(error.InvalidState, Olm.fromBytes(a, dup, &out));

    // control: the same edits with consistent values load (the layout above is right)
    std.mem.writeInt(u32, dup[enc.len + entry_len ..][0..4], 2, .little);
    try Olm.fromBytes(a, dup, &out);
    out.deinit(a);
}

const small_store: rat.Suite = .{
    .name = "test/small-store/v1",
    .kdf_rk_info = "SMALL RK",
    .protection = .{ .chacha20poly1305 = .{ .info = "SMALL AEAD" } },
    .ad_length = 64,
    .receive = .{ .spec = .{ .max_skip = 10, .max_skip_store = 4 } },
};

test "spec model: the tail of the old chain counts against the keys already stored (store of 4, 3 held, 2 more refused)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    const S = rat.Session(small_store);
    var p = try seedSignal(S, io);
    defer p.deinit();

    var first: [6]rat.Message = undefined;
    for (&first) |*m| m.* = try p.alice.encrypt(a, "x");
    defer for (first) |m| m.deinit(a);
    // Bob sees message 3: keys 0..2 stored (3 of 4), his chain is at 4
    a.free(try p.bob.decrypt(a, first[3].header, first[3].ciphertext, io));
    // a round trip so that Alice starts a new chain with pn = 6
    var reply = try p.bob.encrypt(a, "r");
    defer reply.deinit(a);
    a.free(try p.alice.decrypt(a, reply.header, reply.ciphertext, io));
    var again = try p.alice.encrypt(a, "y");
    defer again.deinit(a);
    try testing.expectEqual(@as(u32, 6), again.header.pn);
    // keys 4 and 5 of the old chain would make 5 stored: refused, nothing changes
    const before = try snapshot(&p.bob);
    defer freeSecret(before);
    try testing.expectError(error.TooManySkippedMessages, p.bob.decrypt(a, again.header, again.ciphertext, io));
    const after = try snapshot(&p.bob);
    defer freeSecret(after);
    try testing.expectEqual(before.len, after.len);
}

test "chains: a message n = max_gap on a NEW chain is accepted (only n > max_gap is refused)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    try sendRecv(&p.alice, &p.bob, "a", io);
    try sendRecv(&p.bob, &p.alice, "b", io);
    var last: rat.Message = undefined;
    for (0..2001) |i| {
        if (i == 2000) {
            last = try p.alice.encrypt(a, "z");
        } else (try p.alice.encrypt(a, "x")).deinit(a);
    }
    defer last.deinit(a);
    try testing.expectEqual(@as(u32, 2000), last.header.n);
    const pt = try p.bob.decrypt(a, last.header, last.ciphertext, last.mac, io);
    defer a.free(pt);
    try testing.expectEqualStrings("z", pt);
}

test "default suite: the AEAD key and nonce are HKDF-Expand(MK, info)[0..32] and [32..44] (independent std computation)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedSignal(rat.State, io);
    defer p.deinit();
    const cks = p.alice.cks.?;
    var mk: [32]u8 = undefined;
    Hmac.create(&mk, &[_]u8{0x01}, &cks);
    var okm: [44]u8 = undefined;
    Hkdf.expand(&okm, "zig-libs/signal/ratchet/aead/v1", mk);

    const m = try p.alice.encrypt(a, "independent");
    defer m.deinit(a);
    var aad: [64 + 40]u8 = undefined;
    aad[0..64].* = p.alice.ad;
    aad[64..][0..32].* = m.header.dh;
    std.mem.writeInt(u32, aad[96..][0..4], m.header.pn, .little);
    std.mem.writeInt(u32, aad[100..][0..4], m.header.n, .little);
    var want: [11 + 16]u8 = undefined;
    var tag: [16]u8 = undefined;
    std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(want[0..11], &tag, "independent", &aad, okm[32..44].*, okm[0..32].*);
    want[11..].* = tag;
    try testing.expectEqualSlices(u8, &want, m.ciphertext);
}

fn sendRecvAead(tx: *rat.State, rx: *rat.State, pt: []const u8, io: std.Io) !void {
    const a = testing.allocator;
    var m = try tx.encrypt(a, pt);
    defer m.deinit(a);
    const got = try rx.decrypt(a, m.header, m.ciphertext, io);
    defer a.free(got);
    try testing.expectEqualSlices(u8, pt, got);
}

fn holdsAny(bytes: []const u8, secrets: []const [32]u8) bool {
    for (secrets) |s| if (std.mem.indexOf(u8, bytes, &s) != null) return true;
    return false;
}

test "deinit leaves no key in the state's own memory (default suite)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(rat.State, io);
    try sendRecvAead(&p.alice, &p.bob, "a", io);
    try sendRecvAead(&p.bob, &p.alice, "b", io);
    try sendRecvAead(&p.alice, &p.bob, "c", io);
    var secrets: [8][32]u8 = undefined;
    var n: usize = 0;
    for ([_]*rat.State{ &p.alice, &p.bob }) |s| {
        secrets[n] = s.rk;
        secrets[n + 1] = s.dhs.secret_key;
        n += 2;
        if (s.cks) |k| {
            secrets[n] = k;
            n += 1;
        }
        if (s.ckr) |k| {
            secrets[n] = k;
            n += 1;
        }
    }
    try testing.expect(n >= 6);
    p.alice.deinit(testing.allocator);
    p.bob.deinit(testing.allocator);
    try testing.expect(!holdsAny(std.mem.asBytes(&p.alice), secrets[0..n]));
    try testing.expect(!holdsAny(std.mem.asBytes(&p.bob), secrets[0..n]));
}

test "deinit leaves no chain key or stored message key in the state's own memory (.chains)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    var msgs: [4]rat.Message = undefined;
    for (&msgs) |*m| m.* = try p.alice.encrypt(a, "x");
    defer for (msgs) |m| m.deinit(a);
    a.free(try p.bob.decrypt(a, msgs[3].header, msgs[3].ciphertext, msgs[3].mac, io));
    try testing.expectEqual(@as(u32, 3), p.bob.chains[0].nkeys);
    var secrets: [8][32]u8 = undefined;
    secrets[0] = p.bob.chains[0].ck;
    for (0..3) |i| secrets[1 + i] = p.bob.chains[0].keys[i].mk;
    secrets[4] = p.bob.rk;
    secrets[5] = p.bob.dhs.secret_key;
    secrets[6] = p.bob.cks.?;
    p.alice.deinit(a);
    p.bob.deinit(a);
    try testing.expect(!holdsAny(std.mem.asBytes(&p.bob), secrets[0..7]));
}

test "deinit wipes the skipped-key table (with live keys in it) before freeing it" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(rat.State, io);
    defer p.alice.deinit(testing.allocator);
    var fc: FreedCopies = .{};
    defer fc.deinit();
    const fa = fc.allocator();
    var ms: [6]rat.Message = undefined;
    for (&ms) |*m| m.* = try p.alice.encrypt(testing.allocator, "x");
    defer for (ms) |m| m.deinit(testing.allocator);
    fa.free(try p.bob.decrypt(fa, ms[5].header, ms[5].ciphertext, io));
    var seen: [5][32]u8 = undefined;
    var it = p.bob.mkskipped.valueIterator();
    var k: usize = 0;
    while (it.next()) |mk| : (k += 1) seen[k] = mk.*;
    try testing.expectEqual(@as(usize, 5), k);
    p.bob.deinit(fa);
    for (&seen) |*mk| try testing.expect(!fc.holds(mk));
}

test "chains: consuming a stored key leaves the vacated slot zeroed (no stale copy beyond the count)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    var msgs: [4]rat.Message = undefined;
    for (&msgs) |*m| m.* = try p.alice.encrypt(a, "x");
    defer for (msgs) |m| m.deinit(a);
    a.free(try p.bob.decrypt(a, msgs[3].header, msgs[3].ciphertext, msgs[3].mac, io));
    a.free(try p.bob.decrypt(a, msgs[0].header, msgs[0].ciphertext, msgs[0].mac, io));
    const c = &p.bob.chains[0];
    try testing.expectEqual(@as(u32, 2), c.nkeys);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&c.keys[2]), 0));
}

test "cbc-hmac: the intermediate decrypted buffer is wiped before it is freed" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var p = try seedChain(Olm, io);
    defer p.deinit();
    const marker = "PLAINTEXT-MARKER-0123456789-abcd";
    const m = try p.alice.encrypt(a, marker);
    defer m.deinit(a);
    var fc: FreedCopies = .{};
    defer fc.deinit();
    const pt = try p.bob.decrypt(fc.allocator(), m.header, m.ciphertext, m.mac, io);
    try testing.expectEqualStrings(marker, pt);
    a.free(pt); // straight to the backing allocator: only the engine's own frees are recorded
    try testing.expect(fc.copies.items.len > 0);
    for (fc.copies.items) |c| try testing.expect(std.mem.indexOf(u8, c, marker) == null);
}

// The peer picks its own ratchet keys, so nothing stops it from coming back to
// one it used before. The same (key, n) pairs are then skipped a second time.
test "sweep: evict_oldest keeps its order list in step when the peer reuses a ratchet key" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSignal(Fifo, io);
    defer p.deinit();
    const X = std.crypto.dh.X25519;
    const a = X.KeyPair.generateDeterministic(@splat(0x11));
    const b = X.KeyPair.generateDeterministic(@splat(0x22));

    for ([_]struct { key: X.KeyPair, n: u32 }{
        .{ .key = a, .n = 3 },
        .{ .key = b, .n = 0 },
        .{ .key = a, .n = 3 },
    }) |step| {
        // The peer's sending chain, derived the way the receiver will derive it.
        const dh = try X.scalarmult(step.key.secret_key, p.bob.dhs.public_key);
        const prk = Hkdf.extract(&p.bob.rk, &dh);
        var okm: [64]u8 = undefined;
        Hkdf.expand(&okm, fifo_like.kdf_rk_info, prk);
        var peer: Fifo = undefined;
        Fifo.initSenderFromChain(okm[0..32], okm[32..64], p.bob.ad, &step.key, &peer);
        defer peer.deinit(testing.allocator);
        peer.pn = p.bob.nr;
        // Message number `step.n` of that chain: the earlier ones stay behind.
        for (0..step.n) |_| {
            const lost = try peer.encrypt(testing.allocator, "lost");
            lost.deinit(testing.allocator);
        }
        const m = try peer.encrypt(testing.allocator, "again");
        defer m.deinit(testing.allocator);
        try testing.expect(opens(&p.bob, m, io));
        try testing.expectEqual(p.bob.mkskipped.count(), p.bob.skip_order.items.len);
    }
    try testing.expectEqual(@as(usize, 3), p.bob.mkskipped.count());

    // The encoding sizes itself from the table and writes from the list.
    const bytes = try snapshot(&p.bob);
    defer freeSecret(bytes);
    var back: Fifo = undefined;
    try Fifo.fromBytes(testing.allocator, bytes, &back);
    back.deinit(testing.allocator);
}
