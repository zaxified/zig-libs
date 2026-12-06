// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for omemo: `OMEMO_FUZZ=<runs>[,<first seed>]`
//! (testkit's driver; `_ONLY` selects a harness by name). Harnesses:
//!   `omemo-wire`     the three protobuf decoders over genuine messages, damaged ones and
//!                    random bytes: a verdict, never a panic; whatever decodes re-encodes
//!                    to the same bytes (canonical form).
//!   `omemo-session`  a live conversation of two devices (key exchanges, answers, bursts
//!                    delivered out of order with drops, persistence round trips): every
//!                    message is first tried damaged (refused, the session still takes the
//!                    genuine one), a replay is refused.
//!   `omemo-codec`    `Device` / `Session` / `Bundle` `fromBytes` over round trips,
//!                    truncations, trailing bytes, damaged and random bytes.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const omemo = @import("root.zig");
const wire = omemo.wire;

const Device = omemo.Device;
const Session = omemo.Session;
const Bundle = omemo.Bundle;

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

/// `frame` into `buf` with 0-3 octets damaged and maybe truncated.
fn damage(src: anytype, buf: []u8, frame: []const u8) usize {
    var n = @min(frame.len, buf.len);
    @memcpy(buf[0..n], frame[0..n]);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        if (n == 0) break;
        buf[src.index(n)] = src.value(u8);
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
    return n;
}

fn smithWrap(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, smith: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, smith, testing.allocator);
        }
    }.f;
}

// ── omemo-wire ─────────────────────────────────────────────────────────────

const WireMark = Marker(enum { genuine_ok, damaged_refused, damaged_ok, random_refused, kex_ok, am_ok });

fn reencodes(gpa: std.mem.Allocator, which: usize, bytes: []const u8) !?bool {
    switch (which) {
        0 => {
            const m = wire.Message.decode(bytes) catch return null;
            const again = try m.encode(gpa);
            defer gpa.free(again);
            return std.mem.eql(u8, again, bytes);
        },
        1 => {
            const m = wire.AuthenticatedMessage.decode(bytes) catch return null;
            const again = try m.encode(gpa);
            defer gpa.free(again);
            return std.mem.eql(u8, again, bytes);
        },
        else => {
            const m = wire.KeyExchange.decode(bytes) catch return null;
            const again = try m.encode(gpa);
            defer gpa.free(again);
            return std.mem.eql(u8, again, bytes);
        },
    }
}

fn fuzzWire(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var ct: [64]u8 = undefined;
    src.bytes(&ct);
    const ct_len = (1 + src.index(4)) * 16;
    var key: [32]u8 = undefined;
    src.bytes(&key);
    var mac: [16]u8 = undefined;
    src.bytes(&mac);
    const m: wire.Message = .{ .n = src.value(u32), .pn = src.value(u32), .dh_pub = key, .ciphertext = ct[0..ct_len] };
    const mb = try m.encode(gpa);
    defer gpa.free(mb);
    const am: wire.AuthenticatedMessage = .{ .mac = mac, .message = mb };
    const ab = try am.encode(gpa);
    defer gpa.free(ab);
    var other = key;
    other[0] ^= 1;
    const kx: wire.KeyExchange = .{ .pk_id = src.value(u32), .spk_id = src.value(u32), .ik = key, .ek = other, .message = am };
    const kb = try kx.encode(gpa);
    defer gpa.free(kb);
    inline for (.{ mb, ab, kb }, 0..) |g, which| {
        const same = (try reencodes(gpa, which, g)) orelse return error.GenuineRefused;
        if (!same) return error.RoundTripDiffers;
        WireMark.mark(.genuine_ok);
    }
    {
        const back = try wire.KeyExchange.decode(kb);
        if (back.pk_id != kx.pk_id or back.spk_id != kx.spk_id or !std.mem.eql(u8, back.message.message, mb)) return error.KexFieldsDiffer;
        WireMark.mark(.kex_ok);
        const inner = try back.message.inner();
        if (inner.n != m.n or inner.pn != m.pn or !std.mem.eql(u8, inner.ciphertext, m.ciphertext)) return error.InnerDiffers;
        WireMark.mark(.am_ok);
    }
    var scratch: [512]u8 = undefined;
    inline for (.{ mb, ab, kb }, 0..) |g, which| {
        const n = damage(src, &scratch, g);
        inline for (0..3) |w| {
            _ = which;
            if (try reencodes(gpa, w, scratch[0..n])) |same| {
                if (!same) return error.AcceptedNotCanonical;
                WireMark.mark(.damaged_ok);
            } else WireMark.mark(.damaged_refused);
        }
    }
    const rn = src.index(200);
    src.bytes(scratch[0..rn]);
    inline for (0..3) |w| {
        if (try reencodes(gpa, w, scratch[0..rn])) |_| return error.RandomBytesDecoded; // 2^-100 odds: a decoder bug
    }
    WireMark.mark(.random_refused);
}

test "fuzz: omemo wire decoders" {
    try testing.fuzz({}, smithWrap(fuzzWire), .{});
}
test "fuzz driver: OMEMO_FUZZ (wire)" {
    try fuzz_driver.run(fuzzWire, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-wire" });
}
test "fuzz harness: wire, 300 seeds, reaches every outcome" {
    try WireMark.reach(fuzzWire, "omemo-wire", 300);
}

// ── omemo-session ──────────────────────────────────────────────────────────

const SessMark = Marker(enum { established, delivered, damaged_refused, replay_refused, reordered, dropped, persisted, bob_replied, kex_resent, stray_kex_refused });

fn persist(gpa: std.mem.Allocator, s: *Session) !void {
    const buf = try gpa.alloc(u8, s.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const enc = try s.toBytes(buf);
    var back: Session = undefined;
    try Session.fromBytes(gpa, enc, &back);
    s.deinit(gpa);
    s.* = back;
    SessMark.mark(.persisted);
}

fn deliver(gpa: std.mem.Allocator, io: std.Io, rx: *Session, m: omemo.session.Encrypted, bytes: []const u8) ![]u8 {
    return if (m.key_exchange) rx.decryptKeyExchange(gpa, bytes, io) else rx.decrypt(gpa, bytes, io);
}

fn fuzzSession(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Device = undefined;
    Device.init(io, 0, &alice);
    defer alice.deinit(gpa);
    var bob: Device = undefined;
    Device.init(io, 0, &bob);
    defer bob.deinit(gpa);
    try bob.generatePreKeys(gpa, io, 3);
    var bundle = try bob.bundle(gpa);
    defer bundle.deinit(gpa);
    const peer = try bundle.pick(io);
    var sa: Session = undefined;
    try Session.initActive(&alice, &peer, io, &sa);
    defer sa.deinit(gpa);
    const first = try sa.encrypt(gpa, "first");
    defer gpa.free(first.bytes);
    // A damaged key exchange must not open a session (the prekey stays visible).
    {
        var scratch: [512]u8 = undefined;
        const n = damage(src, &scratch, first.bytes);
        if (!std.mem.eql(u8, scratch[0..n], first.bytes)) {
            var tmp: Session = undefined;
            if (Session.initPassive(&bob, gpa, scratch[0..n], io, &tmp)) |pt| {
                gpa.free(pt);
                tmp.deinit(gpa);
                // The only accepted difference: the unused top bit of an X25519 key (ek).
                const kx = try wire.KeyExchange.decode(scratch[0..n]);
                const g = try wire.KeyExchange.decode(first.bytes);
                if (!std.mem.eql(u8, kx.ek[0..31], g.ek[0..31]) or (kx.ek[31] & 0x7f) != (g.ek[31] & 0x7f)) return error.DamagedKeyExchangeAccepted;
                // it was a real session creation: put the prekey back as visible by regenerating nothing; the
                // hidden key is still usable for the genuine message below.
            } else |_| {}
        }
    }
    var sb: Session = undefined;
    const r = try Session.initPassive(&bob, gpa, first.bytes, io, &sb);
    gpa.free(r);
    defer sb.deinit(gpa);
    SessMark.mark(.established);

    var from_alice = true;
    const turns = src.valueRangeAtMost(u8, 1, 6);
    for (0..turns) |_| {
        const tx = if (from_alice) &sa else &sb;
        const rx = if (from_alice) &sb else &sa;
        const k: usize = src.valueRangeAtMost(u8, 1, 4);
        var encs: [4]omemo.session.Encrypted = undefined;
        var pts: [4][16]u8 = undefined;
        var plen: [4]usize = undefined;
        var n_enc: usize = 0;
        defer for (encs[0..n_enc]) |e| gpa.free(e.bytes);
        for (0..k) |i| {
            plen[i] = src.index(17);
            src.bytes(pts[i][0..plen[i]]);
            encs[i] = try tx.encrypt(gpa, pts[i][0..plen[i]]);
            n_enc += 1;
            if (encs[i].key_exchange and i > 0) SessMark.mark(.kex_resent);
        }
        var order = [_]usize{ 0, 1, 2, 3 };
        if (src.valueRangeAtMost(u8, 0, 1) == 1) {
            var i: usize = k;
            while (i > 1) : (i -= 1) std.mem.swap(usize, &order[i - 1], &order[src.index(i)]);
            SessMark.mark(.reordered);
        }
        const keep: usize = if (k > 1 and src.valueRangeAtMost(u8, 0, 3) == 0) k - 1 else k;
        if (keep < k) SessMark.mark(.dropped);
        var delivered: usize = 0;
        for (order[0..k]) |i| {
            if (delivered == keep) break;
            if (keep < k and i == order[k - 1]) continue;
            delivered += 1;
            const e = encs[i];
            // Damaged copies are refused. The exception is the unused top bit of an X25519 key, which only a key
            // exchange carries (ek); skip key exchanges here, their damage is tried against initPassive above.
            if (!e.key_exchange) {
                var scratch: [256]u8 = undefined;
                const dn = damage(src, &scratch, e.bytes);
                if (!std.mem.eql(u8, scratch[0..dn], e.bytes)) {
                    if (deliver(gpa, io, rx, e, scratch[0..dn])) |p| {
                        gpa.free(p);
                        return error.DamagedAccepted;
                    } else |_| SessMark.mark(.damaged_refused);
                }
            }
            const p = deliver(gpa, io, rx, e, e.bytes) catch return error.GenuineRefused;
            defer gpa.free(p);
            if (!std.mem.eql(u8, p, pts[i][0..plen[i]])) return error.PlaintextDiffers;
            SessMark.mark(.delivered);
            if (deliver(gpa, io, rx, e, e.bytes)) |p2| {
                gpa.free(p2);
                return error.ReplayAccepted;
            } else |_| SessMark.mark(.replay_refused);
        }
        if (!from_alice) SessMark.mark(.bob_replied);
        if (!sb.matchesKeyExchange(first.bytes)) return error.KeyExchangeNotMatched;
        {
            // A key exchange with another ephemeral key is not this session's.
            var stray = try wire.KeyExchange.decode(first.bytes);
            stray.ek[0] ^= 1;
            const sbytes = try stray.encode(gpa);
            defer gpa.free(sbytes);
            if (sb.matchesKeyExchange(sbytes)) return error.StrayKeyExchangeMatched;
            SessMark.mark(.stray_kex_refused);
        }
        if (src.valueRangeAtMost(u8, 0, 3) == 0) try persist(gpa, if (src.valueRangeAtMost(u8, 0, 1) == 0) &sa else &sb);
        from_alice = !from_alice;
    }
}

test "fuzz: omemo session" {
    try testing.fuzz({}, smithWrap(fuzzSession), .{});
}
test "fuzz driver: OMEMO_FUZZ (session)" {
    try fuzz_driver.run(fuzzSession, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-session", .scale = 2 });
}
test "fuzz harness: session, 120 seeds, reaches every outcome" {
    try SessMark.reach(fuzzSession, "omemo-session", 120);
}

// ── omemo-codec ────────────────────────────────────────────────────────────

const CodecMark = Marker(enum { round_trip, truncated_refused, trailing_refused, damaged_accepted, damaged_refused, random_refused });

/// true when `bytes` decoded (and was freed again).
fn decodeAny(gpa: std.mem.Allocator, which: usize, bytes: []const u8) bool {
    switch (which) {
        0 => {
            var d: Device = undefined;
            Device.fromBytes(gpa, bytes, &d) catch return false;
            d.deinit(gpa);
        },
        1 => {
            var s: Session = undefined;
            Session.fromBytes(gpa, bytes, &s) catch return false;
            s.deinit(gpa);
        },
        else => {
            var b = Bundle.fromBytes(gpa, bytes) catch return false;
            b.deinit(gpa);
        },
    }
    return true;
}

fn fuzzCodec(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Device = undefined;
    Device.init(io, 5, &alice);
    defer alice.deinit(gpa);
    try alice.generatePreKeys(gpa, io, src.valueRangeAtMost(u8, 0, 6));
    if (alice.prekeys.items.len > 0 and src.valueRangeAtMost(u8, 0, 1) == 1) _ = alice.hidePreKey(alice.prekeys.items[0].id);
    if (src.valueRangeAtMost(u8, 0, 1) == 1) try alice.rotateSignedPreKey(io, 6);
    var bob: Device = undefined;
    Device.init(io, 0, &bob);
    defer bob.deinit(gpa);
    try bob.generatePreKeys(gpa, io, 2);
    var bundle = try bob.bundle(gpa);
    defer bundle.deinit(gpa);
    const peer = try bundle.pick(io);
    var sa: Session = undefined;
    try Session.initActive(&alice, &peer, io, &sa);
    defer sa.deinit(gpa);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| gpa.free((try sa.encrypt(gpa, "x")).bytes);
    var ab = try alice.bundle(gpa);
    defer ab.deinit(gpa);

    const dwire = try alice.toBytes(gpa);
    defer gpa.free(dwire);
    const sbuf = try gpa.alloc(u8, sa.encodedLength() + 1);
    defer gpa.free(sbuf);
    const swire = try sa.toBytes(sbuf);
    const bwire = try ab.toBytes(gpa);
    defer gpa.free(bwire);
    const scratch = try gpa.alloc(u8, @max(@max(dwire.len, sbuf.len), @max(bwire.len, 512)) + 8);
    defer gpa.free(scratch);

    inline for (.{ dwire, swire, bwire }, 0..) |w, which| {
        if (!decodeAny(gpa, which, w)) return error.GenuineRefused;
        CodecMark.mark(.round_trip);
        const cut = src.index(w.len);
        if (decodeAny(gpa, which, w[0..cut])) return error.TruncatedAccepted else CodecMark.mark(.truncated_refused);
        @memcpy(scratch[0..w.len], w);
        scratch[w.len] = src.value(u8);
        if (decodeAny(gpa, which, scratch[0 .. w.len + 1])) return error.TrailingByteAccepted else CodecMark.mark(.trailing_refused);
        const n = damage(src, scratch, w);
        if (decodeAny(gpa, which, scratch[0..n])) CodecMark.mark(.damaged_accepted) else CodecMark.mark(.damaged_refused);
        const rn = src.index(300);
        src.bytes(scratch[0..rn]);
        if (!decodeAny(gpa, which, scratch[0..rn])) CodecMark.mark(.random_refused);
    }
}

test "fuzz: omemo codecs" {
    try testing.fuzz({}, smithWrap(fuzzCodec), .{});
}
test "fuzz driver: OMEMO_FUZZ (codec)" {
    try fuzz_driver.run(fuzzCodec, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-codec" });
}
test "fuzz harness: codec, 150 seeds, reaches every outcome" {
    try CodecMark.reach(fuzzCodec, "omemo-codec", 150);
}
