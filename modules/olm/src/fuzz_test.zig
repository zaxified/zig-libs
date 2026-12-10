// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for olm: `OLM_FUZZ=<runs>[,<first seed>]`
//! (testkit's driver; `_ONLY` selects a harness by name). Harnesses:
//!   `olm-wire`     the message decoders over random bytes, damaged genuine
//!                  messages and base64 text: a verdict, never a panic; whatever
//!                  decodes re-encodes to the same bytes (canonical form).
//!   `olm-session`  a live conversation of two accounts (pre-key, replies, bursts
//!                  delivered out of order with drops, persistence round trips):
//!                  every normal message is first tried damaged (refused, the
//!                  session still takes the genuine one), a replay is refused.
//!   `olm-codec`    `Account` / `Session` `fromBytes` over round trips, truncations,
//!                  trailing bytes, damaged and random bytes.
//!   `olm-sealed`   the sealed pickles (`fromSealedBytes`) and MSC3814
//!                  `rehydrate` / `decodePickle`: genuine ones open to the same
//!                  account/session; any real change, truncation or random input
//!                  is refused by the AEAD; the plaintext dehydration decoder gets
//!                  damaged and random pickles directly (a verdict, never a panic).
//!   `olm-import`   the importers of other libraries' pickles (`legacy.zig`, `pickle_env.zig`):
//!                  genuine libolm / vodozemac fixtures (`testdata/`) import to the account /
//!                  session id the fixture names; the encrypted forms refuse every real
//!                  change, truncation and random text (MAC); the plaintext layouts (libolm
//!                  binary, vodozemac JSON) get damaged bytes, damaged digits and random input
//!                  directly: a verdict, never a panic, no leak.
//! Damage is applied to normal messages only: the three key fields of a pre-key
//! message wrapper are not authenticated by a session that already exists
//! (vodozemac ignores them as well).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const b64 = @import("b64ct");
const fuzz_driver = testkit.fuzz.driver;
const wire = @import("wire.zig");
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const pickle = @import("pickle.zig");
const dehydrated = @import("dehydrated.zig");
const legacy = @import("legacy.zig");
const pickle_env = @import("pickle_env.zig");

const Account = account_mod.Account;
const Session = session_mod.Session;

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

// ── olm-wire ───────────────────────────────────────────────────────────────

const WireMark = Marker(enum { genuine_ok, damaged_refused, damaged_ok, random_refused, b64_ok, b64_refused, prekey_ok });

fn fuzzWire(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var ct: [48]u8 = undefined;
    src.bytes(&ct);
    const ct_len = (1 + src.index(3)) * 16;
    var key: [32]u8 = undefined;
    src.bytes(&key);
    var mac: [8]u8 = undefined;
    src.bytes(&mac);
    const m: wire.Message = .{ .ratchet_key = key, .index = src.value(u32), .ciphertext = ct[0..ct_len], .mac = mac };
    const bytes = try m.encode(gpa);
    defer gpa.free(bytes);
    {
        const back = wire.Message.decode(gpa, bytes) catch return error.GenuineRefused;
        defer back.deinit(gpa);
        if (back.index != m.index or !std.mem.eql(u8, back.ciphertext, m.ciphertext)) return error.RoundTripDiffers;
        WireMark.mark(.genuine_ok);
    }
    var base = key;
    base[0] ^= 1;
    var pk: wire.PreKeyMessage = .{ .one_time_key = key, .base_key = base, .identity_key = key, .message = m };
    _ = &pk;
    const pbytes = try pk.encode(gpa);
    defer gpa.free(pbytes);
    {
        const back = wire.PreKeyMessage.decode(gpa, pbytes) catch return error.GenuinePreKeyRefused;
        defer back.deinit(gpa);
        const again = try back.encode(gpa);
        defer gpa.free(again);
        if (!std.mem.eql(u8, again, pbytes)) return error.PreKeyRoundTripDiffers;
        WireMark.mark(.prekey_ok);
    }
    var scratch: [512]u8 = undefined;
    const n = damage(src, &scratch, if (src.valueRangeAtMost(u8, 0, 1) == 0) bytes else pbytes);
    const is_prekey = scratch.len > 0 and n > 0 and scratch[0] == 3 and n > 1 and scratch[1] == 0x0A and n > 36 and scratch[35] == 0x12;
    inline for (.{ false, true }) |pre| {
        _ = is_prekey;
        const r = if (pre) wire.PreKeyMessage.decode(gpa, scratch[0..n]) catch null else wire.Message.decode(gpa, scratch[0..n]) catch null;
        if (r) |ok| {
            defer ok.deinit(gpa);
            const again = try ok.encode(gpa);
            defer gpa.free(again);
            if (!std.mem.eql(u8, again, scratch[0..n])) return error.AcceptedNotCanonical;
            WireMark.mark(.damaged_ok);
        } else WireMark.mark(.damaged_refused);
    }
    const rn = src.index(200);
    src.bytes(scratch[0..rn]);
    if (wire.Message.decode(gpa, scratch[0..rn])) |ok| {
        ok.deinit(gpa);
        return error.RandomBytesDecoded; // 2^-200 odds: a decoder bug
    } else |_| WireMark.mark(.random_refused);
    // base64 text, valid and damaged
    const om: wire.OlmMessage = .{ .normal = m };
    const text = try om.toBase64(gpa);
    defer gpa.free(text);
    const t2 = try gpa.dupe(u8, text);
    defer gpa.free(t2);
    t2[src.index(t2.len)] = src.value(u8);
    if (wire.OlmMessage.fromBase64(gpa, 1, t2)) |ok| {
        ok.deinit(gpa);
        WireMark.mark(.b64_ok);
    } else |_| WireMark.mark(.b64_refused);
}

test "fuzz: olm wire decoders" {
    try testing.fuzz({}, smithWrap(fuzzWire), .{});
}
test "fuzz driver: OLM_FUZZ (wire)" {
    try fuzz_driver.run(fuzzWire, .{ .prefix = "OLM_FUZZ", .name = "olm-wire" });
}
test "fuzz harness: wire, 300 seeds, reaches every outcome" {
    try WireMark.reach(fuzzWire, "olm-wire", 300);
}

// ── olm-session ────────────────────────────────────────────────────────────

const SessMark = Marker(enum { established, delivered, damaged_refused, replay_refused, reordered, dropped, persisted, bob_replied });

/// Equal as X25519 public keys: the top bit of the last octet is ignored.
fn sameMasked(x: *const [32]u8, y: *const [32]u8) bool {
    return std.mem.eql(u8, x[0..31], y[0..31]) and (x[31] & 0x7f) == (y[31] & 0x7f);
}

fn deliver(gpa: std.mem.Allocator, io: std.Io, rx: *Session, bytes: []const u8, t: u8) ![]u8 {
    var m = try wire.OlmMessage.fromParts(gpa, t, bytes);
    defer m.deinit(gpa);
    return rx.decrypt(gpa, &m, io);
}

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

fn fuzzSession(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Account = undefined;
    Account.init(io, &alice);
    defer alice.deinit(gpa);
    var bob: Account = undefined;
    Account.init(io, &bob);
    defer bob.deinit(gpa);
    const g = try bob.generateOneTimeKeys(gpa, io, 1);
    defer g.deinit(gpa);
    var sa: Session = undefined;
    try Session.initOutbound(&alice, &bob.identity.public_key, &g.created[0], io, &sa);
    defer sa.deinit(gpa);
    var first = try sa.encrypt(gpa, "first");
    defer first.deinit(gpa);
    // A damaged pre-key message must not open a session, tried on a clone of
    // Bob's account (a flip of the top bit of a key's last octet is the same
    // X25519 key and is legitimately accepted, so the clone takes the OTK).
    {
        const fb = try first.encode(gpa);
        defer gpa.free(fb);
        var scratch: [512]u8 = undefined;
        const n = damage(src, &scratch, fb);
        if (!std.mem.eql(u8, scratch[0..n], fb)) {
            if (wire.PreKeyMessage.decode(gpa, scratch[0..n])) |pm| {
                defer pm.deinit(gpa);
                const abuf = try gpa.alloc(u8, bob.encodedLength());
                defer {
                    std.crypto.secureZero(u8, abuf);
                    gpa.free(abuf);
                }
                var clone: Account = undefined;
                try Account.fromBytes(gpa, try bob.toBytes(abuf), &clone);
                defer clone.deinit(gpa);
                var tmp: Session = undefined;
                if (Session.createInbound(&clone, gpa, &alice.identity.public_key, &pm, io, &tmp)) |res| {
                    gpa.free(res.plaintext);
                    tmp.deinit(gpa);
                    const same_keys = sameMasked(&pm.one_time_key, &first.prekey.one_time_key) and
                        sameMasked(&pm.base_key, &first.prekey.base_key) and
                        std.mem.eql(u8, &pm.message.mac, &first.prekey.message.mac) and
                        std.mem.eql(u8, pm.message.ciphertext, first.prekey.message.ciphertext) and
                        pm.message.index == first.prekey.message.index and
                        std.mem.eql(u8, &pm.message.ratchet_key, &first.prekey.message.ratchet_key);
                    if (!same_keys) return error.DamagedPreKeyAccepted;
                } else |_| {}
            } else |_| {}
        }
        if (bob.storedOneTimeKeyCount() != 1) return error.OneTimeKeyBurned;
    }
    var sb: Session = undefined;
    const r = try Session.createInbound(&bob, gpa, &alice.identity.public_key, &first.prekey, io, &sb);
    gpa.free(r.plaintext);
    defer sb.deinit(gpa);
    SessMark.mark(.established);

    var from_alice = true;
    const turns = src.valueRangeAtMost(u8, 1, 6);
    for (0..turns) |_| {
        const tx = if (from_alice) &sa else &sb;
        const rx = if (from_alice) &sb else &sa;
        const k: usize = src.valueRangeAtMost(u8, 1, 4);
        var wires: [4][]u8 = undefined;
        var types: [4]u8 = undefined;
        var pts: [4][12]u8 = undefined;
        var plen: [4]usize = undefined;
        var n_enc: usize = 0;
        defer for (wires[0..n_enc]) |w| gpa.free(w);
        for (0..k) |i| {
            plen[i] = src.index(13);
            src.bytes(pts[i][0..plen[i]]);
            var m = try tx.encrypt(gpa, pts[i][0..plen[i]]);
            defer m.deinit(gpa);
            types[i] = m.messageType();
            wires[i] = try m.encode(gpa);
            n_enc += 1;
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
            if (i >= k) continue;
            // hold one back when a drop is on: the LAST index in `order` that is not delivered
            if (keep < k and i == order[k - 1]) continue;
            delivered += 1;
            if (types[i] == 1) {
                var scratch: [256]u8 = undefined;
                const n = damage(src, &scratch, wires[i]);
                if (!std.mem.eql(u8, scratch[0..n], wires[i])) {
                    if (deliver(gpa, io, rx, scratch[0..n], 1)) |p| {
                        gpa.free(p);
                        return error.DamagedAccepted;
                    } else |_| SessMark.mark(.damaged_refused);
                }
            }
            const p = deliver(gpa, io, rx, wires[i], types[i]) catch return error.GenuineRefused;
            defer gpa.free(p);
            if (!std.mem.eql(u8, p, pts[i][0..plen[i]])) return error.PlaintextDiffers;
            SessMark.mark(.delivered);
            if (deliver(gpa, io, rx, wires[i], types[i])) |p2| {
                gpa.free(p2);
                return error.ReplayAccepted;
            } else |_| SessMark.mark(.replay_refused);
        }
        if (!from_alice) SessMark.mark(.bob_replied);
        if (src.valueRangeAtMost(u8, 0, 3) == 0) try persist(gpa, if (src.valueRangeAtMost(u8, 0, 1) == 0) &sa else &sb);
        from_alice = !from_alice;
    }
}

test "fuzz: olm session" {
    try testing.fuzz({}, smithWrap(fuzzSession), .{});
}
test "fuzz driver: OLM_FUZZ (session)" {
    try fuzz_driver.run(fuzzSession, .{ .prefix = "OLM_FUZZ", .name = "olm-session", .scale = 2 });
}
test "fuzz harness: session, 120 seeds, reaches every outcome" {
    try SessMark.reach(fuzzSession, "olm-session", 120);
}

// ── olm-codec ──────────────────────────────────────────────────────────────

const CodecMark = Marker(enum { account_round_trip, session_round_trip, truncated_refused, trailing_refused, damaged_accepted, damaged_refused, random_refused });

fn fuzzCodec(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Account = undefined;
    Account.init(io, &alice);
    defer alice.deinit(gpa);
    const g = try alice.generateOneTimeKeys(gpa, io, src.valueRangeAtMost(u8, 0, 6));
    g.deinit(gpa);
    if (src.valueRangeAtMost(u8, 0, 1) == 1) _ = alice.generateFallbackKey(io);
    if (src.valueRangeAtMost(u8, 0, 1) == 1) _ = alice.generateFallbackKey(io);
    if (src.valueRangeAtMost(u8, 0, 1) == 1) alice.markKeysAsPublished();

    var bob: Account = undefined;
    Account.init(io, &bob);
    defer bob.deinit(gpa);
    const bg = try bob.generateOneTimeKeys(gpa, io, 1);
    defer bg.deinit(gpa);
    var sa: Session = undefined;
    try Session.initOutbound(&alice, &bob.identity.public_key, &bg.created[0], io, &sa);
    defer sa.deinit(gpa);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        var m = try sa.encrypt(gpa, "x");
        m.deinit(gpa);
    }

    const abuf = try gpa.alloc(u8, alice.encodedLength() + 1);
    defer gpa.free(abuf);
    const sbuf = try gpa.alloc(u8, sa.encodedLength() + 1);
    defer gpa.free(sbuf);
    const scratch = try gpa.alloc(u8, @max(@max(abuf.len, sbuf.len) + 8, 512));
    defer gpa.free(scratch);
    const awire = try alice.toBytes(abuf);
    const swire = try sa.toBytes(sbuf);

    {
        var back: Account = undefined;
        Account.fromBytes(gpa, awire, &back) catch return error.GenuineAccountRefused;
        defer back.deinit(gpa);
        const again = try gpa.alloc(u8, back.encodedLength());
        defer gpa.free(again);
        if (!std.mem.eql(u8, try back.toBytes(again), awire)) return error.AccountRoundTripDiffers;
        CodecMark.mark(.account_round_trip);
        var sback: Session = undefined;
        Session.fromBytes(gpa, swire, &sback) catch return error.GenuineSessionRefused;
        defer sback.deinit(gpa);
        const sagain = try gpa.alloc(u8, sback.encodedLength());
        defer gpa.free(sagain);
        if (!std.mem.eql(u8, try sback.toBytes(sagain), swire)) return error.SessionRoundTripDiffers;
        CodecMark.mark(.session_round_trip);
    }
    inline for (.{ awire, swire }, 0..) |w, which| {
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

/// true when `bytes` decoded (and was freed again).
fn decodeAny(gpa: std.mem.Allocator, which: usize, bytes: []const u8) bool {
    if (which == 0) {
        var acc: Account = undefined;
        Account.fromBytes(gpa, bytes, &acc) catch return false;
        acc.deinit(gpa);
    } else {
        var s: Session = undefined;
        Session.fromBytes(gpa, bytes, &s) catch return false;
        s.deinit(gpa);
    }
    return true;
}

test "fuzz: olm codecs" {
    try testing.fuzz({}, smithWrap(fuzzCodec), .{});
}
test "fuzz driver: OLM_FUZZ (codec)" {
    try fuzz_driver.run(fuzzCodec, .{ .prefix = "OLM_FUZZ", .name = "olm-codec" });
}
test "fuzz harness: codec, 150 seeds, reaches every outcome" {
    try CodecMark.reach(fuzzCodec, "olm-codec", 150);
}

// ── olm-sealed ─────────────────────────────────────────────────────────────

const SealMark = Marker(enum { account_opened, session_opened, rehydrated, sealed_damage_refused, sealed_truncated_refused, sealed_random_refused, dehyd_damage_refused, dehyd_random_refused, plain_damaged_accepted, plain_damaged_refused, plain_random_refused });

const seal_key: pickle.PickleKey = @splat(0x17);

fn openAny(gpa: std.mem.Allocator, which: usize, bytes: []const u8) bool {
    if (which == 0) {
        var acc: Account = undefined;
        Account.fromSealedBytes(gpa, bytes, &seal_key, &acc) catch return false;
        acc.deinit(gpa);
    } else {
        var s: Session = undefined;
        Session.fromSealedBytes(gpa, bytes, &seal_key, &s) catch return false;
        s.deinit(gpa);
    }
    return true;
}

fn rehydrateAny(gpa: std.mem.Allocator, ct: []const u8, nonce: []const u8) bool {
    var acc: Account = undefined;
    dehydrated.rehydrate(gpa, ct, nonce, &seal_key, &acc) catch return false;
    acc.deinit(gpa);
    return true;
}

fn fuzzSealed(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Account = undefined;
    Account.init(io, &alice);
    defer alice.deinit(gpa);
    const g = try alice.generateOneTimeKeys(gpa, io, src.valueRangeAtMost(u8, 0, 5));
    g.deinit(gpa);
    if (src.valueRangeAtMost(u8, 0, 1) == 1) _ = alice.generateFallbackKey(io);
    var bob: Account = undefined;
    Account.init(io, &bob);
    defer bob.deinit(gpa);
    const bg = try bob.generateOneTimeKeys(gpa, io, 1);
    defer bg.deinit(gpa);
    var sa: Session = undefined;
    try Session.initOutbound(&alice, &bob.identity.public_key, &bg.created[0], io, &sa);
    defer sa.deinit(gpa);

    const abuf = try gpa.alloc(u8, alice.sealedLength());
    defer gpa.free(abuf);
    const sbuf = try gpa.alloc(u8, sa.sealedLength());
    defer gpa.free(sbuf);
    const aw = try alice.toSealedBytes(io, &seal_key, abuf);
    const sw = try sa.toSealedBytes(io, &seal_key, sbuf);
    {
        var back: Account = undefined;
        Account.fromSealedBytes(gpa, aw, &seal_key, &back) catch return error.GenuineAccountRefused;
        defer back.deinit(gpa);
        if (!std.mem.eql(u8, &back.identity.secret_key, &alice.identity.secret_key)) return error.AccountDiffers;
        SealMark.mark(.account_opened);
        var sback: Session = undefined;
        Session.fromSealedBytes(gpa, sw, &seal_key, &sback) catch return error.GenuineSessionRefused;
        defer sback.deinit(gpa);
        if (!std.mem.eql(u8, &sback.sessionId(), &sa.sessionId())) return error.SessionDiffers;
        SealMark.mark(.session_opened);
    }
    const scratch = try gpa.alloc(u8, @max(abuf.len, sbuf.len) + 8);
    defer gpa.free(scratch);
    inline for (.{ aw, sw }, 0..) |w, which| {
        const n = damage(src, scratch, w);
        if (openAny(gpa, which, scratch[0..n])) {
            if (n != w.len or !std.mem.eql(u8, scratch[0..n], w)) return error.DamagedSealedAccepted;
        } else SealMark.mark(.sealed_damage_refused);
        if (openAny(gpa, which, w[0..src.index(w.len)])) return error.TruncatedSealedAccepted;
        SealMark.mark(.sealed_truncated_refused);
        const rn = src.index(scratch.len);
        src.bytes(scratch[0..rn]);
        if (src.valueRangeAtMost(u8, 0, 1) == 1 and rn >= pickle.header_len) {
            scratch[0..4].* = pickle.magic;
            scratch[4] = pickle.version;
            scratch[5] = if (which == 0) 0x81 else 0x82;
        }
        if (openAny(gpa, which, scratch[0..rn])) return error.RandomSealedAccepted;
        SealMark.mark(.sealed_random_refused);
    }

    // MSC3814: the base64 strings.
    var d = try dehydrated.dehydrate(gpa, io, &alice, &seal_key);
    defer d.deinit(gpa);
    if (!rehydrateAny(gpa, d.ciphertext, &d.nonce)) return error.GenuineDehydratedRefused;
    SealMark.mark(.rehydrated);
    const tbuf = try gpa.alloc(u8, d.ciphertext.len + 8);
    defer gpa.free(tbuf);
    if (src.valueRangeAtMost(u8, 0, 1) == 0) {
        const n = damage(src, tbuf, d.ciphertext);
        if (rehydrateAny(gpa, tbuf[0..n], &d.nonce)) {
            if (n != d.ciphertext.len or !std.mem.eql(u8, tbuf[0..n], d.ciphertext)) return error.DamagedDehydratedAccepted;
        } else SealMark.mark(.dehyd_damage_refused);
    } else {
        var nb: [24]u8 = undefined;
        const n = damage(src, &nb, &d.nonce);
        if (rehydrateAny(gpa, d.ciphertext, nb[0..n])) {
            if (n != d.nonce.len or !std.mem.eql(u8, nb[0..n], &d.nonce)) return error.DamagedNonceAccepted;
        } else SealMark.mark(.dehyd_damage_refused);
    }
    const rn = src.index(tbuf.len);
    src.bytes(tbuf[0..rn]);
    if (rehydrateAny(gpa, tbuf[0..rn], &d.nonce)) return error.RandomDehydratedAccepted;
    SealMark.mark(.dehyd_random_refused);

    // The plaintext decoder directly (behind the AEAD in real use).
    const plen = dehydrated.pickleLength(&alice);
    const plain = try gpa.alloc(u8, plen);
    defer gpa.free(plain);
    dehydrated.encodePickle(&alice, plain);
    const pbuf = try gpa.alloc(u8, plen + 8);
    defer gpa.free(pbuf);
    const n = damage(src, pbuf, plain);
    var acc: Account = undefined;
    if (dehydrated.decodePickle(gpa, pbuf[0..n], &acc)) {
        acc.deinit(gpa);
        SealMark.mark(.plain_damaged_accepted);
    } else |_| SealMark.mark(.plain_damaged_refused);
    const pn = src.index(pbuf.len);
    src.bytes(pbuf[0..pn]);
    if (pn >= 4) std.mem.writeInt(u32, pbuf[0..4], dehydrated.pickle_version, .big);
    if (dehydrated.decodePickle(gpa, pbuf[0..pn], &acc)) |_| {
        acc.deinit(gpa);
    } else |_| SealMark.mark(.plain_random_refused);
}

test "fuzz: olm sealed pickles and dehydration" {
    try testing.fuzz({}, smithWrap(fuzzSealed), .{});
}
test "fuzz driver: OLM_FUZZ (sealed)" {
    try fuzz_driver.run(fuzzSealed, .{ .prefix = "OLM_FUZZ", .name = "olm-sealed" });
}
test "fuzz harness: sealed, 150 seeds, reaches every outcome" {
    try SealMark.reach(fuzzSealed, "olm-sealed", 150);
}

// ── olm-import ─────────────────────────────────────────────────────────────

const ImportMark = Marker(enum { libolm_account_ok, libolm_session_ok, voz_account_ok, voz_session_ok, enc_damage_refused, enc_truncated_refused, enc_random_refused, enc_b64_random_refused, plain_accepted, plain_refused, plain_random_refused, digit_accepted, digit_refused });

const AcctFx = struct { curve25519: []const u8, ed25519: []const u8, enc: []const u8 = "", pickle: []const u8 = "" };
const SessFx = struct { session_id: []const u8, enc: []const u8 = "", pickle: []const u8 = "" };
const VozFx = struct {
    key: []const u8,
    accounts: struct { alice: AcctFx, bob: AcctFx },
    sessions: struct { alice_active_nochain: SessFx, bob_inactive: SessFx, alice_skipped: SessFx, bob_active_two_chains: SessFx, alice_inactive_two_chains: SessFx },
};
const LibFx = struct {
    passphrase: []const u8,
    alice_account: AcctFx,
    bob_account: AcctFx,
    sessions: struct { alice_sent_prekeys: SessFx, bob_inbound_only: SessFx, alice_with_skipped: SessFx, bob_two_chains: SessFx, alice_two_chains: SessFx },
};

const ImportKind = enum { libolm_account, libolm_session, voz_account, voz_session };

/// One genuine pickle: its text, the key it opens under, what it must import to.
const ImportCase = struct {
    kind: ImportKind,
    text: []const u8,
    key: []const u8,
    /// Accounts: the curve25519 key; sessions: the session id (base64).
    want_a: []const u8,
    /// Accounts: the ed25519 key.
    want_b: []const u8 = "",
};

fn importAccount(gpa: std.mem.Allocator, c: ImportCase, text: []const u8) !bool {
    var acc: Account = undefined;
    switch (c.kind) {
        .libolm_account => legacy.accountFromLibolm(gpa, text, c.key, &acc) catch return false,
        .voz_account => legacy.accountFromVodozemac(gpa, text, c.key[0..32], &acc) catch return false,
        else => unreachable,
    }
    defer acc.deinit(gpa);
    var k: [43]u8 = undefined;
    account_mod.keyToBase64(&acc.curve25519Key(), &k);
    if (!std.mem.eql(u8, &k, c.want_a)) return error.ImportedAccountDiffers;
    account_mod.keyToBase64(&acc.ed25519Key(), &k);
    if (!std.mem.eql(u8, &k, c.want_b)) return error.ImportedAccountDiffers;
    return true;
}

fn importSession(gpa: std.mem.Allocator, io: std.Io, c: ImportCase, text: []const u8) !bool {
    var s: Session = undefined;
    switch (c.kind) {
        .libolm_session => legacy.sessionFromLibolm(gpa, io, text, c.key, &s) catch return false,
        .voz_session => legacy.sessionFromVodozemac(gpa, io, text, c.key[0..32], &s) catch return false,
        else => unreachable,
    }
    defer s.deinit(gpa);
    var id: [43]u8 = undefined;
    s.sessionIdBase64(&id);
    if (!std.mem.eql(u8, &id, c.want_a)) return error.ImportedSessionDiffers;
    return true;
}

/// An encrypted pickle text: true = imported (and to the state the fixture names), false = refused.
fn importEnc(gpa: std.mem.Allocator, io: std.Io, c: ImportCase, text: []const u8) !bool {
    return switch (c.kind) {
        .libolm_account, .voz_account => importAccount(gpa, c, text),
        .libolm_session, .voz_session => importSession(gpa, io, c, text),
    };
}

/// The decrypted layout (libolm binary / vodozemac JSON) straight into its importer: true = imported.
fn importPlain(gpa: std.mem.Allocator, io: std.Io, kind: ImportKind, plain: []const u8) bool {
    switch (kind) {
        .libolm_account, .voz_account => {
            var acc: Account = undefined;
            (if (kind == .libolm_account) legacy.accountFromLibolmPlain(gpa, plain, &acc) else legacy.accountFromJson(gpa, plain, &acc)) catch return false;
            acc.deinit(gpa);
        },
        .libolm_session, .voz_session => {
            var s: Session = undefined;
            (if (kind == .libolm_session) legacy.sessionFromLibolmPlain(gpa, io, plain, &s) else legacy.sessionFromJson(gpa, io, plain, &s)) catch return false;
            s.deinit(gpa);
        },
    }
    return true;
}

const b64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn fuzzImport(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var vp = try std.json.parseFromSlice(VozFx, gpa, @embedFile("testdata/vodozemac/pickles/fixtures.json"), .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    defer vp.deinit();
    var lp = try std.json.parseFromSlice(LibFx, gpa, @embedFile("testdata/libolm/fixtures.json"), .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    defer lp.deinit();
    var vkey: [32]u8 = undefined;
    _ = b64.standard_no_pad.decode(&vkey, vp.value.key) catch return error.BadFixtureKey;
    const v = vp.value;
    const l = lp.value;

    const kind: ImportKind = @fromBackingInt(@intCast(src.index(4)));
    const pick = src.index(5);
    const c: ImportCase = switch (kind) {
        .libolm_account => blk: {
            const a = if (pick & 1 == 0) l.alice_account else l.bob_account;
            break :blk .{ .kind = kind, .text = a.pickle, .key = l.passphrase, .want_a = a.curve25519, .want_b = a.ed25519 };
        },
        .voz_account => blk: {
            const a = if (pick & 1 == 0) v.accounts.alice else v.accounts.bob;
            break :blk .{ .kind = kind, .text = a.enc, .key = &vkey, .want_a = a.curve25519, .want_b = a.ed25519 };
        },
        .libolm_session => blk: {
            const ss = l.sessions;
            const s = switch (pick) {
                0 => ss.alice_sent_prekeys,
                1 => ss.bob_inbound_only,
                2 => ss.alice_with_skipped,
                3 => ss.bob_two_chains,
                else => ss.alice_two_chains,
            };
            break :blk .{ .kind = kind, .text = s.pickle, .key = l.passphrase, .want_a = s.session_id };
        },
        .voz_session => blk: {
            const ss = v.sessions;
            const s = switch (pick) {
                0 => ss.alice_active_nochain,
                1 => ss.bob_inactive,
                2 => ss.alice_skipped,
                3 => ss.bob_active_two_chains,
                else => ss.alice_inactive_two_chains,
            };
            break :blk .{ .kind = kind, .text = s.enc, .key = &vkey, .want_a = s.session_id };
        },
    };

    // The genuine pickle imports to the state the fixture names, through the text and through its plaintext.
    if (!try importEnc(gpa, io, c, c.text)) return error.GenuinePickleRefused;
    switch (kind) {
        .libolm_account => ImportMark.mark(.libolm_account_ok),
        .libolm_session => ImportMark.mark(.libolm_session_ok),
        .voz_account => ImportMark.mark(.voz_account_ok),
        .voz_session => ImportMark.mark(.voz_session_ok),
    }

    const plain = try pickle_env.open(gpa, c.text, c.key);
    defer {
        std.crypto.secureZero(u8, plain);
        gpa.free(plain);
    }
    if (!importPlain(gpa, io, kind, plain)) return error.GenuinePlaintextRefused;

    // The MAC refuses every real change of the text, every truncation, random text.
    const tbuf = try gpa.alloc(u8, c.text.len + 8);
    defer gpa.free(tbuf);
    {
        const n = damage(src, tbuf, c.text);
        if (!try importEnc(gpa, io, c, tbuf[0..n])) ImportMark.mark(.enc_damage_refused);
        if (try importEnc(gpa, io, c, c.text[0..src.index(c.text.len)])) return error.TruncatedPickleAccepted;
        ImportMark.mark(.enc_truncated_refused);
        const rn = src.index(tbuf.len);
        src.bytes(tbuf[0..rn]);
        if (try importEnc(gpa, io, c, tbuf[0..rn])) return error.RandomPickleAccepted;
        ImportMark.mark(.enc_random_refused);
        // Text that is valid base64 (reaches the MAC check), at the genuine length or a random one.
        const bn = if (src.valueRangeAtMost(u8, 0, 1) == 0) c.text.len else src.index(c.text.len);
        for (tbuf[0..bn]) |*ch| ch.* = b64_alphabet[src.index(b64_alphabet.len)];
        if (try importEnc(gpa, io, c, tbuf[0..bn])) return error.RandomBase64PickleAccepted;
        ImportMark.mark(.enc_b64_random_refused);
    }

    // The plaintext layouts, behind the MAC in real use: damaged bytes, damaged digits, random input.
    const pbuf = try gpa.alloc(u8, plain.len + 8);
    defer {
        std.crypto.secureZero(u8, pbuf);
        gpa.free(pbuf);
    }
    {
        const n = damage(src, pbuf, plain);
        if (importPlain(gpa, io, kind, pbuf[0..n])) ImportMark.mark(.plain_accepted) else ImportMark.mark(.plain_refused);
    }
    if (kind == .voz_account or kind == .voz_session) {
        // One digit of the JSON becomes another digit: still JSON, so the structural and semantic checks run.
        @memcpy(pbuf[0..plain.len], plain);
        for (0..1 + src.index(3)) |_| {
            var at = src.index(plain.len);
            while (!std.ascii.isDigit(plain[at])) at = (at + 1) % plain.len;
            pbuf[at] = '0' + src.valueRangeAtMost(u8, 0, 9);
        }
        if (importPlain(gpa, io, kind, pbuf[0..plain.len])) ImportMark.mark(.digit_accepted) else ImportMark.mark(.digit_refused);
    }
    {
        const rn = src.index(pbuf.len);
        src.bytes(pbuf[0..rn]);
        // A random body behind the right front: libolm's version word, vodozemac's opening brace.
        if (kind == .libolm_account or kind == .libolm_session) {
            if (rn >= 4) std.mem.writeInt(u32, pbuf[0..4], if (kind == .libolm_account) legacy.libolm_account_version else legacy.libolm_session_version, .big);
        } else if (rn >= 1) pbuf[0] = '{';
        if (!importPlain(gpa, io, kind, pbuf[0..rn])) ImportMark.mark(.plain_random_refused);
    }
}

test "fuzz: olm importers" {
    try testing.fuzz({}, smithWrap(fuzzImport), .{});
}
test "fuzz driver: OLM_FUZZ (import)" {
    try fuzz_driver.run(fuzzImport, .{ .prefix = "OLM_FUZZ", .name = "olm-import" });
}
test "fuzz harness: import, 150 seeds, reaches every outcome" {
    try ImportMark.reach(fuzzImport, "olm-import", 150);
}
