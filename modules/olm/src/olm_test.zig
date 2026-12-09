// SPDX-License-Identifier: MIT
//! Behavioural tests of the account and the session (round trips, the key
//! lifecycle, every refusal, the codecs). Cross-implementation bytes are in
//! `interop_test.zig`.

const std = @import("std");
const testing = std.testing;
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const wire = @import("wire.zig");

const Account = account_mod.Account;
const Session = session_mod.Session;
const X25519 = std.crypto.dh.X25519;
const a = testing.allocator;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(a, .{});
}

const Pair = struct {
    alice: Account,
    bob: Account,
    sa: Session,
    sb: Session,

    fn deinit(p: *Pair) void {
        p.sa.deinit(a);
        p.sb.deinit(a);
        p.alice.deinit(a);
        p.bob.deinit(a);
    }
};

/// Both accounts, Alice's outbound session and Bob's inbound one (first message already exchanged).
fn establish(io: std.Io, fallback: bool) !Pair {
    var p: Pair = undefined;
    Account.init(io, &p.alice);
    Account.init(io, &p.bob);
    const g = try p.bob.generateOneTimeKeys(a, io, 2);
    defer g.deinit(a);
    _ = p.bob.generateFallbackKey(io);
    p.bob.markKeysAsPublished();
    const key = if (fallback) p.bob.unpublishedFallbackKey() orelse p.bob.fallback.?.public else g.created[0];
    try Session.initOutbound(&p.alice, &p.bob.identity.public_key, &key, io, &p.sa);
    var m = try p.sa.encrypt(a, "hello bob");
    defer m.deinit(a);
    try testing.expectEqual(@as(u8, 0), m.messageType());
    const got = try Session.createInbound(&p.bob, a, &p.alice.identity.public_key, &m.prekey, io, &p.sb);
    defer a.free(got.plaintext);
    try testing.expectEqualStrings("hello bob", got.plaintext);
    return p;
}

fn send(from: *Session, to: *Session, text: []const u8, want_type: u8, io: std.Io) !void {
    var m = try from.encrypt(a, text);
    defer m.deinit(a);
    try testing.expectEqual(want_type, m.messageType());
    const wire_bytes = try m.encode(a);
    defer a.free(wire_bytes);
    var back = try wire.OlmMessage.fromParts(a, want_type, wire_bytes);
    defer back.deinit(a);
    const pt = try to.decrypt(a, &back, io);
    defer a.free(pt);
    try testing.expectEqualStrings(text, pt);
}

test "Account.verify refuses a small-order-R signature that std's cofactored verify accepts (vodozemac verify_strict)" {
    // s = H(R, A, m) * a with R of order 4: 8sB = 8hA holds, sB = R + hA does not.
    const Ed = std.crypto.sign.Ed25519;
    const Sha512 = std.crypto.hash.sha2.Sha512;
    const scalar = std.crypto.ecc.Edwards25519.scalar;
    const kp = try Ed.KeyPair.generateDeterministic(@splat(0x42));
    const r: [32]u8 = @splat(0); // y = 0: a point of order 4
    var az: [64]u8 = undefined;
    Sha512.hash(kp.secret_key.bytes[0..32], &az, .{});
    var sk: [32]u8 = az[0..32].*;
    scalar.clamp(&sk);
    sk = scalar.reduce(sk);
    const msg = "{\"a\":1}";
    var h = Sha512.init(.{});
    h.update(&r);
    h.update(&kp.public_key.bytes);
    h.update(msg);
    var hram: [64]u8 = undefined;
    h.final(&hram);
    var sig: [64]u8 = undefined;
    sig[0..32].* = r;
    sig[32..64].* = scalar.mul(scalar.reduce64(hram), sk);
    try Ed.Signature.fromBytes(sig).verify(msg, kp.public_key); // precondition: the old check took it
    try testing.expectError(error.InvalidSignature, Account.verify(&kp.public_key.bytes, msg, &sig));
}

test "conversation: pre-key until the first reply, then normal; many turns" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    try testing.expectEqualSlices(u8, &p.sa.sessionId(), &p.sb.sessionId());
    try testing.expect(!p.sa.hasReceivedMessage());
    try testing.expect(p.sb.hasReceivedMessage());
    // Alice keeps sending pre-key messages until she hears back.
    try send(&p.sa, &p.sb, "second", 0, io);
    try send(&p.sb, &p.sa, "reply", 1, io);
    try testing.expect(p.sa.hasReceivedMessage());
    for (0..6) |i| {
        var buf: [32]u8 = undefined;
        const t = try std.fmt.bufPrint(&buf, "turn {d}", .{i});
        try send(&p.sa, &p.sb, t, 1, io);
        try send(&p.sa, &p.sb, t, 1, io);
        try send(&p.sb, &p.sa, t, 1, io);
    }
    var id: [session_mod.session_id_base64_length]u8 = undefined;
    p.sa.sessionIdBase64(&id);
    try testing.expectEqual(@as(usize, 43), id.len);
}

test "out of order within a chain and across a DH step" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    try send(&p.sb, &p.sa, "to alice, makes her normal", 1, io);
    var ms: [4]wire.OlmMessage = undefined;
    for (&ms, 0..) |*m, i| m.* = try p.sa.encrypt(a, &[_]u8{'a' + @as(u8, @intCast(i))});
    defer for (ms) |m| m.deinit(a);
    for ([_]usize{ 3, 1, 0, 2 }) |i| {
        const pt = try p.sb.decrypt(a, &ms[i], io);
        defer a.free(pt);
        try testing.expectEqualSlices(u8, &[_]u8{'a' + @as(u8, @intCast(i))}, pt);
    }
    // replay refused
    try testing.expectError(error.MessageKeyNotAvailable, p.sb.decrypt(a, &ms[1], io));
}

test "one-time key is consumed, a fallback key is not; a dropped fallback key is refused" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    try testing.expectEqual(@as(usize, 1), p.bob.storedOneTimeKeyCount());
    // a second pre-key message built for the consumed key is refused
    var s2: Session = undefined;
    const used = p.sa.keys.one_time_key;
    try Session.initOutbound(&p.alice, &p.bob.identity.public_key, &used, io, &s2);
    defer s2.deinit(a);
    var m = try s2.encrypt(a, "again");
    defer m.deinit(a);
    var s3: Session = undefined;
    try testing.expectError(error.MissingOneTimeKey, Session.createInbound(&p.bob, a, &p.alice.identity.public_key, &m.prekey, io, &s3));

    var q = try establish(io, true);
    defer q.deinit();
    try testing.expectEqual(@as(usize, 2), q.bob.storedOneTimeKeyCount());
    const fb = q.bob.fallback.?.public;
    // fallback still works: a second session on the same key
    var s4: Session = undefined;
    try Session.initOutbound(&q.alice, &q.bob.identity.public_key, &fb, io, &s4);
    defer s4.deinit(a);
    var m4 = try s4.encrypt(a, "via fallback again");
    defer m4.deinit(a);
    var s5: Session = undefined;
    const r = try Session.createInbound(&q.bob, a, &q.alice.identity.public_key, &m4.prekey, io, &s5);
    defer a.free(r.plaintext);
    s5.deinit(a);
    // two new fallback keys: the first one is dropped
    const d1 = q.bob.generateFallbackKey(io);
    try testing.expect(d1 == null);
    const d2 = q.bob.generateFallbackKey(io);
    try testing.expectEqualSlices(u8, &fb, &d2.?);
    try testing.expectError(error.MissingOneTimeKey, Session.createInbound(&q.bob, a, &q.alice.identity.public_key, &m4.prekey, io, &s3));
    try testing.expect(q.bob.forgetFallbackKey());
    try testing.expect(!q.bob.forgetFallbackKey());
}

test "refusals leave the account and session untouched" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p: Pair = undefined;
    Account.init(io, &p.alice);
    defer p.alice.deinit(a);
    Account.init(io, &p.bob);
    defer p.bob.deinit(a);
    const g = try p.bob.generateOneTimeKeys(a, io, 1);
    defer g.deinit(a);
    try Session.initOutbound(&p.alice, &p.bob.identity.public_key, &g.created[0], io, &p.sa);
    defer p.sa.deinit(a);
    var m = try p.sa.encrypt(a, "x");
    defer m.deinit(a);
    var sb: Session = undefined;
    var other = m.prekey.identity_key;
    other[0] ^= 1;
    try testing.expectError(error.MismatchedIdentityKey, Session.createInbound(&p.bob, a, &other, &m.prekey, io, &sb));
    // forged MAC: the one-time key survives
    m.prekey.message.mac[3] ^= 1;
    try testing.expectError(error.MessageAuthenticationFailed, Session.createInbound(&p.bob, a, &p.alice.identity.public_key, &m.prekey, io, &sb));
    try testing.expectEqual(@as(usize, 1), p.bob.storedOneTimeKeyCount());
    m.prekey.message.mac[3] ^= 1;
    const ok = try Session.createInbound(&p.bob, a, &p.alice.identity.public_key, &m.prekey, io, &sb);
    a.free(ok.plaintext);
    defer sb.deinit(a);
    try testing.expectEqual(@as(usize, 0), p.bob.storedOneTimeKeyCount());
    // low-order keys
    var zero: [32]u8 = @splat(0);
    var s0: Session = undefined;
    try testing.expectError(error.NonContributoryKey, Session.initOutbound(&p.alice, &zero, &g.created[0], io, &s0));
    try testing.expectError(error.NonContributoryKey, Session.initOutbound(&p.alice, &p.bob.identity.public_key, &zero, io, &s0));
    _ = &zero;
}

test "matches compares the three keys" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    var m = try p.sa.encrypt(a, "again");
    defer m.deinit(a);
    try testing.expect(p.sb.matches(&m.prekey));
    try testing.expect(p.sa.matches(&m.prekey));
    m.prekey.base_key[5] ^= 1;
    try testing.expect(!p.sb.matches(&m.prekey));
}

test "tampering with any byte of an encoded message is refused and the session still works" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    try send(&p.sb, &p.sa, "warm", 1, io);
    var m = try p.sb.encrypt(a, "genuine");
    defer m.deinit(a);
    const bytes = try m.encode(a);
    defer a.free(bytes);
    const bad = try a.dupe(u8, bytes);
    defer a.free(bad);
    for (0..bytes.len) |i| {
        @memcpy(bad, bytes);
        bad[i] ^= 0x01;
        var dm = wire.OlmMessage.fromParts(a, 1, bad) catch continue;
        defer dm.deinit(a);
        // The top bit of an X25519 key's last byte is ignored by the DH, but the MAC covers the bytes.
        try testing.expect(std.meta.isError(p.sa.decrypt(a, &dm, io)));
    }
    const dm = try wire.OlmMessage.fromParts(a, 1, bytes);
    defer dm.deinit(a);
    const pt = try p.sa.decrypt(a, &dm, io);
    defer a.free(pt);
    try testing.expectEqualStrings("genuine", pt);
}

test "session codec: round trip mid-conversation, every truncation refused" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    try send(&p.sb, &p.sa, "r", 1, io);
    var m = try p.sb.encrypt(a, "in flight");
    defer m.deinit(a);
    const buf = try a.alloc(u8, p.sa.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    const enc = try p.sa.toBytes(buf);
    var restored: Session = undefined;
    try Session.fromBytes(a, enc, &restored);
    defer restored.deinit(a);
    const pt = try restored.decrypt(a, &m, io);
    defer a.free(pt);
    try testing.expectEqualStrings("in flight", pt);
    try testing.expectEqualSlices(u8, &p.sa.sessionId(), &restored.sessionId());
    for (0..enc.len) |n| {
        var r: Session = undefined;
        if (Session.fromBytes(a, enc[0..n], &r)) |_| {
            r.deinit(a);
            return error.TruncationAccepted;
        } else |_| {}
    }
    const extra = try a.alloc(u8, enc.len + 1);
    defer a.free(extra);
    @memcpy(extra[0..enc.len], enc);
    extra[enc.len] = 0;
    var r2: Session = undefined;
    try testing.expectError(error.InvalidSession, Session.fromBytes(a, extra, &r2));
    try testing.expectError(error.NoSpaceLeft, p.sa.toBytes(buf[0 .. enc.len - 1]));
}

test "account: keys, signatures, base64, key limits" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    var sig: [64]u8 = undefined;
    acc.sign("{\"a\":1}", &sig);
    const ed = acc.ed25519Key();
    try Account.verify(&ed, "{\"a\":1}", &sig);
    try testing.expectError(error.InvalidSignature, Account.verify(&ed, "{\"a\":2}", &sig));
    var sig2: [64]u8 = undefined;
    acc.sign("{\"a\":1}", &sig2);
    try testing.expectEqualSlices(u8, &sig, &sig2); // deterministic
    var b: [43]u8 = undefined;
    account_mod.keyToBase64(&acc.identity.public_key, &b);
    try testing.expectEqualSlices(u8, &acc.identity.public_key, &(try account_mod.keyFromBase64(&b)));
    try testing.expectError(error.InvalidKey, account_mod.keyFromBase64(b[0..42]));

    const g = try acc.generateOneTimeKeys(a, io, 10);
    g.deinit(a);
    const un = try acc.unpublishedOneTimeKeys(a);
    try testing.expectEqual(@as(usize, 10), un.len);
    a.free(un);
    acc.markKeysAsPublished();
    const un2 = try acc.unpublishedOneTimeKeys(a);
    try testing.expectEqual(@as(usize, 0), un2.len);
    a.free(un2);
    try testing.expectError(error.TooManyKeys, acc.generateOneTimeKeys(a, io, account_mod.max_stored_one_time_keys + 1));
    // fill to the cap: the oldest keys fall off
    const first = acc.one_time_keys.items[0].public;
    const big = try acc.generateOneTimeKeys(a, io, account_mod.max_stored_one_time_keys);
    defer big.deinit(a);
    try testing.expectEqual(@as(usize, 10), big.removed.len);
    try testing.expectEqualSlices(u8, &first, &big.removed[0]);
    try testing.expectEqual(account_mod.max_stored_one_time_keys, acc.storedOneTimeKeyCount());
    try testing.expect(acc.findOneTimeSecret(&first) == null);
    try testing.expect(acc.findOneTimeSecret(&big.created[7]) != null);
}

test "account codec: round trip and strictness" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 5);
    defer g.deinit(a);
    _ = acc.generateFallbackKey(io);
    acc.markKeysAsPublished();
    _ = acc.generateFallbackKey(io);
    _ = acc.removeOneTimeKey(&g.created[2]);
    const buf = try a.alloc(u8, acc.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    const enc = try acc.toBytes(buf);
    var back: Account = undefined;
    try Account.fromBytes(a, enc, &back);
    defer back.deinit(a);
    try testing.expectEqualSlices(u8, &acc.curve25519Key(), &back.curve25519Key());
    try testing.expectEqualSlices(u8, &acc.ed25519Key(), &back.ed25519Key());
    try testing.expectEqual(@as(usize, 4), back.storedOneTimeKeyCount());
    try testing.expect(back.previous_fallback != null and back.fallback != null);
    try testing.expectEqual(acc.next_key_id, back.next_key_id);
    const again = try a.alloc(u8, back.encodedLength());
    defer a.free(again);
    try testing.expectEqualSlices(u8, enc, try back.toBytes(again));
    for (0..enc.len) |n| {
        var r: Account = undefined;
        if (Account.fromBytes(a, enc[0..n], &r)) |_| {
            r.deinit(a);
            return error.TruncationAccepted;
        } else |_| {}
    }
    // damage: bad version, bad published byte, bad flags, duplicate id
    for ([_]usize{ 0, 77 + 40, enc.len - 1 - 41 * 2 }) |at| {
        const dmg = try a.dupe(u8, enc);
        defer a.free(dmg);
        dmg[at] ^= 0x7e;
        var r: Account = undefined;
        if (Account.fromBytes(a, dmg, &r)) |_| {
            r.deinit(a);
            return error.DamageAccepted;
        } else |_| {}
    }
}

const pickle = @import("pickle.zig");
const pickle_key: pickle.PickleKey = @splat(0x6b);

test "sealed account pickle: round trip, the plain codec inside, kind binding, wrong key, every tamper and truncation" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 3);
    g.deinit(a);
    _ = acc.generateFallbackKey(io);

    const buf = try a.alloc(u8, acc.sealedLength());
    defer a.free(buf);
    const sealed = try acc.toSealedBytes(io, &pickle_key, buf);
    try testing.expectEqual(acc.encodedLength() + pickle.overhead, sealed.len);
    // A short `out` is refused before a byte of it is written (no secret left behind).
    const short = try a.alloc(u8, buf.len - 1);
    defer a.free(short);
    @memset(short, 0xaa);
    try testing.expectError(error.NoSpaceLeft, acc.toSealedBytes(io, &pickle_key, short));
    for (short) |b| try testing.expectEqual(@as(u8, 0xaa), b);
    // The plaintext is not visible in the sealed form.
    try testing.expect(std.mem.find(u8, sealed, &acc.identity.secret_key) == null);

    var back: Account = undefined;
    try Account.fromSealedBytes(a, sealed, &pickle_key, &back);
    defer back.deinit(a);
    const p1 = try a.alloc(u8, acc.encodedLength());
    defer {
        std.crypto.secureZero(u8, p1);
        a.free(p1);
    }
    const p2 = try a.alloc(u8, back.encodedLength());
    defer {
        std.crypto.secureZero(u8, p2);
        a.free(p2);
    }
    try testing.expectEqualSlices(u8, try acc.toBytes(p1), try back.toBytes(p2));

    // Two seals differ (fresh nonce); both open.
    const buf2 = try a.alloc(u8, acc.sealedLength());
    defer a.free(buf2);
    const sealed2 = try acc.toSealedBytes(io, &pickle_key, buf2);
    try testing.expect(!std.mem.eql(u8, sealed, sealed2));

    // `pickle.open` leaves nothing derived from the input in `plain` on a tag failure.
    {
        const plain = try a.alloc(u8, sealed.len - pickle.overhead);
        defer a.free(plain);
        @memset(plain, 0xaa);
        var bad = pickle_key;
        bad[0] ^= 1;
        try testing.expectError(error.AuthenticationFailed, pickle.open(sealed, &bad, .account, plain));
        for (plain) |b| try testing.expectEqual(@as(u8, 0), b);
    }
    var r: Account = undefined;
    var wrong = pickle_key;
    wrong[5] ^= 1;
    try testing.expectError(error.AuthenticationFailed, Account.fromSealedBytes(a, sealed, &wrong, &r));
    // The plain decoder does not take a sealed pickle, the session opener not an account one.
    try testing.expectError(error.InvalidAccount, Account.fromBytes(a, sealed, &r));
    var rs: Session = undefined;
    try testing.expectError(error.WrongKind, Session.fromSealedBytes(a, sealed, &pickle_key, &rs));
    // Rewriting the kind byte is caught by the AEAD (the header is the AD).
    const t = try a.dupe(u8, sealed);
    defer a.free(t);
    t[5] = @backingInt(pickle.Kind.session);
    try testing.expectError(error.AuthenticationFailed, Session.fromSealedBytes(a, t, &pickle_key, &rs));

    for (0..sealed.len) |i| {
        @memcpy(t, sealed);
        t[i] ^= 0x01;
        if (Account.fromSealedBytes(a, t, &pickle_key, &r)) |_| {
            r.deinit(a);
            return error.TamperAccepted;
        } else |e| switch (e) {
            error.BadMagic, error.UnsupportedVersion, error.WrongKind, error.AuthenticationFailed => {},
            else => return e,
        }
    }
    for (0..sealed.len) |n| {
        if (Account.fromSealedBytes(a, sealed[0..n], &pickle_key, &r)) |_| {
            r.deinit(a);
            return error.TruncationAccepted;
        } else |e| switch (e) {
            error.Truncated, error.AuthenticationFailed => {},
            else => return e,
        }
    }
    try testing.expectError(error.BadMagic, Account.fromSealedBytes(a, "XLPK\x01\x81", &pickle_key, &r));
    try testing.expectError(error.UnsupportedVersion, Account.fromSealedBytes(a, "OLPK\x02\x81", &pickle_key, &r));
    try testing.expectError(error.Truncated, Account.fromSealedBytes(a, "OLPK\x01\x81", &pickle_key, &r));
}

test "sealed account pickle: a sealed body that is not a valid plain codec is refused after the tag" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var buf: [pickle.overhead + 3]u8 = undefined;
    buf[pickle.body_offset..][0..3].* = .{ 9, 9, 9 };
    pickle.sealInPlace(io, &pickle_key, .account, &buf);
    var r: Account = undefined;
    try testing.expectError(error.InvalidAccount, Account.fromSealedBytes(a, &buf, &pickle_key, &r));
}

test "sealed session pickle: round trip mid-conversation, wrong key, tamper, kind" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    try send(&p.sb, &p.sa, "r", 1, io);
    var m = try p.sb.encrypt(a, "in flight");
    defer m.deinit(a);

    const buf = try a.alloc(u8, p.sa.sealedLength());
    defer a.free(buf);
    const sealed = try p.sa.toSealedBytes(io, &pickle_key, buf);
    try testing.expectError(error.NoSpaceLeft, p.sa.toSealedBytes(io, &pickle_key, buf[0 .. buf.len - 1]));
    var restored: Session = undefined;
    try Session.fromSealedBytes(a, sealed, &pickle_key, &restored);
    defer restored.deinit(a);
    const pt = try restored.decrypt(a, &m, io);
    defer a.free(pt);
    try testing.expectEqualStrings("in flight", pt);
    try testing.expectEqualSlices(u8, &p.sa.sessionId(), &restored.sessionId());

    var r: Session = undefined;
    var wrong = pickle_key;
    wrong[0] ^= 0x80;
    try testing.expectError(error.AuthenticationFailed, Session.fromSealedBytes(a, sealed, &wrong, &r));
    var ra: Account = undefined;
    try testing.expectError(error.WrongKind, Account.fromSealedBytes(a, sealed, &pickle_key, &ra));
    const t = try a.dupe(u8, sealed);
    defer a.free(t);
    for ([_]usize{ 6, pickle.body_offset, sealed.len / 2, sealed.len - 1 }) |i| {
        @memcpy(t, sealed);
        t[i] ^= 0x20;
        try testing.expectError(error.AuthenticationFailed, Session.fromSealedBytes(a, t, &pickle_key, &r));
    }
}

test "sealed pickles: allocation failures leave nothing behind" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 4);
    g.deinit(a);
    const buf = try a.alloc(u8, acc.sealedLength());
    defer a.free(buf);
    const sealed = try acc.toSealedBytes(io, &pickle_key, buf);
    const Ctx = struct {
        fn run(al: std.mem.Allocator, bytes: []const u8) !void {
            var r: Account = undefined;
            try Account.fromSealedBytes(al, bytes, &pickle_key, &r);
            r.deinit(al);
        }
    };
    try testing.checkAllAllocationFailures(a, Ctx.run, .{sealed});
}

test "session id is SHA-256 of identity, base and one-time key" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var p = try establish(io, false);
    defer p.deinit();
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(&p.alice.identity.public_key);
    h.update(&p.sa.keys.base_key);
    h.update(&p.sa.keys.one_time_key);
    try testing.expectEqualSlices(u8, &h.finalResult(), &p.sa.sessionId());
    try testing.expectEqualSlices(u8, &p.sa.sessionId(), &p.sb.sessionId());
}

test "account codec: a fallback id at or beyond next_fallback_id is refused" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 3);
    defer g.deinit(a);
    _ = acc.generateFallbackKey(io);
    _ = acc.generateFallbackKey(io); // current id 1, previous id 0, next_fallback_id 2
    const buf = try a.alloc(u8, acc.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    const enc = try acc.toBytes(buf);
    {
        var ok: Account = undefined;
        try Account.fromBytes(a, enc, &ok);
        ok.deinit(a);
    }
    const after = 77 + 3 * 41; // next_fallback_id(8) | flags(1) | current entry | previous entry
    try testing.expectEqual(@as(u64, 2), std.mem.readInt(u64, enc[after..][0..8], .little));
    for ([_]usize{ after + 9, after + 9 + 41 }) |entry| {
        for ([_]u64{ 2, 3, std.math.maxInt(u64) }) |bad| {
            const dmg = try a.dupe(u8, enc);
            defer a.free(dmg);
            std.mem.writeInt(u64, dmg[entry..][0..8], bad, .little);
            var r: Account = undefined;
            if (Account.fromBytes(a, dmg, &r)) |_| {
                r.deinit(a);
                return error.BadFallbackIdAccepted;
            } else |err| try testing.expectEqual(error.InvalidAccount, err);
        }
    }
}

test "account: repeated generateOneTimeKeys growth keeps every key and leaks nothing" {
    // The wipe of the replaced buffer (`reserveWiping`) cannot be observed from a test: `Allocator.free`
    // poisons the block (0xaa) before any allocator sees it. This checks the contract (keys preserved, no leak).
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    var first: ?[32]u8 = null;
    for ([_]usize{ 4, 20, 100, 400 }) |n| {
        const g = try acc.generateOneTimeKeys(a, io, n);
        if (first == null) first = g.created[0];
        g.deinit(a);
    }
    try testing.expectEqual(@as(usize, 524), acc.storedOneTimeKeyCount());
    try testing.expectEqualSlices(u8, &first.?, &acc.one_time_keys.items[0].public);
    for (acc.one_time_keys.items, 0..) |k, i| try testing.expectEqual(@as(u64, i), k.id);
}

test "sealed pickles: an empty body opens through pickle.open; a larger out is sealed to the exact length (mutation 10, 32, 44)" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var empty: [pickle.overhead]u8 = undefined;
    pickle.sealInPlace(io, &pickle_key, .session, &empty);
    try testing.expectEqual(@as(usize, 0), try pickle.plainLength(&empty, .session));
    try pickle.open(&empty, &pickle_key, .session, &.{});

    var p = try establish(io, false);
    defer p.deinit();
    for ([_]bool{ false, true }) |use_session| {
        const need = if (use_session) p.sa.sealedLength() else p.bob.sealedLength();
        const big = try a.alloc(u8, need + 40);
        defer a.free(big);
        const sealed = if (use_session) try p.sa.toSealedBytes(io, &pickle_key, big) else try p.bob.toSealedBytes(io, &pickle_key, big);
        try testing.expectEqual(need, sealed.len);
        if (use_session) {
            var r: Session = undefined;
            try Session.fromSealedBytes(a, sealed, &pickle_key, &r);
            r.deinit(a);
        } else {
            var r: Account = undefined;
            try Account.fromSealedBytes(a, sealed, &pickle_key, &r);
            r.deinit(a);
        }
    }
}
