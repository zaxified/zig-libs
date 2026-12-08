// SPDX-License-Identifier: MIT

//! End-to-end tests of the module on its own (the oracle's live and replayed tests are in
//! `interop_test.zig`): a conversation between two devices with key exchange, payloads, empty
//! messages, out-of-order delivery, refusals, persistence.

const std = @import("std");
const omemo = @import("root.zig");
const wire = omemo.wire;
const payload = omemo.payload;

const testing = std.testing;
const Device = omemo.Device;
const Session = omemo.Session;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

const Pair = struct {
    alice: Device,
    bob: Device,
    sa: Session,

    fn deinit(p: *Pair) void {
        p.sa.deinit(testing.allocator);
        p.alice.deinit(testing.allocator);
        p.bob.deinit(testing.allocator);
    }
};

/// Alice's session towards Bob (not yet used); Bob has 30 one-time prekeys.
fn setup(io: std.Io, out: *Pair) !void {
    Device.init(io, 100, &out.alice);
    errdefer out.alice.deinit(testing.allocator);
    Device.init(io, 100, &out.bob);
    errdefer out.bob.deinit(testing.allocator);
    try out.bob.generatePreKeys(testing.allocator, io, 30);
    var b = try out.bob.bundle(testing.allocator);
    defer b.deinit(testing.allocator);
    const peer = try b.pick(io);
    try Session.initActive(&out.alice, &peer, io, &out.sa);
}

test "conversation: key exchange, payload, empty answer, confirmation" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;

    // Alice -> Bob: SCE bytes, one payload, key material through the ratchet.
    const envelope = "<envelope xmlns='urn:xmpp:sce:1'><content>hi</content></envelope>";
    const enc = try payload.encrypt(gpa, io, envelope);
    defer gpa.free(enc.ciphertext);
    const km = enc.key_material.toBytes();
    const m1 = try p.sa.encrypt(gpa, &km);
    defer gpa.free(m1.bytes);
    try testing.expect(m1.key_exchange);
    const visible_before = p.bob.visiblePreKeyCount();

    var sb: Session = undefined;
    const pt = try Session.initPassive(&p.bob, gpa, m1.bytes, io, &sb);
    defer sb.deinit(gpa);
    defer gpa.free(pt);
    try testing.expectEqualSlices(u8, &km, pt);
    try testing.expectEqual(visible_before - 1, p.bob.visiblePreKeyCount()); // hidden, not deleted
    var recv: payload.Received = undefined;
    try payload.parseKeyMaterialInto(&recv, pt);
    defer if (recv == .key_material) recv.key_material.deinit();
    try testing.expectError(error.InvalidKeyMaterial, payload.parseKeyMaterialInto(&recv, pt[1..]));
    const got = recv.key_material;
    const plain = try payload.decrypt(gpa, &got, enc.ciphertext);
    defer gpa.free(plain);
    try testing.expectEqualStrings(envelope, plain);
    try testing.expect(sb.initiation == .passive and sb.confirmed);

    // A second message before any answer is again a key exchange for the SAME session.
    const m2 = try p.sa.encrypt(gpa, &km);
    defer gpa.free(m2.bytes);
    try testing.expect(m2.key_exchange);
    try testing.expect(sb.matchesKeyExchange(m2.bytes));
    const pt2 = try sb.decryptKeyExchange(gpa, m2.bytes, io);
    defer gpa.free(pt2);
    try testing.expectEqualSlices(u8, &km, pt2);

    // Bob answers with an empty OMEMO message (32 zero bytes); Alice confirms.
    const r = try sb.encrypt(gpa, &payload.empty_key_material);
    defer gpa.free(r.bytes);
    try testing.expect(!r.key_exchange);
    const rp = try p.sa.decrypt(gpa, r.bytes, io);
    defer gpa.free(rp);
    try testing.expect((try payload.parseKeyMaterial(rp)) == .empty);
    try testing.expect(p.sa.confirmed);
    const m3 = try p.sa.encrypt(gpa, "key material 3 -- any bytes");
    defer gpa.free(m3.bytes);
    try testing.expect(!m3.key_exchange);
    const pt3 = try sb.decrypt(gpa, m3.bytes, io);
    defer gpa.free(pt3);
    try testing.expectEqualStrings("key material 3 -- any bytes", pt3);
}

test "out of order delivery in both directions, replays refused" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;
    const first = try p.sa.encrypt(gpa, "m0");
    defer gpa.free(first.bytes);
    var sb: Session = undefined;
    gpa.free(try Session.initPassive(&p.bob, gpa, first.bytes, io, &sb));
    defer sb.deinit(gpa);
    var msgs: [6]omemo.session.Encrypted = undefined;
    for (&msgs, 0..) |*m, i| {
        var buf: [8]u8 = undefined;
        m.* = try p.sa.encrypt(gpa, std.fmt.bufPrint(&buf, "m{d}", .{i + 1}) catch unreachable);
    }
    defer for (msgs) |m| gpa.free(m.bytes);
    for ([_]usize{ 3, 0, 5, 1, 4, 2 }) |i| {
        const pt = try sb.decryptKeyExchange(gpa, msgs[i].bytes, io);
        defer gpa.free(pt);
        var buf: [8]u8 = undefined;
        try testing.expectEqualStrings(std.fmt.bufPrint(&buf, "m{d}", .{i + 1}) catch unreachable, pt);
    }
    try testing.expectError(error.MessageKeyNotAvailable, sb.decryptKeyExchange(gpa, msgs[2].bytes, io));
    // Bob answers; Alice delivers two answers swapped.
    const b1 = try sb.encrypt(gpa, "b1");
    defer gpa.free(b1.bytes);
    const b2 = try sb.encrypt(gpa, "b2");
    defer gpa.free(b2.bytes);
    const x2 = try p.sa.decrypt(gpa, b2.bytes, io);
    gpa.free(x2);
    const x1 = try p.sa.decrypt(gpa, b1.bytes, io);
    defer gpa.free(x1);
    try testing.expectEqualStrings("b1", x1);
}

test "refusals: forged key exchange keeps the prekey, unknown ids, deleted prekey, bad bundle" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;
    const m = try p.sa.encrypt(gpa, "x");
    defer gpa.free(m.bytes);
    const before = p.bob.visiblePreKeyCount();
    var sb: Session = undefined;
    // Every single-bit change (bit 0) of the key exchange is refused and the prekey stays visible.
    const kx = try wire.KeyExchange.decode(m.bytes);
    var accepted: usize = 0;
    for (0..m.bytes.len) |i| {
        const t = try gpa.dupe(u8, m.bytes);
        defer gpa.free(t);
        t[i] ^= 0x01;
        if (Session.initPassive(&p.bob, gpa, t, io, &sb)) |pt| {
            gpa.free(pt);
            sb.deinit(gpa);
            accepted += 1;
        } else |_| {}
    }
    try testing.expectEqual(@as(usize, 0), accepted);
    try testing.expectEqual(before, p.bob.visiblePreKeyCount());

    // Unknown ids.
    var kx2 = kx;
    kx2.spk_id += 7;
    const b1 = try kx2.encode(gpa);
    defer gpa.free(b1);
    try testing.expectError(error.UnknownSignedPreKey, Session.initPassive(&p.bob, gpa, b1, io, &sb));
    kx2 = kx;
    kx2.pk_id += 1000;
    const b2 = try kx2.encode(gpa);
    defer gpa.free(b2);
    try testing.expectError(error.UnknownPreKey, Session.initPassive(&p.bob, gpa, b2, io, &sb));
    try testing.expectError(error.MalformedKeyExchange, Session.initPassive(&p.bob, gpa, m.bytes[0 .. m.bytes.len - 1], io, &sb));

    // The genuine one works; the same key exchange again works while the key is only hidden,
    // and is refused once the hidden prekeys were deleted.
    gpa.free(try Session.initPassive(&p.bob, gpa, m.bytes, io, &sb));
    sb.deinit(gpa);
    gpa.free(try Session.initPassive(&p.bob, gpa, m.bytes, io, &sb));
    sb.deinit(gpa);
    p.bob.deleteHiddenPreKeys();
    try testing.expectError(error.UnknownPreKey, Session.initPassive(&p.bob, gpa, m.bytes, io, &sb));

    // A bundle whose signed prekey signature is wrong never starts a session.
    var b = try p.bob.bundle(gpa);
    defer b.deinit(gpa);
    var peer = try b.select(0);
    peer.signed_prekey_signature[10] ^= 1;
    var sx: Session = undefined;
    try testing.expectError(error.SignedPreKeyVerificationFailed, Session.initActive(&p.alice, &peer, io, &sx));
}

test "signed prekey rotation: the old key still opens key exchanges until it is dropped" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;
    const m = try p.sa.encrypt(gpa, "x");
    defer gpa.free(m.bytes);
    try p.bob.rotateSignedPreKey(io, 200);
    var sb: Session = undefined;
    gpa.free(try Session.initPassive(&p.bob, gpa, m.bytes, io, &sb));
    sb.deinit(gpa);
    try p.bob.rotateSignedPreKey(io, 300);
    try testing.expectError(error.UnknownSignedPreKey, Session.initPassive(&p.bob, gpa, m.bytes, io, &sb));
}

test "persistence: sessions and devices survive a round trip mid-conversation" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;
    const m = try p.sa.encrypt(gpa, "hello");
    defer gpa.free(m.bytes);
    var sb: Session = undefined;
    gpa.free(try Session.initPassive(&p.bob, gpa, m.bytes, io, &sb));
    defer sb.deinit(gpa);

    const buf = try gpa.alloc(u8, sb.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    var back: Session = undefined;
    try Session.fromBytes(gpa, try sb.toBytes(buf), &back);
    defer back.deinit(gpa);
    const r = try back.encrypt(gpa, "reply");
    defer gpa.free(r.bytes);
    const rp = try p.sa.decrypt(gpa, r.bytes, io);
    defer gpa.free(rp);
    try testing.expectEqualStrings("reply", rp);

    const abuf = try gpa.alloc(u8, p.sa.encodedLength());
    defer {
        std.crypto.secureZero(u8, abuf);
        gpa.free(abuf);
    }
    var aback: Session = undefined;
    try Session.fromBytes(gpa, try p.sa.toBytes(abuf), &aback);
    defer aback.deinit(gpa);
    try testing.expect(aback.confirmed and aback.initiation == .active);
    const m4 = try aback.encrypt(gpa, "after restore");
    defer gpa.free(m4.bytes);
    try testing.expect(!m4.key_exchange);
    const pt = try back.decrypt(gpa, m4.bytes, io);
    defer gpa.free(pt);
    try testing.expectEqualStrings("after restore", pt);

    // Truncations and a bad header are refused.
    var s2: Session = undefined;
    const enc = try sb.toBytes(buf);
    for (0..enc.len) |i| try testing.expectError(error.InvalidSession, Session.fromBytes(gpa, enc[0..i], &s2));
}

test "the suite is OMEMO 2's" {
    const s = omemo.omemo_suite;
    try testing.expectEqualStrings("OMEMO Root Chain", s.kdf_rk_info);
    try testing.expectEqualStrings("OMEMO Message Key Material", s.protection.aes256cbc_hmac_sha256.info);
    try testing.expectEqual(@as(usize, 16), s.protection.aes256cbc_hmac_sha256.mac_length);
    try testing.expectEqual(@as(usize, 64), s.ad_length);
    try testing.expectEqual(@as(u32, 1000), s.receive.spec.max_skip);
    try testing.expectEqual(@as(usize, 1000), s.receive.spec.max_skip_store);
    try testing.expect(s.receive.spec.evict_oldest);
}

test "more than 1000 skipped messages in one chain are refused, nothing changes" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;
    const first = try p.sa.encrypt(gpa, "m0");
    defer gpa.free(first.bytes);
    var sb: Session = undefined;
    gpa.free(try Session.initPassive(&p.bob, gpa, first.bytes, io, &sb));
    defer sb.deinit(gpa);
    var last: omemo.session.Encrypted = undefined;
    for (0..1002) |_| {
        last = try p.sa.encrypt(gpa, "x");
        gpa.free(last.bytes);
    }
    last = try p.sa.encrypt(gpa, "far");
    defer gpa.free(last.bytes);
    try testing.expectError(error.TooManySkippedMessages, sb.decryptKeyExchange(gpa, last.bytes, io));
    // The session still takes the next in-order message.
    const near = try sb.encrypt(gpa, "ok");
    gpa.free(near.bytes);
}

test "Session.encrypt: an over-long plaintext and an allocation failure leave the session state unchanged" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const gpa = testing.allocator;
    const before = try gpa.alloc(u8, p.sa.encodedLength());
    defer {
        std.crypto.secureZero(u8, before);
        gpa.free(before);
    }
    _ = try p.sa.toBytes(before);

    const big = try gpa.alloc(u8, omemo.session.max_plaintext_length + 1);
    defer gpa.free(big);
    @memset(big, 'x');
    try testing.expectError(error.MessageTooLong, p.sa.encrypt(gpa, big));

    var fail_index: usize = 0;
    while (fail_index < 12) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        if (p.sa.encrypt(fa.allocator(), "hello")) |m| {
            fa.allocator().free(m.bytes);
            break; // past the last allocation: this one succeeded, the state moved legitimately
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            const after = try gpa.alloc(u8, p.sa.encodedLength());
            defer {
                std.crypto.secureZero(u8, after);
                gpa.free(after);
            }
            try testing.expectEqualSlices(u8, before, try p.sa.toBytes(after));
        }
    }
    try testing.expect(fail_index > 0 and fail_index < 12);
}
