// SPDX-License-Identifier: MIT

//! Tests added by the 2026-12-06 whole-module mutation audit: each one closes a survivor of the
//! first schemata run (id boundaries, the strict state decoders, the size limits of the three
//! protobuf messages, the payload limits, the session accessors). Expected values come from the
//! XEP-0384 rules, the layouts documented in the file comments and the limits named in the
//! sources, never from running the code under test. The wave-3 section at the end (2026-12-08) adds
//! `Device.verifyLabel` and the heartbeat rule, from the same sources.

const std = @import("std");
const omemo = @import("root.zig");
const wire = omemo.wire;
const payload = omemo.payload;
const device_mod = omemo.device;

const testing = std.testing;
const Device = omemo.Device;
const Bundle = omemo.Bundle;
const Session = omemo.Session;
const gpa = testing.allocator;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(gpa, .{});
}

const max_id = device_mod.max_id;

// ── bundle ──────────────────────────────────────────────────────────────

test "audit: the minimum number of prekeys is 25, in the bundle and on the device" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    try d.generatePreKeys(gpa, io, 24);
    try testing.expect(d.needsPreKeys());
    {
        var b = try d.bundle(gpa);
        defer b.deinit(gpa);
        try testing.expect(!b.hasEnoughPreKeys());
    }
    try d.generatePreKeys(gpa, io, 1);
    try testing.expect(!d.needsPreKeys());
    {
        var b = try d.bundle(gpa);
        defer b.deinit(gpa);
        try testing.expect(b.hasEnoughPreKeys());
    }
    try testing.expect(d.hidePreKey(7));
    try testing.expect(d.needsPreKeys());
}

test "audit: select and pick: out of range, empty bundle, every prekey reachable" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    {
        var empty = try d.bundle(gpa);
        defer empty.deinit(gpa);
        try testing.expectError(error.NoPreKey, empty.select(0));
        try testing.expectError(error.NoPreKey, empty.pick(io));
    }
    try d.generatePreKeys(gpa, io, 3);
    var b = try d.bundle(gpa);
    defer b.deinit(gpa);
    try testing.expectError(error.NoPreKey, b.select(3));
    try testing.expectError(error.NoPreKey, b.select(100));
    const last = try b.select(2);
    try testing.expectEqual(@as(u32, 3), last.prekey_id);
    try testing.expectEqualSlices(u8, &b.prekeys[2].key, &last.prekey);
    var seen: [3]bool = @splat(false);
    for (0..96) |_| {
        const pb = try b.pick(io);
        try testing.expect(pb.prekey_id >= 1 and pb.prekey_id <= 3);
        seen[pb.prekey_id - 1] = true;
    }
    for (seen) |s| try testing.expect(s);
}

fn bundleBytes(spk_id: u32, ids: []const u32) ![]u8 {
    const out = try gpa.alloc(u8, 136 + ids.len * 36);
    @memset(out, 0x11);
    std.mem.writeInt(u32, out[32..36], spk_id, .little);
    std.mem.writeInt(u32, out[132..136], @intCast(ids.len), .little);
    for (ids, 0..) |id, i| std.mem.writeInt(u32, out[136 + i * 36 ..][0..4], id, .little);
    return out;
}

fn expectBundleRefused(bytes: []const u8) !void {
    try testing.expectError(error.InvalidBundle, Bundle.fromBytes(gpa, bytes));
}

test "audit: Bundle.fromBytes id and count limits, byte layout" {
    // ids are 1..2^31-1
    for ([_]u32{ 1, 2, max_id }) |ok| {
        const bytes = try bundleBytes(ok, &.{ok});
        defer gpa.free(bytes);
        var b = try Bundle.fromBytes(gpa, bytes);
        b.deinit(gpa);
    }
    for ([_]u32{ 0, max_id + 1, 0xffff_ffff }) |bad| {
        const s = try bundleBytes(bad, &.{1});
        defer gpa.free(s);
        try expectBundleRefused(s);
        const p = try bundleBytes(1, &.{ 1, bad });
        defer gpa.free(p);
        try expectBundleRefused(p);
    }
    // no prekeys at all is a valid bundle of exactly 136 bytes
    {
        const bytes = try bundleBytes(1, &.{});
        defer gpa.free(bytes);
        var b = try Bundle.fromBytes(gpa, bytes);
        b.deinit(gpa);
    }
    // 1000 prekeys is the limit
    const ids = try gpa.alloc(u32, device_mod.max_stored_prekeys + 1);
    defer gpa.free(ids);
    for (ids, 1..) |*id, i| id.* = @intCast(i);
    {
        const bytes = try bundleBytes(1, ids[0..device_mod.max_stored_prekeys]);
        defer gpa.free(bytes);
        var b = try Bundle.fromBytes(gpa, bytes);
        defer b.deinit(gpa);
        try testing.expectEqual(device_mod.max_stored_prekeys, b.prekeys.len);
    }
    {
        const bytes = try bundleBytes(1, ids);
        defer gpa.free(bytes);
        try expectBundleRefused(bytes);
    }
    // a trailing byte, a missing byte
    const bytes = try bundleBytes(1, &.{ 1, 2 });
    defer gpa.free(bytes);
    const longer = try gpa.alloc(u8, bytes.len + 1);
    defer gpa.free(longer);
    @memcpy(longer[0..bytes.len], bytes);
    longer[bytes.len] = 0;
    try expectBundleRefused(longer);
    try expectBundleRefused(bytes[0 .. bytes.len - 1]);
}

test "audit: Bundle.toBytes layout: ik | spk_id | spk | spks | count | { id | key }*" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    try d.generatePreKeys(gpa, io, 3);
    var b = try d.bundle(gpa);
    defer b.deinit(gpa);
    const bytes = try b.toBytes(gpa);
    defer gpa.free(bytes);
    try testing.expectEqual(@as(usize, 136 + 3 * 36), bytes.len);
    try testing.expectEqualSlices(u8, &b.identity_key, bytes[0..32]);
    try testing.expectEqual(b.signed_prekey_id, std.mem.readInt(u32, bytes[32..36], .little));
    try testing.expectEqualSlices(u8, &b.signed_prekey, bytes[36..68]);
    try testing.expectEqualSlices(u8, &b.signed_prekey_signature, bytes[68..132]);
    try testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, bytes[132..136], .little));
    for (b.prekeys, 0..) |k, i| {
        try testing.expectEqual(k.id, std.mem.readInt(u32, bytes[136 + i * 36 ..][0..4], .little));
        try testing.expectEqualSlices(u8, &k.key, bytes[136 + i * 36 + 4 ..][0..32]);
    }
    var back = try Bundle.fromBytes(gpa, bytes);
    defer back.deinit(gpa);
    try testing.expectEqualSlices(u8, &b.signed_prekey, &back.signed_prekey);
    for (b.prekeys, back.prekeys) |x, y| {
        try testing.expectEqual(x.id, y.id);
        try testing.expectEqualSlices(u8, &x.key, &y.key);
    }
}

// ── device ──────────────────────────────────────────────────────────────

test "audit: hide/delete of an unknown id, and deletePreKey alone leaves no key bytes beyond len" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    try d.generatePreKeys(gpa, io, 6);
    try testing.expect(!d.hidePreKey(999));
    try testing.expect(!d.deletePreKey(999));
    try testing.expectEqual(@as(usize, 6), d.prekeys.items.len);
    try testing.expect(d.deletePreKey(2));
    try testing.expectEqual(@as(usize, 5), d.prekeys.items.len);
    const tail = std.mem.sliceAsBytes(d.prekeys.allocatedSlice()[d.prekeys.items.len..]);
    try testing.expect(tail.len > 0);
    for (tail) |b| try testing.expectEqual(@as(u8, 0), b);
    // the remaining ids are 1, 3, 4, 5, 6 in order
    for ([_]u32{ 1, 3, 4, 5, 6 }, d.prekeys.items) |id, k| try testing.expectEqual(id, k.id);
}

test "audit: id counters: the last id is usable, one beyond is IdsExhausted" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    d.next_spk_id = max_id;
    try d.rotateSignedPreKey(io, 1);
    try testing.expectEqual(max_id, d.spk.id);
    try testing.expectEqual(max_id + 1, d.next_spk_id);
    try testing.expectError(error.IdsExhausted, d.rotateSignedPreKey(io, 2));
    try testing.expectEqual(max_id, d.spk.id);

    d.next_prekey_id = max_id - 1;
    try testing.expectError(error.IdsExhausted, d.generatePreKeys(gpa, io, 3));
    try testing.expectEqual(@as(usize, 0), d.prekeys.items.len);
    try d.generatePreKeys(gpa, io, 2); // ids max_id - 1 and max_id
    try testing.expectEqual(max_id, d.prekeys.items[1].id);
    try testing.expectError(error.IdsExhausted, d.generatePreKeys(gpa, io, 1));
}

test "audit: prekey list grown in small steps keeps every key and sequential ids" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    for ([_]usize{ 10, 1, 1, 1, 1, 1, 1, 1 }) |n| try d.generatePreKeys(gpa, io, n);
    try testing.expectEqual(@as(usize, 17), d.prekeys.items.len);
    for (d.prekeys.items, 1..) |k, i| try testing.expectEqual(@as(u32, @intCast(i)), k.id);
}

test "audit: signLabel is an Ed25519 signature over the label under the identity key" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    const Ed = std.crypto.sign.Ed25519;
    const pk = try Ed.PublicKey.fromBytes(d.identityKey());
    const sig = Ed.Signature.fromBytes(d.signLabel("labelsig"));
    try sig.verify("labelsig", pk);
    try testing.expectError(error.SignatureVerificationFailed, sig.verify("labelsiG", pk));
}

fn expectDeviceRefused(bytes: []const u8) !void {
    var d: Device = undefined;
    if (Device.fromBytes(gpa, bytes, &d)) |_| {
        d.deinit(gpa);
        return error.DeviceAccepted;
    } else |err| try testing.expectEqual(error.InvalidDevice, err);
}

fn expectDeviceAccepted(bytes: []const u8) !void {
    var d: Device = undefined;
    try Device.fromBytes(gpa, bytes, &d);
    d.deinit(gpa);
}

fn patched(bytes: []const u8, at: usize, comptime T: type, v: T) ![]u8 {
    const out = try gpa.dupe(u8, bytes);
    if (T == u8) out[at] = v else std.mem.writeInt(T, out[at..][0..@sizeOf(T)], v, .little);
    return out;
}

fn expectPatchRefused(bytes: []const u8, at: usize, comptime T: type, v: T) !void {
    const p = try patched(bytes, at, T, v);
    defer gpa.free(p);
    try expectDeviceRefused(p);
}

test "audit: device state round trip keeps every field" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 1234, &d);
    defer d.deinit(gpa);
    try d.generatePreKeys(gpa, io, 4);
    _ = d.hidePreKey(3);
    try d.rotateSignedPreKey(io, 5678);
    const bytes = try d.toBytes(gpa);
    defer {
        std.crypto.secureZero(u8, bytes);
        gpa.free(bytes);
    }
    var back: Device = undefined;
    try Device.fromBytes(gpa, bytes, &back);
    defer back.deinit(gpa);
    try testing.expectEqual(@as(i64, 5678), back.spk.created);
    try testing.expectEqual(@as(i64, 1234), back.old_spk.?.created);
    try testing.expectEqual(d.next_spk_id, back.next_spk_id);
    try testing.expectEqual(d.next_prekey_id, back.next_prekey_id);
    try testing.expectEqualSlices(u8, &d.spk.key_pair.secret_key, &back.spk.key_pair.secret_key);
    try testing.expectEqualSlices(u8, &d.old_spk.?.key_pair.secret_key, &back.old_spk.?.key_pair.secret_key);
    for (d.prekeys.items, back.prekeys.items) |x, y| {
        try testing.expectEqual(x.id, y.id);
        try testing.expectEqual(x.hidden, y.hidden);
        try testing.expectEqualSlices(u8, &x.key_pair.secret_key, &y.key_pair.secret_key);
    }
}

test "audit: Device.fromBytes refuses every inconsistent counter, id, flag and count" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    // layout: ver(1) seed(32) next_spk(4 @33) next_pk(4 @37) spk(108 @41) has_old(1 @149) [old(108 @150)] count(4) { id(4) secret(32) hidden(1) }*
    var fresh: Device = undefined;
    Device.init(io, 0, &fresh);
    defer fresh.deinit(gpa);
    const empty = try fresh.toBytes(gpa); // spk id 1, next_spk 2, next_pk 1, no old, no prekeys
    defer gpa.free(empty);
    try expectDeviceAccepted(empty);
    try testing.expectEqual(@as(usize, 154), empty.len);
    try expectPatchRefused(empty, 41, u32, 0); // spk id 0 (the signature does not cover the id)
    try expectPatchRefused(empty, 41, u32, 5); // spk id above next_spk_id
    try expectPatchRefused(empty, 33, u32, 1); // spk id == next_spk_id
    try expectPatchRefused(empty, 37, u32, 0); // next_prekey_id 0 would hand out id 0
    try expectPatchRefused(empty, 33, u32, max_id + 2);
    try expectPatchRefused(empty, 37, u32, max_id + 2);
    try expectPatchRefused(empty, 149, u8, 2); // has_old byte beyond 1
    // the counters may sit at 2^31 (every id used up)
    {
        const p1 = try patched(empty, 33, u32, max_id + 1);
        defer gpa.free(p1);
        try expectDeviceAccepted(p1);
        const p2 = try patched(empty, 37, u32, max_id + 1);
        defer gpa.free(p2);
        try expectDeviceAccepted(p2);
    }

    // two signed prekeys: spk id 2, old id 1, next_spk 3
    var two: Device = undefined;
    Device.init(io, 0, &two);
    defer two.deinit(gpa);
    try two.rotateSignedPreKey(io, 1);
    const with_old = try two.toBytes(gpa);
    defer gpa.free(with_old);
    try expectDeviceAccepted(with_old);
    try testing.expectEqual(@as(usize, 154 + 108), with_old.len);
    try expectPatchRefused(with_old, 150, u32, 3); // old id == next_spk_id
    try expectPatchRefused(with_old, 150, u32, 9); // old id beyond next_spk_id
    try expectPatchRefused(with_old, 150, u32, 2); // old id == current id
    try expectPatchRefused(with_old, 150, u32, 0);

    // prekeys: 6 of them, entries from 154 (no old signed prekey)
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    try d.generatePreKeys(gpa, io, 6);
    const bytes = try d.toBytes(gpa);
    defer gpa.free(bytes);
    try expectDeviceAccepted(bytes);
    const e0 = 154;
    try expectPatchRefused(bytes, e0, u32, 0); // id 0
    try expectPatchRefused(bytes, e0 + 37, u32, 7); // id == next_prekey_id
    try expectPatchRefused(bytes, e0 + 37, u32, 12); // id beyond next_prekey_id
    try expectPatchRefused(bytes, e0 + 37, u32, 1); // duplicate of the first
    try expectPatchRefused(bytes, e0 + 36, u8, 2); // hidden byte beyond 1
    try expectPatchRefused(bytes, e0 + 36, u8, 0xff);

    // the prekey limit: 1000 stored is fine, 1001 is not
    var full: Device = undefined;
    Device.init(io, 0, &full);
    defer full.deinit(gpa);
    try full.generatePreKeys(gpa, io, device_mod.max_stored_prekeys);
    const fb = try full.toBytes(gpa);
    defer gpa.free(fb);
    try expectDeviceAccepted(fb);
    const over = try gpa.alloc(u8, fb.len + 37);
    defer gpa.free(over);
    @memcpy(over[0..fb.len], fb);
    @memset(over[fb.len..], 0x33);
    std.mem.writeInt(u32, over[fb.len..][0..4], 1001, .little);
    over[fb.len + 36] = 0;
    std.mem.writeInt(u32, over[37..41], 2000, .little); // next_prekey_id beyond the new id
    std.mem.writeInt(u32, over[150..154], @intCast(device_mod.max_stored_prekeys + 1), .little);
    try expectDeviceRefused(over);
}

// ── sessions ────────────────────────────────────────────────────────────

const Pair = struct {
    alice: Device,
    bob: Device,
    sa: Session,

    fn deinit(p: *Pair) void {
        p.sa.deinit(gpa);
        p.alice.deinit(gpa);
        p.bob.deinit(gpa);
    }
};

fn setup(io: std.Io, out: *Pair) !void {
    Device.init(io, 100, &out.alice);
    errdefer out.alice.deinit(gpa);
    Device.init(io, 100, &out.bob);
    errdefer out.bob.deinit(gpa);
    try out.bob.generatePreKeys(gpa, io, 30);
    var b = try out.bob.bundle(gpa);
    defer b.deinit(gpa);
    const peer = try b.pick(io);
    try Session.initActive(&out.alice, &peer, io, &out.sa);
}

test "audit: matchesKeyExchange compares all four exchange fields and refuses garbage" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const m1 = try p.sa.encrypt(gpa, "hello");
    defer gpa.free(m1.bytes);
    var sb: Session = undefined;
    gpa.free(try Session.initPassive(&p.bob, gpa, m1.bytes, io, &sb));
    defer sb.deinit(gpa);
    try testing.expect(sb.matchesKeyExchange(m1.bytes));
    try testing.expect(!sb.matchesKeyExchange(&.{ 1, 2, 3 }));
    try testing.expect(!sb.matchesKeyExchange(""));
    const kx = try wire.KeyExchange.decode(m1.bytes);
    {
        var v = kx;
        v.ik[0] ^= 1;
        const b = try v.encode(gpa);
        defer gpa.free(b);
        try testing.expect(!sb.matchesKeyExchange(b));
    }
    {
        var v = kx;
        v.ek[0] ^= 1;
        const b = try v.encode(gpa);
        defer gpa.free(b);
        try testing.expect(!sb.matchesKeyExchange(b));
    }
    {
        var v = kx;
        v.spk_id += 1;
        const b = try v.encode(gpa);
        defer gpa.free(b);
        try testing.expect(!sb.matchesKeyExchange(b));
    }
    {
        var v = kx;
        v.pk_id += 1;
        const b = try v.encode(gpa);
        defer gpa.free(b);
        try testing.expect(!sb.matchesKeyExchange(b));
    }
}

test "audit: a key exchange whose identity key is not an Ed25519 point is InvalidIdentityKey" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const m1 = try p.sa.encrypt(gpa, "hello");
    defer gpa.free(m1.bytes);
    var kx = try wire.KeyExchange.decode(m1.bytes);
    // about half of all y coordinates are not on the curve: some candidate must be refused as such
    var saw_invalid = false;
    for (2..80) |y| {
        kx.ik = @splat(0);
        kx.ik[0] = @intCast(y);
        const b = try kx.encode(gpa);
        defer gpa.free(b);
        var sb: Session = undefined;
        if (Session.initPassive(&p.bob, gpa, b, io, &sb)) |pt| {
            gpa.free(pt);
            sb.deinit(gpa);
        } else |err| {
            if (err == error.InvalidIdentityKey) saw_invalid = true;
        }
    }
    try testing.expect(saw_invalid);
}

test "audit: chain length accessors and the key-exchange wrapping rules" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    try testing.expectEqual(@as(u32, 0), p.sa.sendingChainLength());
    try testing.expect(p.sa.receivingChainLength() == null);
    var msgs: [3]omemo.session.Encrypted = undefined;
    for (&msgs) |*m| m.* = try p.sa.encrypt(gpa, "payload key material");
    defer for (msgs) |m| gpa.free(m.bytes);
    try testing.expectEqual(@as(u32, 3), p.sa.sendingChainLength());
    try testing.expect(p.sa.receivingChainLength() == null);
    for (msgs) |m| try testing.expect(m.key_exchange);

    var sb: Session = undefined;
    gpa.free(try Session.initPassive(&p.bob, gpa, msgs[0].bytes, io, &sb));
    defer sb.deinit(gpa);
    try testing.expectEqual(@as(u32, 0), sb.sendingChainLength());
    try testing.expectEqual(@as(?u32, 1), sb.receivingChainLength());
    try testing.expect(sb.confirmed and sb.initiation == .passive);

    // a passive session never wraps, even a restored one whose `confirmed` byte was cleared
    const buf = try gpa.alloc(u8, sb.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const enc = try sb.toBytes(buf);
    try testing.expectError(error.NoSpaceLeft, sb.toBytes(buf[0..10]));
    try testing.expectError(error.NoSpaceLeft, sb.toBytes(buf[0..74]));
    const cleared = try gpa.dupe(u8, enc);
    defer gpa.free(cleared);
    cleared[2] = 0;
    var s2: Session = undefined;
    try Session.fromBytes(gpa, cleared, &s2);
    defer s2.deinit(gpa);
    try testing.expect(!s2.confirmed);
    const out = try s2.encrypt(gpa, "from a passive session");
    defer gpa.free(out.bytes);
    try testing.expect(!out.key_exchange);
    // codec refusals: version, initiation byte, flags byte (bits 0-1 only)
    var r: Session = undefined;
    for ([_]usize{ 0, 1, 2 }, [_]u8{ 2, 2, 4 }) |at, v| {
        const dmg = try gpa.dupe(u8, enc);
        defer gpa.free(dmg);
        dmg[at] = v;
        try testing.expectError(error.InvalidSession, Session.fromBytes(gpa, dmg, &r));
    }

    // Bob answers; Alice's receiving chain exists afterwards and the wrapping stops
    const reply = try sb.encrypt(gpa, "answer");
    defer gpa.free(reply.bytes);
    gpa.free(try p.sa.decrypt(gpa, reply.bytes, io));
    try testing.expectEqual(@as(?u32, 1), p.sa.receivingChainLength());
    const next = try p.sa.encrypt(gpa, "later");
    defer gpa.free(next.bytes);
    try testing.expect(!next.key_exchange);
}

test "audit: Session.encrypt accepts max_plaintext_length bytes and refuses one more" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    const limit = omemo.session.max_plaintext_length;
    const pt = try gpa.alloc(u8, limit + 1);
    defer gpa.free(pt);
    @memset(pt, 'x');
    try testing.expectError(error.MessageTooLong, p.sa.encrypt(gpa, pt));
    const ok = try p.sa.encrypt(gpa, pt[0..limit]);
    defer gpa.free(ok.bytes);
    try testing.expect(ok.bytes.len <= wire.max_message_length);
    // the refused call did not consume a message key: the counter counts only the accepted message
    try testing.expectEqual(@as(u32, 1), p.sa.sendingChainLength());
}

// ── payload ─────────────────────────────────────────────────────────────

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

/// The tag XEP-0384 4.4 asks for: HMAC-SHA256(auth, ciphertext)[0..16], auth from the key schedule.
fn specTag(key: *const [32]u8, ciphertext: []const u8) [16]u8 {
    const prk = HkdfSha256.extract(&@as([32]u8, @splat(0)), key);
    var okm: [80]u8 = undefined;
    HkdfSha256.expand(&okm, "OMEMO Payload", prk);
    var mac: [32]u8 = undefined;
    HmacSha256.create(&mac, ciphertext, okm[32..64]);
    return mac[0..16].*;
}

test "audit: KeyMaterial.deinit wipes the key" {
    var km: payload.KeyMaterial = .{ .key = @splat(0x77), .tag = @splat(0x55) };
    km.deinit();
    for (km.key) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "audit: decrypt refuses a correctly tagged ciphertext whose length is not a whole number of blocks" {
    const key: [32]u8 = @splat(0x42);
    const buf: [48]u8 = @splat(0x9c);
    for ([_]usize{ 0, 1, 15, 17, 31, 33 }) |n| {
        const km: payload.KeyMaterial = .{ .key = key, .tag = specTag(&key, buf[0..n]) };
        try testing.expectError(error.AuthenticationFailed, payload.decrypt(gpa, &km, buf[0..n]));
    }
}

test "audit: payload size limits: plaintext 2^24, ciphertext 2^24 + 16" {
    const limit = payload.max_payload_length;
    const key: [32]u8 = @splat(0x42);
    const big = try gpa.alloc(u8, limit + 17);
    defer gpa.free(big);
    @memset(big, 0x5a);
    try testing.expectError(error.PayloadTooLong, payload.encryptWithKey(gpa, &key, big[0 .. limit + 1]));
    const e = try payload.encryptWithKey(gpa, &key, big[0..limit]);
    defer gpa.free(e.ciphertext);
    try testing.expectEqual(limit + 16, e.ciphertext.len);
    const back = try payload.decrypt(gpa, &e.key_material, e.ciphertext);
    defer gpa.free(back);
    try testing.expectEqual(limit, back.len);
    // at the ciphertext limit the tag is checked (and wrong), one byte more is refused outright
    const km: payload.KeyMaterial = .{ .key = key, .tag = @splat(0) };
    try testing.expectError(error.AuthenticationFailed, payload.decrypt(gpa, &km, big[0 .. limit + 16]));
    try testing.expectError(error.PayloadTooLong, payload.decrypt(gpa, &km, big[0 .. limit + 17]));
}

// ── wire ────────────────────────────────────────────────────────────────

fn putVar(out: []u8, v: u64) usize {
    var x = v;
    var i: usize = 0;
    while (x >= 0x80) : (i += 1) {
        out[i] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
    }
    out[i] = @truncate(x);
    return i + 1;
}

test "audit: a ten-byte varint with bits beyond 64 is refused, not truncated" {
    // n = 0x80 x9 0x02 would wrap to 0 if the top byte were masked instead of refused
    var raw: [11 + 2 + 34 + 18]u8 = undefined;
    var p: usize = 0;
    raw[p] = 0x08;
    p += 1;
    @memset(raw[p..][0..9], 0x80);
    p += 9;
    raw[p] = 0x02;
    p += 1;
    raw[p] = 0x10;
    raw[p + 1] = 0;
    p += 2;
    raw[p] = 0x1A;
    raw[p + 1] = 32;
    @memset(raw[p + 2 ..][0..32], 7);
    p += 34;
    raw[p] = 0x22;
    raw[p + 1] = 16;
    @memset(raw[p + 2 ..][0..16], 8);
    p += 18;
    try testing.expectEqual(raw.len, p);
    try testing.expectError(error.InvalidMessage, wire.Message.decode(&raw));
    // the same message with n = 0 spelled minimally is fine
    var ok: [2 + 2 + 34 + 18]u8 = undefined;
    ok[0] = 0x08;
    ok[1] = 0;
    @memcpy(ok[2..], raw[11..]);
    const m = try wire.Message.decode(&ok);
    try testing.expectEqual(@as(u32, 0), m.n);
}

test "audit: Message.decode wants a ciphertext that is a multiple of 16" {
    for ([_]usize{ 8, 24, 40 }) |n| {
        const ct: [48]u8 = @splat(1);
        const m: wire.Message = .{ .n = 1, .pn = 0, .dh_pub = @splat(2), .ciphertext = ct[0..n] };
        const b = try m.encode(gpa);
        defer gpa.free(b);
        try testing.expectError(error.InvalidMessage, wire.Message.decode(b));
    }
    const ct: [48]u8 = @splat(1);
    for ([_]usize{ 16, 32, 48 }) |n| {
        const m: wire.Message = .{ .n = 1, .pn = 0, .dh_pub = @splat(2), .ciphertext = ct[0..n] };
        const b = try m.encode(gpa);
        defer gpa.free(b);
        _ = try wire.Message.decode(b);
    }
}

test "audit: Message size limit, encode and decode, at the boundary and one block beyond" {
    const max = wire.max_message_length;
    // encode: n = pn = 0 -> 42 + len bytes
    const ct = try gpa.alloc(u8, max);
    defer gpa.free(ct);
    @memset(ct, 0xAB);
    const at: wire.Message = .{ .n = 0, .pn = 0, .dh_pub = @splat(1), .ciphertext = ct[0 .. max - 42] };
    try testing.expectEqual(max, at.encodedLength());
    const b = try at.encode(gpa);
    gpa.free(b);
    const over: wire.Message = .{ .n = 0, .pn = 0, .dh_pub = @splat(1), .ciphertext = ct[0 .. max - 41] };
    try testing.expectError(error.MessageTooLong, over.encode(gpa));
    // decode: n of three bytes and pn of five bytes make 48 + len, a multiple of 16 for len = max - 48
    const dec: wire.Message = .{ .n = 16384, .pn = 0xFFFF_FFFF, .dh_pub = @splat(1), .ciphertext = ct[0 .. max - 48] };
    try testing.expectEqual(max, dec.encodedLength());
    const exact = try dec.encode(gpa);
    defer gpa.free(exact);
    const back = try wire.Message.decode(exact);
    try testing.expectEqual(@as(u32, 16384), back.n);
    // one block beyond: encode refuses, so build it with macInput (no bound)
    const longer = try wire.macInput(gpa, .{ .dh = @splat(1), .pn = 0xFFFF_FFFF, .n = 16384 }, ct[0 .. max - 32]);
    defer gpa.free(longer);
    try testing.expect(longer.len > max);
    try testing.expectError(error.MessageTooLong, wire.Message.decode(longer));
}

test "audit: AuthenticatedMessage size limit, encode and decode" {
    const max = wire.max_message_length;
    const inner = try gpa.alloc(u8, max);
    defer gpa.free(inner);
    @memset(inner, 0x42);
    // 18 (mac field) + 1 + 3 + len
    const at: wire.AuthenticatedMessage = .{ .mac = @splat(1), .message = inner[0 .. max - 22] };
    try testing.expectEqual(max, at.encodedLength());
    const b = try at.encode(gpa);
    defer gpa.free(b);
    const back = try wire.AuthenticatedMessage.decode(b);
    try testing.expectEqual(max - 22, back.message.len);
    const over: wire.AuthenticatedMessage = .{ .mac = @splat(1), .message = inner[0 .. max - 21] };
    try testing.expectError(error.MessageTooLong, over.encode(gpa));
    // decode beyond the limit, built by hand
    const raw = try gpa.alloc(u8, max + 1);
    defer gpa.free(raw);
    raw[0] = 0x0A;
    raw[1] = 16;
    @memset(raw[2..18], 1);
    raw[18] = 0x12;
    const n = putVar(raw[19..], max - 22 + 1);
    try testing.expectEqual(@as(usize, 3), n);
    @memset(raw[22..], 0x42);
    try testing.expectError(error.MessageTooLong, wire.AuthenticatedMessage.decode(raw));
}

test "audit: KeyExchange size limit, encode and decode, and a trailing byte" {
    const max = wire.max_message_length;
    const inner = try gpa.alloc(u8, max);
    defer gpa.free(inner);
    @memset(inner, 0x42);
    // pk_id = spk_id = 1: 98 + len
    const at: wire.KeyExchange = .{ .pk_id = 1, .spk_id = 1, .ik = @splat(3), .ek = @splat(4), .message = .{ .mac = @splat(1), .message = inner[0 .. max - 98] } };
    try testing.expectEqual(max, at.encodedLength());
    const b = try at.encode(gpa);
    defer gpa.free(b);
    const back = try wire.KeyExchange.decode(b);
    try testing.expectEqual(max - 98, back.message.message.len);
    var over = at;
    over.message.message = inner[0 .. max - 97];
    try testing.expectError(error.MessageTooLong, over.encode(gpa));
    // beyond the limit on decode: the same bytes with the inner message one longer, written by hand
    const am = try (wire.AuthenticatedMessage{ .mac = @splat(1), .message = inner[0 .. max - 97] }).encode(gpa);
    defer gpa.free(am);
    const raw = try gpa.alloc(u8, max + 1);
    defer gpa.free(raw);
    var p: usize = 0;
    @memcpy(raw[0..4], &[_]u8{ 0x08, 1, 0x10, 1 });
    p += 4;
    raw[p] = 0x1A;
    raw[p + 1] = 32;
    @memset(raw[p + 2 ..][0..32], 3);
    p += 34;
    raw[p] = 0x22;
    raw[p + 1] = 32;
    @memset(raw[p + 2 ..][0..32], 4);
    p += 34;
    raw[p] = 0x2A;
    p += 1;
    p += putVar(raw[p..], am.len);
    @memcpy(raw[p..][0..am.len], am);
    p += am.len;
    try testing.expectEqual(max + 1, p);
    try testing.expectError(error.MessageTooLong, wire.KeyExchange.decode(raw));
    // a trailing byte after a complete key exchange
    const small: wire.KeyExchange = .{ .pk_id = 5, .spk_id = 6, .ik = @splat(3), .ek = @splat(4), .message = .{ .mac = @splat(1), .message = inner[0..16] } };
    const sb = try small.encode(gpa);
    defer gpa.free(sb);
    const longer = try gpa.alloc(u8, sb.len + 1);
    defer gpa.free(longer);
    @memcpy(longer[0..sb.len], sb);
    longer[sb.len] = 0;
    try testing.expectError(error.InvalidMessage, wire.KeyExchange.decode(longer));
}

// ── wipes that only an optimised build can observe ──────────────────────

/// Copy of the struct's bytes through a volatile pointer: after `deinit` (`self.* = undefined`) an
/// optimised build may drop the store and the loads that follow, but not a volatile read.
fn bytesOf(comptime T: type, p: *const T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    const v: [*]const volatile u8 = @ptrCast(p);
    for (&out, 0..) |*b, i| b.* = v[i];
    return out;
}

test "audit: deinit leaves none of the device's signed-prekey secrets in the struct" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    try d.rotateSignedPreKey(io, 1);
    const cur = d.spk.key_pair.secret_key;
    const old = d.old_spk.?.key_pair.secret_key;
    d.deinit(gpa);
    const after = bytesOf(Device, &d);
    for ([_]*const [32]u8{ &cur, &old }) |secret| {
        try testing.expect(std.mem.indexOf(u8, &after, secret) == null);
    }
}

// ── wave 3 (2026-12-08): label signatures and the heartbeat rule ────────
// Expected values from XEP-0384 5.3.1 (labelsig) and 6 (heartbeat at counter 53).

test "verifyLabel: honest signature passes; other label, key, signature or a non-point key fails" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    var other: Device = undefined;
    Device.init(io, 1, &other);
    defer other.deinit(gpa);
    const label = "Laptop \u{1F4BB} kitchen";
    const sig = d.signLabel(label);
    try testing.expect(Device.verifyLabel(d.identityKey(), label, sig));
    try testing.expect(Device.verifyLabel(d.identityKey(), "", d.signLabel("")));
    try testing.expect(!Device.verifyLabel(d.identityKey(), "Laptop \u{1F4BB} kitcheN", sig));
    try testing.expect(!Device.verifyLabel(other.identityKey(), label, sig));
    try testing.expect(!Device.verifyLabel(d.identityKey(), label, other.signLabel(label)));
    for (0..64) |i| {
        var bad = sig;
        bad[i] ^= 0x01;
        try testing.expect(!Device.verifyLabel(d.identityKey(), label, bad));
    }
    // y = p - 1 = 2^255 - 20 (sign bit clear) is the point (0, -1) of order 2: a small-order key.
    var small: [32]u8 = @splat(0xff);
    small[0] = 0xec;
    small[31] = 0x7f;
    try testing.expect(!Device.verifyLabel(small, label, sig));
    // The all-zero signature (R = 0, s = 0) never verifies.
    try testing.expect(!Device.verifyLabel(d.identityKey(), label, @splat(0)));
}

test "verifyLabel: a signature whose R is the identity point is refused" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(gpa);
    // R = the identity (y = 1), s = 0: the strict rules refuse a small-order R whatever the key.
    var sig: [64]u8 = @splat(0);
    sig[0] = 1;
    try testing.expect(!Device.verifyLabel(d.identityKey(), "x", sig));
}

const HeartbeatPair = struct {
    p: Pair,
    sb: Session,

    fn deinit(h: *HeartbeatPair) void {
        h.sb.deinit(gpa);
        h.p.deinit();
    }
};

/// Alice -> Bob key exchange (counter 0), Bob builds his passive session from it.
fn heartbeatSetup(io: std.Io, out: *HeartbeatPair) !void {
    try setup(io, &out.p);
    errdefer out.p.deinit();
    const kx = try out.p.sa.encrypt(gpa, "hello");
    defer gpa.free(kx.bytes);
    try testing.expect(kx.key_exchange);
    gpa.free(try Session.initPassive(&out.p.bob, gpa, kx.bytes, io, &out.sb));
}

test "heartbeat: none for a key exchange at counter 0 or for counters >= 53 on a known chain" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var h: HeartbeatPair = undefined;
    try heartbeatSetup(io, &h);
    defer h.deinit();
    try testing.expect(!h.sb.heartbeatDue());
    try testing.expect(!h.p.sa.heartbeatDue());
    // Alice's counters 1..60 on the chain Bob already knows: not the first message for that key.
    for (1..61) |_| {
        const m = try h.p.sa.encrypt(gpa, "more");
        defer gpa.free(m.bytes);
        gpa.free(try Session.decryptKeyExchange(&h.sb, gpa, m.bytes, io));
        try testing.expect(!h.sb.heartbeatDue());
    }
    try testing.expectEqual(@as(?u32, 61), h.sb.receivingChainLength());
}

/// Bob sends `count` messages on a fresh sending chain (counters 0..count-1); the caller frees them.
fn bobSends(h: *HeartbeatPair, count: usize, out: [][]u8) !void {
    for (out[0..count]) |*slot| {
        const m = try h.sb.encrypt(gpa, "from bob");
        try testing.expect(!m.key_exchange);
        slot.* = m.bytes;
    }
}

test "heartbeat: first message of a new ratchet key at counter 53 sets it, 52 does not" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{ 52, 53 }) |first| {
        var h: HeartbeatPair = undefined;
        try heartbeatSetup(io, &h);
        defer h.deinit();
        var msgs: [first + 1][]u8 = undefined;
        try bobSends(&h, first + 1, &msgs);
        defer for (msgs) |m| gpa.free(m);
        // Alice receives Bob's chain out of order: counter `first` arrives first.
        gpa.free(try h.p.sa.decrypt(gpa, msgs[first], io));
        try testing.expectEqual(first >= Session.heartbeat_counter, h.p.sa.heartbeatDue());
        // The skipped messages of the same key follow; they never set nor clear the flag.
        for (msgs[0..first]) |m| {
            gpa.free(try h.p.sa.decrypt(gpa, m, io));
            try testing.expectEqual(first >= Session.heartbeat_counter, h.p.sa.heartbeatDue());
        }
    }
}

test "heartbeat: survives toBytes/fromBytes, cleared by the next encrypt, not by a failed decrypt" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var h: HeartbeatPair = undefined;
    try heartbeatSetup(io, &h);
    defer h.deinit();
    var msgs: [60][]u8 = undefined;
    try bobSends(&h, 60, &msgs);
    defer for (msgs) |m| gpa.free(m);
    gpa.free(try h.p.sa.decrypt(gpa, msgs[59], io));
    try testing.expect(h.p.sa.heartbeatDue());
    // a damaged message changes nothing
    {
        const dmg = try gpa.dupe(u8, msgs[10]);
        defer gpa.free(dmg);
        dmg[dmg.len - 1] ^= 1;
        if (h.p.sa.decrypt(gpa, dmg, io)) |pt| {
            gpa.free(pt);
            return error.TestUnexpectedResult;
        } else |_| {}
        try testing.expect(h.p.sa.heartbeatDue());
    }
    // persisted in bit 1 of the flags byte, next to `confirmed` (bit 0)
    const buf = try gpa.alloc(u8, h.p.sa.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const enc = try h.p.sa.toBytes(buf);
    try testing.expectEqual(@as(u8, 3), enc[2]);
    var back: Session = undefined;
    try Session.fromBytes(gpa, enc, &back);
    defer back.deinit(gpa);
    try testing.expect(back.heartbeatDue());
    try testing.expect(back.confirmed);
    // the heartbeat itself: an empty OMEMO message; Bob reads it as such and owes nothing
    const hb = try back.encrypt(gpa, &payload.empty_key_material);
    defer gpa.free(hb.bytes);
    try testing.expect(!back.heartbeatDue());
    try testing.expect(!hb.key_exchange);
    const got = try h.sb.decrypt(gpa, hb.bytes, io);
    defer gpa.free(got);
    try testing.expectEqualSlices(u8, &payload.empty_key_material, got);
    try testing.expect(!h.sb.heartbeatDue());
    const enc2 = try back.toBytes(buf);
    try testing.expectEqual(@as(u8, 1), enc2[2]);
}

test "heartbeat: a fresh active session owes none" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pair = undefined;
    try setup(io, &p);
    defer p.deinit();
    try testing.expect(!p.sa.heartbeatDue());
}

test "heartbeat: fromBytes reads the flags byte as bit 0 confirmed, bit 1 heartbeat_due" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var h: HeartbeatPair = undefined;
    try heartbeatSetup(io, &h);
    defer h.deinit();
    const buf = try gpa.alloc(u8, h.sb.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const enc = try h.sb.toBytes(buf);
    // flags byte (layout documented on `Session.toBytes`): every value 0..3 reads back bit by bit
    for ([_]u8{ 0, 1, 2, 3 }) |flags| {
        enc[2] = flags;
        var back: Session = undefined;
        try Session.fromBytes(gpa, enc, &back);
        defer back.deinit(gpa);
        try testing.expectEqual(flags & 1 != 0, back.confirmed);
        try testing.expectEqual(flags & 2 != 0, back.heartbeatDue());
    }
}
