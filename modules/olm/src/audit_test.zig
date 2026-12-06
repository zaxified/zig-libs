// SPDX-License-Identifier: MIT
//! Tests added by the 2026-12-06 whole-module mutation audit: each one closes a
//! survivor of the first schemata run (boundaries of the strict decoders, the
//! key-list bookkeeping, the 3DH key schedule against its spec formula, the
//! codec refusals). Expected values come from the Olm spec / vodozemac rules
//! (HKDF-SHA256 over the three DH outputs, canonical wire layout, the limits in
//! the file comments), never from running the code under test.

const std = @import("std");
const testing = std.testing;
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const wire = @import("wire.zig");

const Account = account_mod.Account;
const Session = session_mod.Session;
const X25519 = std.crypto.dh.X25519;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const a = testing.allocator;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(a, .{});
}

// ── account: key list ───────────────────────────────────────────────────

test "audit: overflowing the stored one-time keys evicts the oldest ones, in id order" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, account_mod.max_stored_one_time_keys);
    defer g.deinit(a);
    try testing.expectEqual(@as(usize, 0), g.removed.len);
    const un = try acc.unpublishedOneTimeKeys(a);
    defer a.free(un);
    try testing.expectEqual(account_mod.max_stored_one_time_keys, un.len);
    for (un, g.created) |u, c| try testing.expectEqualSlices(u8, &c, &u);
    const more = try acc.generateOneTimeKeys(a, io, 7);
    defer more.deinit(a);
    // vodozemac forgets the lowest ids first: exactly the first seven keys, in order.
    try testing.expectEqual(@as(usize, 7), more.removed.len);
    for (more.removed, g.created[0..7]) |r, c| try testing.expectEqualSlices(u8, &c, &r);
    try testing.expectEqual(account_mod.max_stored_one_time_keys, acc.storedOneTimeKeyCount());
    for (acc.one_time_keys.items, 7..) |k, id| try testing.expectEqual(@as(u64, id), k.id);
    try testing.expectEqualSlices(u8, &g.created[7], &acc.one_time_keys.items[0].public);
    try testing.expectEqualSlices(u8, &more.created[6], &acc.one_time_keys.items[account_mod.max_stored_one_time_keys - 1].public);
}

test "audit: one-time key list grown in small steps keeps its allocation consistent" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    for ([_]usize{ 10, 1, 1, 1, 1, 1, 1, 1 }) |n| {
        const g = try acc.generateOneTimeKeys(a, io, n);
        g.deinit(a);
    }
    try testing.expectEqual(@as(usize, 17), acc.storedOneTimeKeyCount());
    try testing.expect(acc.one_time_keys.capacity >= 17);
    for (acc.one_time_keys.items, 0..) |k, i| try testing.expectEqual(@as(u64, i), k.id);
}

test "audit: published flags of one-time and fallback keys" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 3);
    defer g.deinit(a);
    const un = try acc.unpublishedOneTimeKeys(a);
    defer a.free(un);
    try testing.expectEqual(@as(usize, 3), un.len);
    for (un, g.created) |u, c| try testing.expectEqualSlices(u8, &c, &u);
    try testing.expect(acc.unpublishedFallbackKey() == null);
    _ = acc.generateFallbackKey(io);
    try testing.expectEqualSlices(u8, &acc.fallback.?.public, &acc.unpublishedFallbackKey().?);
    try testing.expect(!acc.fallback.?.published);
    acc.markKeysAsPublished();
    try testing.expect(acc.unpublishedFallbackKey() == null);
    try testing.expect(acc.fallback.?.published);
    for (acc.one_time_keys.items) |k| try testing.expect(k.published);
    // a new current key is unpublished again; the previous one keeps its flag
    _ = acc.generateFallbackKey(io);
    try testing.expect(acc.unpublishedFallbackKey() != null);
    try testing.expect(acc.previous_fallback.?.published);
}

test "audit: findOneTimeSecret reaches the previous fallback key; removeOneTimeKey only removes one-time keys" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 4);
    defer g.deinit(a);
    _ = acc.generateFallbackKey(io);
    const f1 = acc.fallback.?;
    _ = acc.generateFallbackKey(io);
    const f2 = acc.fallback.?;
    try testing.expectEqualSlices(u8, &f1.secret, acc.findOneTimeSecret(&f1.public).?);
    try testing.expectEqualSlices(u8, &f2.secret, acc.findOneTimeSecret(&f2.public).?);
    // a fallback key is never removed this way
    try testing.expect(!acc.removeOneTimeKey(&f1.public));
    try testing.expect(!acc.removeOneTimeKey(&f2.public));
    try testing.expect(acc.findOneTimeSecret(&f1.public) != null);
    // a one-time key: removed once, then unknown
    const target = g.created[1];
    try testing.expect(acc.findOneTimeSecret(&target) != null);
    try testing.expect(acc.removeOneTimeKey(&target));
    try testing.expect(acc.findOneTimeSecret(&target) == null);
    try testing.expect(!acc.removeOneTimeKey(&target));
    try testing.expectEqual(@as(usize, 3), acc.storedOneTimeKeyCount());
    // the slot the list vacated holds no key material
    const tail = std.mem.asBytes(&acc.one_time_keys.allocatedSlice()[acc.one_time_keys.items.len]);
    for (tail) |b| try testing.expectEqual(@as(u8, 0), b);
    _ = acc.forgetFallbackKey();
    try testing.expect(acc.findOneTimeSecret(&f1.public) == null);
    try testing.expect(acc.findOneTimeSecret(&f2.public) != null);
}

test "audit: a dropped or forgotten fallback key leaves no secret in the account" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    _ = acc.generateFallbackKey(io);
    _ = acc.generateFallbackKey(io);
    const prev_secret = acc.previous_fallback.?.secret;
    try testing.expect(acc.forgetFallbackKey());
    try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(&acc), &prev_secret) == null);
}

test "audit: generating a fallback key over a stored previous-only state wipes the dropped secret" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    // A state with only a previous fallback key (flags = 2) can only come from the codec.
    const enc = try forge(10, &.{}, 5, 2, &.{.{ .id = 1, .tag = 77 }});
    defer a.free(enc);
    var acc: Account = undefined;
    try Account.fromBytes(a, enc, &acc);
    defer acc.deinit(a);
    try testing.expect(acc.fallback == null and acc.previous_fallback != null);
    const old = acc.previous_fallback.?;
    const dropped = acc.generateFallbackKey(io);
    try testing.expectEqualSlices(u8, &old.public, &dropped.?);
    try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(&acc), &old.secret) == null);
}

// ── account: codec ──────────────────────────────────────────────────────

const Ent = struct { id: u64, tag: u64, published: u8 = 0 };

fn putEnt(out: []u8, e: Ent) void {
    std.mem.writeInt(u64, out[0..8], e.id, .little);
    @memset(out[8..40], 0);
    std.mem.writeInt(u64, out[16..24], e.tag, .little); // clear of the clamped bits: distinct tags, distinct public keys
    out[40] = e.published;
}

/// Account bytes in the documented layout (account.zig `toBytes`), built by hand.
fn forge(next_id: u64, otks: []const Ent, next_fb: u64, flags: u8, fbs: []const Ent) ![]u8 {
    const out = try a.alloc(u8, 77 + otks.len * 41 + 9 + fbs.len * 41);
    out[0] = 1;
    @memset(out[1..33], 1);
    @memset(out[33..65], 2);
    std.mem.writeInt(u64, out[65..73], next_id, .little);
    std.mem.writeInt(u32, out[73..77], @intCast(otks.len), .little);
    var p: usize = 77;
    for (otks) |e| {
        putEnt(out[p..], e);
        p += 41;
    }
    std.mem.writeInt(u64, out[p..][0..8], next_fb, .little);
    out[p + 8] = flags;
    p += 9;
    for (fbs) |e| {
        putEnt(out[p..], e);
        p += 41;
    }
    return out;
}

fn expectAccountRefused(bytes: []const u8) !void {
    var r: Account = undefined;
    if (Account.fromBytes(a, bytes, &r)) |_| {
        r.deinit(a);
        return error.AccountAccepted;
    } else |err| try testing.expectEqual(error.InvalidAccount, err);
}

test "audit: account codec accepts exactly max_stored_one_time_keys entries and no more" {
    const n = account_mod.max_stored_one_time_keys;
    const ents = try a.alloc(Ent, n + 1);
    defer a.free(ents);
    for (ents, 0..) |*e, i| e.* = .{ .id = i, .tag = i + 1 };
    {
        const enc = try forge(n + 10, ents[0..n], 0, 0, &.{});
        defer a.free(enc);
        var acc: Account = undefined;
        try Account.fromBytes(a, enc, &acc);
        defer acc.deinit(a);
        try testing.expectEqual(n, acc.storedOneTimeKeyCount());
        var buf = try a.alloc(u8, acc.encodedLength());
        defer a.free(buf);
        try testing.expectEqualSlices(u8, enc, try acc.toBytes(buf[0..]));
    }
    {
        const enc = try forge(n + 10, ents[0 .. n + 1], 0, 0, &.{});
        defer a.free(enc);
        try expectAccountRefused(enc);
    }
}

test "audit: account codec refuses reserved flag bits, id disorder, id overflow, duplicate keys, published bytes above 1" {
    // baseline: valid
    {
        const enc = try forge(10, &.{ .{ .id = 2, .tag = 1 }, .{ .id = 5, .tag = 2, .published = 1 } }, 3, 3, &.{ .{ .id = 1, .tag = 3 }, .{ .id = 0, .tag = 4 } });
        defer a.free(enc);
        var acc: Account = undefined;
        try Account.fromBytes(a, enc, &acc);
        acc.deinit(a);
    }
    const base = [_]Ent{ .{ .id = 0, .tag = 1 }, .{ .id = 1, .tag = 2 } };
    // reserved flag bits (flags 4 selects no entry, so only the mask refuses it)
    const fb_pool = [_]Ent{ .{ .id = 0, .tag = 3 }, .{ .id = 1, .tag = 4 } };
    for ([_]u8{ 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xfc, 0xff, 0x05, 0x86 }) |flags| {
        const nfb: usize = (flags & 1) + (flags >> 1 & 1);
        const enc = try forge(10, &base, 2, flags, fb_pool[0..nfb]);
        defer a.free(enc);
        try expectAccountRefused(enc);
    }
    const Case = struct { next: u64, ents: []const Ent };
    const cases = [_]Case{
        .{ .next = 10, .ents = &.{ .{ .id = 3, .tag = 1 }, .{ .id = 3, .tag = 2 } } }, // equal ids
        .{ .next = 10, .ents = &.{ .{ .id = 5, .tag = 1 }, .{ .id = 3, .tag = 2 } } }, // descending
        .{ .next = 10, .ents = &.{ .{ .id = 3, .tag = 1 }, .{ .id = 10, .tag = 2 } } }, // id == next_key_id
        .{ .next = 10, .ents = &.{ .{ .id = 3, .tag = 1 }, .{ .id = 11, .tag = 2 } } }, // id > next_key_id
        .{ .next = 10, .ents = &.{ .{ .id = 3, .tag = 1 }, .{ .id = 4, .tag = 1 } } }, // same secret, same public key
        .{ .next = 10, .ents = &.{.{ .id = 3, .tag = 1, .published = 2 }} }, // published byte 2
    };
    for (cases) |c| {
        const enc = try forge(c.next, c.ents, 0, 0, &.{});
        defer a.free(enc);
        try expectAccountRefused(enc);
    }
    // the same ids in order are fine (the refusals above are not an artefact of the helper)
    const ok = try forge(10, &.{ .{ .id = 3, .tag = 1 }, .{ .id = 9, .tag = 2 } }, 0, 0, &.{});
    defer a.free(ok);
    var acc: Account = undefined;
    try Account.fromBytes(a, ok, &acc);
    acc.deinit(a);
}

test "audit: toBytes into a buffer that is too small is NoSpaceLeft, an exact buffer works" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    defer acc.deinit(a);
    const g = try acc.generateOneTimeKeys(a, io, 2);
    g.deinit(a);
    const need = acc.encodedLength();
    const buf = try a.alloc(u8, need);
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    try testing.expectError(error.NoSpaceLeft, acc.toBytes(buf[0..10]));
    try testing.expectError(error.NoSpaceLeft, acc.toBytes(buf[0 .. need - 1]));
    try testing.expectEqual(need, (try acc.toBytes(buf)).len);
}

test "audit: keyFromBase64 takes 43 characters, or 43 plus one padding character, nothing else" {
    const key: [32]u8 = @splat(0x5a);
    var b: [43]u8 = undefined;
    account_mod.keyToBase64(&key, &b);
    try testing.expectEqualSlices(u8, &key, &(try account_mod.keyFromBase64(&b)));
    var padded: [44]u8 = undefined;
    @memcpy(padded[0..43], &b);
    padded[43] = '=';
    try testing.expectEqualSlices(u8, &key, &(try account_mod.keyFromBase64(&padded)));
    var junk = padded;
    junk[43] = 'A';
    try testing.expectError(error.InvalidKey, account_mod.keyFromBase64(&junk));
    try testing.expectError(error.InvalidKey, account_mod.keyFromBase64(b[0..42]));
    try testing.expectError(error.InvalidKey, account_mod.keyFromBase64(""));
}

// ── session ─────────────────────────────────────────────────────────────

/// Bob with one fallback key (never consumed), Alice with an outbound session on it; nothing sent yet.
fn outboundOnFallback(io: std.Io, alice: *Account, bob: *Account, s: *Session) !void {
    Account.init(io, alice);
    Account.init(io, bob);
    _ = bob.generateFallbackKey(io);
    const key = bob.fallback.?.public;
    try Session.initOutbound(alice, &bob.identity.public_key, &key, io, s);
}

test "audit: the 3DH root and chain keys are HKDF-SHA256(0, DH1 || DH2 || DH3, \"OLM_ROOT\")" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var alice: Account = undefined;
    var bob: Account = undefined;
    var s: Session = undefined;
    try outboundOnFallback(io, &alice, &bob, &s);
    defer {
        s.deinit(a);
        alice.deinit(a);
        bob.deinit(a);
    }
    // Olm spec / vodozemac: S = ECDH(I_A, E_B) || ECDH(E_A, I_B) || ECDH(E_A, E_B), computed here from
    // Bob's secrets and Alice's public keys (ECDH is symmetric).
    const otk_secret = bob.fallback.?.secret;
    var shared: [96]u8 = undefined;
    shared[0..32].* = try X25519.scalarmult(otk_secret, alice.identity.public_key);
    shared[32..64].* = try X25519.scalarmult(bob.identity.secret_key, s.keys.base_key);
    shared[64..96].* = try X25519.scalarmult(otk_secret, s.keys.base_key);
    const prk = HkdfSha256.extract(&[_]u8{0}, &shared);
    var okm: [64]u8 = undefined;
    HkdfSha256.expand(&okm, "OLM_ROOT", prk);
    try testing.expectEqualSlices(u8, okm[0..32], &s.ratchet.rk);
    try testing.expectEqualSlices(u8, okm[32..64], &s.ratchet.cks.?);
}

test "audit: matches needs all three keys" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var alice: Account = undefined;
    var bob: Account = undefined;
    var s: Session = undefined;
    try outboundOnFallback(io, &alice, &bob, &s);
    defer {
        s.deinit(a);
        alice.deinit(a);
        bob.deinit(a);
    }
    var m = try s.encrypt(a, "hi");
    defer m.deinit(a);
    try testing.expect(s.matches(&m.prekey));
    var p1 = m.prekey;
    p1.identity_key[0] ^= 1;
    try testing.expect(!s.matches(&p1));
    var p2 = m.prekey;
    p2.base_key[0] ^= 1;
    try testing.expect(!s.matches(&p2));
    var p3 = m.prekey;
    p3.one_time_key[0] ^= 1;
    try testing.expect(!s.matches(&p3));
}

test "audit: encrypt accepts max_message_length - 256 bytes of plaintext and refuses one more" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var alice: Account = undefined;
    var bob: Account = undefined;
    var s: Session = undefined;
    try outboundOnFallback(io, &alice, &bob, &s);
    defer {
        s.deinit(a);
        alice.deinit(a);
        bob.deinit(a);
    }
    const limit = wire.max_message_length - 256;
    const pt = try a.alloc(u8, limit + 1);
    defer a.free(pt);
    @memset(pt, 'x');
    try testing.expectError(error.MessageTooLong, s.encrypt(a, pt));
    var m = try s.encrypt(a, pt[0..limit]);
    defer m.deinit(a);
    const bytes = try m.encode(a);
    defer a.free(bytes);
    try testing.expect(bytes.len <= wire.max_message_length);
}

test "audit: session codec refuses a changed version and a buffer shorter than the header" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var alice: Account = undefined;
    var bob: Account = undefined;
    var s: Session = undefined;
    try outboundOnFallback(io, &alice, &bob, &s);
    defer {
        s.deinit(a);
        alice.deinit(a);
        bob.deinit(a);
    }
    const buf = try a.alloc(u8, s.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    const enc = try s.toBytes(buf);
    try testing.expectError(error.NoSpaceLeft, s.toBytes(buf[0..50]));
    try testing.expectError(error.NoSpaceLeft, s.toBytes(buf[0..96]));
    const dmg = try a.dupe(u8, enc);
    defer a.free(dmg);
    var r: Session = undefined;
    for ([_]u8{ 0, 2, 255 }) |v| {
        dmg[0] = v;
        try testing.expectError(error.InvalidSession, Session.fromBytes(a, dmg, &r));
    }
}

// ── wire ────────────────────────────────────────────────────────────────

fn rawMessage(index: u32, ct: []const u8, mac: [8]u8) ![]u8 {
    // The canonical layout of olm.md, written without `wire.zig`'s own encoder's size bound.
    const body = try wire.macInput(a, .{ .dh = @splat(9), .pn = 0, .n = index }, ct);
    defer a.free(body);
    const out = try a.alloc(u8, body.len + 8);
    @memcpy(out[0..body.len], body);
    @memcpy(out[body.len..], &mac);
    return out;
}

test "audit: Message round trip with a long ciphertext and the largest index" {
    const ct = try a.alloc(u8, 304); // length varint of two bytes
    defer a.free(ct);
    for (ct, 0..) |*b, i| b.* = @truncate(i);
    const m: wire.Message = .{ .ratchet_key = @splat(7), .index = std.math.maxInt(u32), .ciphertext = ct, .mac = @splat(3) };
    const bytes = try m.encode(a);
    defer a.free(bytes);
    try testing.expectEqual(m.encodedLength(), bytes.len);
    const back = try wire.Message.decode(a, bytes);
    defer back.deinit(a);
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), back.index);
    try testing.expectEqualSlices(u8, ct, back.ciphertext);
    // the MAC input is the message less its MAC
    const mi = try wire.macInput(a, .{ .dh = m.ratchet_key, .pn = 0, .n = m.index }, ct);
    defer a.free(mi);
    try testing.expectEqualSlices(u8, mi, bytes[0 .. bytes.len - 8]);
}

test "audit: a ciphertext that is empty or not a multiple of 16 is refused by Message.decode" {
    const ct: [32]u8 = @splat(1);
    for ([_]usize{ 0, 1, 15, 17, 31 }) |n| {
        const raw = try rawMessage(1, ct[0..n], @splat(0));
        defer a.free(raw);
        try testing.expectError(error.InvalidMessage, wire.Message.decode(a, raw));
    }
    const ok = try rawMessage(1, ct[0..32], @splat(0));
    defer a.free(ok);
    const back = try wire.Message.decode(a, ok);
    back.deinit(a);
}

test "audit: Message size limit: encode stops after max_message_length, decode before max + 1" {
    // total = 1 + 2 + 32 + 1 + 1 (index 0) + 1 + 3 (length varint) + len + 8 = len + 49
    const exact = wire.max_message_length - 49;
    const ct = try a.alloc(u8, exact + 1);
    defer a.free(ct);
    @memset(ct, 0xAB);
    const at_limit: wire.Message = .{ .ratchet_key = @splat(7), .index = 0, .ciphertext = ct[0..exact], .mac = @splat(3) };
    try testing.expectEqual(wire.max_message_length, at_limit.encodedLength());
    const bytes = try at_limit.encode(a);
    a.free(bytes);
    const over: wire.Message = .{ .ratchet_key = @splat(7), .index = 0, .ciphertext = ct, .mac = @splat(3) };
    try testing.expectError(error.MessageTooLong, over.encode(a));
    // decode: a canonical message longer than the limit (ciphertext a multiple of 16)
    const big = try a.alloc(u8, wire.max_message_length);
    defer a.free(big);
    @memset(big, 0x11);
    const raw = try rawMessage(0, big, @splat(0));
    defer a.free(raw);
    try testing.expect(raw.len > wire.max_message_length);
    try testing.expectError(error.MessageTooLong, wire.Message.decode(a, raw));
}

fn craftPreKey(inner: []const u8) ![]u8 {
    var hdr: [1 + 3 * 34 + 1 + 5]u8 = undefined;
    var p: usize = 0;
    hdr[p] = 3;
    p += 1;
    for ([_]u8{ 0x0A, 0x12, 0x1A }) |tag| {
        hdr[p] = tag;
        hdr[p + 1] = 32;
        @memset(hdr[p + 2 ..][0..32], tag);
        p += 34;
    }
    hdr[p] = 0x22;
    p += 1;
    var x: u64 = inner.len;
    while (x >= 0x80) : (x >>= 7) {
        hdr[p] = @as(u8, @truncate(x)) | 0x80;
        p += 1;
    }
    hdr[p] = @truncate(x);
    p += 1;
    const out = try a.alloc(u8, p + inner.len);
    @memcpy(out[0..p], hdr[0..p]);
    @memcpy(out[p..], inner);
    return out;
}

test "audit: PreKeyMessage size limits, encode and decode, at and beyond the boundary" {
    // encode: total = 1 + 102 + 1 + 3 + inner, inner = len + 49 (index 0)
    const encode_len = wire.max_message_length - 156;
    const ct = try a.alloc(u8, encode_len + 1);
    defer a.free(ct);
    @memset(ct, 0x42);
    var pk: wire.PreKeyMessage = .{
        .one_time_key = @splat(1),
        .base_key = @splat(2),
        .identity_key = @splat(3),
        .message = .{ .ratchet_key = @splat(4), .index = 0, .ciphertext = ct[0..encode_len], .mac = @splat(5) },
    };
    const exact = try pk.encode(a);
    try testing.expectEqual(wire.max_message_length, exact.len);
    a.free(exact);
    pk.message.ciphertext = ct;
    try testing.expectError(error.MessageTooLong, pk.encode(a));

    // decode: the largest canonical pre-key message (index with a five-byte varint, ciphertext % 16 == 0)
    // is exactly max_message_length long: total = 107 + (53 + len)
    const dlen = wire.max_message_length - 160;
    try testing.expectEqual(@as(usize, 0), dlen % 16);
    const big = try a.alloc(u8, dlen + 16);
    defer a.free(big);
    @memset(big, 0x24);
    const at_limit: wire.Message = .{ .ratchet_key = @splat(6), .index = std.math.maxInt(u32), .ciphertext = big[0..dlen], .mac = @splat(7) };
    const inner = try at_limit.encode(a);
    defer a.free(inner);
    const raw = try craftPreKey(inner);
    defer a.free(raw);
    try testing.expectEqual(wire.max_message_length, raw.len);
    const back = try wire.PreKeyMessage.decode(a, raw);
    back.deinit(a);
    // one block more is over the limit
    const over: wire.Message = .{ .ratchet_key = @splat(6), .index = std.math.maxInt(u32), .ciphertext = big, .mac = @splat(7) };
    const inner2 = try over.encode(a);
    defer a.free(inner2);
    const raw2 = try craftPreKey(inner2);
    defer a.free(raw2);
    try testing.expect(raw2.len > wire.max_message_length);
    try testing.expectError(error.MessageTooLong, wire.PreKeyMessage.decode(a, raw2));
}

test "audit: the declared length of the inner message must match what follows" {
    const ct: [16]u8 = @splat(2);
    const m: wire.Message = .{ .ratchet_key = @splat(4), .index = 3, .ciphertext = @constCast(&ct), .mac = @splat(5) };
    const inner = try m.encode(a);
    defer a.free(inner);
    const raw = try craftPreKey(inner);
    defer a.free(raw);
    const back = try wire.PreKeyMessage.decode(a, raw);
    back.deinit(a);
    const len_at = 1 + 3 * 34 + 1;
    try testing.expectEqual(@as(u8, @intCast(inner.len)), raw[len_at]);
    for ([_]i8{ -1, 1 }) |d| {
        const dmg = try a.dupe(u8, raw);
        defer a.free(dmg);
        dmg[len_at] = @intCast(@as(i16, dmg[len_at]) + d);
        try testing.expectError(error.InvalidMessage, wire.PreKeyMessage.decode(a, dmg));
    }
}

test "audit: base64 text limit is 2 * max_message_length, and allocation failure stays OutOfMemory" {
    const limit = wire.max_message_length * 2;
    const text = try a.alloc(u8, limit + 1);
    defer a.free(text);
    @memset(text, '!');
    try testing.expectError(error.InvalidBase64, wire.OlmMessage.fromBase64(a, 1, text[0..limit]));
    try testing.expectError(error.MessageTooLong, wire.OlmMessage.fromBase64(a, 1, text));
    const ct: [16]u8 = @splat(2);
    const m: wire.OlmMessage = .{ .normal = .{ .ratchet_key = @splat(4), .index = 3, .ciphertext = @constCast(&ct), .mac = @splat(5) } };
    const b64 = try m.toBase64(a);
    defer a.free(b64);
    var fail_index: usize = 0;
    var saw_oom = false;
    while (fail_index < 6) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        if (wire.OlmMessage.fromBase64(fa.allocator(), 1, b64)) |ok| {
            ok.deinit(fa.allocator());
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            saw_oom = true;
        }
    }
    try testing.expect(saw_oom);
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

test "audit: deinit leaves none of the account's secret keys in the struct" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var acc: Account = undefined;
    Account.init(io, &acc);
    _ = acc.generateFallbackKey(io);
    _ = acc.generateFallbackKey(io);
    const identity = acc.identity.secret_key;
    const seed = acc.signing.secret_key.seed();
    const cur = acc.fallback.?.secret;
    const prev = acc.previous_fallback.?.secret;
    acc.deinit(a);
    const after = bytesOf(Account, &acc);
    for ([_]*const [32]u8{ &identity, &seed, &cur, &prev }) |secret| {
        try testing.expect(std.mem.indexOf(u8, &after, secret) == null);
    }
}
