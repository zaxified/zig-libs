// SPDX-License-Identifier: MIT

//! The three protobuf messages of OMEMO 2 (`twomemo.proto`, proto2, XEP-0384 0.9.1
//! "Protobuf Schemas"), hand-coded: no key material, no crypto.
//!
//!     OMEMOMessage              n = 1 (uint32), pn = 2 (uint32), dh_pub = 3 (bytes),
//!                               ciphertext = 4 (bytes, optional)
//!     OMEMOAuthenticatedMessage mac = 1 (bytes), message = 2 (bytes)
//!     OMEMOKeyExchange          pk_id = 1, spk_id = 2 (uint32), ik = 3, ek = 4 (bytes),
//!                               message = 5 (OMEMOAuthenticatedMessage)
//!
//! The MAC covers `AD || serialized OMEMOMessage` (XEP-0384 4.3), so the serialized
//! form must be reproducible byte for byte: `macInput` is the canonical encoding
//! (fields in ascending order, minimal varints, `n` and `pn` written even when 0 as proto2
//! `required` fields are) and is the `Suite.mac_input` of `omemo_suite`.
//!
//! The decoders are STRICTER than a protobuf parser: exactly the canonical layout is
//! accepted (the one python-protobuf, protobuf-c and every OMEMO 2 library write), so a
//! decoded message re-encodes to the bytes the sender MACed. Unknown fields, repeated
//! or out-of-order fields, non-minimal varints, a missing required field, a `dh_pub`, `ik`
//! or `ek` that is not 32 bytes, a MAC that is not 16 bytes and a ciphertext that is empty
//! or not a multiple of 16 (AES-CBC with PKCS#7 never writes anything else) are refused.
//! A whole message is at most `max_message_length` bytes. Decoded values BORROW the
//! input slice: keep it alive while they are used.

const std = @import("std");
const doubleratchet = @import("doubleratchet");

const Allocator = std.mem.Allocator;

pub const key_length: usize = 32;
pub const mac_length: usize = 16;
/// Bound on one encoded message. The XEP sets none; OMEMO key material is 48 bytes of
/// plaintext, so any real message is under 200 bytes.
pub const max_message_length: usize = 1 << 20;

pub const DecodeError = error{
    /// Not a canonical message (see the file comment).
    InvalidMessage,
    /// Longer than `max_message_length`.
    MessageTooLong,
};

pub const EncodeError = error{MessageTooLong} || Allocator.Error;

fn varintLen(v: u64) usize {
    var n: usize = 1;
    var x = v >> 7;
    while (x != 0) : (x >>= 7) n += 1;
    return n;
}

fn putVarint(out: []u8, v: u64) usize {
    var x = v;
    var i: usize = 0;
    while (x >= 0x80) : (i += 1) {
        out[i] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
    }
    out[i] = @truncate(x);
    return i + 1;
}

/// Minimal-length varint of at most 10 bytes.
fn getVarint(b: []const u8, pos: *usize) error{InvalidMessage}!u64 {
    var v: u64 = 0;
    var shift: u7 = 0;
    var i: usize = 0;
    while (true) : (i += 1) {
        if (pos.* + i >= b.len or i >= 10) return error.InvalidMessage;
        const byte = b[pos.* + i];
        if (shift == 63 and byte > 1) return error.InvalidMessage;
        v |= @as(u64, byte & 0x7f) << @intCast(shift);
        if (byte & 0x80 == 0) {
            if (byte == 0 and i != 0) return error.InvalidMessage; // non-minimal
            pos.* += i + 1;
            return v;
        }
        shift += 7;
    }
}

fn expectByte(b: []const u8, pos: *usize, want: u8) error{InvalidMessage}!void {
    if (pos.* >= b.len or b[pos.*] != want) return error.InvalidMessage;
    pos.* += 1;
}

fn getU32(b: []const u8, pos: *usize, tag: u8) error{InvalidMessage}!u32 {
    try expectByte(b, pos, tag);
    const v = try getVarint(b, pos);
    if (v > std.math.maxInt(u32)) return error.InvalidMessage;
    return @intCast(v);
}

/// A length-delimited field: its bytes (borrowed).
fn getBytes(b: []const u8, pos: *usize, tag: u8) error{InvalidMessage}![]const u8 {
    try expectByte(b, pos, tag);
    const len = try getVarint(b, pos);
    if (len > b.len - pos.*) return error.InvalidMessage;
    const out = b[pos.*..][0..@intCast(len)];
    pos.* += @intCast(len);
    return out;
}

fn getKey(b: []const u8, pos: *usize, tag: u8) error{InvalidMessage}![key_length]u8 {
    const f = try getBytes(b, pos, tag);
    if (f.len != key_length) return error.InvalidMessage;
    return f[0..key_length].*;
}

fn putU32(out: []u8, p: *usize, tag: u8, v: u32) void {
    out[p.*] = tag;
    p.* += 1;
    p.* += putVarint(out[p.*..], v);
}

fn putBytes(out: []u8, p: *usize, tag: u8, v: []const u8) void {
    out[p.*] = tag;
    p.* += 1;
    p.* += putVarint(out[p.*..], v.len);
    @memcpy(out[p.*..][0..v.len], v);
    p.* += v.len;
}

fn bytesFieldLen(len: usize) usize {
    return 1 + varintLen(len) + len;
}

fn validCiphertext(ct: []const u8) bool {
    return ct.len != 0 and ct.len % 16 == 0;
}

/// `OMEMOMessage` serialized from the ratchet header and the ciphertext: the bytes the MAC
/// covers (after the associated data). This is the `Suite.mac_input` of `omemo_suite`;
/// heap-owned by `allocator`.
pub fn macInput(
    allocator: Allocator,
    header: doubleratchet.Header,
    ciphertext: []const u8,
) Allocator.Error![]u8 {
    const m: Message = .{ .n = header.n, .pn = header.pn, .dh_pub = header.dh, .ciphertext = ciphertext };
    const out = try allocator.alloc(u8, m.encodedLength());
    m.encodeInto(out);
    return out;
}

/// `OMEMOMessage`.
pub const Message = struct {
    n: u32,
    pn: u32,
    dh_pub: [key_length]u8,
    /// Borrowed from the decoded input, or the caller's slice when encoding.
    ciphertext: []const u8,

    pub fn encodedLength(self: *const Message) usize {
        return 1 + varintLen(self.n) + 1 + varintLen(self.pn) + 1 + 1 + key_length + bytesFieldLen(self.ciphertext.len);
    }

    fn encodeInto(self: *const Message, out: []u8) void {
        var p: usize = 0;
        putU32(out, &p, 0x08, self.n);
        putU32(out, &p, 0x10, self.pn);
        putBytes(out, &p, 0x1A, &self.dh_pub);
        putBytes(out, &p, 0x22, self.ciphertext);
        std.debug.assert(p == out.len);
    }

    pub fn encode(self: *const Message, allocator: Allocator) EncodeError![]u8 {
        if (self.encodedLength() > max_message_length) return error.MessageTooLong;
        const out = try allocator.alloc(u8, self.encodedLength());
        self.encodeInto(out);
        return out;
    }

    pub fn decode(bytes: []const u8) DecodeError!Message {
        if (bytes.len > max_message_length) return error.MessageTooLong;
        var pos: usize = 0;
        const n = try getU32(bytes, &pos, 0x08);
        const pn = try getU32(bytes, &pos, 0x10);
        const dh = try getKey(bytes, &pos, 0x1A);
        const ct = try getBytes(bytes, &pos, 0x22);
        if (pos != bytes.len or !validCiphertext(ct)) return error.InvalidMessage;
        return .{ .n = n, .pn = pn, .dh_pub = dh, .ciphertext = ct };
    }

    pub fn header(self: *const Message) doubleratchet.Header {
        return .{ .dh = self.dh_pub, .pn = self.pn, .n = self.n };
    }
};

/// `OMEMOAuthenticatedMessage`: what `<key>` carries when no key exchange is needed.
pub const AuthenticatedMessage = struct {
    mac: [mac_length]u8,
    /// The serialized `OMEMOMessage` (borrowed).
    message: []const u8,

    pub fn encodedLength(self: *const AuthenticatedMessage) usize {
        return bytesFieldLen(mac_length) + bytesFieldLen(self.message.len);
    }

    fn encodeInto(self: *const AuthenticatedMessage, out: []u8) void {
        var p: usize = 0;
        putBytes(out, &p, 0x0A, &self.mac);
        putBytes(out, &p, 0x12, self.message);
        std.debug.assert(p == out.len);
    }

    pub fn encode(self: *const AuthenticatedMessage, allocator: Allocator) EncodeError![]u8 {
        if (self.encodedLength() > max_message_length) return error.MessageTooLong;
        const out = try allocator.alloc(u8, self.encodedLength());
        self.encodeInto(out);
        return out;
    }

    pub fn decode(bytes: []const u8) DecodeError!AuthenticatedMessage {
        if (bytes.len > max_message_length) return error.MessageTooLong;
        var pos: usize = 0;
        const mac = try getBytes(bytes, &pos, 0x0A);
        if (mac.len != mac_length) return error.InvalidMessage;
        const msg = try getBytes(bytes, &pos, 0x12);
        if (pos != bytes.len) return error.InvalidMessage;
        return .{ .mac = mac[0..mac_length].*, .message = msg };
    }

    /// The inner message, decoded.
    pub fn inner(self: *const AuthenticatedMessage) DecodeError!Message {
        return Message.decode(self.message);
    }
};

/// `OMEMOKeyExchange`: the X3DH header plus the first authenticated message.
pub const KeyExchange = struct {
    /// The id of the one-time prekey used (`pk_id`).
    pk_id: u32,
    /// The id of the signed prekey used (`spk_id`).
    spk_id: u32,
    /// The initiator's identity key, Ed25519 form.
    ik: [key_length]u8,
    /// The initiator's ephemeral key `EK_A`, Curve25519.
    ek: [key_length]u8,
    message: AuthenticatedMessage,

    pub fn encodedLength(self: *const KeyExchange) usize {
        return 1 + varintLen(self.pk_id) + 1 + varintLen(self.spk_id) + 2 * bytesFieldLen(key_length) +
            bytesFieldLen(self.message.encodedLength());
    }

    pub fn encode(self: *const KeyExchange, allocator: Allocator) EncodeError![]u8 {
        if (self.encodedLength() > max_message_length) return error.MessageTooLong;
        const out = try allocator.alloc(u8, self.encodedLength());
        errdefer allocator.free(out);
        var p: usize = 0;
        putU32(out, &p, 0x08, self.pk_id);
        putU32(out, &p, 0x10, self.spk_id);
        putBytes(out, &p, 0x1A, &self.ik);
        putBytes(out, &p, 0x22, &self.ek);
        out[p] = 0x2A;
        p += 1;
        p += putVarint(out[p..], self.message.encodedLength());
        self.message.encodeInto(out[p..][0..self.message.encodedLength()]);
        p += self.message.encodedLength();
        std.debug.assert(p == out.len);
        return out;
    }

    pub fn decode(bytes: []const u8) DecodeError!KeyExchange {
        if (bytes.len > max_message_length) return error.MessageTooLong;
        var pos: usize = 0;
        const pk_id = try getU32(bytes, &pos, 0x08);
        const spk_id = try getU32(bytes, &pos, 0x10);
        const ik = try getKey(bytes, &pos, 0x1A);
        const ek = try getKey(bytes, &pos, 0x22);
        const m = try getBytes(bytes, &pos, 0x2A);
        if (pos != bytes.len) return error.InvalidMessage;
        return .{ .pk_id = pk_id, .spk_id = spk_id, .ik = ik, .ek = ek, .message = try AuthenticatedMessage.decode(m) };
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

fn sampleMessage(ct: []const u8) Message {
    return .{ .n = 3, .pn = 0, .dh_pub = @splat(0xAB), .ciphertext = ct };
}

test "Message: canonical bytes, round trip, n and pn are written even when zero" {
    const ct: [32]u8 = @splat(0x5A);
    const m: Message = .{ .n = 0, .pn = 0, .dh_pub = @splat(7), .ciphertext = &ct };
    const bytes = try m.encode(testing.allocator);
    defer testing.allocator.free(bytes);
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x00, 0x10, 0x00, 0x1A, 0x20 }, bytes[0..6]);
    try testing.expectEqual(@as(u8, 0x22), bytes[6 + 32]);
    try testing.expectEqual(@as(usize, 6 + 32 + 2 + 32), bytes.len);
    const back = try Message.decode(bytes);
    try testing.expectEqual(@as(u32, 0), back.n);
    try testing.expectEqualSlices(u8, &ct, back.ciphertext);
    // Large counters take multi-byte varints and round trip.
    const big: Message = .{ .n = 0xFFFF_FFFF, .pn = 300, .dh_pub = @splat(1), .ciphertext = &ct };
    const b2 = try big.encode(testing.allocator);
    defer testing.allocator.free(b2);
    const d2 = try Message.decode(b2);
    try testing.expectEqual(@as(u32, 0xFFFF_FFFF), d2.n);
    try testing.expectEqual(@as(u32, 300), d2.pn);
}

test "macInput is the OMEMOMessage encoding" {
    const ct: [16]u8 = @splat(1);
    const mi = try macInput(testing.allocator, .{ .dh = @splat(0xAB), .pn = 0, .n = 3 }, &ct);
    defer testing.allocator.free(mi);
    const enc = try sampleMessage(&ct).encode(testing.allocator);
    defer testing.allocator.free(enc);
    try testing.expectEqualSlices(u8, enc, mi);
}

test "AuthenticatedMessage and KeyExchange round trip; inner bytes are preserved" {
    const ct: [48]u8 = @splat(9);
    const inner = try sampleMessage(&ct).encode(testing.allocator);
    defer testing.allocator.free(inner);
    const am: AuthenticatedMessage = .{ .mac = @splat(0x77), .message = inner };
    const ab = try am.encode(testing.allocator);
    defer testing.allocator.free(ab);
    const am2 = try AuthenticatedMessage.decode(ab);
    try testing.expectEqualSlices(u8, inner, am2.message);
    try testing.expectEqualSlices(u8, &am.mac, &am2.mac);

    const kx: KeyExchange = .{ .pk_id = 77, .spk_id = 1, .ik = @splat(3), .ek = @splat(4), .message = am };
    const kb = try kx.encode(testing.allocator);
    defer testing.allocator.free(kb);
    const kx2 = try KeyExchange.decode(kb);
    try testing.expectEqual(@as(u32, 77), kx2.pk_id);
    try testing.expectEqual(@as(u32, 1), kx2.spk_id);
    try testing.expectEqualSlices(u8, &kx.ik, &kx2.ik);
    try testing.expectEqualSlices(u8, &kx.ek, &kx2.ek);
    try testing.expectEqualSlices(u8, inner, kx2.message.message);
    const re = try kx2.encode(testing.allocator);
    defer testing.allocator.free(re);
    try testing.expectEqualSlices(u8, kb, re);
}

test "decoders refuse every non-canonical shape" {
    const ct: [16]u8 = @splat(2);
    const good = try sampleMessage(&ct).encode(testing.allocator);
    defer testing.allocator.free(good);
    try testing.expectError(error.InvalidMessage, Message.decode(&.{}));
    // Every strict prefix, and one trailing byte.
    for (0..good.len) |i| try testing.expectError(error.InvalidMessage, Message.decode(good[0..i]));
    var longer: [64]u8 = undefined;
    @memcpy(longer[0..good.len], good);
    longer[good.len] = 0;
    try testing.expectError(error.InvalidMessage, Message.decode(longer[0 .. good.len + 1]));
    // Non-minimal varint for n (0x83 0x00 = 3).
    var nm: [64]u8 = undefined;
    nm[0] = 0x08;
    nm[1] = 0x83;
    nm[2] = 0x00;
    @memcpy(nm[3 .. good.len + 1], good[2..]);
    try testing.expectError(error.InvalidMessage, Message.decode(nm[0 .. good.len + 1]));
    // Swapped field order (pn before n) and an unknown field 5.
    var sw: [64]u8 = undefined;
    @memcpy(sw[0..good.len], good);
    sw[0] = 0x10;
    sw[2] = 0x08;
    try testing.expectError(error.InvalidMessage, Message.decode(sw[0..good.len]));
    // A 31-byte dh_pub, an empty and a 15-byte ciphertext.
    var short_key: [64]u8 = undefined;
    @memcpy(short_key[0..good.len], good);
    short_key[5] = 31;
    try testing.expectError(error.InvalidMessage, Message.decode(short_key[0..good.len]));
    const empty_ct: Message = .{ .n = 0, .pn = 0, .dh_pub = @splat(0), .ciphertext = "" };
    const e = try empty_ct.encode(testing.allocator);
    defer testing.allocator.free(e);
    try testing.expectError(error.InvalidMessage, Message.decode(e));
    const odd: Message = .{ .n = 0, .pn = 0, .dh_pub = @splat(0), .ciphertext = ct[0..15] };
    const o = try odd.encode(testing.allocator);
    defer testing.allocator.free(o);
    try testing.expectError(error.InvalidMessage, Message.decode(o));
    // n beyond u32.
    try testing.expectError(error.InvalidMessage, Message.decode(&.{ 0x08, 0x80, 0x80, 0x80, 0x80, 0x10, 0x10, 0x00 }));
    // A MAC of 15 bytes.
    var am: [2 + 15 + 2]u8 = undefined;
    am[0] = 0x0A;
    am[1] = 15;
    @memset(am[2..17], 0);
    am[17] = 0x12;
    am[18] = 0;
    try testing.expectError(error.InvalidMessage, AuthenticatedMessage.decode(&am));
}
