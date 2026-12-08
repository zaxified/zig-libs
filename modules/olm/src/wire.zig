// SPDX-License-Identifier: MIT

//! Olm wire messages (version 3, the truncated-MAC format of
//! `m.olm.v1.curve25519-aes-sha2`): no key material, no crypto.
//!
//! Layout (olm.md "Message format"; vodozemac 0.12.0 `src/olm/messages/
//! {message.rs, pre_key.rs}`, `src/utilities/mod.rs:encode_protobuf_message`):
//!
//!     message  = 0x03 ‖ 0x0A 0x20 ratchet_key(32) ‖ 0x10 varint(index)
//!                     ‖ 0x22 varint(len) ciphertext ‖ mac(8)
//!     pre-key  = 0x03 ‖ 0x0A 0x20 one_time_key(32) ‖ 0x12 0x20 base_key(32)
//!                     ‖ 0x1A 0x20 identity_key(32) ‖ 0x22 varint(len) message
//!
//! The MAC covers `message` without its last 8 bytes (`Message::to_mac_bytes`,
//! message.rs:`encode`), i.e. the version byte and the three fields.
//!
//! Decoders are STRICTER than vodozemac's `prost` decoder, which skips unknown
//! fields, accepts any field order, non-minimal varints and missing fields
//! (a missing `chain_index` reads as 0). Here exactly the canonical layout
//! above is accepted, nothing else; every message libolm or vodozemac writes
//! is canonical. Further differences, all fail-closed: version 4 (vodozemac's
//! experimental full-MAC format, only usable with its non-default
//! `experimental-session-config` feature) is refused as `UnsupportedVersion`;
//! `chain_index` must fit `u32` (the ratchet engine counts in `u32`; vodozemac
//! refuses such an index through its 2000-message gap anyway); the ciphertext
//! must be non-empty and a multiple of 16 (AES-CBC with PKCS#7 never writes
//! anything else); a whole message is at most `max_message_length` bytes.

const std = @import("std");
const doubleratchet = @import("doubleratchet");
const b64 = @import("b64ct");

const Allocator = std.mem.Allocator;

pub const key_length: usize = 32;
pub const mac_length: usize = 8;
pub const message_version: u8 = 3;
pub const prekey_version: u8 = 3;
/// Bound on one encoded message (and on a pre-key message): 1 MiB. vodozemac
/// has no bound; Matrix events are far smaller.
pub const max_message_length: usize = 1 << 20;

pub const DecodeError = error{
    /// Not a canonical version-3 message (truncated, trailing bytes, wrong tag
    /// or length, non-minimal varint, bad ciphertext length).
    InvalidMessage,
    /// A version byte other than 3 (including vodozemac's experimental 4).
    UnsupportedVersion,
    /// Longer than `max_message_length`.
    MessageTooLong,
    /// Base64 text that is not standard base64 (padded or not).
    InvalidBase64,
} || Allocator.Error;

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

/// Minimal-length varint at `b[pos.*..]`; 10 bytes at most.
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

fn getKey(b: []const u8, pos: *usize, tag: u8) error{InvalidMessage}![key_length]u8 {
    try expectByte(b, pos, tag);
    try expectByte(b, pos, key_length);
    if (b.len - pos.* < key_length) return error.InvalidMessage;
    const k = b[pos.*..][0..key_length].*;
    pos.* += key_length;
    return k;
}

/// The bytes the MAC covers (and the message minus its MAC): this is the
/// `Suite.mac_input` of the Olm suite. Heap-owned by `allocator`.
pub fn macInput(
    allocator: Allocator,
    header: doubleratchet.Header,
    ciphertext: []const u8,
) Allocator.Error![]u8 {
    const len = 1 + 2 + key_length + 1 + varintLen(header.n) + 1 + varintLen(ciphertext.len) + ciphertext.len;
    const out = try allocator.alloc(u8, len);
    var p: usize = 0;
    out[p] = message_version;
    out[p + 1] = 0x0A;
    out[p + 2] = key_length;
    p += 3;
    @memcpy(out[p..][0..key_length], &header.dh);
    p += key_length;
    out[p] = 0x10;
    p += 1;
    p += putVarint(out[p..], header.n);
    out[p] = 0x22;
    p += 1;
    p += putVarint(out[p..], ciphertext.len);
    @memcpy(out[p..][0..ciphertext.len], ciphertext);
    return out;
}

/// A normal Olm message (type 1).
pub const Message = struct {
    ratchet_key: [key_length]u8,
    index: u32,
    /// Heap-owned (`deinit`).
    ciphertext: []u8,
    mac: [mac_length]u8,

    pub fn deinit(self: Message, allocator: Allocator) void {
        allocator.free(self.ciphertext);
    }

    /// Exact length of `encode`'s output.
    pub fn encodedLength(self: *const Message) usize {
        return 1 + 2 + key_length + 1 + varintLen(self.index) + 1 + varintLen(self.ciphertext.len) + self.ciphertext.len + mac_length;
    }

    /// Wire bytes (heap-owned by `allocator`).
    pub fn encode(self: *const Message, allocator: Allocator) EncodeError![]u8 {
        if (self.encodedLength() > max_message_length) return error.MessageTooLong;
        const body = try macInput(allocator, .{ .dh = self.ratchet_key, .pn = 0, .n = self.index }, self.ciphertext);
        errdefer allocator.free(body);
        const out = try allocator.realloc(body, body.len + mac_length);
        @memcpy(out[body.len..][0..mac_length], &self.mac);
        return out;
    }

    /// Strict decode of `bytes` (see the file comment); copies the ciphertext.
    pub fn decode(allocator: Allocator, bytes: []const u8) DecodeError!Message {
        if (bytes.len == 0) return error.InvalidMessage;
        if (bytes[0] != message_version) return error.UnsupportedVersion;
        if (bytes.len > max_message_length) return error.MessageTooLong;
        if (bytes.len < 1 + 2 + key_length + 2 + 2 + mac_length) return error.InvalidMessage;
        const body = bytes[0 .. bytes.len - mac_length];
        var pos: usize = 1;
        const key = try getKey(body, &pos, 0x0A);
        try expectByte(body, &pos, 0x10);
        const index = try getVarint(body, &pos);
        if (index > std.math.maxInt(u32)) return error.InvalidMessage;
        try expectByte(body, &pos, 0x22);
        const ct_len = try getVarint(body, &pos);
        if (ct_len != body.len - pos or ct_len == 0 or ct_len % 16 != 0) return error.InvalidMessage;
        const ct = try allocator.dupe(u8, body[pos..]);
        return .{
            .ratchet_key = key,
            .index = @intCast(index),
            .ciphertext = ct,
            .mac = bytes[bytes.len - mac_length ..][0..mac_length].*,
        };
    }
};

/// A pre-key message (type 0): the keys that establish the session plus the
/// first normal message.
pub const PreKeyMessage = struct {
    one_time_key: [key_length]u8,
    base_key: [key_length]u8,
    identity_key: [key_length]u8,
    message: Message,

    pub fn deinit(self: PreKeyMessage, allocator: Allocator) void {
        self.message.deinit(allocator);
    }

    // secret-api-ok: Olm wire message (ratchet public key, index, ciphertext, MAC, public identity/base/one-time keys); nothing secret.
    pub fn encode(self: *const PreKeyMessage, allocator: Allocator) EncodeError![]u8 {
        const inner_len = self.message.encodedLength();
        const total = 1 + 3 * (2 + key_length) + 1 + varintLen(inner_len) + inner_len;
        if (total > max_message_length) return error.MessageTooLong;
        const out = try allocator.alloc(u8, total);
        errdefer allocator.free(out);
        var p: usize = 0;
        out[p] = prekey_version;
        p += 1;
        inline for (.{ .{ 0x0A, &self.one_time_key }, .{ 0x12, &self.base_key }, .{ 0x1A, &self.identity_key } }) |f| {
            out[p] = f[0];
            out[p + 1] = key_length;
            @memcpy(out[p + 2 ..][0..key_length], f[1]);
            p += 2 + key_length;
        }
        out[p] = 0x22;
        p += 1;
        p += putVarint(out[p..], inner_len);
        const inner = try self.message.encode(allocator);
        defer allocator.free(inner);
        @memcpy(out[p..][0..inner.len], inner);
        return out;
    }

    // secret-api-ok: Olm wire message (ratchet public key, index, ciphertext, MAC, public identity/base/one-time keys); nothing secret.
    pub fn decode(allocator: Allocator, bytes: []const u8) DecodeError!PreKeyMessage {
        if (bytes.len == 0) return error.InvalidMessage;
        if (bytes[0] != prekey_version) return error.UnsupportedVersion;
        if (bytes.len > max_message_length) return error.MessageTooLong;
        var pos: usize = 1;
        const otk = try getKey(bytes, &pos, 0x0A);
        const base = try getKey(bytes, &pos, 0x12);
        const ident = try getKey(bytes, &pos, 0x1A);
        try expectByte(bytes, &pos, 0x22);
        const inner_len = try getVarint(bytes, &pos);
        if (inner_len != bytes.len - pos) return error.InvalidMessage;
        const msg = try Message.decode(allocator, bytes[pos..]);
        return .{ .one_time_key = otk, .base_key = base, .identity_key = ident, .message = msg };
    }
};

/// What `Session.encrypt` returns and `Session.decrypt` takes.
pub const OlmMessage = union(enum) {
    prekey: PreKeyMessage,
    normal: Message,

    // secret-api-ok: Olm wire message (ratchet public key, index, ciphertext, MAC, public identity/base/one-time keys); nothing secret.
    pub fn deinit(self: OlmMessage, allocator: Allocator) void {
        switch (self) {
            inline else => |m| m.deinit(allocator),
        }
    }

    /// 0 for a pre-key message, 1 for a normal one (the Matrix `type`).
    pub fn messageType(self: *const OlmMessage) u8 {
        return switch (self.*) {
            .prekey => 0,
            .normal => 1,
        };
    }

    /// The wire bytes (the Matrix `body` before base64).
    pub fn encode(self: *const OlmMessage, allocator: Allocator) EncodeError![]u8 {
        return switch (self.*) {
            inline else => |*m| m.encode(allocator),
        };
    }

    /// `type` 0 or 1 and the wire bytes, as Matrix carries them.
    // secret-api-ok: Olm wire message (ratchet public key, index, ciphertext, MAC, public identity/base/one-time keys); nothing secret.
    pub fn fromParts(allocator: Allocator, message_type: u8, bytes: []const u8) DecodeError!OlmMessage {
        return switch (message_type) {
            0 => .{ .prekey = try PreKeyMessage.decode(allocator, bytes) },
            1 => .{ .normal = try Message.decode(allocator, bytes) },
            else => error.InvalidMessage,
        };
    }

    /// Unpadded standard base64 of `encode` (the Matrix `body`).
    pub fn toBase64(self: *const OlmMessage, allocator: Allocator) EncodeError![]u8 {
        const raw = try self.encode(allocator);
        defer allocator.free(raw);
        return b64.standard_no_pad.encodeAlloc(allocator, raw);
    }

    /// Base64 with or without trailing `=` (vodozemac accepts both).
    // secret-api-ok: Olm wire message (ratchet public key, index, ciphertext, MAC, public identity/base/one-time keys); nothing secret.
    pub fn fromBase64(allocator: Allocator, message_type: u8, text: []const u8) DecodeError!OlmMessage {
        var t = text;
        var pad: usize = 0;
        while (t.len > 0 and t[t.len - 1] == '=') : (t = t[0 .. t.len - 1]) pad += 1;
        if (pad > 2 or (pad != 0 and (text.len % 4) != 0)) return error.InvalidBase64;
        if (text.len > max_message_length * 2) return error.MessageTooLong;
        const raw = b64.standard_no_pad.decodeAlloc(allocator, t) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBase64,
        };
        defer allocator.free(raw);
        return fromParts(allocator, message_type, raw);
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

// vodozemac 0.12.0 src/olm/messages/mod.rs test constants (Apache-2.0; read for
// the vectors): a pre-key message and a normal message written by libolm.
const vodozemac_prekey_b64 = "AwoghAEuxPZ+w7M3pgUae4tDNiggUpOsQ/zci457VAti" ++
    "AEYSIO3xOKRDBWKicIfxjSmYCYZ9DD4RMLjvvclbMlE5" ++
    "yIEWGiApLrCr853CKlPpW4Bi7S8ykRcejJ0lq7AfYLXK" ++
    "CjKdHSJPAwoghw3+P+cajhWj9Qzp5g87h+tbpiuh5wEa" ++
    "eUppqmWqug4QASIgRhZ2cgZcIWQbIa23R7U4y1Mo1R/t" ++
    "LCaMU+xjzRV5smGsCrJ6AHwktg";
const vodozemac_message_b64 = "AwogI7JhE/UsMZqXKb3xV6kUZWoJc6jTm2+AIgWYmaETIR0QASIQ" ++
    "+X2zb7kEX/3JvoLspcNBcLWOFXYpV0nS";

test "vodozemac's own message constants decode and re-encode byte for byte" {
    const a = testing.allocator;
    const pk = try OlmMessage.fromBase64(a, 0, vodozemac_prekey_b64);
    defer pk.deinit(a);
    try testing.expectEqual(@as(usize, 32), pk.prekey.message.ciphertext.len);
    try testing.expectEqual(@as(u32, 1), pk.prekey.message.index);
    const again = try pk.toBase64(a);
    defer a.free(again);
    try testing.expectEqualStrings(vodozemac_prekey_b64, again);

    const m = try OlmMessage.fromBase64(a, 1, vodozemac_message_b64);
    defer m.deinit(a);
    try testing.expectEqual(@as(usize, 16), m.normal.ciphertext.len);
    try testing.expectEqual(@as(u32, 1), m.normal.index);
    const again2 = try m.toBase64(a);
    defer a.free(again2);
    try testing.expectEqualStrings(vodozemac_message_b64, again2);
    // padded text is accepted too (index 300 makes the length need padding)
    var ct: [16]u8 = @splat(5);
    const odd: OlmMessage = .{ .normal = .{ .ratchet_key = @splat(1), .index = 300, .ciphertext = &ct, .mac = @splat(2) } };
    const text = try odd.toBase64(a);
    defer a.free(text);
    const pad = "===="[0 .. (4 - text.len % 4) % 4];
    try testing.expect(pad.len != 0);
    const padded = try std.fmt.allocPrint(a, "{s}{s}", .{ text, pad });
    defer a.free(padded);
    const m2 = try OlmMessage.fromBase64(a, 1, padded);
    m2.deinit(a);
    try testing.expectError(error.InvalidBase64, OlmMessage.fromBase64(a, 1, padded[0 .. padded.len - 1]));
}

test "decoders refuse every truncation and every single-byte version change" {
    const a = testing.allocator;
    const raw = try b64.standard_no_pad.decodeAlloc(a, vodozemac_prekey_b64);
    defer a.free(raw);
    for (0..raw.len) |n| {
        try testing.expect(std.meta.isError(PreKeyMessage.decode(a, raw[0..n])));
    }
    const inner = raw[1 + 3 * 34 + 2 ..];
    for (0..inner.len) |n| {
        try testing.expect(std.meta.isError(Message.decode(a, inner[0..n])));
    }
    var bad = try a.dupe(u8, raw);
    defer a.free(bad);
    bad[0] = 4;
    try testing.expectError(error.UnsupportedVersion, PreKeyMessage.decode(a, bad));
    const longer = try a.alloc(u8, raw.len + 1);
    defer a.free(longer);
    @memcpy(longer[0..raw.len], raw);
    longer[raw.len] = 'x';
    try testing.expectError(error.InvalidMessage, PreKeyMessage.decode(a, longer));
}

test "non-canonical encodings are refused" {
    const a = testing.allocator;
    const raw = try b64.standard_no_pad.decodeAlloc(a, vodozemac_message_b64);
    defer a.free(raw);
    // swap two tags, add an unknown field, non-minimal varint for the index
    var v = try a.dupe(u8, raw);
    defer a.free(v);
    v[1] = 0x12;
    try testing.expectError(error.InvalidMessage, Message.decode(a, v));
    const idx = 1 + 34 + 1; // the index varint
    var w = try a.alloc(u8, raw.len + 1);
    defer a.free(w);
    @memcpy(w[0..idx], raw[0..idx]);
    w[idx] = raw[idx] | 0x80;
    w[idx + 1] = 0x00;
    @memcpy(w[idx + 2 ..], raw[idx + 1 ..]);
    try testing.expectError(error.InvalidMessage, Message.decode(a, w));
    var u = try a.alloc(u8, raw.len + 2);
    defer a.free(u);
    @memcpy(u[0 .. raw.len - 8], raw[0 .. raw.len - 8]);
    u[raw.len - 8] = 0x28; // unknown field 5, varint 0
    u[raw.len - 7] = 0;
    @memcpy(u[raw.len - 6 ..], raw[raw.len - 8 ..]);
    try testing.expectError(error.InvalidMessage, Message.decode(a, u));
}

test "varint round trip and limits" {
    var buf: [10]u8 = undefined;
    for ([_]u64{ 0, 1, 127, 128, 300, 16383, 16384, 0xffff_ffff, std.math.maxInt(u64) }) |v| {
        const n = putVarint(&buf, v);
        try testing.expectEqual(varintLen(v), n);
        var pos: usize = 0;
        try testing.expectEqual(v, try getVarint(buf[0..n], &pos));
        try testing.expectEqual(n, pos);
    }
    var pos: usize = 0;
    try testing.expectError(error.InvalidMessage, getVarint(&[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02 }, &pos));
}

test "encode of a built message matches macInput plus mac" {
    const a = testing.allocator;
    var ct: [32]u8 = @splat(7);
    const m: Message = .{ .ratchet_key = @splat(9), .index = 300, .ciphertext = &ct, .mac = @splat(1) };
    const wire = try m.encode(a);
    defer a.free(wire);
    const mi = try macInput(a, .{ .dh = m.ratchet_key, .pn = 0, .n = 300 }, &ct);
    defer a.free(mi);
    try testing.expectEqualSlices(u8, mi, wire[0 .. wire.len - 8]);
    try testing.expectEqual(m.encodedLength(), wire.len);
    const back = try Message.decode(a, wire);
    defer back.deinit(a);
    try testing.expectEqual(@as(u32, 300), back.index);
}
