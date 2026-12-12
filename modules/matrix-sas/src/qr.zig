// SPDX-License-Identifier: MIT

//! The content of a verification QR code (Matrix specification, "QR code
//! format"). Drawing and scanning the code is not done here; the bytes go into
//! one byte-mode segment.

const std = @import("std");

const Ed25519 = std.crypto.sign.Ed25519;

pub const Mode = enum(u8) {
    /// Verifying another user. First key: our master key; second: what we think theirs is.
    other_user = 0,
    /// Verifying our own device, and this one trusts the master key. First key:
    /// the master key; second: what we think the other device's key is.
    self_trusted = 1,
    /// As above, but this device does not trust the master key yet. First key:
    /// this device's key; second: what we think the master key is.
    self_untrusted = 2,
};

/// Shortest shared secret, the length the specification suggests.
pub const min_secret_length = 8;

const magic = "MATRIX\x02";

pub const DecodeError = error{
    /// Not a Matrix verification code.
    NotMatrix,
    UnsupportedVersion,
    UnknownMode,
    Truncated,
    InvalidUtf8,
    /// A key is not the canonical encoding of a point.
    InvalidKey,
    SecretTooShort,
};

pub const EncodeError = error{ NoSpaceLeft, FlowIdTooLong, InvalidUtf8, SecretTooShort };

pub const Payload = struct {
    mode: Mode,
    /// The `transaction_id`, or for an in-room verification the event ID of the request.
    flow_id: []const u8,
    first_key: [32]u8,
    second_key: [32]u8,
    /// Random. The scanning device sends it back (`secretMatches`); it is a
    /// signal that the code was scanned and no key depends on it.
    secret: []const u8,

    /// The result points into `bytes`. The caller compares both keys with the
    /// ones it holds and the flow ID with the running verification.
    pub fn decode(bytes: []const u8) DecodeError!Payload {
        if (bytes.len < magic.len) return if (std.mem.startsWith(u8, magic, bytes)) error.Truncated else error.NotMatrix;
        if (!std.mem.startsWith(u8, bytes, magic[0..6])) return error.NotMatrix;
        if (bytes[6] != magic[6]) return error.UnsupportedVersion;
        if (bytes.len < 10) return error.Truncated;
        const mode = std.enums.fromInt(Mode, bytes[7]) orelse return error.UnknownMode;
        const id_len: usize = std.mem.readInt(u16, bytes[8..10], .big);
        const rest = bytes[10..];
        if (rest.len < id_len + 64) return error.Truncated;
        const payload: Payload = .{
            .mode = mode,
            .flow_id = rest[0..id_len],
            .first_key = rest[id_len..][0..32].*,
            .second_key = rest[id_len + 32 ..][0..32].*,
            .secret = rest[id_len + 64 ..],
        };
        if (payload.secret.len < min_secret_length) return error.SecretTooShort;
        if (!std.unicode.utf8ValidateSlice(payload.flow_id)) return error.InvalidUtf8;
        for ([_]*const [32]u8{ &payload.first_key, &payload.second_key }) |key| {
            _ = Ed25519.Curve.fromBytes(key.*) catch return error.InvalidKey;
        }
        return payload;
    }

    pub fn encodedLength(p: *const Payload) usize {
        return 10 + p.flow_id.len + 64 + p.secret.len;
    }

    /// Write the payload into `out` and return the used part.
    // secret-api-ok: the QR secret is shown on the screen and only signals that the code was scanned; no key depends on it.
    pub fn encode(p: *const Payload, out: []u8) EncodeError![]u8 {
        if (p.secret.len < min_secret_length) return error.SecretTooShort;
        if (!std.unicode.utf8ValidateSlice(p.flow_id)) return error.InvalidUtf8;
        const id_len = std.math.cast(u16, p.flow_id.len) orelse return error.FlowIdTooLong;
        var w: std.Io.Writer = .fixed(out);
        writeAll(&w, p, id_len) catch return error.NoSpaceLeft;
        return w.buffered();
    }

    fn writeAll(w: *std.Io.Writer, p: *const Payload, id_len: u16) std.Io.Writer.Error!void {
        try w.writeAll(magic);
        try w.writeByte(@backingInt(p.mode));
        try w.writeInt(u16, id_len, .big);
        try w.writeAll(p.flow_id);
        try w.writeAll(&p.first_key);
        try w.writeAll(&p.second_key);
        try w.writeAll(p.secret);
    }

    /// Whether `received`, the `secret` of an `m.reciprocate.v1` start event,
    /// is the base64 of this payload's secret.
    // secret-api-ok: the QR secret is shown on the screen and only signals that the code was scanned; no key depends on it.
    pub fn secretMatches(p: *const Payload, received: []const u8) bool {
        const encoder = std.base64.standard_no_pad.Encoder;
        const bare = encoder.calcSize(p.secret.len);
        const padded = std.base64.standard.Encoder.calcSize(p.secret.len);
        if (received.len != bare and received.len != padded) return false;
        for (received[bare..]) |c| if (c != '=') return false;
        var chunk: [4]u8 = undefined;
        var difference: u8 = 0;
        var at: usize = 0;
        while (at * 3 < p.secret.len) : (at += 1) {
            const text = encoder.encode(&chunk, p.secret[at * 3 .. @min(at * 3 + 3, p.secret.len)]);
            for (text, received[at * 4 ..][0..text.len]) |a, b| difference |= a ^ b;
        }
        return difference == 0;
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

const example_id = "!ABCD:example.org";
/// The specification's drawing with keys that are points (the drawn 00 01 02… is none).
const example: Payload = .{
    .mode = .other_user,
    .flow_id = example_id,
    .first_key = [_]u8{1} ++ @as([31]u8, @splat(0)),
    .second_key = [_]u8{0x58} ++ @as([31]u8, @splat(0x66)),
    .secret = " !\"#$%&'",
};

test "encode: the specification's layout, and decode takes it apart" {
    var buf: [256]u8 = undefined;
    const bytes = try example.encode(&buf);
    try testing.expectEqual(example.encodedLength(), bytes.len);
    try testing.expectEqualStrings("MATRIX\x02\x00\x00\x11" ++ example_id, bytes[0..27]);
    try testing.expectEqualSlices(u8, &example.first_key, bytes[27..59]);
    try testing.expectEqualSlices(u8, &example.second_key, bytes[59..91]);
    try testing.expectEqualStrings(example.secret, bytes[91..]);
    try testing.expectEqualDeep(example, try Payload.decode(bytes));
    try testing.expectError(error.NoSpaceLeft, example.encode(buf[0 .. bytes.len - 1]));
}

test "decode: every refusal by its own error" {
    var buf: [256]u8 = undefined;
    const good = (try example.encode(&buf)).len;
    const changes = [_]struct { usize, u8, DecodeError }{
        .{ 0, 'm', error.NotMatrix },         .{ 5, 'x', error.NotMatrix },     .{ 6, 1, error.UnsupportedVersion },
        .{ 6, 3, error.UnsupportedVersion },  .{ 7, 3, error.UnknownMode },     .{ 8, 1, error.Truncated },
        .{ 9, 26, error.Truncated },          .{ 10, 0xff, error.InvalidUtf8 }, .{ 27, 2, error.InvalidKey },
        .{ 59 + 31, 0x67, error.InvalidKey },
    };
    for (changes) |c| {
        const kept = buf[c[0]];
        buf[c[0]] = c[1];
        defer buf[c[0]] = kept;
        try testing.expectError(c[2], Payload.decode(buf[0..good]));
    }
    for (0..good) |len| try testing.expectError(if (len < 91) error.Truncated else error.SecretTooShort, Payload.decode(buf[0..len]));
    try testing.expectError(error.NotMatrix, Payload.decode("MATX"));
    try testing.expectError(error.UnsupportedVersion, Payload.decode("MATRIX\x03"));
}

test "encode refuses what decode would" {
    var buf: [70000]u8 = undefined;
    var p = example;
    p.secret = "1234567";
    try testing.expectError(error.SecretTooShort, p.encode(&buf));
    p = example;
    p.flow_id = "\xff";
    try testing.expectError(error.InvalidUtf8, p.encode(&buf));
    const long: [65536]u8 = @splat('a');
    p.flow_id = &long;
    try testing.expectError(error.FlowIdTooLong, p.encode(&buf));
    p.flow_id = long[1..];
    _ = try Payload.decode(try p.encode(&buf));
}

test "secretMatches: the whole secret, either padding, nothing else" {
    for ([_][]const u8{ "12345678", "123456789", "1234567890", "12345678901234567890" }) |secret| {
        var p = example;
        p.secret = secret;
        var bare_buf: [64]u8 = undefined;
        const bare = std.base64.standard_no_pad.Encoder.encode(&bare_buf, secret);
        var padded_buf: [64]u8 = undefined;
        const padded = padded_buf[0..std.base64.standard.Encoder.encode(&padded_buf, secret).len];
        try testing.expect(p.secretMatches(bare));
        try testing.expect(p.secretMatches(padded));
        for (padded) |*c| {
            c.* ^= 1;
            try testing.expect(!p.secretMatches(padded));
            c.* ^= 1;
        }
        try testing.expect(!p.secretMatches(bare[0 .. bare.len - 1]));
        try testing.expect(!p.secretMatches(""));
    }
}
