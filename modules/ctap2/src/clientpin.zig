// SPDX-License-Identifier: MIT
//! `authenticatorClientPIN` (0x06, CTAP 2.1 §6.5.5): the platform side of every
//! PIN subcommand, over a caller-supplied `Transport`.
//!
//! All cryptography is `ctap2pin`'s (ECDH-P256, KDFs, AES-256-CBC, HMAC); all
//! CBOR is `cbor`'s. This file owns only the command layer: which keys go in
//! which request, what is authenticated over which bytes, what a response must
//! contain, and the PIN rules of §6.5.5.5.
//!
//! One transaction = one fresh key agreement. Every method that needs a shared
//! secret runs `getKeyAgreement`, draws a fresh platform scalar from the
//! caller's `std.Random`, and wipes the secret before it returns.

const std = @import("std");
const cbor = @import("cbor");
const ctap2pin = @import("ctap2pin");
const unitext = @import("unitext");
const framing = @import("framing.zig");
const getinfo = @import("getinfo.zig");

const Allocator = std.mem.Allocator;
const Protocol = ctap2pin.Protocol;
const PublicKey = ctap2pin.PublicKey;
const Value = cbor.Value;
const MapEntry = cbor.MapEntry;

/// `authenticatorClientPIN` subCommand numbers (§6.5.5).
pub const SubCommand = enum(u8) {
    get_pin_retries = 0x01,
    get_key_agreement = 0x02,
    set_pin = 0x03,
    change_pin = 0x04,
    /// Superseded by 0x06 / 0x09; kept for CTAP 2.0 authenticators.
    get_pin_token = 0x05,
    get_pin_uv_auth_token_using_uv_with_permissions = 0x06,
    get_uv_retries = 0x07,
    get_pin_uv_auth_token_using_pin_with_permissions = 0x09,
};

/// pinUvAuthToken permissions (§6.5.5.7). `rp_id` is required for `mc`/`ga`,
/// optional for `cm`, ignored for the rest.
pub const Permissions = packed struct(u8) {
    mc: bool = false,
    ga: bool = false,
    cm: bool = false,
    be: bool = false,
    lbw: bool = false,
    acfg: bool = false,
    _reserved: u2 = 0,

    pub fn toInt(self: Permissions) u8 {
        return @bitCast(self);
    }
};

// ── PIN rules (§6.5.5.5 / §6.5.5.6) ─────────────────────────────────────────

pub const PinError = error{
    /// Fewer Unicode code points than the platform minimum (4, or the
    /// authenticator's `minPINLength`).
    PinTooShort,
    /// More than 63 bytes of UTF-8.
    PinTooLong,
    /// The bytes are not valid UTF-8.
    PinNotUtf8,
};

/// The longest PIN in bytes of UTF-8; the wire block is one byte longer so
/// there is always a padding byte.
pub const max_pin_bytes = 63;
pub const padded_pin_len = 64;
/// The default minimum length in Unicode code points.
pub const default_min_pin_code_points = 4;

/// Check a NEW PIN: valid UTF-8, at least `min_code_points` code points
/// (the spec's default is 4; `Info.effectiveMinPinLength()` gives the
/// authenticator's) and at most 63 bytes.
///
/// The PIN must already be in Normalization Form C (CTAP 2.1 §6.5.1);
/// `normalizePin` produces it. This check does not normalize: it stays
/// constant-time in the PIN bytes.
pub fn validateNewPin(pin: []const u8, min_code_points: u32) PinError!void {
    const r = utf8CountCt(pin);
    if (!r.valid) return error.PinNotUtf8;
    if (pin.len > max_pin_bytes) return error.PinTooLong;
    if (r.count < @max(min_code_points, default_min_pin_code_points)) return error.PinTooShort;
}

pub const NormalizePinError = error{
    /// The bytes are not valid UTF-8.
    PinNotUtf8,
    /// The input, or its NFC form, is longer than `max_normalize_input` bytes.
    PinTooLong,
    OutOfMemory,
};

/// The longest input `normalizePin` takes, and the longest result it builds.
/// A PIN is at most 63 bytes on the wire; the slack lets a decomposed PIN
/// compose back down before `validateNewPin` judges its length.
pub const max_normalize_input = 1024;

/// CTAP 2.1 §6.5.1: "Platforms MUST enforce ... PIN are in Unicode
/// normalization form C" (§6.5.5.5 / §6.5.5.6 collect it that way). The
/// platform step that enforces it: `pin` in NFC (UAX #15, the sibling
/// `unitext` module), newly allocated with `gpa`. Run it on a PIN taken
/// from a user, then pass the result to `Client.setPin` / `changePin` /
/// `getPinToken`; the caller wipes (`std.crypto.secureZero`) and frees it.
///
/// ⚠ Not constant-time and not wipe-clean: normalization branches and
/// indexes tables on the PIN's code points, and `unitext`'s working buffers
/// are freed without being wiped. The rest of the PIN path
/// (`validateNewPin`, padding, hashing, encryption) stays constant-time;
/// a caller for whom PIN timing or heap residue matters normalizes
/// elsewhere or accepts ASCII PINs only (already NFC). python-fido2, the
/// reference, does not normalize at all.
pub fn normalizePin(gpa: Allocator, pin: []const u8) NormalizePinError![]u8 {
    if (pin.len > max_normalize_input) return error.PinTooLong;
    return unitext.normalize(gpa, pin, .nfc, .{ .max_output = max_normalize_input }) catch |e| switch (e) {
        error.InvalidUtf8 => error.PinNotUtf8,
        error.TooLarge => error.PinTooLong,
        error.OutOfMemory => error.OutOfMemory,
    };
}

test "normalizePin: NFC per CTAP 2.1 §6.5.1 -- composes, keeps NFC and ASCII as is, refuses bad UTF-8" {
    const gpa = testing.allocator;
    // "e" + COMBINING ACUTE (NFD) -> U+00E9 (NFC); the code-point count changes.
    const nfd = "1234e\u{301}";
    const n = try normalizePin(gpa, nfd);
    defer gpa.free(n);
    try testing.expectEqualStrings("1234\u{e9}", n);
    // Four code points before NFC, three after: the length rule is judged on the NFC form.
    try validateNewPin("abe\u{301}", 4);
    const c = try normalizePin(gpa, "abe\u{301}");
    defer gpa.free(c);
    try testing.expectError(error.PinTooShort, validateNewPin(c, 4));
    // Hangul jamo compose to one syllable; ASCII is unchanged.
    const h = try normalizePin(gpa, "\u{1100}\u{1161}\u{11a8}0000");
    defer gpa.free(h);
    try testing.expectEqualStrings("\u{ac01}0000", h);
    const a = try normalizePin(gpa, "hunter2");
    defer gpa.free(a);
    try testing.expectEqualStrings("hunter2", a);
    try testing.expectError(error.PinNotUtf8, normalizePin(gpa, "12\xff34"));
    const long: [max_normalize_input + 1]u8 = @splat('1');
    try testing.expectError(error.PinTooLong, normalizePin(gpa, &long));
    try testing.expectError(error.OutOfMemory, normalizePin(testing.failing_allocator, "1234"));
}

// ── constant-time UTF-8 validation + code-point count ───────────────────────
//
// Not `std.unicode.utf8CountCodepoints`: it branches on the PIN bytes (its
// ASCII fast path, then one decode per sequence), which tells a timing
// observer whether the PIN is ASCII and, if not, its code-point structure
// (ctgrind `ctap2/pin`, 2026-10-10: 1 context). Here every decision is a
// mask built from a borrow — no branch and no table indexed by a PIN byte —
// and validity is accumulated and returned for ONE verdict after the loop.
// Accepts exactly what std accepts (well-formed UTF-8: no overlongs, no
// surrogates, nothing above U+10FFFF, no truncated sequence), cross-checked
// exhaustively below.

const Utf8Count = struct { valid: bool, count: usize };

/// 0xff when lo <= c <= hi, else 0.
inline fn inRangeMask(c: u8, lo: u8, hi: u8) u8 {
    const v = (@as(u16, c) -% lo) | (@as(u16, hi) -% c);
    return ~@as(u8, @truncate(v >> 8));
}

/// 0xff when x == 0, else 0.
inline fn zeroMask(x: u8) u8 {
    return @truncate((@as(u16, x) -% 1) >> 8);
}

fn utf8CountCt(s: []const u8) Utf8Count {
    var valid: u8 = 0xff;
    var count: usize = 0;
    // Continuation bytes still expected, and the allowed range of the NEXT
    // one (narrowed after E0, ED, F0, F4 per RFC 3629 §4).
    var need: u8 = 0;
    var lo: u8 = 0x80;
    var hi: u8 = 0xbf;
    for (s) |b| {
        const in_seq = ~zeroMask(need); // 0xff while continuations are due
        const at_lead = ~in_seq;

        // Continuation position: must be inside [lo, hi].
        valid &= at_lead | inRangeMask(b, lo, hi);

        // Lead position: classify by ranges.
        const ascii = inRangeMask(b, 0x00, 0x7f);
        const two = inRangeMask(b, 0xc2, 0xdf);
        const three = inRangeMask(b, 0xe0, 0xef);
        const four = inRangeMask(b, 0xf0, 0xf4);
        valid &= in_seq | ascii | two | three | four;

        const lead_need = (two & 1) | (three & 2) | (four & 3);
        need = (in_seq & (need -% 1)) | (at_lead & lead_need);

        const e0 = inRangeMask(b, 0xe0, 0xe0);
        const ed = inRangeMask(b, 0xed, 0xed);
        const f0 = inRangeMask(b, 0xf0, 0xf0);
        const f4 = inRangeMask(b, 0xf4, 0xf4);
        const lead_lo: u8 = 0x80 ^ (e0 & (0x80 ^ 0xa0)) ^ (f0 & (0x80 ^ 0x90));
        const lead_hi: u8 = 0xbf ^ (ed & (0xbf ^ 0x9f)) ^ (f4 & (0xbf ^ 0x8f));
        lo = (in_seq & 0x80) | (at_lead & lead_lo);
        hi = (in_seq & 0xbf) | (at_lead & lead_hi);

        // A code point starts at every byte that is not 10xxxxxx.
        count += 1 & ~inRangeMask(b, 0x80, 0xbf);
    }
    valid &= zeroMask(need); // no truncated sequence at the end
    return .{ .valid = valid == 0xff, .count = count };
}

fn expectSameAsStd(s: []const u8) !void {
    const ours = utf8CountCt(s);
    if (std.unicode.utf8CountCodepoints(s)) |n| {
        if (!ours.valid or ours.count != n) {
            std.debug.print("mismatch on {x}: std valid count={d}, ours valid={} count={d}\n", .{ s, n, ours.valid, ours.count });
            return error.TestUnexpectedResult;
        }
    } else |_| {
        if (ours.valid) {
            std.debug.print("mismatch on {x}: std invalid, ours valid\n", .{s});
            return error.TestUnexpectedResult;
        }
    }
}

test "utf8CountCt agrees with std on every 1-, 2- and 3-byte string" {
    var buf: [3]u8 = undefined;
    for (0..256) |a| {
        buf[0] = @intCast(a);
        try expectSameAsStd(buf[0..1]);
        for (0..256) |b| {
            buf[1] = @intCast(b);
            try expectSameAsStd(buf[0..2]);
            for (0..256) |c| {
                buf[2] = @intCast(c);
                try expectSameAsStd(buf[0..3]);
            }
        }
    }
}

const edge_cps = [_]u21{ 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff };

test "utf8CountCt agrees with std on 200k random strings up to 63 bytes" {
    var prng = std.Random.DefaultPrng.init(0xc7a2_0f10);
    const rnd = prng.random();
    var buf: [63 + 4]u8 = undefined;
    for (0..200_000) |_| {
        const target = rnd.uintAtMost(usize, 63);
        var len: usize = 0;
        if (rnd.boolean()) {
            // Mostly well-formed: encode random scalar values (biased to the
            // edges), then sometimes damage one byte or cut the tail.
            while (len < target) {
                const cp: u21 = switch (rnd.uintLessThan(u8, 6)) {
                    0 => rnd.uintLessThan(u21, 0x80),
                    1 => rnd.intRangeAtMost(u21, 0x80, 0x7ff),
                    2 => rnd.intRangeAtMost(u21, 0x800, 0xd7ff),
                    3 => rnd.intRangeAtMost(u21, 0xe000, 0xffff),
                    4 => rnd.intRangeAtMost(u21, 0x10000, 0x10ffff),
                    else => edge_cps[rnd.uintLessThan(usize, edge_cps.len)],
                };
                len += std.unicode.utf8Encode(cp, buf[len..]) catch unreachable;
            }
            if (len > 63) len = 63;
            switch (rnd.uintLessThan(u8, 4)) {
                0 => if (len > 0) {
                    buf[rnd.uintLessThan(usize, len)] = rnd.int(u8);
                },
                1 => len = rnd.uintAtMost(usize, len),
                else => {},
            }
        } else {
            len = target;
            rnd.bytes(buf[0..len]);
        }
        try expectSameAsStd(buf[0..len]);
    }
}

/// Check the CURRENT PIN the user typed: at most 63 bytes (an older PIN may
/// be shorter than today's policy, so no minimum applies).
pub fn validateCurrentPin(pin: []const u8) PinError!void {
    if (pin.len > max_pin_bytes) return error.PinTooLong;
}

/// `newPin` right-padded with 0x00 to 64 bytes; `error.PinTooLong` past 63 bytes (there is
/// always a padding byte). The result is secret: wipe it.
pub fn padPin(pin: []const u8) error{PinTooLong}![padded_pin_len]u8 {
    if (pin.len > max_pin_bytes) return error.PinTooLong;
    var out: [padded_pin_len]u8 = @splat(0);
    @memcpy(out[0..pin.len], pin);
    return out;
}

/// `LEFT(SHA-256(pin), 16)`.
pub fn pinHash(pin: []const u8) [16]u8 {
    var full: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(pin, &full, .{});
    defer std.crypto.secureZero(u8, &full);
    return full[0..16].*;
}

// ── errors ──────────────────────────────────────────────────────────────────

pub const ClientPinError = framing.CallError || PinError || ctap2pin.EcdhError || ctap2pin.CbcError || error{
    /// The authenticator's key-agreement COSE_Key is not EC2 / P-256 /
    /// alg -25 with 32-byte coordinates.
    InvalidKeyAgreement,
    /// The decrypted pinUvAuthToken has a length the protocol forbids
    /// (One: 16 or 32 bytes; Two: exactly 32).
    BadTokenLength,
    /// `permissions` was zero (the spec forbids it).
    InvalidPermissions,
    /// The random source produced no usable ECDH scalar after 8 draws.
    EntropyFailure,
};

// ── secrets ─────────────────────────────────────────────────────────────────

/// An HMAC output: 16 bytes (protocol One) or 32 (protocol Two).
pub const Signature = struct {
    bytes: [32]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const Signature) []const u8 {
        return self.bytes[0..@min(self.len, self.bytes.len)]; // `len` is a public field: a hand-built value is cut to the buffer
    }
};

/// `Token.authenticate` on a token that holds no usable key.
pub const TokenError = error{InvalidToken};

/// A pinUvAuthToken obtained from the authenticator. Wipe with `deinit`.
pub const Token = struct {
    protocol: Protocol,
    bytes: [32]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const Token) []const u8 {
        return self.bytes[0..@min(self.len, self.bytes.len)]; // `len` is a public field: a hand-built value is cut to the buffer
    }

    /// `authenticate(token, message)`: the `pinUvAuthParam` for a later
    /// command (e.g. over `clientDataHash` for makeCredential/getAssertion).
    ///
    /// `error.InvalidToken` when the token holds no key of its protocol's
    /// length: a default-constructed or `deinit`ed token (`len == 0`), a token
    /// longer than its 32-byte buffer (a hand-built `len`), or a
    /// protocol-Two token that is not 32 bytes. Tokens this module returns
    /// never fail.
    pub fn authenticate(self: *const Token, message: []const u8) TokenError!Signature {
        var out: Signature = .{};
        switch (self.protocol) {
            .one => {
                // The key is the whole token (16 or 32 bytes as obtained).
                if (self.len > self.bytes.len) return error.InvalidToken;
                const mac = ctap2pin.One.authenticate(self.slice(), message) catch return error.InvalidToken;
                @memcpy(out.bytes[0..mac.len], &mac);
                out.len = mac.len;
            },
            .two => {
                if (self.len != 32) return error.InvalidToken;
                const mac = ctap2pin.Two.authenticate(&self.bytes, message);
                @memcpy(out.bytes[0..mac.len], &mac);
                out.len = mac.len;
            },
        }
        return out;
    }

    pub fn deinit(self: *Token) void {
        std.crypto.secureZero(u8, &self.bytes);
        self.len = 0;
    }
};

/// One transaction's key agreement result. Wipe with `deinit`.
pub const SharedSecret = struct {
    protocol: Protocol,
    /// Protocol One uses the first 32 bytes; Two all 64 (`hmacKey || aesKey`).
    bytes: [64]u8 = @splat(0),
    /// Send this as `keyAgreement`.
    platform_key: PublicKey,

    pub fn deinit(self: *SharedSecret) void {
        std.crypto.secureZero(u8, &self.bytes);
    }

    /// `authenticate(sharedSecret, message)`.
    pub fn authenticate(self: *const SharedSecret, message: []const u8) Signature {
        var out: Signature = .{};
        switch (self.protocol) {
            .one => {
                // A fixed 32-byte key: `EmptyKey` cannot happen.
                const mac = ctap2pin.One.authenticate(self.bytes[0..32], message) catch unreachable;
                @memcpy(out.bytes[0..mac.len], &mac);
                out.len = mac.len;
            },
            .two => {
                const mac = ctap2pin.Two.authenticate(self.bytes[0..32], message);
                @memcpy(out.bytes[0..mac.len], &mac);
                out.len = mac.len;
            },
        }
        return out;
    }

    /// Size of `encrypt`'s output for a plaintext of `plain_len` bytes.
    pub fn encryptedLen(self: *const SharedSecret, plain_len: usize) usize {
        return switch (self.protocol) {
            .one => plain_len,
            .two => ctap2pin.Two.encryptedLength(plain_len),
        };
    }

    /// `encrypt(sharedSecret, plaintext)`; protocol Two draws its IV from
    /// `random`. `dst.len` must be `encryptedLen(plaintext.len)`.
    pub fn encrypt(self: *const SharedSecret, random: std.Random, dst: []u8, plaintext: []const u8) ctap2pin.CbcError!void {
        switch (self.protocol) {
            .one => try ctap2pin.One.encrypt(self.bytes[0..32], dst, plaintext),
            .two => {
                var iv: [ctap2pin.Two.iv_length]u8 = undefined;
                random.bytes(&iv);
                try ctap2pin.Two.encrypt(&self.bytes, iv, dst, plaintext);
            },
        }
    }

    /// Decrypt a `pinUvAuthToken` from a response and check its length.
    pub fn decryptToken(self: *const SharedSecret, ciphertext: []const u8) ClientPinError!Token {
        var tok: Token = .{ .protocol = self.protocol };
        errdefer tok.deinit();
        switch (self.protocol) {
            .one => {
                if (ciphertext.len != 16 and ciphertext.len != 32) return error.BadTokenLength;
                try ctap2pin.One.decrypt(self.bytes[0..32], tok.bytes[0..ciphertext.len], ciphertext);
                tok.len = @intCast(ciphertext.len);
            },
            .two => {
                const n = ctap2pin.Two.decryptedLength(ciphertext.len) catch return error.BadTokenLength;
                if (n != 32) return error.BadTokenLength;
                try ctap2pin.Two.decrypt(&self.bytes, tok.bytes[0..32], ciphertext);
                tok.len = 32;
            },
        }
        return tok;
    }
};

// ── response parsers (pure; fuzzed) ─────────────────────────────────────────

/// Parse a `getKeyAgreement` response body into a validated P-256 point.
/// The COSE_Key must be EC2 (kty 2), P-256 (crv 1), alg -25, with 32-byte x
/// and y that lie on the curve. `allocator` should be an arena.
pub fn parseKeyAgreementResponse(allocator: Allocator, body: []const u8) (framing.ParseError || Allocator.Error || error{ InvalidKeyAgreement, InvalidPublicKey })!PublicKey {
    const entries = try framing.decodeMap(allocator, body);
    const key_value = (try framing.find(entries, 0x01)) orelse return error.MissingField;
    const key = cbor.cose.parseKey(key_value) catch |e| switch (e) {
        error.NotAMap, error.WrongType => return error.UnexpectedType,
        error.MissingField => return error.MissingField,
        else => return error.InvalidKeyAgreement,
    };
    const ec2 = switch (key) {
        .ec2 => |k| k,
        else => return error.InvalidKeyAgreement,
    };
    if (ec2.crv != cbor.cose.crv_p256) return error.InvalidKeyAgreement;
    // CTAP 2.1 §6.5.5: the key MUST carry alg = ECDH-ES + HKDF-256 (-25).
    const alg = ec2.alg orelse return error.InvalidKeyAgreement;
    if (alg != -25) return error.InvalidKeyAgreement;
    if (ec2.x.len != 32 or ec2.y.len != 32) return error.InvalidKeyAgreement;
    const pk: PublicKey = .{ .x = ec2.x[0..32].*, .y = ec2.y[0..32].* };
    _ = pk.toPoint() catch return error.InvalidPublicKey; // on the curve, not the identity
    return pk;
}

pub const PinRetries = struct {
    retries: u32,
    /// `powerCycleState`: `null` = the authenticator said nothing.
    power_cycle_required: ?bool = null,
};

/// Parse a `getPINRetries` response body.
pub fn parsePinRetriesResponse(allocator: Allocator, body: []const u8) (framing.ParseError || Allocator.Error)!PinRetries {
    const entries = try framing.decodeMap(allocator, body);
    const retries = try framing.asU32((try framing.find(entries, 0x03)) orelse return error.MissingField);
    var out: PinRetries = .{ .retries = retries };
    if (try framing.find(entries, 0x04)) |v| out.power_cycle_required = try framing.asBool(v);
    return out;
}

/// Parse a `getUVRetries` response body.
pub fn parseUvRetriesResponse(allocator: Allocator, body: []const u8) (framing.ParseError || Allocator.Error)!u32 {
    const entries = try framing.decodeMap(allocator, body);
    return framing.asU32((try framing.find(entries, 0x05)) orelse return error.MissingField);
}

/// Parse a token response body into the still-encrypted `pinUvAuthToken`
/// (borrowed from `allocator`'s tree; use an arena).
pub fn parseTokenResponse(allocator: Allocator, body: []const u8) (framing.ParseError || Allocator.Error)![]const u8 {
    const entries = try framing.decodeMap(allocator, body);
    return framing.asBytes((try framing.find(entries, 0x02)) orelse return error.MissingField);
}

// ── request building ────────────────────────────────────────────────────────

const Params = struct {
    entries: [8]MapEntry = undefined,
    n: usize = 0,

    fn put(self: *Params, key: u64, v: Value) void {
        self.entries[self.n] = .{ .key = .{ .uint = key }, .value = v };
        self.n += 1;
    }

    fn value(self: *const Params) Value {
        return .{ .map = self.entries[0..self.n] };
    }
};

/// `keyAgreement`: EC2, alg -25, crv P-256, x, y — no other parameters.
fn coseKey(allocator: Allocator, pk: *const PublicKey) Allocator.Error!Value {
    const e = try allocator.alloc(MapEntry, 5);
    e[0] = .{ .key = Value.fromI64(1), .value = Value.fromI64(2) };
    e[1] = .{ .key = Value.fromI64(3), .value = Value.fromI64(-25) };
    e[2] = .{ .key = Value.fromI64(-1), .value = Value.fromI64(1) };
    e[3] = .{ .key = Value.fromI64(-2), .value = .{ .bytes = &pk.x } };
    e[4] = .{ .key = Value.fromI64(-3), .value = .{ .bytes = &pk.y } };
    return .{ .map = e };
}

// ── the client ──────────────────────────────────────────────────────────────

/// Drives `authenticatorClientPIN` against one authenticator.
///
/// `protocol` is the PIN/UV auth protocol to use (from `Info`:
/// `preferredProtocol()`); `random` supplies the ECDH scalar and the
/// protocol-Two IVs and must be cryptographically secure.
pub const Client = struct {
    allocator: Allocator,
    transport: framing.Transport,
    random: std.Random,
    protocol: Protocol,
    /// Minimum PIN length in code points enforced before `setPin`/`changePin`
    /// send anything (`Info.effectiveMinPinLength()`).
    min_pin_length: u32 = default_min_pin_code_points,
    /// Size of the response buffer per transaction.
    max_response: usize = 2048,

    pub fn init(allocator: Allocator, transport: framing.Transport, random: std.Random, protocol: Protocol) Client {
        return .{ .allocator = allocator, .transport = transport, .random = random, .protocol = protocol };
    }

    /// A client configured from a parsed `authenticatorGetInfo`: its preferred
    /// protocol, its `minPINLength`, and `maxMsgSize` (capped at 16 KiB) as
    /// the receive buffer size. `null` when the authenticator lists no
    /// protocol this module speaks.
    pub fn fromInfo(allocator: Allocator, transport: framing.Transport, random: std.Random, info: getinfo.Info) ?Client {
        const protocol = info.preferredProtocol() orelse return null;
        var c = init(allocator, transport, random, protocol);
        c.min_pin_length = info.effectiveMinPinLength();
        if (info.max_msg_size) |m| c.max_response = @intCast(std.math.clamp(m, 64, 16 * 1024));
        return c;
    }

    fn send(self: *const Client, arena: Allocator, params: *const Params) ClientPinError!framing.Response {
        return framing.call(arena, self.transport, @backingInt(framing.Command.client_pin), params.value(), self.max_response);
    }

    fn begin(self: *const Client, sub: SubCommand) Params {
        var p: Params = .{};
        p.put(0x01, .{ .uint = @backingInt(self.protocol) });
        p.put(0x02, .{ .uint = @backingInt(sub) });
        return p;
    }

    /// `getPINRetries` (0x01).
    pub fn getPinRetries(self: *const Client) ClientPinError!PinRetries {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const params = self.begin(.get_pin_retries);
        const resp = try self.send(a, &params);
        return parsePinRetriesResponse(a, resp.body);
    }

    /// `getUVRetries` (0x07).
    pub fn getUvRetries(self: *const Client) ClientPinError!u32 {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const params = self.begin(.get_uv_retries);
        const resp = try self.send(a, &params);
        return parseUvRetriesResponse(a, resp.body);
    }

    fn getKeyAgreementIn(self: *const Client, a: Allocator) ClientPinError!PublicKey {
        const params = self.begin(.get_key_agreement);
        const resp = try self.send(a, &params);
        return parseKeyAgreementResponse(a, resp.body);
    }

    /// `getKeyAgreement` (0x02): the authenticator's key-agreement key.
    pub fn getKeyAgreement(self: *const Client) ClientPinError!PublicKey {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        return self.getKeyAgreementIn(arena.allocator());
    }

    fn openSession(self: *const Client, a: Allocator) ClientPinError!SharedSecret {
        const peer = try self.getKeyAgreementIn(a);
        var attempts: u8 = 0;
        while (true) {
            var scalar: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &scalar);
            self.random.bytes(&scalar);
            var s: SharedSecret = .{ .protocol = self.protocol, .platform_key = undefined };
            errdefer s.deinit();
            switch (self.protocol) {
                inline else => |p| {
                    var enc: ctap2pin.Impl(p).Encaps = undefined;
                    defer std.crypto.secureZero(u8, std.mem.asBytes(&enc));
                    ctap2pin.Impl(p).encapsulate(&enc, &scalar, peer) catch |e| switch (e) {
                        error.InvalidScalar => {
                            attempts += 1;
                            if (attempts >= 8) return error.EntropyFailure;
                            continue;
                        },
                        else => return e,
                    };
                    @memcpy(s.bytes[0..enc.shared_secret.len], &enc.shared_secret);
                    s.platform_key = enc.platform_key_agreement;
                },
            }
            return s;
        }
    }

    /// `setPIN` (0x03): set the first PIN. `new_pin` is UTF-8 in NFC.
    pub fn setPin(self: *const Client, new_pin: []const u8) ClientPinError!void {
        try validateNewPin(new_pin, self.min_pin_length);
        var padded = try padPin(new_pin);
        defer std.crypto.secureZero(u8, &padded);

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();

        var secret = try self.openSession(a);
        defer secret.deinit();
        const new_pin_enc = try a.alloc(u8, secret.encryptedLen(padded_pin_len));
        try secret.encrypt(self.random, new_pin_enc, &padded);
        const param = secret.authenticate(new_pin_enc); // authenticate(secret, newPinEnc)

        var params = self.begin(.set_pin);
        params.put(0x03, try coseKey(a, &secret.platform_key));
        params.put(0x04, .{ .bytes = param.slice() });
        params.put(0x05, .{ .bytes = new_pin_enc });
        _ = try self.send(a, &params);
    }

    /// `changePIN` (0x04).
    pub fn changePin(self: *const Client, current_pin: []const u8, new_pin: []const u8) ClientPinError!void {
        try validateNewPin(new_pin, self.min_pin_length);
        try validateCurrentPin(current_pin);
        var padded = try padPin(new_pin);
        defer std.crypto.secureZero(u8, &padded);
        var hash = pinHash(current_pin);
        defer std.crypto.secureZero(u8, &hash);

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();

        var secret = try self.openSession(a);
        defer secret.deinit();
        // Draw order: pinHashEnc first, then newPinEnc (protocol-Two IVs).
        const pin_hash_enc = try a.alloc(u8, secret.encryptedLen(hash.len));
        try secret.encrypt(self.random, pin_hash_enc, &hash);
        const new_pin_enc = try a.alloc(u8, secret.encryptedLen(padded_pin_len));
        try secret.encrypt(self.random, new_pin_enc, &padded);
        // authenticate(secret, newPinEnc || pinHashEnc)
        const msg = try a.alloc(u8, new_pin_enc.len + pin_hash_enc.len);
        @memcpy(msg[0..new_pin_enc.len], new_pin_enc);
        @memcpy(msg[new_pin_enc.len..], pin_hash_enc);
        const param = secret.authenticate(msg);

        var params = self.begin(.change_pin);
        params.put(0x03, try coseKey(a, &secret.platform_key));
        params.put(0x04, .{ .bytes = param.slice() });
        params.put(0x05, .{ .bytes = new_pin_enc });
        params.put(0x06, .{ .bytes = pin_hash_enc });
        _ = try self.send(a, &params);
    }

    fn tokenWithPin(self: *const Client, sub: SubCommand, pin: []const u8, permissions: ?Permissions, rp_id: ?[]const u8) ClientPinError!Token {
        try validateCurrentPin(pin);
        if (permissions) |p| if (p.toInt() == 0) return error.InvalidPermissions;
        var hash = pinHash(pin);
        defer std.crypto.secureZero(u8, &hash);

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();

        var secret = try self.openSession(a);
        defer secret.deinit();
        const pin_hash_enc = try a.alloc(u8, secret.encryptedLen(hash.len));
        try secret.encrypt(self.random, pin_hash_enc, &hash);

        var params = self.begin(sub);
        params.put(0x03, try coseKey(a, &secret.platform_key));
        params.put(0x06, .{ .bytes = pin_hash_enc });
        if (permissions) |p| params.put(0x09, .{ .uint = p.toInt() });
        if (rp_id) |r| params.put(0x0A, .{ .text = r });
        const resp = try self.send(a, &params);
        return secret.decryptToken(try parseTokenResponse(a, resp.body));
    }

    /// `getPinToken` (0x05, legacy): a token with the default mc + ga
    /// permissions.
    pub fn getPinToken(self: *const Client, pin: []const u8) ClientPinError!Token {
        return self.tokenWithPin(.get_pin_token, pin, null, null);
    }

    /// `getPinUvAuthTokenUsingPinWithPermissions` (0x09).
    pub fn getPinUvAuthTokenUsingPin(self: *const Client, pin: []const u8, permissions: Permissions, rp_id: ?[]const u8) ClientPinError!Token {
        return self.tokenWithPin(.get_pin_uv_auth_token_using_pin_with_permissions, pin, permissions, rp_id);
    }

    /// `getPinUvAuthTokenUsingUvWithPermissions` (0x06): built-in user
    /// verification (the authenticator prompts; this call blocks until it
    /// answers).
    pub fn getPinUvAuthTokenUsingUv(self: *const Client, permissions: Permissions, rp_id: ?[]const u8) ClientPinError!Token {
        if (permissions.toInt() == 0) return error.InvalidPermissions;
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();

        var secret = try self.openSession(a);
        defer secret.deinit();
        var params = self.begin(.get_pin_uv_auth_token_using_uv_with_permissions);
        params.put(0x03, try coseKey(a, &secret.platform_key));
        params.put(0x09, .{ .uint = permissions.toInt() });
        if (rp_id) |r| params.put(0x0A, .{ .text = r });
        const resp = try self.send(a, &params);
        return secret.decryptToken(try parseTokenResponse(a, resp.body));
    }
};

// ── tests: PIN rules ────────────────────────────────────────────────────────

const testing = std.testing;

test "validateNewPin: 3 vs 4 code points, multi-byte UTF-8" {
    try testing.expectError(error.PinTooShort, validateNewPin("abc", 4));
    try validateNewPin("abcd", 4);
    // 3 code points of 3 bytes each: 9 bytes but still too short.
    try testing.expectError(error.PinTooShort, validateNewPin("\u{20ac}\u{20ac}\u{20ac}", 4));
    // 4 code points of 3 bytes: fine.
    try validateNewPin("\u{20ac}\u{20ac}\u{20ac}\u{20ac}", 4);
    // 4 code points that are 2 + 4 + 1 + 1 bytes.
    try validateNewPin("\u{e4}\u{1f600}ab", 4);
    // Combining sequence: "a" + U+0301 is 2 code points however it renders.
    try testing.expectError(error.PinTooShort, validateNewPin("a\u{301}b\u{301}", 5));
    try testing.expectError(error.PinTooShort, validateNewPin("", 4));
}

test "validateNewPin: minPINLength above 4 is honoured, below 4 is not" {
    try testing.expectError(error.PinTooShort, validateNewPin("12345", 6));
    try validateNewPin("123456", 6);
    try testing.expectError(error.PinTooShort, validateNewPin("123", 1)); // the spec floor stays 4
}

test "validateNewPin: 63 vs 64 bytes" {
    const p63 = strRepeat("a", 63);
    const p64 = strRepeat("a", 64);
    try validateNewPin(p63, 4);
    try testing.expectError(error.PinTooLong, validateNewPin(p64, 4));
    // 21 * 3 = 63 bytes of euro signs, 22 * 3 = 66.
    try validateNewPin(strRepeat("\u{20ac}", 21), 4);
    try testing.expectError(error.PinTooLong, validateNewPin(strRepeat("\u{20ac}", 22), 4));
    // 62 ASCII bytes + one 2-byte code point = 64 bytes although only 63 code points.
    try testing.expectError(error.PinTooLong, validateNewPin((strRepeat("a", 62)) ++ "\u{e4}", 4));
}

test "validateNewPin: invalid UTF-8 is rejected" {
    try testing.expectError(error.PinNotUtf8, validateNewPin("ab\xffcd", 4));
    try testing.expectError(error.PinNotUtf8, validateNewPin("\xc3", 4)); // truncated sequence
    try testing.expectError(error.PinNotUtf8, validateNewPin("ab\xed\xa0\x80cd", 4)); // surrogate
}

test "validateCurrentPin: only the 63-byte cap applies" {
    try validateCurrentPin("");
    try validateCurrentPin("1");
    try validateCurrentPin(strRepeat("a", 63));
    try testing.expectError(error.PinTooLong, validateCurrentPin(strRepeat("a", 64)));
}

test "padPin and pinHash" {
    const p = try padPin("1234");
    try testing.expectEqual(@as(usize, 64), p.len);
    try testing.expectEqualSlices(u8, "1234", p[0..4]);
    for (p[4..]) |b| try testing.expectEqual(@as(u8, 0), b);
    const full = try padPin(strRepeat("a", 63));
    try testing.expectEqual(@as(u8, 0), full[63]); // always at least one padding byte
    // SHA-256("1234") starts 03ac674216f3e15c761ee1a5e255f067 (same value ctap2pin's vectors use).
    try testing.expectEqualSlices(u8, &.{ 0x03, 0xac, 0x67, 0x42, 0x16, 0xf3, 0xe1, 0x5c, 0x76, 0x1e, 0xe1, 0xa5, 0xe2, 0x55, 0xf0, 0x67 }, &pinHash("1234"));
}

test "Permissions bit values" {
    try testing.expectEqual(@as(u8, 0x01), (Permissions{ .mc = true }).toInt());
    try testing.expectEqual(@as(u8, 0x02), (Permissions{ .ga = true }).toInt());
    try testing.expectEqual(@as(u8, 0x04), (Permissions{ .cm = true }).toInt());
    try testing.expectEqual(@as(u8, 0x08), (Permissions{ .be = true }).toInt());
    try testing.expectEqual(@as(u8, 0x10), (Permissions{ .lbw = true }).toInt());
    try testing.expectEqual(@as(u8, 0x20), (Permissions{ .acfg = true }).toInt());
    try testing.expectEqual(@as(u8, 0x3f), (Permissions{ .mc = true, .ga = true, .cm = true, .be = true, .lbw = true, .acfg = true }).toInt());
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── no-panic sweep 2026-12-22 ───────────────────────────────────────────────

/// `r` must be an error union holding the error named `name` (by name, so the test also compiles against a
/// build whose function returns no error).
fn expectErrName(comptime name: []const u8, r: anytype) !void {
    if (comptime @typeInfo(@TypeOf(r)) != .error_union) return error.TestUnexpectedResult;
    if (r) |_| return error.TestUnexpectedResult else |e| try testing.expectEqualStrings(name, @errorName(e));
}

test "sweep: padPin refuses a PIN of 64 bytes instead of copying it past the block" {
    try expectErrName("PinTooLong", padPin(strRepeat("a", 64)));
    var long: [300]u8 = @splat('7');
    try expectErrName("PinTooLong", padPin(&long));
}

test "sweep: a hand-built Token or Signature with len past its buffer is cut or refused, not indexed out of range" {
    const tok: Token = .{ .protocol = .one, .len = 200 };
    try testing.expectEqual(@as(usize, 32), tok.slice().len);
    try testing.expectError(error.InvalidToken, tok.authenticate("m"));
    const tok2: Token = .{ .protocol = .two, .len = 255 };
    try testing.expectError(error.InvalidToken, tok2.authenticate("m"));
    const sig: Signature = .{ .len = 255 };
    try testing.expectEqual(@as(usize, 32), sig.slice().len);
}
