// SPDX-License-Identifier: MIT

//! The file clients write for "export room keys" (Matrix specification, "Key
//! exports"): a JSON array of sessions under a passphrase, as text between
//! `BEGIN`/`END MEGOLM SESSION DATA` lines.

const std = @import("std");
const entropy = @import("entropy");
const burn = @import("burn.zig");
const util = @import("util.zig");

const Allocator = std.mem.Allocator;
const CtrHmac = util.CtrHmac;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

const header = "-----BEGIN MEGOLM SESSION DATA-----";
const footer = "-----END MEGOLM SESSION DATA-----";
const version = 1;
/// Version, salt, IV, rounds.
const prefix_length = 1 + 16 + 16 + 4;
const line_length = 76;

/// As for a new secret storage key; the specification asks for 100,000 at least.
pub const default_rounds = 500_000;

/// An export of `sessions` (the JSON array, as text), PBKDF2 with `rounds`
/// in the calling thread. Panics when `rounds` is zero. The caller frees the result, which holds
/// nothing in the clear.
pub fn seal(gpa: Allocator, io: std.Io, passphrase: []const u8, rounds: u32, sessions: []const u8) Allocator.Error![]u8 {
    if (rounds == 0) @panic("matrix-backup: an export needs at least one round");
    const raw = try gpa.alloc(u8, prefix_length + sessions.len + util.mac_length);
    defer gpa.free(raw);
    const covered = raw[0 .. raw.len - util.mac_length];
    raw[0] = version;
    entropy.fill(io, raw[1..17]);
    raw[17..33].* = util.randomIv(io);
    std.mem.writeInt(u32, raw[33..37], rounds, .big);

    var keys: CtrHmac = undefined;
    defer keys.wipe();
    derive(passphrase, raw[1..17], rounds, &keys);
    keys.xor(raw[17..33], sessions, covered[prefix_length..]);
    keys.tag(covered, raw[covered.len..][0..util.mac_length]);
    util.publish(raw);
    return armor(gpa, raw);
}

fn armor(gpa: Allocator, raw: []const u8) Allocator.Error![]u8 {
    // Padded, unlike the rest of Matrix: older importers insist on it.
    const encoder = std.base64.standard.Encoder;
    const body = try gpa.alloc(u8, encoder.calcSize(raw.len));
    defer gpa.free(body);
    _ = encoder.encode(body, raw);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, header ++ "\n");
    var rest: []const u8 = body;
    while (rest.len > 0) {
        const n = @min(rest.len, line_length);
        try out.appendSlice(gpa, rest[0..n]);
        try out.append(gpa, '\n');
        rest = rest[n..];
    }
    try out.appendSlice(gpa, footer ++ "\n");
    return out.toOwnedSlice(gpa);
}

pub const Limits = struct {
    /// The file names the number of rounds; more than this is refused, or a
    /// crafted one could keep the device busy for hours.
    max_rounds: u32 = 10_000_000,
};

pub const OpenError = Allocator.Error || error{
    /// Not an export file, or cut short.
    Malformed,
    UnsupportedVersion,
    TooManyRounds,
    /// The passphrase is wrong, or the file was changed.
    AuthenticationFailed,
};

/// The sessions in the export `text`, JSON text. Whoever knew the passphrase
/// wrote it, so it is still untrusted input. The caller wipes and frees it.
pub fn open(gpa: Allocator, passphrase: []const u8, text: []const u8, limits: Limits) OpenError![]u8 {
    const raw = try dearmor(gpa, text);
    defer gpa.free(raw);
    if (raw.len < prefix_length + util.mac_length) return error.Malformed;
    if (raw[0] != version) return error.UnsupportedVersion;
    const rounds = std.mem.readInt(u32, raw[33..37], .big);
    if (rounds == 0) return error.Malformed;
    if (rounds > limits.max_rounds) return error.TooManyRounds;

    const covered = raw[0 .. raw.len - util.mac_length];
    const out = try gpa.alloc(u8, covered.len - prefix_length);
    errdefer gpa.free(out);
    var keys: CtrHmac = undefined;
    defer keys.wipe();
    derive(passphrase, raw[1..17], rounds, &keys);
    if (!keys.tagMatches(covered, raw[covered.len..][0..util.mac_length])) return error.AuthenticationFailed;
    keys.xor(raw[17..33], covered[prefix_length..], out);
    return out;
}

fn dearmor(gpa: Allocator, text: []const u8) OpenError![]u8 {
    const whole = std.mem.trim(u8, text, &std.ascii.whitespace);
    const rest = std.mem.cutPrefix(u8, whole, header) orelse return error.Malformed;
    const armored = std.mem.cutSuffix(u8, rest, footer) orelse return error.Malformed;
    const body = try gpa.alloc(u8, armored.len);
    defer gpa.free(body);
    var n: usize = 0;
    for (armored) |c| {
        if (std.ascii.isWhitespace(c)) continue;
        body[n] = c;
        n += 1;
    }
    return try util.decodeBase64Alloc(gpa, body[0..n]) orelse error.Malformed;
}

fn derive(passphrase: []const u8, salt: *const [16]u8, rounds: u32, out: *CtrHmac) void {
    burn.run(burn.secret_burn, void, deriveBody, .{ passphrase, salt, rounds, out });
}

fn deriveBody(passphrase: []const u8, salt: *const [16]u8, rounds: u32, out: *CtrHmac) void {
    var both: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &both);
    std.crypto.pwhash.pbkdf2(&both, passphrase, salt, rounds, HmacSha512) catch unreachable;
    out.* = .{ .aes = both[0..32].*, .mac = both[32..].* };
}
