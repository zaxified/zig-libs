// SPDX-License-Identifier: MIT

//! A 32-byte key as text to write down (Matrix specification, "Cryptographic
//! key representation"): `8B 01`, the key, the XOR of all of it, in base58.
//! Clients call it the recovery key. Constant-time: the text is the key.

const std = @import("std");
const base58 = @import("bech32").base58;
const burn = @import("burn.zig");
const public = @import("util.zig").public;

const prefix = [2]u8{ 0x8b, 0x01 };
const raw_length = prefix.len + 32 + 1;
/// With this prefix every key has 48 digits.
const digits = 48;
/// Twelve groups of four and the spaces between them.
pub const text_length = digits + digits / 4 - 1;

/// The text for `key`, in groups of four characters. The text is as secret as
/// the key: the caller wipes `out`.
pub fn encode(key: *const [32]u8, out: *[text_length]u8) void {
    burn.run(burn.secret_burn, void, encodeBody, .{ key, out });
}

fn encodeBody(key: *const [32]u8, out: *[text_length]u8) void {
    var raw: [raw_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    raw[0..2].* = prefix;
    raw[2..34].* = key.*;
    raw[34] = parity(raw[0..34]);
    var text: [digits]u8 = undefined;
    defer std.crypto.secureZero(u8, &text);
    const got = base58.encodeSecret(&raw, &text) catch unreachable;
    std.debug.assert(got.len == digits);
    @memset(out, ' ');
    for (0..digits / 4) |i| out[5 * i ..][0..4].* = text[4 * i ..][0..4].*;
}

/// The key `text` stands for. ASCII white space is ignored wherever it is; its
/// positions and the verdict are all the timing tells. `out` is zero on an error.
pub fn decode(text: []const u8, out: *[32]u8) error{InvalidRecoveryKey}!void {
    return burn.run(burn.secret_burn, error{InvalidRecoveryKey}!void, decodeBody, .{ text, out });
}

fn decodeBody(text: []const u8, out: *[32]u8) error{InvalidRecoveryKey}!void {
    @memset(out, 0);
    var bare: [digits]u8 = undefined;
    defer std.crypto.secureZero(u8, &bare);
    var n: usize = 0;
    for (text) |c| {
        const space = @intFromBool(c == ' ') | (@intFromBool(c >= '\t') & @intFromBool(c <= '\r'));
        if (public(u1, space) == 1) continue;
        if (n == digits) return error.InvalidRecoveryKey;
        bare[n] = c;
        n += 1;
    }
    var raw: [raw_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    const got = base58.decodeSecret(bare[0..n], &raw) catch return error.InvalidRecoveryKey;
    if (got.len != raw_length) return error.InvalidRecoveryKey;
    const wrong = (raw[0] ^ prefix[0]) | (raw[1] ^ prefix[1]) | parity(&raw);
    if (public(u8, wrong) != 0) return error.InvalidRecoveryKey;
    out.* = raw[2..34].*;
}

// secret-api-ok: one byte that goes into the text; the callers run under the burn.
fn parity(bytes: []const u8) u8 {
    var x: u8 = 0;
    for (bytes) |b| x ^= b;
    return x;
}
