// SPDX-License-Identifier: MIT

//! What the formats share: AES-CTR with HMAC, base64 of any length, JSON members.

const std = @import("std");
const aesct = @import("aesct");
const entropy = @import("entropy");
const matrix_json = @import("matrix-json");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const iv_length = 16;
pub const mac_length = 32;

/// AES-256-CTR and HMAC-SHA-256 over the ciphertext, the pair that secret
/// storage and the export file use.
pub const CtrHmac = struct {
    aes: [32]u8,
    mac: [32]u8,

    pub fn wipe(self: *CtrHmac) void {
        std.crypto.secureZero(u8, &self.aes);
        std.crypto.secureZero(u8, &self.mac);
    }

    /// Encrypts and decrypts; `out` may be `in`.
    pub fn xor(self: *const CtrHmac, iv: *const [iv_length]u8, in: []const u8, out: []u8) void {
        burn.run(burn.secret_burn, void, xorBody, .{ self, iv, in, out });
    }

    fn xorBody(self: *const CtrHmac, iv: *const [iv_length]u8, in: []const u8, out: []u8) void {
        const Ctx = aesct.Aes256.EncryptCtx;
        var ctx: Ctx = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));
        aesct.Aes256.initEncInto(&ctx, &self.aes);
        std.crypto.core.modes.ctr(Ctx, ctx, out, in, iv.*, .big);
    }

    pub fn tag(self: *const CtrHmac, data: []const u8, out: *[mac_length]u8) void {
        burn.run(burn.secret_burn, void, tagBody, .{ self, data, out });
    }

    fn tagBody(self: *const CtrHmac, data: []const u8, out: *[mac_length]u8) void {
        HmacSha256.create(out, data, &self.mac);
    }

    pub fn tagMatches(self: *const CtrHmac, data: []const u8, received: *const [mac_length]u8) bool {
        var want: [mac_length]u8 = undefined;
        self.tag(data, &want);
        return public(bool, std.crypto.timing_safe.eql([mac_length]u8, want, received.*));
    }
};

/// A fresh counter block. Bit 63 is zero because some implementations count in
/// 64 bits only: with it clear, no file is long enough to show the difference.
pub fn randomIv(io: std.Io) [iv_length]u8 {
    var iv: [iv_length]u8 = undefined;
    entropy.fill(io, &iv);
    iv[8] &= 0x7f;
    return iv;
}

/// A value computed from a secret that the contract makes public (a verdict).
/// Without `-fvalgrind` the identity; with it, ctgrind is told so.
pub inline fn public(comptime T: type, value: T) T {
    var x = value;
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&x));
    return x;
}

/// The same for what is sent or stored in the open: ciphertext and MACs. Only
/// ctgrind notices.
pub inline fn publish(bytes: []const u8) void {
    std.valgrind.memcheck.makeMemDefined(bytes);
}

/// Base64 with or without padding; null for anything else. Not constant-time:
/// for ciphertext.
pub fn decodeBase64Alloc(gpa: Allocator, text: []const u8) Allocator.Error!?[]u8 {
    const decoder = if (std.mem.endsWith(u8, text, "=")) &std.base64.standard.Decoder else &std.base64.standard_no_pad.Decoder;
    const out = try gpa.alloc(u8, decoder.calcSizeForSlice(text) catch return null);
    decoder.decode(out, text) catch {
        gpa.free(out);
        return null;
    };
    return out;
}

pub fn encodeBase64Alloc(gpa: Allocator, bytes: []const u8) Allocator.Error![]u8 {
    const encoder = std.base64.standard_no_pad.Encoder;
    const out = try gpa.alloc(u8, encoder.calcSize(bytes.len));
    _ = encoder.encode(out, bytes);
    return out;
}

/// The string member `name` of `object`, or null.
pub fn string(object: Value, name: []const u8) ?[]const u8 {
    if (object != .object) return null;
    const member = object.object.get(name) orelse return null;
    return if (member == .string) member.string else null;
}

/// The string member `name` of `object` as base64 of exactly `n` bytes, or null.
pub fn fixedBytes(comptime n: usize, object: Value, name: []const u8) ?[n]u8 {
    return matrix_json.signing.decodeBase64(n, string(object, name) orelse return null);
}

/// An object with the given string members, allocated from `arena`; the strings
/// are kept, not copied.
pub fn stringObject(arena: Allocator, members: []const [2][]const u8) Allocator.Error!Value {
    var object: std.json.ObjectMap = .empty;
    for (members) |m| try object.put(arena, m[0], .{ .string = m[1] });
    return .{ .object = object };
}

/// Wipes and frees a buffer that held a secret.
pub fn wipeFree(gpa: Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    gpa.free(bytes);
}
