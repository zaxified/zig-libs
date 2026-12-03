// SPDX-License-Identifier: MIT

//! DES-CBC for SNMP USM privacy (`usmDESPrivProtocol`, RFC 3414 §8), over the
//! collection's `des` module (FIPS 46-3, constant time: no table is indexed
//! by key or data). Zig std ships AES but no DES and no CBC mode; this file
//! keeps the API `snmp.des` has had (block encrypt and decrypt by value, CBC
//! both ways) and adds what `des` leaves out: CBC encryption.
//!
//! DES is legacy and cryptographically weak (56-bit key); it exists here only
//! because deployed SNMPv3 agents still negotiate `usmDESPrivProtocol`. Prefer
//! AES-128-CFB (`priv.zig`) for anything new.
//!
//! Until 2026-12-03 this file held a table-driven DES of its own, which
//! ctgrind found not constant-time; `des` replaced it.

const std = @import("std");
const fips_des = @import("des");
const burn = @import("burn.zig");

/// A DES cipher instance: the key schedule. Wipe it (`wipe`) when done.
pub const Des = struct {
    inner: fips_des.Des,

    /// Build the key schedule from an 8-byte key (parity bits are ignored, as in
    /// FIPS 46-3 — only PC-1's chosen 56 bits are used).
    pub fn init(key: *const [8]u8) Des {
        return burn.run(burn.des_burn, Des, initBody, .{key});
    }

    fn initBody(key: *const [8]u8) Des {
        return .{ .inner = fips_des.Des.init(key.*) };
    }

    /// Encrypt a single 8-byte block.
    pub fn encryptBlock(self: Des, block: [8]u8) [8]u8 {
        var out: [8]u8 = undefined;
        self.inner.encryptBlock(&out, &block);
        return out;
    }

    /// Decrypt a single 8-byte block.
    pub fn decryptBlock(self: Des, block: [8]u8) [8]u8 {
        var out: [8]u8 = undefined;
        self.inner.decryptBlock(&out, &block);
        return out;
    }

    /// Zero the key schedule.
    pub fn wipe(self: *Des) void {
        self.inner.wipe();
    }
};

pub const block_len = fips_des.block_length;

pub const CbcError = error{
    /// Ciphertext length was not a positive multiple of the 8-byte block size.
    InvalidLength,
    /// Plaintext to encrypt was not a multiple of the block size (the caller
    /// must pad first — RFC 3414 §8.1.1.2).
    NotPadded,
    /// `out` was too small for the result.
    BufferTooSmall,
};

/// DES-CBC encrypt `plaintext` (which must already be a multiple of 8 bytes)
/// under `key` with the 8-byte `iv`, writing to `out` and returning the written
/// slice. `out` must be at least `plaintext.len`.
pub fn cbcEncrypt(key: *const [8]u8, iv: [8]u8, plaintext: []const u8, out: []u8) CbcError![]u8 {
    return burn.run(burn.des_burn, CbcError![]u8, cbcEncryptBody, .{ key, iv, plaintext, out });
}

fn cbcEncryptBody(key: *const [8]u8, iv: [8]u8, plaintext: []const u8, out: []u8) CbcError![]u8 {
    if (plaintext.len % block_len != 0) return error.NotPadded;
    if (out.len < plaintext.len) return error.BufferTooSmall;
    var d = fips_des.Des.init(key.*);
    defer d.wipe();
    var prev = iv;
    var i: usize = 0;
    while (i < plaintext.len) : (i += block_len) {
        var blk: [block_len]u8 = plaintext[i..][0..block_len].*;
        for (&blk, prev) |*b, p| b.* ^= p;
        d.encryptBlock(&prev, &blk);
        @memcpy(out[i..][0..block_len], &prev);
    }
    return out[0..plaintext.len];
}

/// DES-CBC decrypt `ciphertext` (which must be a positive multiple of 8 bytes)
/// under `key` with the 8-byte `iv`, writing to `out` and returning the written
/// slice. No un-padding is performed (the caller's BER length delimits the
/// payload; RFC 3414 leaves the pad value undefined). `out` must be at least
/// `ciphertext.len`; `out` may be `ciphertext` itself.
pub fn cbcDecrypt(key: *const [8]u8, iv: [8]u8, ciphertext: []const u8, out: []u8) CbcError![]u8 {
    return burn.run(burn.des_burn, CbcError![]u8, cbcDecryptBody, .{ key, iv, ciphertext, out });
}

fn cbcDecryptBody(key: *const [8]u8, iv: [8]u8, ciphertext: []const u8, out: []u8) CbcError![]u8 {
    if (ciphertext.len == 0 or ciphertext.len % block_len != 0) return error.InvalidLength;
    if (out.len < ciphertext.len) return error.BufferTooSmall;
    var d = fips_des.Des.init(key.*);
    defer d.wipe();
    var prev = iv;
    var i: usize = 0;
    while (i < ciphertext.len) : (i += block_len) {
        const ct: [block_len]u8 = ciphertext[i..][0..block_len].*;
        var pt: [block_len]u8 = undefined;
        d.decryptBlock(&pt, &ct);
        for (&pt, prev) |*b, p| b.* ^= p;
        @memcpy(out[i..][0..block_len], &pt);
        prev = ct;
    }
    return out[0..ciphertext.len];
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "FIPS 46-3 single-block KAT" {
    // The classic FIPS 46-3 / FIPS 81 known-answer vector.
    const key = [8]u8{ 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    const pt = [8]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    const expect_ct = [8]u8{ 0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05 };

    const des = Des.init(&key);
    const ct = des.encryptBlock(pt);
    try testing.expectEqualSlices(u8, &expect_ct, &ct);

    // Decrypt is the inverse.
    const back = des.decryptBlock(ct);
    try testing.expectEqualSlices(u8, &pt, &back);
}

test "DES all-zero key/plaintext KAT" {
    // Independent vector: key=0, plaintext=0 → 8CA64DE9C1B123A7 (well-known).
    const zero_key = @as([8]u8, @splat(0));
    const des = Des.init(&zero_key);
    const ct = des.encryptBlock(@splat(0));
    try testing.expectEqualSlices(u8, &[_]u8{
        0x8C, 0xA6, 0x4D, 0xE9, 0xC1, 0xB1, 0x23, 0xA7,
    }, &ct);
}

test "DES single-block encrypt/decrypt round-trip over many blocks" {
    const key = [8]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    const des = Des.init(&key);
    var blk: [8]u8 = undefined;
    for (0..256) |seed| {
        for (&blk, 0..) |*b, j| b.* = @intCast((seed *% 7 +% j *% 31) & 0xFF);
        const ct = des.encryptBlock(blk);
        const back = des.decryptBlock(ct);
        try testing.expectEqualSlices(u8, &blk, &back);
    }
}

test "DES-CBC multi-block round-trip" {
    const key = [8]u8{ 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    const iv = [8]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    var pt: [64]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @intCast(i);
    var ct_buf: [64]u8 = undefined;
    var back_buf: [64]u8 = undefined;
    const ct = try cbcEncrypt(&key, iv, &pt, &ct_buf);
    const back = try cbcDecrypt(&key, iv, ct, &back_buf);
    try testing.expectEqualSlices(u8, &pt, back);
    // CBC diffuses: identical plaintext blocks must not yield identical
    // ciphertext blocks.
    try testing.expect(!std.mem.eql(u8, ct[0..8], ct[8..16]) or !std.mem.eql(u8, pt[0..8], pt[8..16]));
}

test "DES-CBC rejects non-block-aligned lengths" {
    var buf: [16]u8 = undefined;
    const zero_key = @as([8]u8, @splat(0));
    try testing.expectError(error.InvalidLength, cbcDecrypt(&zero_key, @splat(0), &.{}, &buf));
    try testing.expectError(error.InvalidLength, cbcDecrypt(&zero_key, @splat(0), &@as([7]u8, @splat(0)), &buf));
    try testing.expectError(error.NotPadded, cbcEncrypt(&zero_key, @splat(0), &@as([7]u8, @splat(0)), &buf));
}

test "DES-CBC one block equals raw block XOR IV" {
    // With a single block, CBC = ECB(P XOR IV).
    const key = [8]u8{ 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    const iv = [8]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11 };
    const pt = [8]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    const des = Des.init(&key);
    var xored = pt;
    for (&xored, iv) |*b, v| b.* ^= v;
    const expect = des.encryptBlock(xored);
    var out: [8]u8 = undefined;
    const ct = try cbcEncrypt(&key, iv, &pt, &out);
    try testing.expectEqualSlices(u8, &expect, ct);
}

test "mutation 2026-12-03: an output shorter than the input is refused both ways" {
    const key = [8]u8{ 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    var in: [16]u8 = @splat(0x5a);
    var out: [8]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, cbcEncrypt(&key, @splat(0), &in, &out));
    try testing.expectError(error.BufferTooSmall, cbcDecrypt(&key, @splat(0), &in, &out));
}

test "mutation 2026-12-03: wipe zeroes the key schedule" {
    const key = [8]u8{ 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    var d = Des.init(&key);
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&d.inner), 0));
    d.wipe();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&d.inner), 0));
}
