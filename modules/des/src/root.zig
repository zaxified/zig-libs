// SPDX-License-Identifier: MIT

//! des — the DES block cipher (FIPS 46-3) and Triple DES / TDEA with three
//! keys, EDE (NIST SP 800-67 Rev. 2, keying option 1), plus CBC decryption.
//!
//! LEGACY ONLY. Its one purpose is reading old files: OpenSSL's encrypted PEM
//! keys (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: DES-EDE3-CBC,<iv>`) written by
//! `openssl genrsa -des3` and old guides. Nothing new should be encrypted with
//! it: 64-bit blocks (Sweet32), 112 bits of effective TDEA strength, and
//! NIST disallows TDEA encryption after 2023. There is deliberately no CBC
//! encryption function; `encryptBlock` exists for the test vectors and for
//! callers that need the primitive.
//!
//! Written from the standard's text (IP, E, P, PC-1, PC-2, S1..S8, the shift
//! schedule). Bits are numbered as in the standard: bit 1 is the most
//! significant bit of the block.
//!
//! Constant time. The key is secret (typically derived from a password), so
//! no memory access or branch depends on secret data: every permutation is a
//! fixed sequence of bit moves (indices are comptime constants), and each
//! S-box lookup scans all 64 entries under a mask. The cost is a few
//! microseconds per block; this is not a fast implementation.

const std = @import("std");

pub const meta = .{
    .doc = "DES (FIPS 46-3) and three-key Triple DES EDE (SP 800-67 Rev. 2), constant-time, with CBC decryption; LEGACY, for reading old OpenSSL DES-EDE3-CBC encrypted keys",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "FIPS 46-3 / NIST SP 800-67 Rev. 2",
    .deps = .{},
};

pub const block_length = 8;

// ---- FIPS 46-3 tables ----------------------------------------------------

const ip_table = [64]u8{
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9,  1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
};

/// IP^-1, derived from IP (the final permutation is its inverse).
const fp_table = blk: {
    var t: [64]u8 = undefined;
    for (ip_table, 0..) |v, i| t[v - 1] = @intCast(i + 1);
    break :blk t;
};

const e_table = [48]u8{
    32, 1,  2,  3,  4,  5,
    4,  5,  6,  7,  8,  9,
    8,  9,  10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
};

const p_table = [32]u8{
    16, 7,  20, 21, 29, 12, 28, 17,
    1,  15, 23, 26, 5,  18, 31, 10,
    2,  8,  24, 14, 32, 27, 3,  9,
    19, 13, 30, 6,  22, 11, 4,  25,
};

const pc1_table = [56]u8{
    57, 49, 41, 33, 25, 17, 9,
    1,  58, 50, 42, 34, 26, 18,
    10, 2,  59, 51, 43, 35, 27,
    19, 11, 3,  60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7,  62, 54, 46, 38, 30, 22,
    14, 6,  61, 53, 45, 37, 29,
    21, 13, 5,  28, 20, 12, 4,
};

const pc2_table = [48]u8{
    14, 17, 11, 24, 1,  5,
    3,  28, 15, 6,  21, 10,
    23, 19, 12, 4,  26, 8,
    16, 7,  27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
};

const shifts = [16]u8{ 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

/// S1..S8, each as the standard's 4 rows of 16 (row-major, 64 entries).
const sbox = [8][64]u8{
    .{
        14, 4,  13, 1, 2,  15, 11, 8,  3,  10, 6,  12, 5,  9,  0, 7,
        0,  15, 7,  4, 14, 2,  13, 1,  10, 6,  12, 11, 9,  5,  3, 8,
        4,  1,  14, 8, 13, 6,  2,  11, 15, 12, 9,  7,  3,  10, 5, 0,
        15, 12, 8,  2, 4,  9,  1,  7,  5,  11, 3,  14, 10, 0,  6, 13,
    },
    .{
        15, 1,  8,  14, 6,  11, 3,  4,  9,  7, 2,  13, 12, 0, 5,  10,
        3,  13, 4,  7,  15, 2,  8,  14, 12, 0, 1,  10, 6,  9, 11, 5,
        0,  14, 7,  11, 10, 4,  13, 1,  5,  8, 12, 6,  9,  3, 2,  15,
        13, 8,  10, 1,  3,  15, 4,  2,  11, 6, 7,  12, 0,  5, 14, 9,
    },
    .{
        10, 0,  9,  14, 6, 3,  15, 5,  1,  13, 12, 7,  11, 4,  2,  8,
        13, 7,  0,  9,  3, 4,  6,  10, 2,  8,  5,  14, 12, 11, 15, 1,
        13, 6,  4,  9,  8, 15, 3,  0,  11, 1,  2,  12, 5,  10, 14, 7,
        1,  10, 13, 0,  6, 9,  8,  7,  4,  15, 14, 3,  11, 5,  2,  12,
    },
    .{
        7,  13, 14, 3, 0,  6,  9,  10, 1,  2, 8, 5,  11, 12, 4,  15,
        13, 8,  11, 5, 6,  15, 0,  3,  4,  7, 2, 12, 1,  10, 14, 9,
        10, 6,  9,  0, 12, 11, 7,  13, 15, 1, 3, 14, 5,  2,  8,  4,
        3,  15, 0,  6, 10, 1,  13, 8,  9,  4, 5, 11, 12, 7,  2,  14,
    },
    .{
        2,  12, 4,  1,  7,  10, 11, 6,  8,  5,  3,  15, 13, 0, 14, 9,
        14, 11, 2,  12, 4,  7,  13, 1,  5,  0,  15, 10, 3,  9, 8,  6,
        4,  2,  1,  11, 10, 13, 7,  8,  15, 9,  12, 5,  6,  3, 0,  14,
        11, 8,  12, 7,  1,  14, 2,  13, 6,  15, 0,  9,  10, 4, 5,  3,
    },
    .{
        12, 1,  10, 15, 9, 2,  6,  8,  0,  13, 3,  4,  14, 7,  5,  11,
        10, 15, 4,  2,  7, 12, 9,  5,  6,  1,  13, 14, 0,  11, 3,  8,
        9,  14, 15, 5,  2, 8,  12, 3,  7,  0,  4,  10, 1,  13, 11, 6,
        4,  3,  2,  12, 9, 5,  15, 10, 11, 14, 1,  7,  6,  0,  8,  13,
    },
    .{
        4,  11, 2,  14, 15, 0, 8,  13, 3,  12, 9, 7,  5,  10, 6, 1,
        13, 0,  11, 7,  4,  9, 1,  10, 14, 3,  5, 12, 2,  15, 8, 6,
        1,  4,  11, 13, 12, 3, 7,  14, 10, 15, 6, 8,  0,  5,  9, 2,
        6,  11, 13, 8,  1,  4, 10, 7,  9,  5,  0, 15, 14, 2,  3, 12,
    },
    .{
        13, 2,  8,  4, 6,  15, 11, 1,  10, 9,  3,  14, 5,  0,  12, 7,
        1,  15, 13, 8, 10, 3,  7,  4,  12, 5,  6,  11, 0,  14, 9,  2,
        7,  11, 4,  1, 9,  12, 14, 2,  0,  6,  10, 13, 15, 3,  5,  8,
        2,  1,  14, 7, 4,  10, 8,  13, 15, 12, 9,  0,  3,  5,  6,  11,
    },
};

/// out = bits `table[0..]` of `x` (an `in_bits`-wide value, bit 1 = MSB), the
/// first table entry becoming the MSB of the `table.len`-bit result. The table
/// is comptime, so this is a fixed sequence of shifts and masks.
inline fn permute(comptime table: anytype, comptime in_bits: u7, x: u64) u64 {
    var out: u64 = 0;
    inline for (table) |pos| {
        out = (out << 1) | ((x >> (in_bits - pos)) & 1);
    }
    return out;
}

/// S-box lookup that touches every entry: the result is the entry at `idx`,
/// selected by a mask, never by an address derived from `idx`.
fn sboxLookup(comptime n: usize, idx: u32) u32 {
    var r: u32 = 0;
    inline for (0..64) |j| {
        const diff: u32 = @as(u32, j) ^ idx; // < 64
        const eq = (diff -% 1) >> 31; // 1 iff diff == 0
        r |= @as(u32, sbox[n][j]) & (0 -% eq);
    }
    return r;
}

fn feistel(r: u32, k: u64) u32 {
    const e = permute(e_table, 32, r) ^ k; // 48 bits
    var s: u64 = 0;
    inline for (0..8) |n| {
        const six: u32 = @intCast((e >> (42 - 6 * n)) & 63);
        // Row = outer bits (b1 b6), column = inner four bits (b2..b5).
        const row = ((six >> 4) & 2) | (six & 1);
        const col = (six >> 1) & 15;
        s = (s << 4) | sboxLookup(n, row * 16 + col);
    }
    return @intCast(permute(p_table, 32, s));
}

fn rol28(x: u64, n: u6) u64 {
    const mask: u64 = (1 << 28) - 1;
    return ((x << n) | (x >> (28 - n))) & mask;
}

/// Single DES: the building block.
pub const Des = struct {
    pub const key_length = 8;

    /// The 16 round keys, 48 bits each.
    subkeys: [16]u64,

    /// Parity bits (the low bit of every key byte) are ignored, as FIPS 46-3
    /// allows: PC-1 never selects them.
    pub fn init(key: [8]u8) Des {
        var k = permute(pc1_table, 64, std.mem.readInt(u64, &key, .big));
        var c: u64 = k >> 28;
        var d: u64 = k & ((1 << 28) - 1);
        var sk: [16]u64 = undefined;
        inline for (shifts, 0..) |s, i| {
            c = rol28(c, s);
            d = rol28(d, s);
            sk[i] = permute(pc2_table, 56, (c << 28) | d);
        }
        std.crypto.secureZero(u64, (&c)[0..1]);
        std.crypto.secureZero(u64, (&d)[0..1]);
        std.crypto.secureZero(u64, (&k)[0..1]);
        return .{ .subkeys = sk };
    }

    fn crypt(d: *const Des, out: *[8]u8, in: *const [8]u8, comptime decrypt: bool) void {
        const x = permute(ip_table, 64, std.mem.readInt(u64, in, .big));
        var l: u32 = @intCast(x >> 32);
        var r: u32 = @truncate(x);
        inline for (0..16) |i| {
            const k = d.subkeys[if (decrypt) 15 - i else i];
            const t = l ^ feistel(r, k);
            l = r;
            r = t;
        }
        // Preoutput is R16 || L16 (the halves are swapped before IP^-1).
        const pre = (@as(u64, r) << 32) | l;
        std.mem.writeInt(u64, out, permute(fp_table, 64, pre), .big);
    }

    pub fn encryptBlock(d: *const Des, out: *[8]u8, in: *const [8]u8) void {
        d.crypt(out, in, false);
    }

    pub fn decryptBlock(d: *const Des, out: *[8]u8, in: *const [8]u8) void {
        d.crypt(out, in, true);
    }

    pub fn wipe(d: *Des) void {
        std.crypto.secureZero(u64, &d.subkeys);
    }
};

/// Three-key Triple DES, EDE: E(k3, D(k2, E(k1, x))).
pub const TripleDes = struct {
    pub const key_length = 24;

    k1: Des,
    k2: Des,
    k3: Des,

    pub fn init(key: [24]u8) TripleDes {
        return .{
            .k1 = Des.init(key[0..8].*),
            .k2 = Des.init(key[8..16].*),
            .k3 = Des.init(key[16..24].*),
        };
    }

    pub fn encryptBlock(d: *const TripleDes, out: *[8]u8, in: *const [8]u8) void {
        var t: [8]u8 = undefined;
        d.k1.encryptBlock(&t, in);
        d.k2.decryptBlock(&t, &t);
        d.k3.encryptBlock(out, &t);
        std.crypto.secureZero(u8, &t);
    }

    pub fn decryptBlock(d: *const TripleDes, out: *[8]u8, in: *const [8]u8) void {
        var t: [8]u8 = undefined;
        d.k3.decryptBlock(&t, in);
        d.k2.encryptBlock(&t, &t);
        d.k1.decryptBlock(out, &t);
        std.crypto.secureZero(u8, &t);
    }

    pub fn wipe(d: *TripleDes) void {
        d.k1.wipe();
        d.k2.wipe();
        d.k3.wipe();
    }
};

/// CBC decryption in place. `buf.len` must be a multiple of 8, else
/// `error.InvalidLength` (nothing is modified). No padding handling: the
/// caller checks PKCS#7. `cipher` is a `Des` or `TripleDes` (value or pointer).
pub fn decryptCbc(cipher: anytype, iv: [8]u8, buf: []u8) error{InvalidLength}!void {
    if (buf.len % block_length != 0) return error.InvalidLength;
    var prev = iv;
    var i: usize = 0;
    while (i < buf.len) : (i += block_length) {
        const blk: *[8]u8 = buf[i..][0..8];
        const ct = blk.*;
        cipher.decryptBlock(blk, &ct);
        for (blk, prev) |*b, p| b.* ^= p;
        prev = ct;
    }
}

test {
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
}

test "S-boxes: every row is a permutation of 0..15" {
    // Table transcription check independent of the vectors.
    inline for (0..8) |n| {
        for (0..4) |row| {
            var seen: u16 = 0;
            for (0..16) |c| seen |= @as(u16, 1) << @intCast(sbox[n][row * 16 + c]);
            try std.testing.expectEqual(@as(u16, 0xffff), seen);
        }
    }
}
