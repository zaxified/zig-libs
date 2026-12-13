// SPDX-License-Identifier: MIT

//! des — the DES block cipher (FIPS 46-3) and Triple DES / TDEA with three
//! keys, EDE (NIST SP 800-67 Rev. 2, keying option 1), plus ECB and CBC.
//!
//! LEGACY ONLY. It exists for old data: reading OpenSSL's encrypted PEM
//! keys (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: DES-EDE3-CBC,<iv>`) written by
//! `openssl genrsa -des3` and old guides, and writing the same formats for a
//! reader that still needs them. Nothing new should be protected with it: 64-bit blocks (Sweet32), 112 bits of effective TDEA strength, and
//! NIST disallows TDEA encryption after 2023. The encrypting entry points
//! (`encryptCbc`, `Cbc.encrypt`, `encryptEcb`, `encryptBlock`) exist for data
//! a legacy reader still requires and for the test vectors; ECB leaks the
//! structure of the data and neither mode authenticates anything.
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
    .doc = "DES (FIPS 46-3) and three-key Triple DES EDE (SP 800-67 Rev. 2), constant-time, with ECB and CBC (decryption for reading old OpenSSL DES-EDE3-CBC encrypted keys, encryption for legacy writers); LEGACY",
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
    /// allows: PC-1 never selects them. `key` is taken by value: the copy is
    /// the caller's and is not wiped here; `initInto` takes it by pointer.
    // secret-api-ok: no burn by design: locals are zeroed by hand and stackprobe_test.zig probes this entry with .burn=false and finds no key/round-key residue; the by-value form wraps the Into twin.
    pub fn init(key: [8]u8) Des {
        var d: Des = undefined;
        initInto(&d, &key);
        return d;
    }

    /// `init` writing the round keys straight into `out`, with no local copy
    /// of the schedule left on the stack (`src/stackprobe_test.zig`: the by-value
    /// form's local array left round-key bytes on the dead stack).
    // secret-api-ok: no burn by design: locals are zeroed by hand and stackprobe_test.zig probes this entry with .burn=false and finds no key/round-key residue; the by-value form wraps the Into twin.
    pub fn initInto(out: *Des, key: *const [8]u8) void {
        var k = permute(pc1_table, 64, std.mem.readInt(u64, key, .big));
        var c: u64 = k >> 28;
        var d: u64 = k & ((1 << 28) - 1);
        inline for (shifts, 0..) |s, i| {
            c = rol28(c, s);
            d = rol28(d, s);
            out.subkeys[i] = permute(pc2_table, 56, (c << 28) | d);
        }
        std.crypto.secureZero(u64, (&c)[0..1]);
        std.crypto.secureZero(u64, (&d)[0..1]);
        std.crypto.secureZero(u64, (&k)[0..1]);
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

/// Triple DES, EDE: E(k3, D(k2, E(k1, x))). `init` takes three independent
/// keys (keying option 1, SP 800-67 Rev. 2); `init2` the two-key form
/// (keying option 2, `k3 = k1`).
pub const TripleDes = struct {
    pub const key_length = 24;

    k1: Des,
    k2: Des,
    k3: Des,

    // secret-api-ok: no burn by design: locals are zeroed by hand and stackprobe_test.zig probes this entry with .burn=false and finds no key/round-key residue; the by-value form wraps the Into twin.
    pub fn init(key: [24]u8) TripleDes {
        var t: TripleDes = undefined;
        initInto(&t, &key);
        return t;
    }

    /// `init` by pointer, writing into `out`: no by-value copy of the key and
    /// no local round-key array (see `Des.initInto`).
    // secret-api-ok: no burn by design: locals are zeroed by hand and stackprobe_test.zig probes this entry with .burn=false and finds no key/round-key residue; the by-value form wraps the Into twin.
    pub fn initInto(out: *TripleDes, key: *const [24]u8) void {
        Des.initInto(&out.k1, key[0..8]);
        Des.initInto(&out.k2, key[8..16]);
        Des.initInto(&out.k3, key[16..24]);
    }

    /// Two-key TDEA (EDE2): `key = k1 || k2`, `k3 = k1`. SP 800-67 Rev. 2
    /// disallows it for encryption (80 bits of strength); it exists to read
    /// old data, as OpenSSL's `DES-EDE-CBC` does.
    // secret-api-ok: no burn by design: locals are zeroed by hand and stackprobe_test.zig probes this entry with .burn=false and finds no key/round-key residue; the by-value form wraps the Into twin.
    pub fn init2(key: [16]u8) TripleDes {
        var t: TripleDes = undefined;
        init2Into(&t, &key);
        return t;
    }

    /// `init2` by pointer, writing into `out`.
    // secret-api-ok: no burn by design: locals are zeroed by hand and stackprobe_test.zig probes this entry with .burn=false and finds no key/round-key residue; the by-value form wraps the Into twin.
    pub fn init2Into(out: *TripleDes, key: *const [16]u8) void {
        Des.initInto(&out.k1, key[0..8]);
        Des.initInto(&out.k2, key[8..16]);
        out.k3 = out.k1;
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

const weak_keys = [_]u64{
    // The four weak keys (parity bits cleared, see `isWeakKey`).
    0x0101010101010101 & parity_mask, 0xFEFEFEFEFEFEFEFE & parity_mask,
    0xE0E0E0E0F1F1F1F1 & parity_mask, 0x1F1F1F1F0E0E0E0E & parity_mask,
    // The twelve semi-weak keys (six pairs: each key of a pair decrypts what the other encrypts).
    0x01FE01FE01FE01FE & parity_mask, 0xFE01FE01FE01FE01 & parity_mask,
    0x1FE01FE00EF10EF1 & parity_mask, 0xE01FE01FF10EF10E & parity_mask,
    0x01E001E001F101F1 & parity_mask, 0xE001E001F101F101 & parity_mask,
    0x1FFE1FFE0EFE0EFE & parity_mask, 0xFE1FFE1FFE0EFE0E & parity_mask,
    0x011F011F010E010E & parity_mask, 0x1F011F010E010E01 & parity_mask,
    0xE0FEE0FEF1FEF1FE & parity_mask, 0xFEE0FEE0FEF1FEF1 & parity_mask,
};

const parity_mask: u64 = 0xFEFEFEFEFEFEFEFE;

/// True when `key` is one of the 4 weak or 12 semi-weak DES keys (FIPS 74 /
/// SP 800-67), whatever its parity bits: with such a key encryption is its own
/// inverse (weak) or equals the decryption of the partner key (semi-weak).
/// Constant time: every table entry is compared, none is skipped. Only the
/// `Des` key is checked; a `TripleDes` caller checks each of its 8-byte parts.
// secret-api-ok: pure constant-time compare against a public table; no intermediates beyond one u64; delegates to the pointer twin `isWeakKeyInto`.
pub fn isWeakKey(key: [8]u8) bool {
    return isWeakKeyInto(&key);
}

/// `isWeakKey` by pointer: the key is not copied by value into the call.
// secret-api-ok: pure constant-time compare against a public table; no intermediates beyond one u64.
pub fn isWeakKeyInto(key: *const [8]u8) bool {
    const k = std.mem.readInt(u64, key, .big) & parity_mask;
    var hit: u64 = 0;
    inline for (weak_keys) |w| {
        const diff = k ^ w;
        // 1 iff diff == 0
        hit |= ((diff | (0 -% diff)) >> 63) ^ 1;
    }
    return hit != 0;
}

pub const PaddingError = error{InvalidPadding};

/// Strip PKCS#7 padding (8-byte blocks) from a decrypted, block-aligned
/// buffer, e.g. after `decryptCbc`: `buf.len` must be a non-zero multiple of 8,
/// the last byte `n` in 1..8 and the last `n` bytes all equal `n`, else
/// `error.InvalidPadding`. Returns the unpadded length. The checks accumulate
/// into one flag with no secret-dependent early exit, so the error does not
/// say which one failed (the padding-oracle precondition); the verdict itself
/// is still observable by the caller. Same shape as `aescbc.unpadPkcs7`.
pub fn unpadPkcs7(buf: []const u8) PaddingError!usize {
    if (buf.len == 0 or buf.len % block_length != 0) return error.InvalidPadding;
    const n = buf[buf.len - 1];
    var invalid: u1 = @intFromBool(n == 0) | @intFromBool(n > block_length);
    // Clamp so the scan stays in bounds even for an out-of-range `n` (`invalid` is latched then).
    const pad_len: usize = @min(@as(usize, n), block_length);
    var k: usize = 0;
    while (k < block_length) : (k += 1) {
        const in_pad: u1 = @intFromBool(k < pad_len);
        const mismatch: u1 = @intFromBool(buf[buf.len - 1 - k] != n);
        invalid |= in_pad & mismatch;
    }
    const flag: u8 = if (@inComptime()) invalid else asm volatile (""
        : [ret] "=r" (-> u8),
        : [x] "0" (@as(u8, invalid)),
    );
    if (flag != 0) return error.InvalidPadding;
    return buf.len - pad_len;
}

/// CBC state: the chaining value, which is the previous CIPHERTEXT block (the IV before the first
/// block). It is public data, not a secret. One `Cbc` carries a message across calls: encrypting or
/// decrypting `a ++ b` in one call equals two calls on `a` and `b` in order, when each call's length
/// is a multiple of 8 (a partial block cannot be chained; the caller keeps the remainder). Use one
/// `Cbc` for one direction; the state after `encrypt` and after `decrypt` of the same ciphertext is
/// the same last ciphertext block.
pub const Cbc = struct {
    prev: [8]u8,

    pub fn init(iv: [8]u8) Cbc {
        return .{ .prev = iv };
    }

    /// Encrypt `buf` in place and advance the state. `buf.len` must be a multiple of 8, else
    /// `error.InvalidLength` (nothing is modified, the state stays). No padding is added: pad with
    /// PKCS#7 yourself, and for new data do not use DES at all (see the module doc).
    /// `cipher` is a `Des` or `TripleDes` (value or pointer).
    pub fn encrypt(self: *Cbc, cipher: anytype, buf: []u8) error{InvalidLength}!void {
        if (buf.len % block_length != 0) return error.InvalidLength;
        var i: usize = 0;
        while (i < buf.len) : (i += block_length) {
            const blk: *[8]u8 = buf[i..][0..8];
            for (blk, self.prev) |*b, p| b.* ^= p;
            cipher.encryptBlock(blk, blk);
            self.prev = blk.*;
        }
    }

    /// Decrypt `buf` in place and advance the state to its last ciphertext block. `buf.len` must be
    /// a multiple of 8, else `error.InvalidLength` (nothing is modified, the state stays). No padding
    /// handling: strip PKCS#7 with `unpadPkcs7`.
    pub fn decrypt(self: *Cbc, cipher: anytype, buf: []u8) error{InvalidLength}!void {
        if (buf.len % block_length != 0) return error.InvalidLength;
        var i: usize = 0;
        while (i < buf.len) : (i += block_length) {
            const blk: *[8]u8 = buf[i..][0..8];
            const ct = blk.*;
            cipher.decryptBlock(blk, &ct);
            for (blk, self.prev) |*b, p| b.* ^= p;
            self.prev = ct;
        }
    }
};

/// CBC decryption in place. `buf.len` must be a multiple of 8, else
/// `error.InvalidLength` (nothing is modified). No padding handling: strip
/// PKCS#7 with `unpadPkcs7`. `cipher` is a `Des` or `TripleDes` (value or pointer).
pub fn decryptCbc(cipher: anytype, iv: [8]u8, buf: []u8) error{InvalidLength}!void {
    var st = Cbc.init(iv);
    try st.decrypt(cipher, buf);
}

/// CBC encryption in place (one call over the whole message; `Cbc` for a stream). `buf.len` must be
/// a multiple of 8, else `error.InvalidLength` (nothing is modified). No padding is added. LEGACY:
/// for producing data a legacy reader still requires, not for new designs.
pub fn encryptCbc(cipher: anytype, iv: [8]u8, buf: []u8) error{InvalidLength}!void {
    var st = Cbc.init(iv);
    try st.encrypt(cipher, buf);
}

/// ECB encryption in place: every 8-byte block on its own, so equal plaintext blocks give equal
/// ciphertext blocks and the structure of the data shows. For legacy formats and for building other
/// modes only. `buf.len` must be a multiple of 8, else `error.InvalidLength` (nothing is modified).
pub fn encryptEcb(cipher: anytype, buf: []u8) error{InvalidLength}!void {
    if (buf.len % block_length != 0) return error.InvalidLength;
    var i: usize = 0;
    while (i < buf.len) : (i += block_length) {
        const blk: *[8]u8 = buf[i..][0..8];
        cipher.encryptBlock(blk, blk);
    }
}

/// ECB decryption in place; the same length rule and caveat as `encryptEcb`.
pub fn decryptEcb(cipher: anytype, buf: []u8) error{InvalidLength}!void {
    if (buf.len % block_length != 0) return error.InvalidLength;
    var i: usize = 0;
    while (i < buf.len) : (i += block_length) {
        const blk: *[8]u8 = buf[i..][0..8];
        cipher.decryptBlock(blk, blk);
    }
}

/// CFB-64 (full-block feedback, SP 800-38A section 6.3; OpenSSL `des-ede3-cfb` / `des-cfb`). A stream
/// mode: the buffer may have any length and a message may be cut anywhere, in either direction, so
/// calls over pieces equal one call. Encryption and decryption only use the cipher's ENCRYPT
/// direction. The state is the feedback register (the previous ciphertext block, the IV before the
/// first) plus the current keystream block; the keystream is secret, so call `wipe`. Use one value
/// for one direction of one message. Never reuse an IV under the same key.
pub const Cfb = struct {
    reg: [8]u8,
    ks: [8]u8 = @splat(0),
    /// Bytes of `ks` already used; 8 means the next byte starts a fresh block.
    pos: u8 = block_length,

    pub fn init(iv: [8]u8) Cfb {
        return .{ .reg = iv };
    }

    /// Encrypt `buf` in place and advance the state. `cipher` is a `Des` or `TripleDes` (value or pointer).
    pub fn encrypt(self: *Cfb, cipher: anytype, buf: []u8) void {
        for (buf) |*b| {
            if (self.pos == block_length) self.refill(cipher);
            b.* ^= self.ks[self.pos];
            self.reg[self.pos] = b.*;
            self.pos += 1;
        }
    }

    /// Decrypt `buf` in place and advance the state.
    pub fn decrypt(self: *Cfb, cipher: anytype, buf: []u8) void {
        for (buf) |*b| {
            if (self.pos == block_length) self.refill(cipher);
            const c = b.*;
            b.* = c ^ self.ks[self.pos];
            self.reg[self.pos] = c;
            self.pos += 1;
        }
    }

    fn refill(self: *Cfb, cipher: anytype) void {
        cipher.encryptBlock(&self.ks, &self.reg);
        self.pos = 0;
    }

    /// Zero the register and the keystream block (the keystream is secret); the next byte would start a fresh block.
    pub fn wipe(self: *Cfb) void {
        std.crypto.secureZero(u8, &self.reg);
        std.crypto.secureZero(u8, &self.ks);
        self.pos = block_length;
    }
};

/// OFB-64 (SP 800-38A section 6.4; OpenSSL `des-ede3-ofb` / `des-ofb`): the keystream is the
/// iterated encryption of the IV, independent of the data. `xor` encrypts and decrypts alike. Any
/// buffer length, any split, as for `Cfb`. The register IS the keystream, so call `wipe`. Reusing an
/// IV under the same key reuses the keystream.
pub const Ofb = struct {
    reg: [8]u8,
    /// Bytes of `reg` already used; 8 means the next byte starts a fresh block.
    pos: u8 = block_length,

    pub fn init(iv: [8]u8) Ofb {
        return .{ .reg = iv };
    }

    pub fn xor(self: *Ofb, cipher: anytype, buf: []u8) void {
        for (buf) |*b| {
            if (self.pos == block_length) {
                cipher.encryptBlock(&self.reg, &self.reg);
                self.pos = 0;
            }
            b.* ^= self.reg[self.pos];
            self.pos += 1;
        }
    }

    pub fn wipe(self: *Ofb) void {
        std.crypto.secureZero(u8, &self.reg);
        self.pos = block_length;
    }
};

/// CTR with a 64-bit big-endian block counter, incremented modulo 2^64 after every block: the
/// counter semantics of RFC 4344 `3des-ctr` (the "IV" is the first counter block, so SSH passes the
/// whole initial value). `xor` encrypts and decrypts alike; any buffer length, any split, as for
/// `Cfb`. The counter is public, the keystream block is secret (`wipe`). A counter value must never
/// repeat under one key: with 64-bit blocks stop well before 2^32 blocks (Sweet32), and never
/// reuse an initial value.
pub const Ctr = struct {
    ctr: [8]u8,
    ks: [8]u8 = @splat(0),
    /// Bytes of `ks` already used; 8 means the next byte starts a fresh block.
    pos: u8 = block_length,

    pub fn init(iv: [8]u8) Ctr {
        return .{ .ctr = iv };
    }

    pub fn xor(self: *Ctr, cipher: anytype, buf: []u8) void {
        for (buf) |*b| {
            if (self.pos == block_length) {
                cipher.encryptBlock(&self.ks, &self.ctr);
                const next = std.mem.readInt(u64, &self.ctr, .big) +% 1;
                std.mem.writeInt(u64, &self.ctr, next, .big);
                self.pos = 0;
            }
            b.* ^= self.ks[self.pos];
            self.pos += 1;
        }
    }

    pub fn wipe(self: *Ctr) void {
        std.crypto.secureZero(u8, &self.ks);
        self.pos = block_length;
    }
};

test {
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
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
