// SPDX-License-Identifier: MIT

//! aesct — std's `Aes128`/`Aes256` contexts with a key expansion that is
//! constant time on every backend. (The rounds stay std's: constant time on
//! every backend unless `side_channels_mitigations == .none`, where std's
//! software backend uses plain tables.)
//!
//! Zig 0.17's `std.crypto.core.aes` runs the ROUNDS in constant time on every
//! backend: AES-NI (amd64, with AVX), the ARMv8 Crypto Extensions, and
//! otherwise the bitsliced core whenever `side_channels_mitigations != .none`.
//! Its software KEY EXPANSION does not: `soft.zig`'s `expandKey` reaches
//! SubWord through `sbox_lookup`, a load indexed by a byte of the secret key
//! (cache-line masked at `.medium`, still a secret-indexed address), and the
//! decryption schedule's `invert` adds a table lookup per round-key byte. On
//! a target without AES hardware (x86-64 without AES-NI or AVX, arm64 without
//! the Crypto Extensions, every other architecture) every `initEnc`/`initDec`
//! therefore touches memory at key-dependent addresses — once per key, which
//! matters where a key is expanded per message or per record.
//!
//! This module builds the SAME context types (`std.crypto.core.aes
//! .AesEncryptCtx(Aes128)` etc.) from a schedule computed without tables:
//! `subWord` evaluates the Boyar–Peralta S-box circuit on bit planes, and
//! `invMixColumn` is shift/XOR arithmetic. On AES hardware std's own `init`
//! is already constant time (`aeskeygenassist`/`aesimc`, `aese`) and is used
//! unchanged. Either way the result is byte-identical to std's context, so a
//! mode written over std's types takes these unchanged; only the construction
//! differs.
//!
//! `bitsliced` is the module's copy of std 0.17's bitsliced core (std does not
//! export it), shared with `aes192`, which needs the rounds themselves.

const std = @import("std");
const builtin = @import("builtin");
const aes = std.crypto.core.aes;
const burn = @import("burn.zig");

/// std 0.17's bitsliced AES core (a verbatim copy, see NOTICE): the rounds
/// std's software contexts run, and the packing of round keys for them.
pub const bitsliced = @import("bitsliced.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "std's Aes128/Aes256 contexts with a constant-time key expansion on every backend (Boyar–Peralta S-box circuit, no secret-indexed table), byte-identical to std's; hosts std 0.17's bitsliced core",
    .platform_note = "any (AES hardware: std's init; software: own CT schedule + std's bitsliced rounds)",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "BearSSL aes_ct / RustCrypto aes (constant-time software AES) + std.crypto.core.aes (context shape)",
    .deps = .{},
};

/// `true` when std runs AES on hardware for this target (AES-NI with AVX on
/// amd64, the Crypto Extensions on arm64). The contexts are std's own then.
pub const has_hardware_support = aes.has_hardware_support;

/// std compiled its software backend for this target (the condition every
/// switch here and in `aes192` keys on): its contexts carry the
/// bitsliced `packed_keys`. Read from the type rather than re-derived from
/// CPU features, so a std backend choice this module does not foresee (the
/// C backend on Darwin arm64) still lands on the right path.
pub const soft_backend = @hasField(aes.AesEncryptCtx(aes.Aes128), "packed_keys");

/// The software contexts' rounds are bitsliced (std's `protected`).
const protected = soft_backend and std.options.side_channels_mitigations != .none;

// ── constant-time primitives ───────────────────────────────────────────────

/// The AES S-box circuit of Boyar and Peralta (the 113-gate form BearSSL's
/// `br_aes_ct_bitslice_Sbox` uses), on bit planes: `q[i]` holds bit `i` of
/// every input byte, one byte per lane, the lanes being whatever bit positions
/// the caller packs (`T` is any unsigned integer). AND/XOR/NOT only, so no
/// branch and no memory access depends on the data.
inline fn sboxCircuit(comptime T: type, q: *[8]T) void {
    const x0 = q[7];
    const x1 = q[6];
    const x2 = q[5];
    const x3 = q[4];
    const x4 = q[3];
    const x5 = q[2];
    const x6 = q[1];
    const x7 = q[0];

    // Top linear transformation.
    const y14 = x3 ^ x5;
    const y13 = x0 ^ x6;
    const y9 = x0 ^ x3;
    const y8 = x0 ^ x5;
    const t0 = x1 ^ x2;
    const y1 = t0 ^ x7;
    const y4 = y1 ^ x3;
    const y12 = y13 ^ y14;
    const y2 = y1 ^ x0;
    const y5 = y1 ^ x6;
    const y3 = y5 ^ y8;
    const t1 = x4 ^ y12;
    const y15 = t1 ^ x5;
    const y20 = t1 ^ x1;
    const y6 = y15 ^ x7;
    const y10 = y15 ^ t0;
    const y11 = y20 ^ y9;
    const y7 = x7 ^ y11;
    const y17 = y10 ^ y11;
    const y19 = y10 ^ y8;
    const y16 = t0 ^ y11;
    const y21 = y13 ^ y16;
    const y18 = x0 ^ y16;

    // Non-linear section.
    const t2 = y12 & y15;
    const t3 = y3 & y6;
    const t4 = t3 ^ t2;
    const t5 = y4 & x7;
    const t6 = t5 ^ t2;
    const t7 = y13 & y16;
    const t8 = y5 & y1;
    const t9 = t8 ^ t7;
    const t10 = y2 & y7;
    const t11 = t10 ^ t7;
    const t12 = y9 & y11;
    const t13 = y14 & y17;
    const t14 = t13 ^ t12;
    const t15 = y8 & y10;
    const t16 = t15 ^ t12;
    const t17 = t4 ^ t14;
    const t18 = t6 ^ t16;
    const t19 = t9 ^ t14;
    const t20 = t11 ^ t16;
    const t21 = t17 ^ y20;
    const t22 = t18 ^ y19;
    const t23 = t19 ^ y21;
    const t24 = t20 ^ y18;

    const t25 = t21 ^ t22;
    const t26 = t21 & t23;
    const t27 = t24 ^ t26;
    const t28 = t25 & t27;
    const t29 = t28 ^ t22;
    const t30 = t23 ^ t24;
    const t31 = t22 ^ t26;
    const t32 = t31 & t30;
    const t33 = t32 ^ t24;
    const t34 = t23 ^ t33;
    const t35 = t27 ^ t33;
    const t36 = t24 & t35;
    const t37 = t36 ^ t34;
    const t38 = t27 ^ t36;
    const t39 = t29 & t38;
    const t40 = t25 ^ t39;

    const t41 = t40 ^ t37;
    const t42 = t29 ^ t33;
    const t43 = t29 ^ t40;
    const t44 = t33 ^ t37;
    const t45 = t42 ^ t41;
    const z0 = t44 & y15;
    const z1 = t37 & y6;
    const z2 = t33 & x7;
    const z3 = t43 & y16;
    const z4 = t40 & y1;
    const z5 = t29 & y7;
    const z6 = t42 & y11;
    const z7 = t45 & y17;
    const z8 = t41 & y10;
    const z9 = t44 & y12;
    const z10 = t37 & y3;
    const z11 = t33 & y4;
    const z12 = t43 & y13;
    const z13 = t40 & y5;
    const z14 = t29 & y2;
    const z15 = t42 & y9;
    const z16 = t45 & y14;
    const z17 = t41 & y8;

    // Bottom linear transformation.
    const t46 = z15 ^ z16;
    const t47 = z10 ^ z11;
    const t48 = z5 ^ z13;
    const t49 = z9 ^ z10;
    const t50 = z2 ^ z12;
    const t51 = z2 ^ z5;
    const t52 = z7 ^ z8;
    const t53 = z0 ^ z3;
    const t54 = z6 ^ z7;
    const t55 = z16 ^ z17;
    const t56 = z12 ^ t48;
    const t57 = t50 ^ t53;
    const t58 = z4 ^ t46;
    const t59 = z3 ^ t54;
    const t60 = t46 ^ t57;
    const t61 = z14 ^ t57;
    const t62 = t52 ^ t58;
    const t63 = t49 ^ t58;
    const t64 = z4 ^ t59;
    const t65 = t61 ^ t62;
    const t66 = z1 ^ t63;
    const s0 = t59 ^ t63;
    const s6 = t56 ^ ~t62;
    const s7 = t48 ^ ~t60;
    const t67 = t64 ^ t65;
    const s3 = t53 ^ t66;
    const s4 = t51 ^ t66;
    const s5 = t47 ^ t65;
    const s1 = t64 ^ ~s3;
    const s2 = t55 ^ ~t67;

    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

/// SubWord (FIPS-197 §5.2): the S-box applied to each byte of `w`. Byte
/// order does not matter (each byte is substituted in place). Constant time:
/// plane `i` is bit `i` of the four bytes at bit positions 0, 8, 16, 24, so
/// the whole word goes through `sboxCircuit` at once; the NOTs set the other
/// bits, which the final mask drops.
pub noinline fn subWord(w: u32) u32 {
    const lanes: u32 = 0x01010101;
    var q: [8]u32 = undefined;
    inline for (0..8) |i| q[i] = (w >> i) & lanes;
    sboxCircuit(u32, &q);
    var out: u32 = 0;
    inline for (0..8) |i| out |= (q[i] & lanes) << i;
    return out;
}

/// xtime (multiplication by x in GF(2^8)) on the four bytes of a word at once.
inline fn xtime4(x: u32) u32 {
    return ((x & 0x7f7f7f7f) << 1) ^ (((x >> 7) & 0x01010101) *% 0x1b);
}

/// InvMixColumns (FIPS-197 §5.3.3) of one column, its bytes `s0..s3` the word
/// little-endian (`s0` lowest): out_i = 0e·s_i ^ 0b·s_(i+1) ^ 0d·s_(i+2) ^
/// 09·s_(i+3). Shifts, masks and XOR only.
pub fn invMixColumn(w: u32) u32 {
    const x2 = xtime4(w);
    const x4 = xtime4(x2);
    const x8 = xtime4(x4);
    const m9 = x8 ^ w;
    const m11 = x8 ^ x2 ^ w;
    const m13 = x8 ^ x4 ^ w;
    const m14 = x8 ^ x4 ^ x2;
    // Byte i of rotr(v, 8k) is byte i+k of v.
    return m14 ^ std.math.rotr(u32, m11, 8) ^ std.math.rotr(u32, m13, 16) ^ std.math.rotr(u32, m9, 24);
}

/// Rcon (FIPS-197 §5.2): x^(j-1) in GF(2^8), j = 1..10.
const rcon = [10]u32{ 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

/// KEYEXPANSION() (FIPS-197 §5.2, Algorithm 2) for `nk` = 4, 6 or 8 key
/// words. A word is the little-endian `u32` of its four bytes, so RotWord is a
/// rotate right by 8 and Rcon XORs into the lowest byte. Every branch and
/// index is on the loop counter; key bytes reach only XOR and `subWord`.
fn expandWords(comptime nk: usize, w: *[4 * (nk + 7)]u32, key: *const [4 * nk]u8) void {
    comptime std.debug.assert(nk == 4 or nk == 6 or nk == 8);
    inline for (0..nk) |i| w[i] = std.mem.readInt(u32, key[4 * i ..][0..4], .little);
    var i: usize = nk;
    while (i < w.len) : (i += 1) {
        var t = w[i - 1];
        if (i % nk == 0) {
            t = subWord(std.math.rotr(u32, t, 8)) ^ rcon[i / nk - 1];
        } else if (nk > 6 and i % nk == 4) {
            t = subWord(t);
        }
        w[i] = w[i - nk] ^ t;
    }
}

/// `out` ← the FIPS-197 key expansion of `key` (`4 * (nk + 7)` words, each the
/// little-endian `u32` of four schedule bytes). For callers that build their
/// own contexts (a key size std lacks); the contexts below need nothing else.
pub fn expandKey(comptime nk: usize, out: *[4 * (nk + 7)]u32, key: *const [4 * nk]u8) void {
    burn.run(burn.expand_burn, void, expandWords, .{ nk, out, key });
}

// ── std-shaped ciphers ─────────────────────────────────────────────────────

/// `Aes` with std's shape (`key_bits`, `rounds`, `block`, `initEnc`,
/// `initDec`) plus the pointer twins `initEncInto`/`initDecInto`, whose
/// contexts are std's types for `Aes` built from the constant-time schedule.
fn Cipher(comptime Aes: type) type {
    return struct {
        pub const key_bits = Aes.key_bits;
        pub const rounds = Aes.rounds;
        pub const block = Aes.block;
        /// std's encryption context for this key size.
        pub const EncryptCtx = aes.AesEncryptCtx(Aes);
        /// std's decryption context for this key size.
        pub const DecryptCtx = aes.AesDecryptCtx(Aes);

        const key_length = key_bits / 8;
        const nk = key_bits / 32;
        const Block = aes.Block;

        /// The encryption context for `key`, byte-identical to
        /// `std.crypto.core.aes.Aes{128,256}.initEnc(key)`. `initEncInto` is
        /// the dead-stack-clean form (no key copy in the caller's frame).
        pub fn initEnc(key: [key_length]u8) EncryptCtx {
            return burn.run(burn.schedule_burn, EncryptCtx, encBody, .{&key});
        }

        /// The decryption context for `key`, byte-identical to std's `initDec`.
        pub fn initDec(key: [key_length]u8) DecryptCtx {
            return burn.run(burn.schedule_burn, DecryptCtx, decBody, .{&key});
        }

        /// `out` ← the encryption context for `*key`.
        pub fn initEncInto(out: *EncryptCtx, key: *const [key_length]u8) void {
            burn.run(burn.schedule_burn, void, encIntoBody, .{ out, key });
        }

        /// `out` ← the decryption context for `*key`.
        pub fn initDecInto(out: *DecryptCtx, key: *const [key_length]u8) void {
            burn.run(burn.schedule_burn, void, decIntoBody, .{ out, key });
        }

        fn encBody(key: *const [key_length]u8) EncryptCtx {
            var ctx: EncryptCtx = undefined;
            encIntoBody(&ctx, key);
            return ctx;
        }

        fn decBody(key: *const [key_length]u8) DecryptCtx {
            var ctx: DecryptCtx = undefined;
            decIntoBody(&ctx, key);
            return ctx;
        }

        /// The forward round keys into a software context's `key_schedule`.
        fn fillSchedule(round_keys: *[rounds + 1]Block, key: *const [key_length]u8) void {
            var w: [4 * (rounds + 1)]u32 = undefined;
            expandWords(nk, &w, key);
            inline for (0..rounds + 1) |r| {
                var b: [16]u8 = undefined;
                inline for (0..4) |c| std.mem.writeInt(u32, b[4 * c ..][0..4], w[4 * r + c], .little);
                round_keys[r] = Block.fromBytes(&b);
            }
        }

        /// The equivalent inverse cipher's round keys from the forward ones.
        fn invertSchedule(inv: *[rounds + 1]Block, fwd: *const [rounds + 1]Block) void {
            inv[0] = fwd[rounds];
            inline for (1..rounds) |i| inv[i] = invMixColumnsBlock(fwd[rounds - i]);
            inv[rounds] = fwd[0];
        }

        fn encIntoBody(out: *EncryptCtx, key: *const [key_length]u8) void {
            if (comptime !soft_backend) {
                // AES-NI / ARMv8: std's expansion is hardware instructions.
                out.* = EncryptCtx.init(key.*);
                return;
            }
            fillSchedule(&out.key_schedule.round_keys, key);
            if (comptime protected) out.packed_keys = bitsliced.Wide.packKeys(out.key_schedule.round_keys[0..]);
        }

        fn decIntoBody(out: *DecryptCtx, key: *const [key_length]u8) void {
            if (comptime !soft_backend) {
                out.* = DecryptCtx.init(key.*);
                return;
            }
            // The equivalent inverse cipher's schedule (FIPS-197 §5.3.5), as
            // std's `KeySchedule.invert`: reversed, InvMixColumns on all but
            // the first and the last. The packed keys stay the FORWARD ones
            // (std's bitsliced decrypt runs the inverse cipher on them).
            var fwd: [rounds + 1]Block = undefined;
            fillSchedule(&fwd, key);
            invertSchedule(&out.key_schedule.round_keys, &fwd);
            if (comptime protected) out.packed_keys = bitsliced.Wide.packKeys(fwd[0..]);
        }
    };
}

/// InvMixColumns of a whole round key, column by column.
fn invMixColumnsBlock(x: aes.Block) aes.Block {
    var b = x.toBytes();
    inline for (0..4) |c| {
        const col = std.mem.readInt(u32, b[4 * c ..][0..4], .little);
        std.mem.writeInt(u32, b[4 * c ..][0..4], invMixColumn(col), .little);
    }
    return aes.Block.fromBytes(&b);
}

/// AES-128 with std's shape; contexts are std's, built in constant time.
pub const Aes128 = Cipher(aes.Aes128);
/// AES-256 with std's shape; contexts are std's, built in constant time.
pub const Aes256 = Cipher(aes.Aes256);

/// The constant-time twin of a std-shaped AES type, for a mode generic over
/// its block cipher: `std.crypto.core.aes.Aes128` → `Aes128`, `Aes256` →
/// `Aes256`; any other type (this module's own, `aes192.Aes192`, a caller's
/// cipher) is returned unchanged — it owns its key schedule. `initEnc`/
/// `initDec` on the result return the same context types as on `Aes`.
pub fn For(comptime Aes: type) type {
    if (Aes == aes.Aes128) return Aes128;
    if (Aes == aes.Aes256) return Aes256;
    return Aes;
}

// ── tests ──────────────────────────────────────────────────────────────────

test {
    _ = @import("bitsliced.zig");
    _ = @import("stackprobe_test.zig");
}

const testing = std.testing;

/// GF(2^8) multiplication (AES polynomial), the textbook shift-and-add. Test
/// oracle only: it branches on its operands.
fn gmul(a0: u8, b0: u8) u8 {
    var a = a0;
    var b = b0;
    var p: u8 = 0;
    while (b != 0) : (b >>= 1) {
        if (b & 1 != 0) p ^= a;
        const hi = a & 0x80;
        a <<= 1;
        if (hi != 0) a ^= 0x1b;
    }
    return p;
}

/// The S-box derived from its definition (FIPS-197 §5.1.1): the inverse in
/// GF(2^8) (0 for 0), found by search, then the affine map
/// b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63. Independent of
/// the circuit under test and of any table.
fn refSbox(x: u8) u8 {
    var inv: u8 = 0;
    if (x != 0) {
        for (1..256) |y| {
            if (gmul(x, @intCast(y)) == 1) {
                inv = @intCast(y);
                break;
            }
        }
    }
    const r = std.math.rotl;
    return inv ^ r(u8, inv, 1) ^ r(u8, inv, 2) ^ r(u8, inv, 3) ^ r(u8, inv, 4) ^ 0x63;
}

test "subWord equals the S-box derived from its definition, all 256 bytes in every lane" {
    // FIPS-197 Figure 7 entries as literal anchors for the oracle itself.
    try testing.expectEqual(@as(u8, 0x63), refSbox(0x00));
    try testing.expectEqual(@as(u8, 0x7c), refSbox(0x01));
    try testing.expectEqual(@as(u8, 0xed), refSbox(0x53));
    try testing.expectEqual(@as(u8, 0x16), refSbox(0xff));
    for (0..256) |v| {
        const x: u8 = @intCast(v);
        const s = refSbox(x);
        // The byte in each lane, a different byte in the others, so a lane
        // mix-up cannot pass.
        const y: u8 = x ^ 0xa5;
        const w = @as(u32, x) | @as(u32, y) << 8 | @as(u32, x +% 1) << 16 | @as(u32, ~x) << 24;
        const want = @as(u32, s) | @as(u32, refSbox(y)) << 8 | @as(u32, refSbox(x +% 1)) << 16 | @as(u32, refSbox(~x)) << 24;
        try testing.expectEqual(want, subWord(w));
    }
}

fn colWord(b: [4]u8) u32 {
    return std.mem.readInt(u32, &b, .little);
}

test "invMixColumn inverts the FIPS-197 MixColumns examples" {
    // FIPS-197 Appendix B, round 1, column 0: MixColumns(d4 bf 5d 30) = 04 66 81 e5.
    try testing.expectEqual(colWord(.{ 0xd4, 0xbf, 0x5d, 0x30 }), invMixColumn(colWord(.{ 0x04, 0x66, 0x81, 0xe5 })));
    // The textbook pair: MixColumns(db 13 53 45) = 8e 4d a1 bc.
    try testing.expectEqual(colWord(.{ 0xdb, 0x13, 0x53, 0x45 }), invMixColumn(colWord(.{ 0x8e, 0x4d, 0xa1, 0xbc })));
    // MixColumns(f2 0a 22 5c) = 9f dc 58 9d.
    try testing.expectEqual(colWord(.{ 0xf2, 0x0a, 0x22, 0x5c }), invMixColumn(colWord(.{ 0x9f, 0xdc, 0x58, 0x9d })));
    // A column of equal bytes is a fixed point.
    try testing.expectEqual(colWord(.{ 0xc6, 0xc6, 0xc6, 0xc6 }), invMixColumn(colWord(.{ 0xc6, 0xc6, 0xc6, 0xc6 })));
}

fn lastRoundKey(comptime nk: usize, key: [4 * nk]u8) [16]u8 {
    var w: [4 * (nk + 7)]u32 = undefined;
    expandKey(nk, &w, &key);
    var b: [16]u8 = undefined;
    inline for (0..4) |c| std.mem.writeInt(u32, b[4 * c ..][0..4], w[w.len - 4 + c], .little);
    return b;
}

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "expandKey: the last round key of FIPS-197 Appendix A.1, A.2 and A.3" {
    try testing.expectEqual(hex("d014f9a8c9ee2589e13f0cc8b6630ca6"), lastRoundKey(4, hex("2b7e151628aed2a6abf7158809cf4f3c")));
    const k192 = lastRoundKey(6, hex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"));
    try testing.expectEqual(hex("01002202"), k192[12..16].*);
    const k256 = lastRoundKey(8, hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
    try testing.expectEqual(hex("706c631e"), k256[12..16].*);
}

test "contexts: FIPS-197 Appendix C.1 and C.3 encrypt and decrypt" {
    const pt = hex("00112233445566778899aabbccddeeff");
    {
        const key = hex("000102030405060708090a0b0c0d0e0f");
        const ct = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
        var out: [16]u8 = undefined;
        Aes128.initEnc(key).encrypt(&out, &pt);
        try testing.expectEqual(ct, out);
        Aes128.initDec(key).decrypt(&out, &ct);
        try testing.expectEqual(pt, out);
    }
    {
        const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const ct = hex("8ea2b7ca516745bfeafc49904b496089");
        var e: Aes256.EncryptCtx = undefined;
        var d: Aes256.DecryptCtx = undefined;
        Aes256.initEncInto(&e, &key);
        Aes256.initDecInto(&d, &key);
        var out: [16]u8 = undefined;
        e.encrypt(&out, &pt);
        try testing.expectEqual(ct, out);
        d.decrypt(&out, &ct);
        try testing.expectEqual(pt, out);
    }
}

fn expectSameAsStd(comptime C: type, comptime StdAes: type, key: *const [C.key_bits / 8]u8) !void {
    const e_std = StdAes.initEnc(key.*);
    const d_std = StdAes.initDec(key.*);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&e_std), std.mem.asBytes(&C.initEnc(key.*)));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&d_std), std.mem.asBytes(&C.initDec(key.*)));
    var e: C.EncryptCtx = undefined;
    var d: C.DecryptCtx = undefined;
    C.initEncInto(&e, key);
    C.initDecInto(&d, key);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&e_std), std.mem.asBytes(&e));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&d_std), std.mem.asBytes(&d));
}

// On a software build (`-Dcpu=x86_64`) this compares the two expansions
// byte for byte, packed keys included; on AES hardware both are std's `init`
// and the next test carries the expansion instead.
test "contexts are byte-identical to std's for 300 keys of each size" {
    var prng = std.Random.DefaultPrng.init(0xae5c7);
    const rnd = prng.random();
    for (0..300) |_| {
        var k16: [16]u8 = undefined;
        var k32: [32]u8 = undefined;
        rnd.bytes(&k16);
        rnd.bytes(&k32);
        try expectSameAsStd(Aes128, aes.Aes128, &k16);
        try expectSameAsStd(Aes256, aes.Aes256, &k32);
    }
}

// The expansion through the bitsliced core directly, against std's contexts:
// meaningful on every backend, since on AES hardware std's side is AES-NI /
// ARMv8 and ours is this module's schedule packed for the copy of the core.
test "expandKey through the bitsliced core encrypts and decrypts as std (AES-128, AES-256)" {
    var prng = std.Random.DefaultPrng.init(0xb17);
    const rnd = prng.random();
    const n = bitsliced.width * 16;
    inline for (.{ .{ 4, aes.Aes128 }, .{ 8, aes.Aes256 } }) |p| {
        const nk = p[0];
        const StdAes = p[1];
        const rounds = nk + 6;
        for (0..100) |_| {
            var key: [4 * nk]u8 = undefined;
            rnd.bytes(&key);
            var w: [4 * (rounds + 1)]u32 = undefined;
            expandKey(nk, &w, &key);
            var rk: [rounds + 1]aes.Block = undefined;
            for (0..rounds + 1) |r| {
                var b: [16]u8 = undefined;
                for (0..4) |c| std.mem.writeInt(u32, b[4 * c ..][0..4], w[4 * r + c], .little);
                rk[r] = aes.Block.fromBytes(&b);
            }
            const keys = bitsliced.Wide.packKeys(rk[0..]);
            var data: [n]u8 = undefined;
            rnd.bytes(&data);
            var want: [n]u8 = undefined;
            StdAes.initEnc(key).encryptWide(bitsliced.width, &want, &data);
            var got = data;
            bitsliced.Wide.encrypt(rounds, &keys, &got);
            try testing.expectEqualSlices(u8, &want, &got);
            bitsliced.Wide.decrypt(rounds, &keys, &got);
            try testing.expectEqualSlices(u8, &data, &got);
        }
    }
}

test "AES-192 expansion agrees with the bitsliced core at 12 rounds (FIPS-197 C.2)" {
    const key = hex("000102030405060708090a0b0c0d0e0f1011121314151617");
    var w: [52]u32 = undefined;
    expandKey(6, &w, &key);
    var rk: [13]aes.Block = undefined;
    for (0..13) |r| {
        var b: [16]u8 = undefined;
        for (0..4) |c| std.mem.writeInt(u32, b[4 * c ..][0..4], w[4 * r + c], .little);
        rk[r] = aes.Block.fromBytes(&b);
    }
    const keys = bitsliced.Wide.packKeys(rk[0..]);
    var data: [bitsliced.width * 16]u8 = @splat(0);
    data[0..16].* = hex("00112233445566778899aabbccddeeff");
    bitsliced.Wide.encrypt(12, &keys, &data);
    try testing.expectEqual(hex("dda97ca4864cdfe06eaf70a0ec0d7191"), data[0..16].*);
}

// The software-path pieces (forward schedule, InvMixColumns, inverse
// schedule) against std's contexts on WHATEVER backend this build has: on
// AES-NI std's schedule comes from `aeskeygenassist`/`aesimc`, so this is an
// independent implementation there; on the software backend it is std's soft
// expansion. (Review 2026-12-08: the byte-identical test above compares std
// with std on AES hardware.)
test "fillSchedule, invMixColumnsBlock and invertSchedule equal std's schedules on this backend" {
    var prng = std.Random.DefaultPrng.init(0x5c4ed);
    const rnd = prng.random();
    const zero = aes.Block.fromBytes(&@as([16]u8, @splat(0)));
    inline for (.{ .{ Aes128, aes.Aes128 }, .{ Aes256, aes.Aes256 } }) |p| {
        const C = p[0];
        const StdAes = p[1];
        for (0..100) |_| {
            var key: [C.key_bits / 8]u8 = undefined;
            rnd.bytes(&key);
            var fwd: [C.rounds + 1]aes.Block = undefined;
            C.fillSchedule(&fwd, &key);
            const e = StdAes.initEnc(key);
            const d = StdAes.initDec(key);
            var inv: [C.rounds + 1]aes.Block = undefined;
            C.invertSchedule(&inv, &fwd);
            for (0..C.rounds + 1) |r| {
                try testing.expectEqual(e.key_schedule.round_keys[r].toBytes(), fwd[r].toBytes());
                try testing.expectEqual(d.key_schedule.round_keys[r].toBytes(), inv[r].toBytes());
                // InvMixColumns through std's round primitives (aes192's
                // hardware form): decrypt(encryptLast(x, 0), 0).
                try testing.expectEqual(fwd[r].encryptLast(zero).decrypt(zero).toBytes(), invMixColumnsBlock(fwd[r]).toBytes());
            }
        }
    }
}

test "the contexts work through std's CTR mode (generic over the context type)" {
    const key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    const iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const pt = hex("6bc1bee22e409f96e93d7e117393172a");
    var out: [16]u8 = undefined;
    std.crypto.core.modes.ctr(Aes128.EncryptCtx, Aes128.initEnc(key), &out, &pt, iv, .big);
    // NIST SP 800-38A F.5.1, CTR-AES128.Encrypt block 1.
    try testing.expectEqual(hex("874d6191b620e3261bef6864990db6ce"), out);
}

test "For maps std's AES-128/256 to the constant-time twins and leaves other ciphers alone" {
    try testing.expect(For(aes.Aes128) == Aes128);
    try testing.expect(For(aes.Aes256) == Aes256);
    try testing.expect(For(Aes128) == Aes128);
    // A type that owns its schedule passes through (aes192's case).
    const Own = struct {};
    try testing.expect(For(Own) == Own);
    // Same context types as std's, so a generic mode's field types do not move.
    try testing.expect(@TypeOf(For(aes.Aes128).initEnc(undefined)) == @TypeOf(aes.Aes128.initEnc(undefined)));
    try testing.expect(@TypeOf(For(aes.Aes256).initDec(undefined)) == @TypeOf(aes.Aes256.initDec(undefined)));
}

// Opt-in measurement (AESCT_BENCH=1; ReleaseFast, in the bench shield): ours
// against std's own `initEnc`/`initDec`, interleaved rounds, ns per expansion.
// Only on a software build (`-Dcpu=x86_64`) is std's side the table-driven
// software expansion; on AES hardware both sides are std's `init`.
test "bench key expansion: aesct vs std, interleaved (opt-in via AESCT_BENCH)" {
    if (builtin.target.os.tag != .linux or std.testing.environ.getPosix("AESCT_BENCH") == null) return error.SkipZigTest;
    const rounds_n = 7;
    const n = 20000;
    std.debug.print("\naesct bench: soft_backend={} protected={} (ns per expansion, median of {d} rounds x {d}, [min..max])\n", .{ soft_backend, protected, rounds_n, n });
    inline for (.{ .{ "AES-128", Aes128, aes.Aes128 }, .{ "AES-256", Aes256, aes.Aes256 } }) |c| {
        inline for (.{ "initEnc", "initDec" }) |fname| {
            var ours: [rounds_n]u64 = undefined;
            var theirs: [rounds_n]u64 = undefined;
            var key: [c[1].key_bits / 8]u8 = undefined;
            for (&key, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
            var sink: u8 = 0;
            for (0..rounds_n) |r| {
                const t0 = nowNs();
                for (0..n) |_| {
                    const ctx = @field(c[1], fname)(key);
                    key[0] ^= @as([*]const u8, @ptrCast(&ctx))[3] ^ @as([*]const u8, @ptrCast(&ctx))[@sizeOf(@TypeOf(ctx)) - 1];
                    sink +%= key[0];
                }
                const t1 = nowNs();
                for (0..n) |_| {
                    const ctx = @field(c[2], fname)(key);
                    key[0] ^= @as([*]const u8, @ptrCast(&ctx))[3] ^ @as([*]const u8, @ptrCast(&ctx))[@sizeOf(@TypeOf(ctx)) - 1];
                    sink +%= key[0];
                }
                const t2 = nowNs();
                ours[r] = t1 - t0;
                theirs[r] = t2 - t1;
            }
            std.mem.doNotOptimizeAway(&sink);
            std.mem.sort(u64, &ours, {}, std.sort.asc(u64));
            std.mem.sort(u64, &theirs, {}, std.sort.asc(u64));
            const f: f64 = @floatFromInt(n);
            const mo = @as(f64, @floatFromInt(ours[rounds_n / 2])) / f;
            const mt = @as(f64, @floatFromInt(theirs[rounds_n / 2])) / f;
            std.debug.print("{s} {s}: aesct {d:.1} [{d:.1}..{d:.1}], std {d:.1} [{d:.1}..{d:.1}], ratio {d:.2}\n", .{
                c[0],                                            fname,
                mo,                                              @as(f64, @floatFromInt(ours[0])) / f,
                @as(f64, @floatFromInt(ours[rounds_n - 1])) / f, mt,
                @as(f64, @floatFromInt(theirs[0])) / f,          @as(f64, @floatFromInt(theirs[rounds_n - 1])) / f,
                mo / mt,
            });
        }
    }
}

fn nowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}
