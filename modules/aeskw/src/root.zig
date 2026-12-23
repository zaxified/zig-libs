// SPDX-License-Identifier: MIT

//! aeskw — RFC 3394 AES Key Wrap, the canonical implementation for this repo.
//! std ships no key-wrap primitive, so this construction had been mirrored
//! three times independently (`modules/jwe/src/aeskw.zig`, `modules/dnp3/src
//! /sa.zig`'s `aeskw` namespace, and `modules/xmlenc/src/root.zig`'s local
//! unwrap-only core) before landing here as one module the other three now
//! adopt.
//!
//! Implementation notes (the footguns, now handled):
//!
//!   - **constant-time integrity check**: `unwrap`'s final comparison of the
//!     recovered register `A` against `default_iv` goes through
//!     `std.crypto.timing_safe.eql` — an early-exit `std.mem.eql` would turn
//!     a wrong-KEK/corrupted-ciphertext unwrap into a timing side channel.
//!     On failure the partially-recovered key material in `out` is zeroed
//!     via `std.crypto.secureZero` before returning, so a failed unwrap
//!     never leaks bytes derived from the KEK.
//!   - **exact recurrence**: the 6-round wrap (`A`, `R[1..n]` register
//!     shifting, RFC 3394 §2.2.1) and its unwrap inverse (§2.2.2) follow the
//!     RFC's `t = n*j + i` counter arithmetic, XORed big-endian into the
//!     *top* 8 bytes of the AES block. Byte-exact against RFC 3394 §4.1,
//!     §4.3, §4.5, and §4.6 (see the tests below).
//!   - **length validation**: `plaintext`/`ciphertext` must be an exact
//!     8-byte multiple, wrap input `>= 16` bytes (2 semiblocks), unwrap
//!     input `>= 24` bytes (default-IV block + >= 2 wrapped semiblocks) —
//!     RFC 3394 §2.
//!
//! **All three KEK widths**: AES-128 and AES-256 run on
//! `std.crypto.core.aes`, AES-192 on the sibling `aes192` module (std 0.16
//! ships no AES-192; that module adds only the key expansion and reuses std's
//! round primitive). Byte-exact against RFC 3394 §4.2/§4.4 for 192.
//!
//! **RFC 5649 (AES Key Wrap with Padding)** is `wrapPad`/`unwrapPad`: key
//! data of any length 1..2^32-1 bytes, zero-padded to a semiblock multiple
//! under the alternative IV `A65959A6 || MLI`. `wrap`/`unwrap` stay the
//! unpadded RFC 3394 construction (key data an 8-byte multiple, >= 16 bytes).

const std = @import("std");
const aes = std.crypto.core.aes;
const aes192 = @import("aes192");
const aesct = @import("aesct");
const burn = @import("burn.zig");

// Had no `pub const meta` block at all before this line (checkCatalog's deps
// check has a documented exception for it, since it is zero-dep) -- pure
// block-cipher arithmetic over caller-owned buffers, no I/O, no syscalls, so
// the collection's baseline is the only real claim (CONVENTIONS.md §4).
pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "RFC 3394 AES Key Wrap (AES-128/256 KEK) — constant-time integrity check + scratch zeroization, byte-exact vs RFC 3394 test vectors",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "RFC 3394 AES Key Wrap",
    .deps = .{ "aes192", "aesct" }, // aes192: the AES-192 block cipher for 24-byte KEKs (std 0.16 has none); aesct: the AES-128/256 key schedule, table-free on std's software AES backend
};

/// RFC 3394 §2.2.3.1 default initial value — the integrity-check register's
/// expected value after a correct unwrap.
pub const default_iv = [8]u8{ 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };

pub const Error = error{
    /// `plaintext`/`ciphertext` isn't an 8-byte multiple, or is shorter than
    /// the RFC's minimum (16 bytes to wrap, 24 to unwrap). For the padded
    /// pair: empty or > 2^32-1 byte plaintext (`wrapPad`), a ciphertext that
    /// is not a multiple of 8 or shorter than 16 bytes (`unwrapPad`).
    InvalidLength,
    BufferTooSmall,
    /// The KEK is not an AES key: anything other than 16 (AES-128), 24
    /// (AES-192) or 32 (AES-256) bytes.
    UnsupportedKeyLength,
    /// Unwrap's integrity check failed (wrong KEK or corrupted ciphertext).
    Unauthentic,
};

/// AES Key Wrap (RFC 3394 §2.2.1). `plaintext.len` must be a multiple of 8
/// and >= 16; `kek.len` selects AES-128 (16), AES-192 (24) or AES-256
/// (32). Writes
/// `plaintext.len + 8` bytes to `out` and returns that slice.
///
/// KAT: RFC 3394 §4.1–§4.6 (this file's tests below).
///
/// `out` must not overlap the input: in place is not supported. Overlap panics
/// in safe builds and is undefined behaviour in ReleaseFast.
pub fn wrap(kek: []const u8, plaintext: []const u8, out: []u8) Error![]u8 {
    return burn.run(burn.wrap_burn, Error![]u8, wrapBody, .{ kek, plaintext, out });
}

fn wrapBody(kek: []const u8, plaintext: []const u8, out: []u8) Error![]u8 {
    if (plaintext.len < 16 or plaintext.len % 8 != 0) return error.InvalidLength;
    if (kek.len != 16 and kek.len != 24 and kek.len != 32) return error.UnsupportedKeyLength;
    const total = plaintext.len + 8;
    if (out.len < total) return error.BufferTooSmall;
    @memcpy(out[8..total], plaintext);
    try wrapInPlace(kek, default_iv, out[0..total]);
    return out[0..total];
}

/// RFC 3394 §2.2.1 recurrence over `buf = (unused 8) || R1 .. Rn` (n >= 2),
/// in place; writes the final `A` into `buf[0..8]`. The KEK width must already
/// be validated.
fn wrapInPlace(kek: []const u8, iv: [8]u8, buf: []u8) error{UnsupportedKeyLength}!void {
    const n = buf.len / 8 - 1;
    var a: [8]u8 = iv;
    const r = buf[8..];
    var k: KekCtx(.enc) = undefined;
    try k.init(kek);
    defer wipeKey(&k);
    var j: usize = 0;
    while (j < 6) : (j += 1) {
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var block: [16]u8 = undefined;
            @memcpy(block[0..8], &a);
            @memcpy(block[8..16], r[i * 8 ..][0..8]);
            k.block(&block);
            // t = n*j + (i+1), XORed big-endian into the MSB half (§2.2.1
            // step 2: A = MSB(64, B) ^ t).
            const t: u64 = @as(u64, n) * @as(u64, j) + @as(u64, i) + 1;
            @memcpy(&a, block[0..8]);
            xorCounter(&a, t);
            @memcpy(r[i * 8 ..][0..8], block[8..16]);
        }
    }
    @memcpy(buf[0..8], &a);
}

/// RFC 5649 §3 alternative-IV prefix (the "AIV" high half); the low half is
/// the 32-bit big-endian message length indicator (MLI).
const aiv_prefix = [4]u8{ 0xA6, 0x59, 0x59, 0xA6 };

/// AES Key Wrap with Padding (RFC 5649 §4.1) — key data of any length from 1
/// to 2^32-1 bytes. The key data is zero-padded to a multiple of 8 (n =
/// ceil(len/8) semiblocks) and wrapped under the alternative IV
/// `A65959A6 || MLI`: n = 1 is one AES block encryption of `AIV || P`, n >= 2
/// is the RFC 3394 recurrence with that IV. Always writes `8 * n + 8` bytes to
/// `out` and returns that slice. `kek.len` selects AES-128/192/256 as in `wrap`.
///
/// **Empty plaintext is refused** (`error.InvalidLength`): RFC 5649 §4.1 allows
/// it only in principle (MLI = 0 cannot satisfy §4.2's `8(n-1) < MLI`), and
/// RustCrypto `aes-kw` and OpenSSL refuse it too.
///
/// KAT: RFC 5649 §6 (this file's tests below).
///
/// `out` must not overlap the input: in place is not supported. Overlap panics
/// in safe builds and is undefined behaviour in ReleaseFast.
pub fn wrapPad(kek: []const u8, plaintext: []const u8, out: []u8) Error![]u8 {
    return burn.run(burn.wrap_burn, Error![]u8, wrapPadBody, .{ kek, plaintext, out });
}

fn wrapPadBody(kek: []const u8, plaintext: []const u8, out: []u8) Error![]u8 {
    if (plaintext.len == 0 or plaintext.len > std.math.maxInt(u32)) return error.InvalidLength;
    if (kek.len != 16 and kek.len != 24 and kek.len != 32) return error.UnsupportedKeyLength;
    const n = (plaintext.len + 7) / 8;
    const total = n * 8 + 8;
    if (out.len < total) return error.BufferTooSmall;

    var iv: [8]u8 = undefined;
    iv[0..4].* = aiv_prefix;
    std.mem.writeInt(u32, iv[4..8], @intCast(plaintext.len), .big);

    // Padded key data lives in out[8..total], zero-filled after the key.
    @memcpy(out[8..][0..plaintext.len], plaintext);
    @memset(out[8 + plaintext.len .. total], 0);

    if (n == 1) {
        // §4.1 step 1: a single block, C[0..1] = ENC(K, AIV || P[1]).
        var block: [16]u8 = undefined;
        @memcpy(block[0..8], &iv);
        @memcpy(block[8..16], out[8..16]);
        try encBlock(kek, &block);
        @memcpy(out[0..16], &block);
    } else {
        try wrapInPlace(kek, iv, out[0..total]);
    }
    return out[0..total];
}

/// AES Key Unwrap (RFC 3394 §2.2.2) — the inverse of `wrap`. `ciphertext.len`
/// must be a multiple of 8 and >= 24. Returns the `ciphertext.len - 8`
/// recovered plaintext bytes, or `error.Unauthentic` if the constant-time
/// integrity check fails (in which case `out` is zeroed — no partial-key
/// leak).
///
/// Zeroization posture (CONVENTIONS §2.1): the failure-path wipe of `out` above
/// is the module's only one, and that is the complete set. The `a` register and
/// the 16-byte `block` staging buffer are the KW construction's own working
/// state — Z3, the class `std` leaves unwiped in its own ciphers — and so is
/// the AES round-key schedule inside `encBlock`/`decBlock`. `kek` and `out` are
/// caller-owned slices (Z2). There is no Z1 storage here: this module allocates
/// nothing and keeps nothing between calls.
///
/// `out` must not overlap the input: in place is not supported. Overlap panics
/// in safe builds and is undefined behaviour in ReleaseFast.
pub fn unwrap(kek: []const u8, ciphertext: []const u8, out: []u8) Error![]u8 {
    return burn.run(burn.wrap_burn, Error![]u8, unwrapBody, .{ kek, ciphertext, out });
}

fn unwrapBody(kek: []const u8, ciphertext: []const u8, out: []u8) Error![]u8 {
    if (ciphertext.len < 24 or ciphertext.len % 8 != 0) return error.InvalidLength;
    const n = ciphertext.len / 8 - 1;
    if (out.len < n * 8) return error.BufferTooSmall;

    const r = out[0 .. n * 8];
    const a = try unwrapInto(kek, ciphertext, r);
    // Constant-time integrity check against the default IV (§2.2.3); an
    // early-exit compare here would be a timing oracle. Fail closed AND
    // clean: never hand back partially-recovered key material.
    if (!std.crypto.timing_safe.eql([8]u8, a, default_iv)) {
        std.crypto.secureZero(u8, r);
        return error.Unauthentic;
    }
    return r;
}

/// RFC 3394 §2.2.2 inverse recurrence: `ciphertext` is `A || C1 .. Cn`
/// (n >= 1; n = 1 is the single-block RFC 5649 case, one AES decryption),
/// `r.len == 8 * n` receives the recovered registers and the recovered `A` is
/// returned for the caller's integrity check. A failure wipes `r`.
fn unwrapInto(kek: []const u8, ciphertext: []const u8, r: []u8) error{UnsupportedKeyLength}![8]u8 {
    const n = r.len / 8;
    var a: [8]u8 = ciphertext[0..8].*;
    @memcpy(r, ciphertext[8..][0..r.len]);

    if (n == 1) {
        var block: [16]u8 = ciphertext[0..16].*;
        decBlock(kek, &block) catch |err| {
            std.crypto.secureZero(u8, r);
            return err;
        };
        @memcpy(&a, block[0..8]);
        @memcpy(r[0..8], block[8..16]);
        return a;
    }

    var k: KekCtx(.dec) = undefined;
    k.init(kek) catch |err| {
        std.crypto.secureZero(u8, r);
        return err;
    };
    defer wipeKey(&k);
    var j: usize = 6;
    while (j > 0) {
        j -= 1;
        var i: usize = n;
        while (i > 0) {
            i -= 1;
            const t: u64 = @as(u64, n) * @as(u64, j) + @as(u64, i) + 1;
            var block: [16]u8 = undefined;
            @memcpy(block[0..8], &a);
            xorCounter(block[0..8], t);
            @memcpy(block[8..16], r[i * 8 ..][0..8]);
            k.block(&block);
            @memcpy(&a, block[0..8]);
            @memcpy(r[i * 8 ..][0..8], block[8..16]);
        }
    }
    return a;
}

/// AES Key Unwrap with Padding (RFC 5649 §4.2) — the inverse of `wrapPad`.
/// `ciphertext.len` must be a multiple of 8 and >= 16 (`8n + 8`, n >= 1);
/// `out` must hold `8n` bytes (`ciphertext.len - 8`, the padded length: the
/// recovery runs in `out`). Returns the first MLI bytes of `out`, the original
/// key data. Every §4.2 check — the AIV prefix `A65959A6`, `8(n-1) < MLI <= 8n`,
/// and the `8n - MLI` padding bytes being zero — is folded into ONE verdict
/// without early exit; any failure is `error.Unauthentic` and the whole `out[0..8n]` is zeroed, as in
/// `unwrap`. Zeroization posture as `unwrap`.
///
/// `out` must not overlap the input: in place is not supported. Overlap panics
/// in safe builds and is undefined behaviour in ReleaseFast.
pub fn unwrapPad(kek: []const u8, ciphertext: []const u8, out: []u8) Error![]u8 {
    return burn.run(burn.wrap_burn, Error![]u8, unwrapPadBody, .{ kek, ciphertext, out });
}

fn unwrapPadBody(kek: []const u8, ciphertext: []const u8, out: []u8) Error![]u8 {
    if (ciphertext.len < 16 or ciphertext.len % 8 != 0) return error.InvalidLength;
    const n = ciphertext.len / 8 - 1;
    if (out.len < n * 8) return error.BufferTooSmall;

    const r = out[0 .. n * 8];
    const a = try unwrapInto(kek, ciphertext, r);

    const mli: u64 = std.mem.readInt(u32, a[4..8], .big);
    const lo: u64 = 8 * (@as(u64, n) - 1);
    const prefix_ok = @intFromBool(std.crypto.timing_safe.eql([4]u8, a[0..4].*, aiv_prefix));
    const range_ok = @intFromBool(mli > lo) & @intFromBool(mli <= lo + 8);
    // Padding: bytes of the last semiblock at index >= MLI must be zero. When
    // the range check fails MLI is garbage, but the verdict is already no;
    // the loop stays branch-free in the data either way.
    var pad_acc: u8 = 0;
    for (0..8) |k| {
        const idx: u64 = lo + k;
        const is_pad: u8 = @intFromBool(idx >= mli);
        pad_acc |= r[@intCast(idx)] & (0 -% is_pad);
    }
    const pad_ok = @intFromBool(pad_acc == 0);
    if (prefix_ok & range_ok & pad_ok != 1) {
        std.crypto.secureZero(u8, r);
        return error.Unauthentic;
    }
    return r[0..@intCast(mli)];
}

/// The KEK's AES context, expanded ONCE per wrap/unwrap call (the RFC 3394
/// recurrence runs 6·n block operations under one key). The caller wipes it
/// (`wipeKey`) before returning. AES-128/256 schedules are `aesct`'s
/// (table-free on std's software backend), AES-192's is `aes192`'s.
fn KekCtx(comptime dir: enum { enc, dec }) type {
    const C128 = if (dir == .enc) aes.AesEncryptCtx(aes.Aes128) else aes.AesDecryptCtx(aes.Aes128);
    const C256 = if (dir == .enc) aes.AesEncryptCtx(aes.Aes256) else aes.AesDecryptCtx(aes.Aes256);
    const C192 = @TypeOf(if (dir == .enc) aes192.Aes192.initEnc(undefined) else aes192.Aes192.initDec(undefined));
    return union(enum) {
        a128: C128,
        a192: C192,
        a256: C256,

        const Self = @This();

        fn init(out: *Self, kek: []const u8) error{UnsupportedKeyLength}!void {
            switch (kek.len) {
                16 => {
                    out.* = .{ .a128 = undefined };
                    if (dir == .enc) aesct.Aes128.initEncInto(&out.a128, kek[0..16]) else aesct.Aes128.initDecInto(&out.a128, kek[0..16]);
                },
                24 => out.* = .{ .a192 = if (dir == .enc) aes192.Aes192.initEnc(kek[0..24].*) else aes192.Aes192.initDec(kek[0..24].*) },
                32 => {
                    out.* = .{ .a256 = undefined };
                    if (dir == .enc) aesct.Aes256.initEncInto(&out.a256, kek[0..32]) else aesct.Aes256.initDecInto(&out.a256, kek[0..32]);
                },
                else => return error.UnsupportedKeyLength,
            }
        }

        fn block(k: *const Self, b: *[16]u8) void {
            switch (k.*) {
                inline else => |*c| if (dir == .enc) c.encrypt(b, b) else c.decrypt(b, b),
            }
        }
    };
}

fn wipeKey(k: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(k));
}

/// One block under a KEK expanded for this block only (tests and single-block
/// paths; the recurrences hold a `KekCtx` instead).
fn encBlock(kek: []const u8, block: *[16]u8) error{UnsupportedKeyLength}!void {
    var k: KekCtx(.enc) = undefined;
    try k.init(kek);
    defer wipeKey(&k);
    k.block(block);
}

fn decBlock(kek: []const u8, block: *[16]u8) error{UnsupportedKeyLength}!void {
    var k: KekCtx(.dec) = undefined;
    try k.init(kek);
    defer wipeKey(&k);
    k.block(block);
}

fn xorCounter(a: *[8]u8, t: u64) void {
    var tb: [8]u8 = undefined;
    std.mem.writeInt(u64, &tb, t, .big);
    for (a, tb) |*x, y| x.* ^= y;
}

/// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
/// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");

const hexToBytes = testkit.hex.literal;

test "RFC 3394 §4.1 KAT — 128-bit KEK wraps 128-bit key data, byte-exact both directions" {
    const kek = hexToBytes("000102030405060708090A0B0C0D0E0F");
    const key_data = hexToBytes("00112233445566778899AABBCCDDEEFF");
    const ciphertext = hexToBytes("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");

    var out: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrap(&kek, &key_data, &out));
    var back: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrap(&kek, &ciphertext, &back));
}

test "RFC 3394 §4.2 KAT — 192-bit KEK wraps 128-bit key data, byte-exact both directions" {
    const kek = hexToBytes("000102030405060708090A0B0C0D0E0F1011121314151617");
    const key_data = hexToBytes("00112233445566778899AABBCCDDEEFF");
    const ciphertext = hexToBytes("96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D");

    var out: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrap(&kek, &key_data, &out));
    var back: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrap(&kek, &ciphertext, &back));
}

test "RFC 3394 §4.4 KAT — 192-bit KEK wraps 192-bit key data (n=3), byte-exact both directions" {
    const kek = hexToBytes("000102030405060708090A0B0C0D0E0F1011121314151617");
    const key_data = hexToBytes("00112233445566778899AABBCCDDEEFF0001020304050607");
    const ciphertext = hexToBytes("031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2");

    var out: [32]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrap(&kek, &key_data, &out));
    var back: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrap(&kek, &ciphertext, &back));
}

test "RFC 3394 §4.3 KAT — 256-bit KEK wraps 128-bit key data, byte-exact both directions" {
    const kek = hexToBytes("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    const key_data = hexToBytes("00112233445566778899AABBCCDDEEFF");
    const ciphertext = hexToBytes("64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7");

    var out: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrap(&kek, &key_data, &out));
    var back: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrap(&kek, &ciphertext, &back));
}

test "RFC 3394 §4.5 KAT — 256-bit KEK wraps 192-bit key data (n=3), byte-exact both directions" {
    const kek = hexToBytes("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    const key_data = hexToBytes("00112233445566778899AABBCCDDEEFF0001020304050607");
    const ciphertext = hexToBytes("A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1");

    var out: [32]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrap(&kek, &key_data, &out));
    var back: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrap(&kek, &ciphertext, &back));
}

test "RFC 3394 §4.6 KAT — 256-bit KEK wraps 256-bit key data (n=4), byte-exact both directions" {
    const kek = hexToBytes("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    const key_data = hexToBytes("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    const ciphertext = hexToBytes("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");

    var out: [40]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrap(&kek, &key_data, &out));
    var back: [32]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrap(&kek, &ciphertext, &back));
}

test "unwrap fails closed: wrong KEK / corrupted ciphertext -> Unauthentic, output zeroed (with a correct-KEK positive control)" {
    const kek = @as([16]u8, @splat(0x11));
    const key = @as([16]u8, @splat(0x22));
    var ct: [24]u8 = undefined;
    _ = try wrap(&kek, &key, &ct);

    // Positive control: the correct KEK recovers the exact key data.
    var good_out: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key, try unwrap(&kek, &ct, &good_out));

    var out: [16]u8 = undefined;
    const bad_kek = @as([16]u8, @splat(0x12));
    try std.testing.expectError(error.Unauthentic, unwrap(&bad_kek, &ct, &out));
    try std.testing.expectEqualSlices(u8, &(@as([16]u8, @splat(0))), &out); // no partial-key leak

    var corrupt = ct;
    corrupt[9] ^= 0x01;
    out = undefined;
    try std.testing.expectError(error.Unauthentic, unwrap(&kek, &corrupt, &out));
    try std.testing.expectEqualSlices(u8, &(@as([16]u8, @splat(0))), &out);
}

test "RFC 5649 §6 KAT — 192-bit KEK, 20-byte key data (n=3), byte-exact both directions" {
    const kek = hexToBytes("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8");
    const key_data = hexToBytes("c37b7e6492584340bed12207808941155068f738");
    const ciphertext = hexToBytes("138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a");

    var out: [32]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrapPad(&kek, &key_data, &out));
    var back: [24]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrapPad(&kek, &ciphertext, &back));
}

test "RFC 5649 §6 KAT — 192-bit KEK, 7-byte key data (n=1, single AES block), byte-exact both directions" {
    const kek = hexToBytes("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8");
    const key_data = hexToBytes("466f7250617369");
    const ciphertext = hexToBytes("afbeb0f07dfbf5419200f2ccb50bb24f");

    var out: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &ciphertext, try wrapPad(&kek, &key_data, &out));
    var back: [8]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &key_data, try unwrapPad(&kek, &ciphertext, &back));
}

test "wrapPad/unwrapPad round trip over lengths 1..64 and all KEK sizes" {
    const kek_all = @as([32]u8, @splat(0x3c));
    var pt: [64]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    for ([_]usize{ 16, 24, 32 }) |kl| {
        for (1..65) |len| {
            var ct: [72]u8 = undefined;
            const wrapped = try wrapPad(kek_all[0..kl], pt[0..len], &ct);
            try std.testing.expectEqual(((len + 7) / 8) * 8 + 8, wrapped.len);
            var back: [64]u8 = undefined;
            try std.testing.expectEqualSlices(u8, pt[0..len], try unwrapPad(kek_all[0..kl], wrapped, &back));
        }
    }
}

test "wrapPad/unwrapPad refusals: tamper, wrong MLI, non-zero padding, bad lengths, wiped output" {
    const kek = @as([16]u8, @splat(0x11));
    const zero = @as([24]u8, @splat(0));

    // n = 1 and n = 3 shapes: a flipped ciphertext byte anywhere is refused.
    inline for (.{ 7, 20 }) |len| {
        const pt = @as([20]u8, @splat(0x5a));
        var ct: [32]u8 = undefined;
        const wrapped = try wrapPad(&kek, pt[0..len], &ct);
        for (0..wrapped.len) |i| {
            var bad: [32]u8 = ct;
            bad[i] ^= 0x01;
            var out = @as([24]u8, @splat(0xEE));
            try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, bad[0..wrapped.len], &out));
            try std.testing.expectEqualSlices(u8, zero[0 .. wrapped.len - 8], out[0 .. wrapped.len - 8]);
        }
        var out: [24]u8 = undefined;
        try std.testing.expectError(error.Unauthentic, unwrapPad(&@as([16]u8, @splat(0x12)), wrapped, &out)); // wrong KEK
    }

    // Hand-forged blocks, each encrypted under the right KEK with a bad AIV
    // or payload, so only the §4.2 checks (not the AES layer) can refuse them.
    const forge = struct {
        fn make(k: []const u8, mli: u32, prefix: [4]u8, body: [8]u8, out: *[16]u8) void {
            var block: [16]u8 = undefined;
            block[0..4].* = prefix;
            std.mem.writeInt(u32, block[4..8], mli, .big);
            block[8..16].* = body;
            aes.Aes128.initEnc(k[0..16].*).encrypt(&block, &block);
            out.* = block;
        }
    };
    var ct: [16]u8 = undefined;
    var out: [8]u8 = undefined;
    // Positive control: MLI 7, one pad byte zero.
    forge.make(&kek, 7, aiv_prefix, .{ 1, 2, 3, 4, 5, 6, 7, 0 }, &ct);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7 }, try unwrapPad(&kek, &ct, &out));
    // Non-zero padding byte.
    forge.make(&kek, 7, aiv_prefix, .{ 1, 2, 3, 4, 5, 6, 7, 9 }, &ct);
    try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, &ct, &out));
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0)), &out);
    // MLI out of range for n = 1: 0 and 9.
    forge.make(&kek, 0, aiv_prefix, @splat(0), &ct);
    try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, &ct, &out));
    forge.make(&kek, 9, aiv_prefix, @splat(1), &ct);
    try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, &ct, &out));
    // Wrong AIV prefix (the RFC 3394 default IV, i.e. a plain `wrap` block).
    forge.make(&kek, 8, .{ 0xA6, 0xA6, 0xA6, 0xA6 }, @splat(1), &ct);
    try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, &ct, &out));
    // MLI 8 with a full last block is legal (no padding).
    forge.make(&kek, 8, aiv_prefix, @splat(1), &ct);
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(1)), try unwrapPad(&kek, &ct, &out));

    // Length and buffer errors.
    var buf: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidLength, wrapPad(&kek, "", &buf)); // empty plaintext
    try std.testing.expectError(error.InvalidLength, unwrapPad(&kek, buf[0..8], &buf)); // too short
    try std.testing.expectError(error.InvalidLength, unwrapPad(&kek, buf[0..0], &buf));
    try std.testing.expectError(error.InvalidLength, unwrapPad(&kek, buf[0..17], &buf)); // not a multiple of 8
    try std.testing.expectError(error.InvalidLength, unwrapPad(&kek, buf[0..25], &buf));
    try std.testing.expectError(error.BufferTooSmall, wrapPad(&kek, "1234567", buf[0..15]));
    try std.testing.expectError(error.BufferTooSmall, wrapPad(&kek, "12345678", buf[0..15]));
    try std.testing.expectError(error.BufferTooSmall, wrapPad(&kek, "123456789", buf[0..23]));
    try std.testing.expectError(error.BufferTooSmall, unwrapPad(&kek, buf[0..16], buf[0..7]));
    try std.testing.expectError(error.UnsupportedKeyLength, wrapPad(buf[0..20], "x", &buf));
    try std.testing.expectError(error.UnsupportedKeyLength, unwrapPad(buf[0..20], buf[0..16], &buf));
    // KEK width is validated before the plaintext is copied into `out`.
    var clean = @as([16]u8, @splat(0));
    try std.testing.expectError(error.UnsupportedKeyLength, wrapPad(buf[0..20], "secret", &clean));
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &clean);
}

test "unwrapPad §4.2 checks one by one: every AIV prefix byte, every padding byte, any bit of a padding byte" {
    const kek = @as([16]u8, @splat(0x11));
    const forge = struct {
        fn make(k: []const u8, mli: u32, prefix: [4]u8, body: [8]u8) [16]u8 {
            var block: [16]u8 = undefined;
            block[0..4].* = prefix;
            std.mem.writeInt(u32, block[4..8], mli, .big);
            block[8..16].* = body;
            aes.Aes128.initEnc(k[0..16].*).encrypt(&block, &block);
            return block;
        }
    };
    var out: [8]u8 = undefined;
    // Each byte of the 4-byte prefix alone wrong (a compare that skips one byte is refused here).
    for (0..4) |k| {
        var prefix = aiv_prefix;
        prefix[k] ^= 0x01;
        const ct = forge.make(&kek, 8, prefix, @splat(1));
        try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, &ct, &out));
    }
    // A single non-zero padding byte at each position, with zero padding after it (an accumulator
    // that is overwritten instead of OR-ed forgets it) and with even values (a mask that keeps only
    // bit 0 misses them).
    for (1..8) |mli| {
        for (mli..8) |pos| {
            for ([_]u8{ 0x01, 0x02, 0x80 }) |v| {
                var body: [8]u8 = @splat(7);
                @memset(body[mli..], 0);
                body[pos] = v;
                const ct = forge.make(&kek, @intCast(mli), aiv_prefix, body);
                try std.testing.expectError(error.Unauthentic, unwrapPad(&kek, &ct, &out));
                try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0)), &out);
            }
        }
        // The same block with clean padding is accepted (positive control).
        var good: [8]u8 = @splat(7);
        @memset(good[mli..], 0);
        const ct = forge.make(&kek, @intCast(mli), aiv_prefix, good);
        try std.testing.expectEqualSlices(u8, good[0..mli], try unwrapPad(&kek, &ct, &out));
    }
}

test "wrapPad length cap: 2^32 bytes and more are InvalidLength, 2^32-1 passes the cap (never read)" {
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    const kek = @as([16]u8, @splat(0x11));
    var buf: [16]u8 = undefined;
    // Slices over a many-item pointer are not bounds-checked and the functions fail before reading a
    // byte, so a length that no machine holds is enough to reach the cap.
    const p: [*]const u8 = &buf;
    const over = p[0 .. @as(usize, std.math.maxInt(u32)) + 1];
    try std.testing.expectError(error.InvalidLength, wrapPad(&kek, over, &buf));
    const at_cap = p[0..std.math.maxInt(u32)];
    try std.testing.expectError(error.BufferTooSmall, wrapPad(&kek, at_cap, &buf));
}

// ── fuzz: `unwrap` on an attacker-controlled ciphertext ─────────────────────
//
// W2 A3 (F2): CLASS B, zero `testing.fuzz(` harnesses — this module was
// absent from `scripts/fuzz-sweep.sh`'s target list entirely, despite
// `unwrap`'s own SPEC.md naming it a wire-facing entry point: "the wrapped
// blob may arrive over an untrusted channel". Per the campaign brief, the
// AES core and the wrap/unwrap recurrence are already pinned byte-exact by
// the RFC 3394 KATs above; fuzzing arbitrary bytes into `unwrap` would not
// re-test those (a random ciphertext almost never survives the integrity
// check to reach a specific arithmetic step) — what it DOES test is the two
// length guards and the no-partial-key-leak invariant on failure, which is
// the actual parsing/framing surface named in the finding.
//
// Two oracles, not one:
//  1. On `error.Unauthentic` (the overwhelmingly likely outcome for random
//     bytes), `out` must be all-zero — SPEC's stated no-partial-key-leak
//     guarantee, and the one already covered by only a single hand-built
//     case in the unit test above.
//  2. A genuine wrap→unwrap round trip over fuzzed plaintext, at every
//     legal semiblock count, closes with an exact-recovery check. A round
//     trip alone cannot see a bug that shifts both `wrap` and `unwrap` the
//     same way (the campaign brief's own caveat), which is exactly why (1)
//     exists as an independent check that does not go through `wrap` at
//     all.
// ⚠ Both harnesses drew their knobs BEFORE any bytes and carried no corpus,
// which made oracle (1) above dead code. `smith.value(bool)` reads eight octets
// as a little-endian u64 and returns the range minimum when fewer remain, so on
// the one input the ordinary lane runs (`in = ""`) the KEK was always 32 zero
// octets — and in `fuzzUnwrapNoLeak` the ranged `ct_len` collapsed to 0 too, so
// `unwrap` returned `InvalidLength`, the `err != error.Unauthentic` guard
// returned, and the no-partial-key-leak assertion had **never executed once**.
// `fuzzWrapUnwrapRoundTrip` ran exactly one case for ever: a 32-octet zero KEK
// over 16 zero plaintext octets, at one of the 30 legal sizes its own name
// claims to cover.
//
// ⛔ Arbitrary bytes cannot repair either. A ciphertext only reaches the
// integrity check if its LENGTH is legal, and only authenticates if the
// register lands on the default IV — 2^-64. So the ciphertext corpus is RFC
// 3394's own vectors plus one-octet perturbations of them, the KEK is fixed to
// RFC 3394's, and BOTH KEK lengths now run on every input instead of hanging on
// a draw that is the range minimum on every corpus replay.

/// RFC 3394 §4's three KEKs. Fixed rather than drawn: a KEK drawn after the
/// ciphertext would be dead on a corpus replay, and a KEK drawn before it is
/// what made this harness collapse in the first place.
const rfc3394_kek128 = hexToBytes("000102030405060708090A0B0C0D0E0F");
const rfc3394_kek192 = hexToBytes("000102030405060708090A0B0C0D0E0F1011121314151617");
const rfc3394_kek256 = hexToBytes("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

const UnwrapProbe = struct {
    /// Ciphertexts that authenticated under one of the three KEKs.
    accepted: usize = 0,
    /// Octets of key material recovered. ⛔ This is the number the collapsed
    /// harness cannot produce: `unwrap` of an empty or wrong-length ciphertext
    /// recovers nothing, so a corpus that quietly emptied would read 0 here
    /// while an `accepted > 0` check could still be satisfied elsewhere.
    recovered: usize = 0,
    /// Refusals that reached the integrity check rather than a length guard —
    /// i.e. the inputs on which oracle (1) actually ran.
    unauthentic: usize = 0,
};

/// `fuzzUnwrapNoLeak`'s body, factored out so the corpus guard measures the
/// same code the harness runs rather than a second copy of it.
fn probeUnwrap(ct: []const u8, res: *UnwrapProbe) !void {
    inline for (.{ rfc3394_kek128, rfc3394_kek192, rfc3394_kek256 }) |kek_bytes| {
        const kek: []const u8 = &kek_bytes;
        var out: [256]u8 = undefined;
        if (unwrap(kek, ct, &out)) |got| {
            res.accepted += 1;
            res.recovered += got.len;
        } else |err| {
            if (err == error.Unauthentic) {
                res.unauthentic += 1;
                const n = ct.len / 8 - 1;
                for (out[0..n]) |b| try std.testing.expectEqual(@as(u8, 0), b);
            }
        }
    }
}

const unwrap_seeds = [_][]const u8{
    // RFC 3394 §4.1: 128-bit KEK, 128-bit key. Authenticates under kek128.
    testkit.fuzz.seedHex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"),
    // §4.2: 192-bit KEK, 128-bit key.
    testkit.fuzz.seedHex("96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"),
    // §4.4: 192-bit KEK, 192-bit key — three semiblocks out.
    testkit.fuzz.seedHex("031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"),
    // §4.3: 256-bit KEK, 128-bit key.
    testkit.fuzz.seedHex("64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"),
    // §4.5: 256-bit KEK, 192-bit key — three semiblocks out.
    testkit.fuzz.seedHex("A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"),
    // §4.6: 256-bit KEK, 256-bit key — four semiblocks out.
    testkit.fuzz.seedHex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"),
    // §4.1's ciphertext with its last octet changed: legal length, so it walks
    // the whole unwrap recurrence and dies at the IV comparison. This is the
    // seed oracle (1) is really about.
    testkit.fuzz.seedHex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE4"),
    // §4.1's ciphertext with an octet changed in the MIDDLE, so a different
    // semiblock is the corrupted one.
    testkit.fuzz.seedHex("1FA68B0A8112B447AEF24BD8FB5A7B829D3E862371D2CFE5"),
    // 16 octets: below the two-semiblock floor, refused by the length guard.
    testkit.fuzz.seedHex("1FA68B0A8112B447AEF34BD8FB5A7B82"),
    // 25 octets: not a multiple of 8.
    testkit.fuzz.seedHex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5FF"),
    // The input this target ran, and only ran, for ever.
    testkit.fuzz.seed(""),
};

test "fuzz: unwrap never leaks partial key material on failure, on arbitrary ciphertext" {
    try std.testing.fuzz({}, fuzzUnwrapNoLeak, .{ .corpus = &unwrap_seeds });
}

fn fuzzUnwrapNoLeak(_: void, smith: *std.testing.Smith) !void {
    var ct_buf: [256]u8 = undefined;
    const ct_len = smith.slice(&ct_buf);
    var res: UnwrapProbe = .{};
    try probeUnwrap(ct_buf[0..ct_len], &res);
    std.mem.doNotOptimizeAway(res.recovered);
}

test "corpus: every unwrap seed reaches the recurrence, counts pinned" {
    var nonempty: usize = 0;
    var res: UnwrapProbe = .{};
    for (unwrap_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var ct_buf: [256]u8 = undefined;
        const ct_len = smith.slice(&ct_buf);
        if (ct_len != 0) nonempty += 1;
        try probeUnwrap(ct_buf[0..ct_len], &res);
    }
    try std.testing.expectEqual(unwrap_seeds.len - 1, nonempty); // the last is empty
    try std.testing.expectEqual(@as(usize, 6), res.accepted);
    try std.testing.expectEqual(@as(usize, 128), res.recovered); // 16 + 16 + 24 + 16 + 24 + 32
    // 18 refusals that walked the whole recurrence: the six RFC vectors each
    // under the two KEKs that are NOT theirs, plus the two perturbations under
    // all three.
    try std.testing.expectEqual(@as(usize, 18), res.unauthentic);
}

/// `fuzzWrapUnwrapRoundTrip`'s body, likewise shared with its guard.
fn probeRoundTrip(pt: []const u8, recovered_total: *usize) !void {
    inline for (.{ rfc3394_kek128, rfc3394_kek192, rfc3394_kek256 }) |kek_bytes| {
        const kek: []const u8 = &kek_bytes;
        var ct_buf: [256]u8 = undefined;
        const ct = try wrap(kek, pt, &ct_buf);
        var out: [248]u8 = undefined;
        const recovered = try unwrap(kek, ct, &out);
        try std.testing.expectEqualSlices(u8, pt, recovered);
        recovered_total.* += recovered.len;
    }
}

/// The seed's LENGTH picks the semiblock count, so the corpus below is a set of
/// lengths rather than a set of frames.
const roundtrip_seeds = [_][]const u8{
    testkit.fuzz.seed(strRepeat("A", 16)), // n = 2, the floor
    testkit.fuzz.seed(strRepeat("B", 24)), // n = 3
    testkit.fuzz.seed(strRepeat("C", 32)), // n = 4
    testkit.fuzz.seed(strRepeat("D", 17)), // rounded down to n = 2
    testkit.fuzz.seed(strRepeat("E", 100)), // rounded down to n = 12
    testkit.fuzz.seed(strRepeat("F", 248)), // n = 31, the ceiling `wrap`'s output holds
    testkit.fuzz.seed(strRepeat("G", 7)), // below the floor: raised to n = 2
    testkit.fuzz.seed(""), // the only case this target used to run
};

test "fuzz: wrap then unwrap recovers the exact plaintext, at every legal size" {
    try std.testing.fuzz({}, fuzzWrapUnwrapRoundTrip, .{ .corpus = &roundtrip_seeds });
}

fn fuzzWrapUnwrapRoundTrip(_: void, smith: *std.testing.Smith) !void {
    var pt_buf: [248]u8 = undefined;
    const drawn = smith.slice(&pt_buf);
    @memset(pt_buf[drawn..], 0);
    // n semiblocks, n in [2, 31] -> plaintext length in [16, 248], a multiple
    // of 8 as `wrap` requires. The SEED's own length picks n now; a shorter
    // seed is zero-extended to the floor rather than being thrown away.
    const pt_len = @max(@as(usize, 16), drawn - drawn % 8);
    var total: usize = 0;
    try probeRoundTrip(pt_buf[0..pt_len], &total);
    std.mem.doNotOptimizeAway(total);
}

test "corpus: the round trip runs at the sizes the seeds name, count pinned" {
    var total: usize = 0;
    var nonempty: usize = 0;
    for (roundtrip_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var pt_buf: [248]u8 = undefined;
        const drawn = smith.slice(&pt_buf);
        @memset(pt_buf[drawn..], 0);
        if (drawn != 0) nonempty += 1;
        const pt_len = @max(@as(usize, 16), drawn - drawn % 8);
        try probeRoundTrip(pt_buf[0..pt_len], &total);
    }
    try std.testing.expectEqual(roundtrip_seeds.len - 1, nonempty);
    // ⛔ Three KEKs × the rounded-down length of every seed. The collapsed
    // harness could only ever make 2 × 16 = 32 out of one input, so this is the
    // number that says the seeds' own lengths were read.
    try std.testing.expectEqual(@as(usize, 1392), total); // 3 × (16+24+32+16+96+248+16+16)
}

test "length + KEK validation (16/24/32-byte KEKs only), with positive controls" {
    const kek = @as([16]u8, @splat(0));
    var buf: [64]u8 = undefined;

    // Positive controls: the same shapes succeed at the boundary.
    _ = try wrap(&kek, &@as([16]u8, @splat(0)), &buf); // exactly 16 bytes: OK
    var ct: [24]u8 = undefined;
    _ = try wrap(&kek, &@as([16]u8, @splat(0)), &ct);
    var pt: [16]u8 = undefined;
    _ = try unwrap(&kek, &ct, &pt); // exactly 24 bytes: OK

    try std.testing.expectError(error.InvalidLength, wrap(&kek, &.{ 1, 2, 3 }, &buf)); // not a multiple of 8
    try std.testing.expectError(error.InvalidLength, wrap(&kek, &@as([8]u8, @splat(0)), &buf)); // < 16
    try std.testing.expectError(error.InvalidLength, unwrap(&kek, &@as([16]u8, @splat(0)), &buf)); // < 24
    try std.testing.expectError(error.BufferTooSmall, wrap(&kek, &@as([16]u8, @splat(0)), buf[0..16]));
    try std.testing.expectError(error.BufferTooSmall, unwrap(&kek, &ct, pt[0..8]));
    // Boundary: out short by exactly one byte must also be rejected, not just
    // a wildly-undersized buffer.
    try std.testing.expectError(error.BufferTooSmall, wrap(&kek, &@as([16]u8, @splat(0)), buf[0..23]));
    try std.testing.expectError(error.BufferTooSmall, unwrap(&kek, &ct, pt[0..15]));

    // Every non-AES KEK width is refused; the three AES widths are accepted
    // (the 24-byte one since aes192).
    for ([_]usize{ 0, 8, 15, 17, 20, 23, 25, 31, 33, 48 }) |kl| {
        const bad = @as([48]u8, @splat(0));
        try std.testing.expectError(error.UnsupportedKeyLength, wrap(bad[0..kl], &@as([16]u8, @splat(0)), &buf));
        try std.testing.expectError(error.UnsupportedKeyLength, unwrap(bad[0..kl], &@as([24]u8, @splat(0)), &buf));
    }
    for ([_]usize{ 16, 24, 32 }) |kl| {
        const good = @as([32]u8, @splat(0x42));
        var c: [24]u8 = undefined;
        _ = try wrap(good[0..kl], &@as([16]u8, @splat(0x5a)), &c);
        var p: [16]u8 = undefined;
        try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0x5a)), try unwrap(good[0..kl], &c, &p));
    }
}

test "F4 regression: wrap validates KEK width before writing plaintext into `out`" {
    // Before the fix, `wrap` copied the caller's plaintext key material into
    // `out[8..]` before the KEK width was checked (validation only happened
    // lazily inside `encBlock` on the first block). A caller that reused
    // `out` as scratch and relied on `error.UnsupportedKeyLength` meaning
    // "out untouched" — the discipline `unwrap` already gives, and the one
    // `wrap`'s own module doc claims for the pair — would see its plaintext
    // sitting in `out` despite the reported failure (wave-2 audit finding
    // `aeskw` F4).
    const kek20 = @as([20]u8, @splat(0)); // not an AES key width -> unsupported
    const plaintext = @as([16]u8, @splat(0xAA));
    var out = @as([24]u8, @splat(0));
    try std.testing.expectError(error.UnsupportedKeyLength, wrap(&kek20, &plaintext, &out));
    // `out` must still be all-zero: the plaintext must never have been
    // copied in before the KEK width was validated.
    try std.testing.expectEqualSlices(u8, &(@as([24]u8, @splat(0))), &out);
}

// Mutation run: with the `% 8` check gone, `wrap` of a 17-octet
// key wrapped 16 octets and left the 17th in the output IN THE CLEAR. No test
// fed it an unaligned length >= 16. RFC 3394 §2: the key data is n 64-bit
// blocks, n >= 2.
test "wrap refuses key data that is not a whole number of 64-bit blocks" {
    const kek = @as([16]u8, @splat(0x11));
    var out: [64]u8 = undefined;
    for ([_]usize{ 17, 20, 23, 25 }) |len| {
        const pt = @as([32]u8, @splat(0x5a));
        try std.testing.expectError(error.InvalidLength, wrap(&kek, pt[0..len], &out));
    }
}

test {
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "key schedule via aesct: encBlock/decBlock agree with std's AES (independent oracle), 128 and 256" {
    // The AES-128/256 schedule is `aesct`'s (table-free on std's software backend); the
    // constant-time claim is machine-checked by ctgrind (cpu=x86_64 rows), not here. The RFC 3394
    // KATs above pin the end-to-end behaviour.
    var kek: [32]u8 = undefined;
    for (&kek, 0..) |*b, i| b.* = @intCast(i * 7 + 1);
    var pt: [16]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @intCast(i * 11 + 3);
    var got = pt;
    try encBlock(kek[0..16], &got);
    var want = pt;
    aes.Aes128.initEnc(kek[0..16].*).encrypt(&want, &want);
    try std.testing.expectEqualSlices(u8, &want, &got);
    try decBlock(kek[0..16], &got);
    try std.testing.expectEqualSlices(u8, &pt, &got);
    try encBlock(&kek, &got);
    aes.Aes256.initEnc(kek).encrypt(&want, &pt);
    try std.testing.expectEqualSlices(u8, &want, &got);
    try decBlock(&kek, &got);
    try std.testing.expectEqualSlices(u8, &pt, &got);
}

// Delta audit 2026-12-08 (mutant: the `secureZero(r)` on a failed KEK expansion dropped): the
// documented failure discipline of `unwrap` is "no ciphertext-derived bytes left in `out`" -- the
// scratch copy of the ciphertext made before the KEK width is known must be wiped on
// `UnsupportedKeyLength` too, in the multi-block path (which expands the KEK once, after the copy).
test "unwrap: an unsupported KEK width leaves `out` zeroed, not holding the ciphertext copy" {
    const kek20 = @as([20]u8, @splat(0x33));
    const ct = @as([24]u8, @splat(0xC7)); // n = 2 blocks of key data
    var out = @as([16]u8, @splat(0xEE));
    try std.testing.expectError(error.UnsupportedKeyLength, unwrap(&kek20, &ct, &out));
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &out);
}
