// SPDX-License-Identifier: MIT
//! The secret-key paths that the Ed25519 functions (`root.zig`) and `slh.zig`
//! share. Internal: the root does not re-export them. Each handles secret
//! bytes on its stack, so every caller runs it inside `burn.run`.

const std = @import("std");
const wipealloc = @import("wipealloc");
const m = @import("root.zig");

const FormatError = m.FormatError;
const ParsedSecretKey = m.ParsedSecretKey;
const RawSecretKey = m.RawSecretKey;
const SecretKeyLimits = m.SecretKeyLimits;
const Base64Codec = m.Base64Codec;
const OpenError = m.OpenError;
const SealSecretKeyError = m.SealSecretKeyError;
const nextLine = m.nextLine;
const untrusted_comment_prefix = m.untrusted_comment_prefix;
const key_number_length = m.key_number_length;
const secret_key_length = m.secret_key_length;
const checksum_length = m.checksum_length;
const salt_length = m.salt_length;
const kdf_alg_scrypt = m.kdf_alg_scrypt;
const kdf_alg_none = m.kdf_alg_none;
const chk_alg_blake2b = m.chk_alg_blake2b;
const ops_limit_sensitive = m.ops_limit_sensitive;
const mem_limit_sensitive = m.mem_limit_sensitive;

const SecretKeyCodec = Base64Codec(RawSecretKey.wire_length);
/// scrypt-keystream length: `key_number || secret_key || checksum`.
const encrypted_block_length = key_number_length + secret_key_length + checksum_length; // 104
/// `scrypt.Params.fromLimits` hardcodes block size `r = 8` (RFC 7914) and
/// asserts below `r * 128` bytes.
pub const scrypt_min_mem_limit: u64 = 8 * 128; // 1024

pub fn parseSecretKeyFileBody(out: *ParsedSecretKey, text: []const u8, alg: [2]u8) FormatError!void {
    errdefer {
        out.untrusted_comment = "";
        std.crypto.secureZero(u8, std.mem.asBytes(&out.key));
    }
    var it = std.mem.splitScalar(u8, text, '\n');
    const comment_line = try nextLine(&it);
    if (!std.mem.startsWith(u8, comment_line, untrusted_comment_prefix))
        return error.MissingUntrustedCommentPrefix;
    const b64_line = try nextLine(&it);
    var wire: [RawSecretKey.wire_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &wire);
    try SecretKeyCodec.decodeInto(&wire, b64_line);
    RawSecretKey.fromBytes(&out.key, &wire);
    if (!std.mem.eql(u8, &out.key.sig_alg, &alg)) return error.UnsupportedAlgorithm;
    if (!std.mem.eql(u8, &out.key.chk_alg, &chk_alg_blake2b)) return error.UnsupportedAlgorithm;
    if (!std.mem.eql(u8, &out.key.kdf_alg, &kdf_alg_scrypt) and !std.mem.eql(u8, &out.key.kdf_alg, &kdf_alg_none))
        return error.UnsupportedAlgorithm;
    out.untrusted_comment = comment_line[untrusted_comment_prefix.len..];
}

// secret-api-ok: internal to the module; every caller runs it inside `burn.run`.
pub fn computeChecksum(
    out: *[checksum_length]u8,
    sig_alg: [2]u8,
    key_number: [key_number_length]u8,
    secret_key: [secret_key_length]u8,
) void {
    var h = std.crypto.hash.blake2.Blake2b256.init(.{});
    h.update(&sig_alg);
    h.update(&key_number);
    h.update(&secret_key);
    h.final(out);
}

/// The sealing of a 64-byte secret key of algorithm `sig_alg` (for `slh`
/// too). The caller runs it inside a burned frame and wipes `plain_sk`.
// secret-api-ok: internal to the module; every caller runs it inside `burn.run`.
pub fn sealBytes(
    allocator: std.mem.Allocator,
    out: *RawSecretKey,
    sig_alg: [2]u8,
    plain_key_number: [key_number_length]u8,
    plain_sk: *const [secret_key_length]u8,
    password: []const u8,
    salt: [salt_length]u8,
    ops_limit: u64,
    mem_limit: usize,
) SealSecretKeyError!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    // Sweep REV-MS-2: never write a key `openSecretKey` refuses under its default caps
    // (and never ask scrypt for the cost of a hostile file: huge ops with small mem
    // gives p up to 2^27, a ~137 GB allocation).
    if (ops_limit > ops_limit_sensitive) return error.OpsLimitTooLarge;
    if (mem_limit > mem_limit_sensitive) return error.MemLimitTooLarge;
    // CONVENTIONS §2.1 Z1: our own copies of the checksum and the scrypt
    // keystream. Every `defer` is registered before the fallible `kdf` call.
    var plain_chk: [checksum_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &plain_chk);
    computeChecksum(&plain_chk, sig_alg, plain_key_number, plain_sk.*);

    // sweep MS-2: `fromLimits` asserts `mem_limit >= 1024` (it takes
    // `log2(mem_limit / 1024)`); a caller-chosen smaller cost is a weak-parameter
    // error, not a panic.
    if (mem_limit < scrypt_min_mem_limit) return error.WeakParameters;
    const params = std.crypto.pwhash.scrypt.Params.fromLimits(ops_limit, mem_limit);
    var stream: [encrypted_block_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &stream);
    var wipe: wipealloc.WipingAllocator = .{ .child = allocator };
    try std.crypto.pwhash.scrypt.kdf(wipe.allocator(), &stream, password, &salt, params);

    out.sig_alg = sig_alg;
    out.kdf_alg = kdf_alg_scrypt;
    out.chk_alg = chk_alg_blake2b;
    out.salt = salt;
    out.ops_limit = ops_limit;
    out.mem_limit = mem_limit;
    for (&out.key_number, 0..) |*b, i| b.* = plain_key_number[i] ^ stream[i];
    for (&out.secret_key, 0..) |*b, i| b.* = plain_sk[i] ^ stream[key_number_length + i];
    for (&out.checksum, 0..) |*b, i| b.* = plain_chk[i] ^ stream[key_number_length + secret_key_length + i];
}

/// Recover the key number and the 64-byte secret key of `raw` (for `slh`
/// too), after the caller checked `raw.sig_alg`. `check_plain` verifies the
/// checksum of an unencrypted file too (SLH-DSA; Ed25519 files carry none). The
/// caller runs it inside a burned frame and wipes `sk_out`.
// secret-api-ok: internal to the module; every caller runs it inside `burn.run`.
pub fn unlockBytes(
    allocator: std.mem.Allocator,
    raw: *const RawSecretKey,
    password: ?[]const u8,
    limits: SecretKeyLimits,
    check_plain: bool,
    key_number_out: *[key_number_length]u8,
    sk_out: *[secret_key_length]u8,
) OpenError!void {
    if (!std.mem.eql(u8, &raw.chk_alg, &chk_alg_blake2b)) return error.UnsupportedChecksumAlgorithm;
    var computed_chk: [checksum_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &computed_chk);

    if (std.mem.eql(u8, &raw.kdf_alg, &kdf_alg_none)) {
        if (check_plain) {
            computeChecksum(&computed_chk, raw.sig_alg, raw.key_number, raw.secret_key);
            if (!std.crypto.timing_safe.eql([checksum_length]u8, computed_chk, raw.checksum))
                return error.WrongPassword;
        }
        key_number_out.* = raw.key_number;
        sk_out.* = raw.secret_key;
    } else if (std.mem.eql(u8, &raw.kdf_alg, &kdf_alg_scrypt)) {
        if (raw.ops_limit > limits.max_ops_limit) return error.OpsLimitTooLarge;
        if (raw.mem_limit > limits.max_mem_limit) return error.MemLimitTooLarge;
        const pw = password orelse return error.PasswordRequired;
        const mem_limit: usize = std.math.cast(usize, raw.mem_limit) orelse return error.MemLimitTooLarge;
        if (mem_limit < scrypt_min_mem_limit) return error.MemLimitTooSmall;
        const params = std.crypto.pwhash.scrypt.Params.fromLimits(raw.ops_limit, mem_limit);
        var stream: [encrypted_block_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &stream);
        var wipe: wipealloc.WipingAllocator = .{ .child = allocator };
        try std.crypto.pwhash.scrypt.kdf(wipe.allocator(), &stream, pw, &raw.salt, params);

        var plain_key_number: [key_number_length]u8 = undefined;
        var plain_sk: [secret_key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain_sk);
        var plain_chk: [checksum_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain_chk);
        for (&plain_key_number, 0..) |*b, i| b.* = raw.key_number[i] ^ stream[i];
        for (&plain_sk, 0..) |*b, i| b.* = raw.secret_key[i] ^ stream[key_number_length + i];
        for (&plain_chk, 0..) |*b, i| b.* = raw.checksum[i] ^ stream[key_number_length + secret_key_length + i];

        computeChecksum(&computed_chk, raw.sig_alg, plain_key_number, plain_sk);
        if (!std.crypto.timing_safe.eql([checksum_length]u8, computed_chk, plain_chk))
            return error.WrongPassword;

        key_number_out.* = plain_key_number;
        sk_out.* = plain_sk;
    } else return error.UnsupportedKdf;
}
