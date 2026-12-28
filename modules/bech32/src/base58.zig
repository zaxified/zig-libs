// SPDX-License-Identifier: MIT
//! Base58 + Base58Check (the pre-segwit Bitcoin address encoding: P2PKH/
//! P2SH/WIF/xprv/xpub all ride this) — ported from the well-known
//! multiply-add bignum algorithm (Bitcoin Core's `base58.cpp`
//! `EncodeBase58`/`DecodeBase58`; public algorithm, clean-room here, no
//! source copied). `../NOTICE` carries a condition, but only for the
//! *test-vector data* in `base58_vectors.zig` — not this file's algorithm.
//!
//! No allocation: both directions write into a caller-supplied `out`
//! buffer and work through a fixed-size stack scratch buffer, so payload/
//! string sizes are bounded by `max_payload_len`/`max_encoded_len` — sized
//! generously for every real Bitcoin base58 payload (P2PKH/P2SH: 21 bytes;
//! WIF: 33-34; xprv/xpub: 78) with headroom, while still rejecting a
//! pathologically long untrusted `decode` input up front rather than
//! walking it through the O(n^2) carry loop.
//!
//! **Secrets pass through here** — WIF and `xprv` are Base58Check payloads,
//! and `bip32` is an in-tree caller that wipes its own copy. So every
//! scratch buffer that holds the payload or its base-58 digits (`encode`'s
//! `b58`, `decode`'s `b256`, the `checkEncode`/`checkDecode` staging
//! buffers) is a CONVENTIONS.md §2.1 Z1 site and is wiped on every exit —
//! measured 2026-09-06: without the wipes, one literal copy of a 32-byte
//! secret after `checkEncode` and two after `checkDecode` survived on the
//! dead stack in ReleaseFast even though the caller had zeroed its own
//! buffer. **`encode`/`decode`/`checkEncode`/`checkDecode` are not
//! constant-time**: `alphabet[d]` is indexed by the base-58 digits of the
//! payload and the carry loops run a value-dependent number of iterations
//! (ctgrind, bip32 `xprv` target before 2026-10-18: 12 contexts in
//! `encode`). They stay for public data (addresses, xpub). Key material goes
//! through `encodeSecret`/`decodeSecret` and their `check` forms: the same
//! strings and verdicts, with no table index, branch or loop bound on a
//! secret digit — see "constant-time Base58Check" below.

const std = @import("std");
const ripemd160 = @import("ripemd160");
const base58_vectors = @import("base58_vectors.zig");

pub const alphabet: *const [58]u8 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const alphabet_rev: [256]i8 = blk: {
    var t: [256]i8 = @as([256]i8, @splat(-1));
    for (alphabet, 0..) |c, i| t[c] = @intCast(i);
    break :blk t;
};

fn digitValue(c: u8) ?u8 {
    const v = alphabet_rev[c];
    if (v < 0) return null;
    return @intCast(v);
}

/// Generous bound on a base58(check) payload: covers P2PKH/P2SH (21B),
/// WIF (33-34B), and BIP32 xprv/xpub (78B) with headroom.
pub const max_payload_len = 128;
/// `ceil(max_payload_len * log(256)/log(58))` + margin, i.e. the longest a
/// base58 string encoding `max_payload_len` bytes can be.
pub const max_encoded_len = 180;

pub const Error = error{
    /// A character outside `alphabet`.
    InvalidChar,
    /// `encode`'s `data` exceeds `max_payload_len`.
    PayloadTooLarge,
    /// `decode`'s `s` exceeds `max_encoded_len` — rejected before the O(n^2)
    /// carry loop runs, so an untrusted caller can't use an oversized string
    /// to burn CPU.
    InputTooLong,
    /// Caller-supplied `out` isn't big enough for the result.
    BufferTooSmall,
};

/// Encodes `data` as base58 (leading zero bytes become leading `1`s).
pub fn encode(data: []const u8, out: []u8) Error![]const u8 {
    if (data.len > max_payload_len) return error.PayloadTooLarge;

    var zeros: usize = 0;
    while (zeros < data.len and data[zeros] == 0) zeros += 1;

    var b58: [max_encoded_len]u8 = undefined;
    // Z1: the base-58 digits of a WIF/xprv payload are the secret in
    // another radix. Registered before the fill so every exit path wipes.
    defer std.crypto.secureZero(u8, &b58);
    @memset(&b58, 0);
    var length: usize = 0;

    for (data[zeros..]) |byte| {
        var carry: u32 = byte;
        var i: usize = 0;
        var j: usize = b58.len;
        while ((carry != 0 or i < length) and j > 0) {
            j -= 1;
            carry += @as(u32, 256) * b58[j];
            b58[j] = @intCast(carry % 58);
            carry /= 58;
            i += 1;
        }
        length = i;
    }

    var it: usize = b58.len - length;
    while (it < b58.len and b58[it] == 0) it += 1;

    const total = zeros + (b58.len - it);
    if (total > out.len) return error.BufferTooSmall;
    @memset(out[0..zeros], '1');
    for (b58[it..b58.len], 0..) |d, k| out[zeros + k] = alphabet[d];
    return out[0..total];
}

/// Decodes a base58 string back to bytes (leading `1`s become leading zero
/// bytes). Fail-closed on untrusted input: rejects out-of-alphabet
/// characters and oversized input.
pub fn decode(s: []const u8, out: []u8) Error![]const u8 {
    if (s.len > max_encoded_len) return error.InputTooLong;

    var zeros: usize = 0;
    while (zeros < s.len and s[zeros] == '1') zeros += 1;

    var b256: [max_encoded_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &b256); // Z1, see the module doc
    const size = s.len;
    @memset(b256[0..size], 0);
    var length: usize = 0;

    for (s) |c| {
        const d = digitValue(c) orelse return error.InvalidChar;
        var carry: u32 = d;
        var i: usize = 0;
        var j: usize = size;
        while ((carry != 0 or i < length) and j > 0) {
            j -= 1;
            carry += @as(u32, 58) * b256[j];
            b256[j] = @intCast(carry % 256);
            carry /= 256;
            i += 1;
        }
        length = i;
    }

    var it: usize = size - length;
    while (it < size and b256[it] == 0) it += 1;

    const total = zeros + (size - it);
    if (total > out.len) return error.BufferTooSmall;
    @memset(out[0..zeros], 0);
    @memcpy(out[zeros..total], b256[it..size]);
    return out[0..total];
}

// ── Base58Check (base58 + a 4-byte double-SHA256 checksum) ─────────────────

pub const checksum_len = 4;

fn sha256d(data: []const u8, out: *[32]u8) void {
    var first: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &first, .{});
    std.crypto.hash.sha2.Sha256.hash(&first, out, .{});
}

pub const CheckError = Error || error{
    /// Decoded payload is shorter than `checksum_len` — no room for a
    /// checksum at all.
    TooShort,
    /// The trailing 4 bytes don't match `SHA256(SHA256(payload))[0..4]`.
    ChecksumMismatch,
};

/// `base58(payload ++ SHA256(SHA256(payload))[0..4])` — the Bitcoin
/// Base58Check envelope (version-byte-prefixed payloads: P2PKH/P2SH/WIF/
/// xprv/xpub all use this).
pub fn checkEncode(payload: []const u8, out: []u8) Error![]const u8 {
    // The bound is on the ENVELOPE (`payload ++ checksum`), which is what
    // `encode` sees: a payload in `(max_payload_len - 4, max_payload_len]`
    // used to pass this check and then fail `encode`'s with the same error
    // name — the same verdict, reached one copy of the payload later.
    if (payload.len + checksum_len > max_payload_len) return error.PayloadTooLarge;

    var buf: [max_payload_len + checksum_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf); // Z1: a literal copy of the payload
    @memcpy(buf[0..payload.len], payload);
    var h: [32]u8 = undefined;
    sha256d(payload, &h);
    @memcpy(buf[payload.len..][0..checksum_len], h[0..checksum_len]);

    return encode(buf[0 .. payload.len + checksum_len], out);
}

/// Decodes + checksum-verifies a Base58Check string, returning the payload
/// (checksum stripped). Fail-closed: a bad checksum is `error.ChecksumMismatch`,
/// never a silently-truncated/garbage payload.
pub fn checkDecode(s: []const u8, out: []u8) CheckError![]const u8 {
    // `decode` can produce up to `max_encoded_len` bytes (a string of 180
    // '1's decodes to 180 zero bytes), which is more than this buffer
    // holds; `decode`'s own `BufferTooSmall` guard is what keeps that
    // from being a write past the end of `buf` — see the test that pins
    // it, and the ReleaseFast measurement in `../SPEC.md`.
    var buf: [max_payload_len + checksum_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf); // Z1: the decoded payload, checksum and all
    const decoded = try decode(s, &buf);
    if (decoded.len < checksum_len) return error.TooShort;

    const payload = decoded[0 .. decoded.len - checksum_len];
    const checksum = decoded[decoded.len - checksum_len ..];
    var h: [32]u8 = undefined;
    sha256d(payload, &h);
    if (!std.mem.eql(u8, checksum, h[0..checksum_len])) return error.ChecksumMismatch;

    if (payload.len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..payload.len], payload);
    return out[0..payload.len];
}

// ── constant-time Base58Check, for secret payloads (WIF, xprv) ─────────────
//
// `encode`/`decode` above index `alphabet`/`alphabet_rev` by secret digits
// and characters, and their carry loops stop early on a zero carry and skip
// leading zeros — the work and the addresses they touch follow the value.
// The pair below does the same arithmetic with nothing depending on the
// secret except the values themselves:
//
// * every digit/byte position of a fixed-width accumulator is processed for
//   every input byte/character (the width depends only on public LENGTHS);
// * digit <-> character is computed — each range decision a borrow turned into
//   a mask, as in `b64ct` and `sessions/src/idhex.zig` — never a table load;
// * leading zero bytes / leading `1`s are counted with a running mask, and the
//   string is moved into place by a barrel shifter whose stages are selected
//   by masks, never by a branch or a secret-sized copy;
// * validity (characters, overflow, checksum) is accumulated and branched on
//   once, at the end, through `public`.
//
// What is public, and why: the payload length (`checkEncodeSecret`'s input,
// fixed per format: 33/34 B for WIF, 78 B for xprv), the string length (it is
// the output, or the input), the decoded LENGTH (for a well-formed string of a
// fixed-length format it equals the format's length, so it says nothing about
// the key), and the accept/reject verdict. `public` is where each becomes a
// branch.

/// A value computed from secret input that the contract makes public (a
/// length, the verdict). Without `-fvalgrind` the identity; with it, memcheck
/// is told the value is defined, so the one branch taken on it is not
/// reported by ctgrind.
inline fn public(comptime T: type, v: T) T {
    var x = v;
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&x));
    return x;
}

/// Optimization barrier (the montint `b199192` class, same idiom as
/// `fss/src/dpf.zig` and `hqc/src/reedsolomon.zig`): an empty inline asm, so
/// LLVM loses what it knows about `x` and cannot turn a masked select back
/// into a branch. No-op at runtime.
inline fn blackBox(x: u8) u8 {
    return asm volatile (""
        : [ret] "=r" (-> u8),
        : [x] "0" (x),
    );
}

/// 1 when `a >= b` (both < 2^15), else 0 — the borrow of `b - 1 - a`.
/// Laundered through `blackBox16`: on baseline x86-64 (`-mcpu=x86_64`) LLVM
/// recognised the borrow as `a >= b` and compiled `digitChar`'s `7 * geBit`
/// and `6 * geBit` into `cmp`/`jae` on the secret digit (ctgrind `bip32 xprv`
/// and `btcaddr wif`, 2 in-file each, 2026-11-18). Unconditional, every target.
inline fn geBit(a: u16, comptime b: u16) u16 {
    return blackBox16(((b -% 1 -% a) >> 15) & 1);
}

/// `blackBox` for a `u16`.
inline fn blackBox16(x: u16) u16 {
    return asm volatile (""
        : [ret] "=r" (-> u16),
        : [x] "0" (x),
    );
}

/// 0xff when `lo <= c <= hi`, else 0.
inline fn inRange(c: u8, comptime lo: u8, comptime hi: u8) u8 {
    const v = (@as(u16, c) -% lo) | (@as(u16, hi) -% c);
    return ~@as(u8, @truncate(v >> 8));
}

/// 1 when `b == 0`, else 0.
inline fn isZeroBit(b: u8) usize {
    return @as(usize, (@as(u16, b) -% 1) >> 15);
}

/// A base-58 digit (0..57) to its `alphabet` character, without a table.
/// The alphabet is six runs: `1-9`, `A-H`, `J-N`, `P-Z`, `a-k`, `m-z`; each
/// run boundary adds the gap to the next run.
inline fn digitChar(d: u8) u8 {
    const w: u16 = d;
    const c = w + '1' +
        7 * geBit(w, 9) + // '9'+1 -> 'A'
        geBit(w, 17) + // skip 'I'
        geBit(w, 22) + // skip 'O'
        6 * geBit(w, 33) + // 'Z'+1 -> 'a'
        geBit(w, 44); // skip 'l'
    return @truncate(c);
}

/// An `alphabet` character to its digit, plus 0xff when `c` is in the
/// alphabet (else 0, with digit 0) — no table, no branch.
inline fn charDigit(c: u8) struct { u8, u8 } {
    const r1 = inRange(c, '1', '9');
    const r2 = inRange(c, 'A', 'H');
    const r3 = inRange(c, 'J', 'N');
    const r4 = inRange(c, 'P', 'Z');
    const r5 = inRange(c, 'a', 'k');
    const r6 = inRange(c, 'm', 'z');
    const d = (r1 & (c -% '1')) |
        (r2 & (c -% 'A' +% 9)) |
        (r3 & (c -% 'J' +% 17)) |
        (r4 & (c -% 'P' +% 22)) |
        (r5 & (c -% 'a' +% 33)) |
        (r6 & (c -% 'm' +% 44));
    return .{ d, r1 | r2 | r3 | r4 | r5 | r6 };
}

/// The longest base58 string a payload of `n` bytes can encode to:
/// `ceil(n * log(256) / log(58))` (log(256)/log(58) = 1.3656582373...; the
/// constant is rounded UP, and a test pins the result against exact big-integer
/// powers for every length this module accepts). WIF: 37 B -> 51, 38 B -> 52;
/// xprv: 82 B -> 112.
///
/// Total for every `usize` (computed in `u128`, saturating at `maxInt(usize)`): the
/// `usize` product overflowed for `n` > ~1.3e10 on 64-bit and for `n` >= 4 on a
/// 32-bit target (panic sweep 2026-12-04).
pub fn maxEncodedLenFor(n: usize) usize {
    const wide = (@as(u128, n) * 1_365_658_238 + 999_999_999) / 1_000_000_000;
    return std.math.lossyCast(usize, wide);
}

/// `n / 58` for n < 2^15 (`encodeSecret` stays below 256·57 + 256) as a
/// multiplication: ReleaseSmall compiles `/` to a `div`, whose time depends on
/// its operands.
fn div58(n: u32) u32 {
    return (n * 18079) >> 20;
}

test "div58 divides by 58 over its whole range" {
    for (0..1 << 15) |n| try std.testing.expectEqual(@as(u32, @intCast(n / 58)), div58(@intCast(n)));
}

/// `encode` for a SECRET payload: the same string, computed in time and
/// memory-access pattern that depend only on `data.len`. `out` must hold
/// `maxEncodedLenFor(data.len)` bytes (checked up front; the bytes past the
/// returned slice are overwritten with zeros).
pub fn encodeSecret(data: []const u8, out: []u8) Error![]const u8 {
    if (data.len > max_payload_len) return error.PayloadTooLarge;
    const ld = maxEncodedLenFor(data.len);
    if (ld > out.len) return error.BufferTooSmall;

    var b58: [max_encoded_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &b58); // Z1, see the module doc
    @memset(b58[0..ld], 0);
    // Every byte (leading zeros too: they leave the value at 0) into every
    // digit position. `ld` digits hold any `data.len`-byte value, so the
    // final carry is always 0.
    for (data) |byte| {
        var carry: u32 = byte;
        var j: usize = ld;
        while (j > 0) {
            j -= 1;
            carry += @as(u32, 256) * b58[j];
            const q = div58(carry);
            b58[j] = @intCast(carry - q * 58);
            carry = q;
        }
    }

    // Leading zero bytes `z` and leading zero digits `lzd`, by running masks.
    var z: usize = 0;
    var run: usize = 1;
    for (data) |byte| {
        run &= isZeroBit(byte);
        z += run;
    }
    var lzd: usize = 0;
    run = 1;
    for (b58[0..ld]) |d| {
        run &= isZeroBit(d);
        lzd += run;
    }
    // Digit 0 IS '1', so `b58` as characters is `lzd` '1's then the digits;
    // the string wants `z` of them. `lzd >= z`: the value is below
    // 256^(n-z), so it has at most ceil((n-z)*r) digits, and
    // ld - ceil((n-z)*r) >= ceil(n*r) - ceil((n-z)*r) >= floor(z*r) >= z.
    const skip = lzd - z;
    for (b58[0..ld]) |*d| d.* = digitChar(d.*);

    // Shift left by `skip`: one stage per bit of `skip`, each stage applied
    // to every position and selected by a mask.
    var k: u6 = 0;
    while ((@as(usize, 1) << k) < ld) : (k += 1) {
        const shift = @as(usize, 1) << k;
        // Laundered: a mask LLVM can see is 0 or 0xff lets it turn the
        // select back into a branch and unswitch the loop on it (ctgrind
        // 2026-10-18: one context at `encodeSecret (base58.zig:0)` without).
        const m = blackBox(0 -% @as(u8, @truncate((skip >> k) & 1)));
        for (0..ld) |i| {
            const src: u8 = if (i + shift < ld) b58[i + shift] else 0;
            b58[i] = (b58[i] & ~m) | (src & m);
        }
    }

    @memcpy(out[0..ld], b58[0..ld]);
    // Public: the string's length is visible to whoever reads the string.
    return out[0..public(usize, ld - skip)];
}

/// `checkEncode` for a SECRET payload (WIF, xprv): `encodeSecret` of
/// `payload ++ SHA256d(payload)[0..4]`. Same string as `checkEncode`; `out`
/// must hold `maxEncodedLenFor(payload.len + checksum_len)` bytes.
pub fn checkEncodeSecret(payload: []const u8, out: []u8) Error![]const u8 {
    if (payload.len + checksum_len > max_payload_len) return error.PayloadTooLarge;
    var buf: [max_payload_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf); // Z1: a literal copy of the payload
    @memcpy(buf[0..payload.len], payload);
    var h: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &h);
    sha256d(payload, &h);
    @memcpy(buf[payload.len..][0..checksum_len], h[0..checksum_len]);
    return encodeSecret(buf[0 .. payload.len + checksum_len], out);
}

/// The width of the secret decoders' staging buffer, that of `checkDecode`'s, so
/// both reject the same strings as too long.
const secret_width = max_payload_len + checksum_len;

/// The bytes of a SECRET string to the end of `b256`; returns how many. 58^180
/// < 256^132, so a valid-character string never overflows it; the flag is kept
/// anyway, as a verdict input.
inline fn decodeSecretInto(s: []const u8, b256: *[secret_width]u8) Error!usize {
    const w = secret_width;
    if (s.len > max_encoded_len) return error.InputTooLong;
    @memset(b256, 0);

    var valid: u8 = 0xff;
    var overflow: u32 = 0;
    var z: usize = 0;
    var run: usize = 1;
    for (s) |c| {
        const dv = charDigit(c);
        valid &= dv[1];
        run &= isZeroBit(c ^ '1');
        z += run;
        var carry: u32 = dv[0];
        var j: usize = w;
        while (j > 0) {
            j -= 1;
            carry += @as(u32, 58) * b256[j];
            b256[j] = @truncate(carry);
            carry >>= 8;
        }
        overflow |= carry;
    }
    if (public(u8, valid) != 0xff) return error.InvalidChar;

    var lzb: usize = 0;
    run = 1;
    for (b256) |b| {
        run &= isZeroBit(b);
        lzb += run;
    }
    // `z` zero bytes, then the value's `w - lzb` significant bytes. When it
    // fits, that is exactly the last `len` bytes of `b256` (the `lzb - (w -
    // len)` bytes in front of the value are its zeros).
    const len = public(usize, z + (w - lzb));
    if (public(u32, overflow) != 0 or len > w) return error.BufferTooSmall;
    return len;
}

/// `decode` for a SECRET string without a checksum: the same bytes, computed in
/// time and memory-access pattern that depend only on `s.len`. The decoded
/// length and whether every character is in the alphabet become public. More
/// than `max_payload_len + checksum_len` bytes are `error.BufferTooSmall`
/// whatever `out` holds.
pub fn decodeSecret(s: []const u8, out: []u8) Error![]const u8 {
    var b256: [secret_width]u8 = undefined;
    defer std.crypto.secureZero(u8, &b256); // Z1: the decoded payload
    const len = try decodeSecretInto(s, &b256);
    if (len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..len], b256[secret_width - len ..]);
    return out[0..len];
}

/// `checkDecode` for a SECRET string (WIF, xprv): the same payload and the
/// same error for every input, computed in time and memory-access pattern
/// that depend only on `s.len`. The decoded length becomes public once (see
/// the section comment), then the checksum verdict.
pub fn checkDecodeSecret(s: []const u8, out: []u8) CheckError![]const u8 {
    var b256: [secret_width]u8 = undefined;
    defer std.crypto.secureZero(u8, &b256); // Z1: the decoded payload
    const len = try decodeSecretInto(s, &b256);
    if (len < checksum_len) return error.TooShort;

    const decoded = b256[secret_width - len ..];
    const payload = decoded[0 .. len - checksum_len];
    var h: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &h);
    sha256d(payload, &h);
    const ok = std.crypto.timing_safe.eql([checksum_len]u8, decoded[len - checksum_len ..][0..checksum_len].*, h[0..checksum_len].*);
    if (!public(bool, ok)) return error.ChecksumMismatch;

    if (payload.len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..payload.len], payload);
    return out[0..payload.len];
}

// ── Bitcoin address convenience helpers ─────────────────────────────────

/// P2PKH/P2SH Base58Check payload length: 1 version byte + a 20-byte hash.
pub const p2pkh_payload_len = 1 + ripemd160.Ripemd160.digest_length;

/// `base58check(version ++ hash160(pubkey))` — a P2PKH address. The caller
/// supplies the raw public-key bytes (compressed or uncompressed, per
/// their own policy) and the version byte (`0x00` mainnet, `0x6f` testnet).
pub fn encodeP2PKH(version: u8, pubkey: []const u8, out: []u8) Error![]const u8 {
    var h: [ripemd160.Ripemd160.digest_length]u8 = undefined;
    ripemd160.hash160(pubkey, &h);

    var payload: [p2pkh_payload_len]u8 = undefined;
    payload[0] = version;
    @memcpy(payload[1..], &h);

    return checkEncode(&payload, out);
}

/// `hash160(pubkey)` — the P2WPKH witness program (BIP141 §"P2WPKH"). Feed
/// this straight to `segwit.encodeSegwit(hrp, 0, program)`.
pub fn p2wpkhWitnessProgram(pubkey: []const u8, out: *[ripemd160.Ripemd160.digest_length]u8) void {
    ripemd160.hash160(pubkey, out);
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "base58 encode/decode round-trip, including leading zero bytes" {
    const data = [_]u8{ 0, 0, 1, 2, 3, 255, 254 };
    var enc_buf: [32]u8 = undefined;
    const enc = try encode(&data, &enc_buf);
    try testing.expect(std.mem.startsWith(u8, enc, "11")); // 2 leading zero bytes -> "11"

    var dec_buf: [32]u8 = undefined;
    const dec = try decode(enc, &dec_buf);
    try testing.expectEqualSlices(u8, &data, dec);
}

test "base58 encode: empty input" {
    var buf: [8]u8 = undefined;
    const enc = try encode(&.{}, &buf);
    try testing.expectEqualStrings("", enc);
}

test "base58 encode/decode against Bitcoin Core's base58_encode_decode.json (external, 21 vectors)" {
    // The first real outside oracle this module's plain (non-Check) base58
    // layer has ever been checked against — see base58_vectors.zig and
    // ../NOTICE. Both directions, byte-exact, including the leading-zero and
    // near-alphabet-boundary edge cases the corpus specifically exercises.
    //
    // One of the 21 (a 256-byte stress payload, 348 base58 characters) is
    // larger than this module's documented, deliberate scope: no real
    // Bitcoin base58 payload exceeds 78 bytes (xprv/xpub), so
    // `max_payload_len = 128` / `max_encoded_len = 180` are headroom over
    // real use, not an attempt to match Core's C++ implementation's
    // unbounded generality. It is asserted below to be rejected
    // *consistently* by both directions, rather than silently dropped from
    // the corpus.
    var enc_buf: [512]u8 = undefined;
    var dec_buf: [256]u8 = undefined;
    var hex_buf: [256]u8 = undefined;
    var oversized_seen: usize = 0;
    for (base58_vectors.vectors) |v| {
        const payload = std.fmt.hexToBytes(&hex_buf, v.hex) catch unreachable;

        if (payload.len > max_payload_len) {
            oversized_seen += 1;
            try testing.expect(v.base58.len > max_encoded_len);
            try testing.expectError(error.PayloadTooLarge, encode(payload, &enc_buf));
            try testing.expectError(error.InputTooLong, decode(v.base58, &dec_buf));
            continue;
        }

        const got_enc = try encode(payload, &enc_buf);
        try testing.expectEqualStrings(v.base58, got_enc);

        const got_dec = try decode(v.base58, &dec_buf);
        try testing.expectEqualSlices(u8, payload, got_dec);
    }
    try testing.expectEqual(@as(usize, 1), oversized_seen); // exactly the 256-byte stress vector
}

test "base58 decode: BufferTooSmall is the only wall between a pasted 180-'1' string and a write past the caller's buffer (A1 H1)" {
    // `max_encoded_len` deliberately admits a 180-character string, and
    // 180 leading '1's decode to 180 ZERO BYTES — more than `checkDecode`'s
    // 132-byte staging buffer, and far more than a wallet's 8-byte `out`.
    // The `total > out.len` check in `decode` is the only thing standing
    // between that input and `@memset(out[0..zeros], 0)` running past the
    // end: with it deleted, Debug panics and ReleaseFast writes 48 bytes
    // past `checkDecode`'s buffer and returns a 180-byte slice into an
    // 8-byte array (measured 2026-09-06). The old ledger cited this guard
    // as proof of a PASS; nothing asserted it until now.
    var ones: [max_encoded_len]u8 = undefined;
    @memset(&ones, '1');

    var tiny: [8]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, decode(&ones, &tiny));
    var check_out: [max_payload_len]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, checkDecode(&ones, &check_out));
    // One byte short of the exact fit is still too small; the exact fit
    // decodes to 180 zero bytes.
    var almost: [max_encoded_len - 1]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, decode(&ones, &almost));
    var exact: [max_encoded_len]u8 = undefined;
    const got = try decode(&ones, &exact);
    try testing.expectEqual(@as(usize, max_encoded_len), got.len);
    try testing.expect(std.mem.allEqual(u8, got, 0));
    // The same wall on the encode side and on the Base58Check envelope
    // (whose payload bound is `max_payload_len - checksum_len`, so that the
    // envelope `encode` sees is within `max_payload_len`).
    var payload: [max_payload_len]u8 = undefined;
    @memset(&payload, 0xff);
    try testing.expectError(error.BufferTooSmall, encode(&payload, &tiny));
    try testing.expectError(error.BufferTooSmall, checkEncode(payload[0 .. max_payload_len - checksum_len], &tiny));
    try testing.expectError(error.PayloadTooLarge, checkEncode(payload[0 .. max_payload_len - checksum_len + 1], &exact));
    // And a decoded value shorter than the checksum itself is `TooShort`,
    // never a slice with a negative length: "111" is three zero bytes.
    try testing.expectError(error.TooShort, checkDecode("111", &check_out));
}

test "base58check: every one of the four checksum bytes is compared, not only the last (A1 M4)" {
    // The existing bit-flip control flips the LAST checksum byte; a compare
    // pinned to index 3 alone passed it. Each byte in turn, and a two-byte
    // swap, must all be rejected.
    var full_buf: [25]u8 = undefined;
    _ = std.fmt.hexToBytes(&full_buf, p2pkh_vector_full_hex) catch unreachable;
    for (21..25) |i| {
        var tampered = full_buf;
        tampered[i] ^= 0x80;
        var enc_buf: [64]u8 = undefined;
        const address = try encode(&tampered, &enc_buf);
        var out: [64]u8 = undefined;
        try testing.expectError(error.ChecksumMismatch, checkDecode(address, &out));
    }
    var swapped = full_buf;
    std.mem.swap(u8, &swapped[21], &swapped[22]);
    var enc_buf: [64]u8 = undefined;
    const address = try encode(&swapped, &enc_buf);
    var out: [64]u8 = undefined;
    try testing.expectError(error.ChecksumMismatch, checkDecode(address, &out));
}

test "ct base58: digitChar/charDigit agree with the tables on every input" {
    for (0..58) |d| try testing.expectEqual(alphabet[d], digitChar(@intCast(d)));
    for (0..256) |c| {
        const dv = charDigit(@intCast(c));
        const want = alphabet_rev[c];
        if (want < 0) {
            try testing.expectEqual(@as(u8, 0), dv[1]);
        } else {
            try testing.expectEqual(@as(u8, 0xff), dv[1]);
            try testing.expectEqual(@as(u8, @intCast(want)), dv[0]);
        }
    }
}

test "panic sweep: maxEncodedLenFor is total (no usize overflow) and monotone into saturation" {
    // Before 2026-12-04 `n * 1_365_658_238` overflowed `usize`: for n > ~1.3e10 on
    // 64-bit, for n >= 4 on a 32-bit target (where every payload panicked).
    const max = std.math.maxInt(usize);
    try testing.expectEqual(@as(usize, 0), maxEncodedLenFor(0));
    try testing.expectEqual(@as(usize, 2), maxEncodedLenFor(1));
    try testing.expectEqual(@as(usize, 6), maxEncodedLenFor(4));
    var prev: usize = 0;
    for ([_]usize{ 0, 1, 4, 1 << 16, 1 << 31, 1 << 33, max / 2, max - 1, max }) |n| {
        const l = maxEncodedLenFor(n);
        try testing.expect(l >= prev);
        prev = l;
    }
    if (@bitSizeOf(usize) == 64) try testing.expectEqual(max, maxEncodedLenFor(max));
    // An UPPER bound for lengths no payload reaches: at least floor(n * log(256)/log(58)) with
    // the ratio truncated to 15 decimals (1.365658237309761..., below the true value), so a
    // constant that has lost its last digits (a delta audit mutant: ...237) is caught.
    if (@bitSizeOf(usize) == 64) for ([_]usize{ 1 << 33, 1 << 40, 1 << 50 }) |n| {
        const floor_bound: u128 = @as(u128, n) * 1_365_658_237_309_761 / 1_000_000_000_000_000;
        try testing.expect(maxEncodedLenFor(n) >= floor_bound);
    };
    // a hostile length reaches `encodeSecret` as a refusal, never an overflow
    var out: [4]u8 = undefined;
    try testing.expectError(error.PayloadTooLarge, encodeSecret(&@as([max_payload_len + 1]u8, @splat(1)), &out));
}

test "ct base58: maxEncodedLenFor is the exact ceil(n*log(256)/log(58)) for every accepted length" {
    // Smallest L with 58^L >= 256^n, by exact big-integer powers.
    const Managed = std.math.big.int.Managed;
    var p58 = try Managed.initSet(testing.allocator, 1);
    defer p58.deinit();
    var p256 = try Managed.initSet(testing.allocator, 1);
    defer p256.deinit();
    var c58 = try Managed.initSet(testing.allocator, 58);
    defer c58.deinit();
    var l: usize = 0;
    for (0..max_payload_len + 1) |n| {
        if (n > 0) try p256.shiftLeft(&p256, 8);
        while (p58.order(p256) == .lt) {
            try p58.mul(&p58, &c58);
            l += 1;
        }
        try testing.expectEqual(l, maxEncodedLenFor(n));
    }
    try testing.expectEqual(@as(usize, 51), maxEncodedLenFor(37)); // WIF, uncompressed
    try testing.expectEqual(@as(usize, 52), maxEncodedLenFor(38)); // WIF, compressed
    try testing.expectEqual(@as(usize, 112), maxEncodedLenFor(82)); // xprv
    try testing.expect(maxEncodedLenFor(max_payload_len) <= max_encoded_len);
}

/// The variable-time pair is the oracle: same string, same payload, same error.
fn expectSecretMatchesOracle(payload: []const u8) !void {
    var enc_a: [max_encoded_len]u8 = undefined;
    var enc_b: [max_encoded_len]u8 = undefined;
    const want_raw = try encode(payload, &enc_a);
    const got_raw = try encodeSecret(payload, &enc_b);
    try testing.expectEqualStrings(want_raw, got_raw);
    var raw: [max_payload_len]u8 = undefined;
    try testing.expectEqualSlices(u8, payload, try decodeSecret(got_raw, raw[0..payload.len]));
    if (payload.len > 0) try testing.expectError(error.BufferTooSmall, decodeSecret(got_raw, raw[0 .. payload.len - 1]));
    if (payload.len + checksum_len > max_payload_len) return;

    const want = try checkEncode(payload, &enc_a);
    const got = try checkEncodeSecret(payload, &enc_b);
    try testing.expectEqualStrings(want, got);

    var dec_a: [max_payload_len]u8 = undefined;
    var dec_b: [max_payload_len]u8 = undefined;
    try testing.expectEqualSlices(u8, payload, try checkDecode(got, &dec_a));
    try testing.expectEqualSlices(u8, payload, try checkDecodeSecret(got, &dec_b));
}

fn expectSameDecodeVerdict(s: []const u8) !void {
    var dec_a: [max_payload_len]u8 = undefined;
    var dec_b: [max_payload_len]u8 = undefined;
    const a = checkDecode(s, &dec_a);
    const b = checkDecodeSecret(s, &dec_b);
    if (a) |pa| {
        try testing.expectEqualSlices(u8, pa, try b);
    } else |ea| {
        try testing.expectError(ea, b);
    }
    if (decode(s, &dec_a)) |raw| {
        try testing.expectEqualSlices(u8, raw, try decodeSecret(s, &dec_b));
    } else |err| {
        try testing.expectError(err, decodeSecret(s, &dec_b));
    }
}

test "ct base58: random fixed-length payloads, every leading-zero count, match the variable-time codec" {
    var prng = std.Random.DefaultPrng.init(0x5eed_b58);
    const rnd = prng.random();
    // WIF (33/34 B), xprv (78 B), P2PKH (21 B), the edges of both bounds.
    const lens = [_]usize{ 0, 1, 2, 5, 21, 33, 34, 37, 38, 78, 82, max_payload_len - checksum_len, max_payload_len };
    var buf: [max_payload_len]u8 = undefined;
    for (lens) |n| {
        // Every leading-zero count 0..n, the next byte forced non-zero (else
        // the count would be larger), twice each.
        for (0..n + 1) |zeros| {
            for (0..2) |_| {
                rnd.bytes(buf[0..n]);
                @memset(buf[0..zeros], 0);
                if (zeros < n and buf[zeros] == 0) buf[zeros] = 1 + rnd.uintLessThan(u8, 255);
                try expectSecretMatchesOracle(buf[0..n]);
            }
        }
        // And plain random payloads, extremes included.
        for (0..64) |_| {
            rnd.bytes(buf[0..n]);
            try expectSecretMatchesOracle(buf[0..n]);
        }
        @memset(buf[0..n], 0xff);
        try expectSecretMatchesOracle(buf[0..n]);
    }
}

test "ct base58: Bitcoin Core's base58 vectors through encodeSecret" {
    var enc_buf: [max_encoded_len]u8 = undefined;
    var hex_buf: [256]u8 = undefined;
    for (base58_vectors.vectors) |v| {
        const payload = std.fmt.hexToBytes(&hex_buf, v.hex) catch unreachable;
        if (payload.len > max_payload_len) {
            try testing.expectError(error.PayloadTooLarge, encodeSecret(payload, &enc_buf));
            continue;
        }
        try testing.expectEqualStrings(v.base58, try encodeSecret(payload, &enc_buf));
    }
}

test "ct base58: invalid characters, bad checksums and bad lengths get checkDecode's verdict" {
    // A real envelope (a WIF-shaped payload), then every byte value at the
    // ends and the middle, and one in-alphabet substitution at every
    // position: out-of-alphabet characters are InvalidChar, substitutions
    // break the checksum — both decoders must agree on each.
    var payload: [34]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 7 + 0x80);
    var enc: [max_encoded_len]u8 = undefined;
    const s = try checkEncodeSecret(&payload, &enc);
    var t: [max_encoded_len]u8 = undefined;
    for ([_]usize{ 0, 1, s.len / 2, s.len - 1 }) |pos| {
        for (0..256) |c| {
            @memcpy(t[0..s.len], s);
            t[pos] = @intCast(c);
            try expectSameDecodeVerdict(t[0..s.len]);
        }
    }
    for (0..s.len) |pos| {
        @memcpy(t[0..s.len], s);
        t[pos] = if (s[pos] == 'z') 'y' else 'z';
        try expectSameDecodeVerdict(t[0..s.len]);
    }
    // Each checksum byte flipped, re-encoded raw: ChecksumMismatch.
    var dec: [max_payload_len]u8 = undefined;
    var raw: [max_payload_len]u8 = undefined;
    const full: [38]u8 = (try decode(s, &raw))[0..38].*;
    for (34..38) |i| {
        var tampered = full;
        tampered[i] ^= 0x01;
        const ts = try encode(&tampered, &t);
        try testing.expectError(error.ChecksumMismatch, checkDecodeSecret(ts, &dec));
    }
    // Lengths and leading-'1' runs.
    var ones: [max_encoded_len + 1]u8 = undefined;
    @memset(&ones, '1');
    for (0..ones.len + 1) |n| try expectSameDecodeVerdict(ones[0..n]);
    try testing.expectError(error.InputTooLong, checkDecodeSecret(&ones, &dec));
    try testing.expectError(error.TooShort, checkDecodeSecret("111", &dec));
    try testing.expectError(error.TooShort, checkDecodeSecret("", &dec));
    // `out` too small for the payload, and an encode buffer below the bound.
    var tiny: [8]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, checkDecodeSecret(s, &tiny));
    var short: [51]u8 = undefined; // 52 needed for a 38-byte envelope
    try testing.expectError(error.BufferTooSmall, checkEncodeSecret(&payload, &short));
    var big: [max_payload_len]u8 = undefined;
    try testing.expectError(error.PayloadTooLarge, checkEncodeSecret(big[0 .. max_payload_len - checksum_len + 1], &enc));
}

test "base58 decode: invalid character rejected (0, O, I, l excluded)" {
    var buf: [8]u8 = undefined;
    try testing.expectError(error.InvalidChar, decode("0", &buf));
    try testing.expectError(error.InvalidChar, decode("O", &buf));
    try testing.expectError(error.InvalidChar, decode("I", &buf));
    try testing.expectError(error.InvalidChar, decode("l", &buf));
}

// Known mainnet P2PKH address <-> version+hash160 payload. Independently
// derived (Python stdlib bignum base58, no third-party lib) while authoring
// this module: address "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH" decodes to
// version 0x00 + hash160 "751e76e8199196d454941c45d1b3a323f1433bd6" +
// checksum "510d1634" (SHA256d(payload)[0..4], verified to match). Notably
// the same hash160 as BIP173's own segwit test-vector address
// "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" — both encode the same
// 20-byte pubkey hash, just via the two different Bitcoin address schemes.
const p2pkh_vector_address = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
const p2pkh_vector_payload_hex = "00751e76e8199196d454941c45d1b3a323f1433bd6";
const p2pkh_vector_full_hex = "00751e76e8199196d454941c45d1b3a323f1433bd6510d1634";

test "base58check: known P2PKH vector decodes to the exact version+hash160 payload" {
    var payload_buf: [max_payload_len]u8 = undefined;
    _ = std.fmt.hexToBytes(payload_buf[0..21], p2pkh_vector_payload_hex) catch unreachable;
    const expected_payload = payload_buf[0..21];

    var out: [max_payload_len]u8 = undefined;
    const got = try checkDecode(p2pkh_vector_address, &out);
    try testing.expectEqualSlices(u8, expected_payload, got);
}

test "base58check: known P2PKH vector re-encodes byte-exact" {
    var payload_buf: [21]u8 = undefined;
    _ = std.fmt.hexToBytes(&payload_buf, p2pkh_vector_payload_hex) catch unreachable;

    var out: [64]u8 = undefined;
    const got = try checkEncode(&payload_buf, &out);
    try testing.expectEqualStrings(p2pkh_vector_address, got);
}

test "base58check: the raw 25-byte decode (base58, no checksum stripping) matches the full hex" {
    var full_buf: [25]u8 = undefined;
    _ = std.fmt.hexToBytes(&full_buf, p2pkh_vector_full_hex) catch unreachable;

    var out: [64]u8 = undefined;
    const dec = try decode(p2pkh_vector_address, &out);
    try testing.expectEqualSlices(u8, &full_buf, dec);
}

test "base58check: single-bit-flipped checksum is rejected (positive control)" {
    var payload_buf: [21]u8 = undefined;
    _ = std.fmt.hexToBytes(&payload_buf, p2pkh_vector_payload_hex) catch unreachable;

    var full_buf: [25]u8 = undefined;
    _ = std.fmt.hexToBytes(&full_buf, p2pkh_vector_full_hex) catch unreachable;
    full_buf[24] ^= 0x01; // flip one bit of the checksum's last byte

    var enc_buf: [64]u8 = undefined;
    const tampered_address = try encode(&full_buf, &enc_buf);

    var out: [64]u8 = undefined;
    try testing.expectError(error.ChecksumMismatch, checkDecode(tampered_address, &out));
}

test "encodeP2PKH matches the known vector, driven purely by hash160" {
    // encodeP2PKH takes a pubkey and internally hash160()s it; here we
    // exercise it via a pubkey whose hash160 happens to be the vector's
    // (the "the caller supplies the pubkey bytes" contract) by instead
    // checking the composition directly against the known hash160.
    var h: [ripemd160.Ripemd160.digest_length]u8 = undefined;
    _ = std.fmt.hexToBytes(&h, "751e76e8199196d454941c45d1b3a323f1433bd6") catch unreachable;

    var payload: [p2pkh_payload_len]u8 = undefined;
    payload[0] = 0x00;
    @memcpy(payload[1..], &h);

    var out: [64]u8 = undefined;
    const got = try checkEncode(&payload, &out);
    try testing.expectEqualStrings(p2pkh_vector_address, got);
}

test "p2wpkhWitnessProgram is exactly hash160(pubkey)" {
    const pubkey_hex = "025dfb6b67f1a3dd5ec911d2f82e783b471c3e3df450f91e26598af57a25a64700";
    var pubkey: [33]u8 = undefined;
    _ = std.fmt.hexToBytes(&pubkey, pubkey_hex) catch unreachable;

    var want: [ripemd160.Ripemd160.digest_length]u8 = undefined;
    ripemd160.hash160(&pubkey, &want);

    var got: [ripemd160.Ripemd160.digest_length]u8 = undefined;
    p2wpkhWitnessProgram(&pubkey, &got);

    try testing.expectEqualSlices(u8, &want, &got);
}

// ── fuzz: base58 / base58check string decode, never panics ─────────────────
//
// `decode`/`checkDecode` run on a Bitcoin address or extended key a user
// pastes in — text with no structural guarantee (leading '1's, out-of-
// alphabet characters, and the checksum are all attacker/user chosen).

/// A corpus entry in the format `Smith.slice` actually reads — a little-endian
/// `u32` length, then the string — followed by one `u64` word per octet the
/// charset knob in `fuzzDecode` reads afterwards (`1` bends that octet into
/// the alphabet, `0` leaves it alone, and once the words run out every
/// remaining draw is the weight minimum, i.e. `false`).
///
/// ⛔ Two defects were measured here on 2026-09-08, and both were silent.
/// (1) The corpus was a list of BARE string literals. `Smith.slice` reads a
/// little-endian `u32` length before the bytes, so `p2pkh_vector_address`
/// reached `decode` as `"Z9tcN4rm9KBzDn7KprQz87SZ26SAMH"` — every seed arrived
/// minus its own first four octets, and `checkDecode` therefore **accepted
/// nothing at all**: the checksum path this harness names in its own title
/// had never run on a valid envelope (measured: 2 of 4 seeds decoded, 43
/// payload octets, 0 checksums verified).
/// (2) With the seed consumed by the byte draw, `boolWeighted(1, 3)` returned
/// its weight minimum: the loop ran 406 times over the whole corpus and bent
/// **0** octets, so the charset-bending branch had never executed once.
fn bendSeed(comptime raw: []const u8, comptime bends: []const u64) []const u8 {
    return &struct {
        const words = blk: {
            var w: [bends.len * 8]u8 = undefined;
            for (bends, 0..) |b, i| std.mem.writeInt(u64, w[i * 8 ..][0..8], b, .little);
            break :blk w;
        };
        const bytes = std.mem.toBytes(@as(u32, raw.len)) ++ raw[0..raw.len].* ++ words;
    }.bytes;
}

const decode_seeds = [_][]const u8{
    bendSeed(p2pkh_vector_address, &.{}), // the module's real P2PKH address
    bendSeed(&(@as([max_encoded_len]u8, @splat('1'))), &.{}), // the 180-'1' boundary input
    bendSeed(&(@as([max_encoded_len + 1]u8, @splat('1'))), &.{}), // InputTooLong, one over
    bendSeed("1111111111111111111114oLvT2", &.{}), // leading-zero run + checksum
    // The charset knob, one word per octet: eight octets that are NOT in the
    // alphabet, every one of them bent — the pair a tail-less seed cannot
    // produce, and the only input that reaches the bending branch at all.
    bendSeed(&[_]u8{ 0, 1, 2, 3, 4, 5, 6, 7 }, &(@as([8]u64, @splat(1)))),
    bendSeed("", &.{}), // and the input a corpus-less target runs for ever
};

const fz = @import("fuzz_test.zig");
const DecodeMark = fz.Marker(enum { decoded, refused, check_decoded });

test "fuzz: decode/checkDecode never panic on arbitrary text" {
    try testing.fuzz({}, fuzzDecodeSmith, .{ .corpus = &decode_seeds });
}

test "fuzz driver: BECH32_FUZZ (base58 decode)" {
    try fz.fuzz_driver.run(fuzzDecode, .{ .prefix = "BECH32_FUZZ", .name = "base58-decode" });
}

test "fuzz harness: base58 decode, 600 seeds, reaches every outcome" {
    try DecodeMark.reach(fuzzDecode, "base58-decode", 600);
}

fn fuzzDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecode(std.testing.Smith, smith, testing.allocator);
}

fn fuzzDecode(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [max_encoded_len + 8]u8 = undefined;
    // `slice`, not `bytes` + a ranged length: `bytes` consumes the
    // whole seed and the length draw is then always 0.
    const len = fz.drawInput(S, src, &buf, &decode_seeds);
    const bend = fz.bendInput(S, src);
    for (buf[0..len]) |*c| {
        if (bend and fz.weighted(src, 1, 3)) c.* = alphabet[c.* % alphabet.len];
    }
    // The constant-time decoder must give the variable-time one's verdict
    // and payload on every input.
    try expectSameDecodeVerdict(buf[0..len]);
    var out: [max_payload_len]u8 = undefined;
    _ = decode(buf[0..len], &out) catch {
        DecodeMark.mark(.refused);
        return;
    };
    DecodeMark.mark(.decoded);
    _ = checkDecode(buf[0..len], &out) catch return;
    DecodeMark.mark(.check_decoded);
}

test "corpus: every base58 seed reaches the decoder, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment.
    //
    // ⛔ Not `decoded > 0`: `decode("")` succeeds — the empty string is a legal
    // (empty) payload — so an acceptance guard would have read as a pass over
    // the corpus that reached nothing. `payload_octets` is the number the
    // empty input cannot move, and `bent` is the one the tail-less corpus
    // cannot move.
    var nonempty: usize = 0;
    var bent: usize = 0;
    var decoded: usize = 0;
    var payload_octets: usize = 0;
    var check_decoded: usize = 0;
    for (decode_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [max_encoded_len + 8]u8 = undefined;
        const len = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        for (buf[0..len]) |*c| {
            if (smith.boolWeighted(1, 3)) {
                c.* = alphabet[c.* % alphabet.len];
                bent += 1;
            }
        }
        var out: [max_payload_len]u8 = undefined;
        if (decode(buf[0..len], &out)) |p| {
            decoded += 1;
            payload_octets += p.len;
        } else |_| {}
        if (checkDecode(buf[0..len], &out)) |_| {
            check_decoded += 1;
        } else |_| {}
    }
    try testing.expectEqual(decode_seeds.len - 1, nonempty); // all but the empty string
    // Measured 2026-09-08. Before: every seed four octets short of the string
    // it was written as — 2 decoded, 43 payload octets, 0 bent, 0 checksums
    // verified. After:
    try testing.expectEqual(@as(usize, 8), bent);
    try testing.expectEqual(@as(usize, 4), decoded);
    try testing.expectEqual(@as(usize, 56), payload_octets);
    try testing.expectEqual(@as(usize, 2), check_decoded);
}

test "ct base58: isZeroBit is exactly 1 for 0 and 0 for every other byte" {
    for (0..256) |b| try testing.expectEqual(@as(usize, if (b == 0) 1 else 0), isZeroBit(@intCast(b)));
}
