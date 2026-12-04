// SPDX-License-Identifier: MIT
//! Segwit address encoding (BIP173 "Segwit address format" + BIP350's
//! amendment: v0 stays bech32, v1+ (Taproot and beyond) is bech32m) — the
//! 8-bit witness-program <-> 5-bit bech32-data conversion plus the
//! consensus-rule checks BIP173/§"Decoding" spells out.

const std = @import("std");
const bech32 = @import("bech32.zig");

/// BIP141: witness programs are 2 to 40 bytes.
pub const min_program_len = 2;
pub const max_program_len = 40;
/// BIP141/BIP173: witness version is OP_0..OP_16 (0..16).
pub const max_witver: u5 = 16;

/// Largest byte count `quintetsToProgram` can ever WRITE before its own
/// length-validity check runs (it must not overflow its output buffer even
/// for a checksum-valid but consensus-invalid address): the data part minus
/// one quintet (witness version) is at most `bech32.max_data_len - 1`
/// quintets, i.e. `floor((bech32.max_data_len - 1) * 5 / 8)` bytes.
const max_decode_program_bytes = (bech32.max_data_len - 1) * 5 / 8;

const ConvertError = error{
    /// 5-to-8 conversion: either an entire extra padding quintet (>=5
    /// leftover bits) or a non-zero discarded padding bit (BIP173
    /// "Decoding": the incomplete tail group "MUST be 4 bits or less, MUST
    /// be all zeroes").
    InvalidPadding,
};

/// Failure of `quintetsToBytes`.
pub const ConvertBitsError = error{
    /// The bits left after the last full byte are not all zero, or (with
    /// `Padding.minimal`) there are five or more of them.
    InvalidPadding,
    /// `out` is shorter than the result.
    OutputTooSmall,
};

/// What `quintetsToBytes` does with the bits left after the last full byte
/// (0..7 of them when the input has `quintets.len * 5 % 8` bits over).
pub const Padding = enum {
    /// Leftover bits must all be zero (BIP173 `convertbits(5, 8, pad=false)`
    /// minus the "less than 5 bits" rule): for a field whose own length
    /// signal need not be minimal (BOLT#11 tagged fields).
    zero,
    /// `zero` plus: fewer than 5 leftover bits (BIP173 "Decoding", for a
    /// whole data part with no other length signal: segwit programs,
    /// BOLT#12).
    minimal,
    /// Never fails on padding: the leftover bits become the high bits of one
    /// more byte, zero-extended (BOLT#11's signed preimage).
    extend,
};

/// Number of bytes `quintetsToBytes(quintets, _, padding)` writes for
/// `n_quintets` input quintets (before any padding error).
/// Total for every `usize` (split by 8 so `n * 5` is never formed).
pub fn quintetsToBytesLen(n_quintets: usize, padding: Padding) usize {
    const rest_bits = (n_quintets % 8) * 5;
    const rest = if (padding == .extend) (rest_bits + 7) / 8 else rest_bits / 8;
    return n_quintets / 8 * 5 + rest;
}

/// Number of quintets `bytesToQuintets` writes for `n_bytes` input bytes.
/// Total for every `usize`: split by 5 so `n * 8` is never formed, and
/// saturating (a result beyond `usize` cannot be a slice length anyway).
pub fn bytesToQuintetsLen(n_bytes: usize) usize {
    return n_bytes / 5 *| 8 +| ((n_bytes % 5) * 8 + 4) / 5;
}

/// 8-bit bytes -> 5-bit bech32 data words, MSB first, zero-padding the final
/// incomplete group (BIP173 encode direction). `out` must hold at least
/// `bytesToQuintetsLen(bytes.len)` words; returns the number written.
/// A shorter `out` is a caller bug: it panics with a message in every build
/// mode (never an out-of-bounds write in ReleaseFast).
pub fn bytesToQuintets(bytes: []const u8, out: []u5) usize {
    if (out.len < bytesToQuintetsLen(bytes.len)) @panic("bech32.bytesToQuintets: out is shorter than bytesToQuintetsLen(bytes.len)");
    var acc: u32 = 0;
    var bits: u5 = 0;
    var n: usize = 0;
    for (bytes) |byte| {
        acc = ((acc << 8) | byte) & 0xfff;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[n] = @intCast((acc >> bits) & 0x1f);
            n += 1;
        }
    }
    if (bits > 0) {
        const shift: u5 = 5 - bits;
        out[n] = @intCast((acc << shift) & 0x1f);
        n += 1;
    }
    return n;
}

/// 5-bit bech32 data words -> bytes, MSB first (BIP173 decode direction).
/// `padding` says what happens to the leftover bits; `out` must hold
/// `quintetsToBytesLen(quintets.len, padding)` bytes (else `OutputTooSmall`).
/// Returns the number of bytes written.
pub fn quintetsToBytes(quintets: []const u5, out: []u8, padding: Padding) ConvertBitsError!usize {
    // `len * 5 % 8` without forming `len * 5` (5 * (len % 8) == 5 * len mod 8).
    if (padding == .minimal and ((quintets.len % 8) * 5) % 8 >= 5) return error.InvalidPadding;
    if (out.len < quintetsToBytesLen(quintets.len, padding)) return error.OutputTooSmall;
    var acc: u32 = 0;
    var bits: u5 = 0;
    var n: usize = 0;
    for (quintets) |q| {
        acc = ((acc << 5) | q) & 0xfff;
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            out[n] = @intCast((acc >> bits) & 0xff);
            n += 1;
        }
    }
    if (bits > 0) {
        const shift: u5 = 8 - bits;
        switch (padding) {
            .extend => {
                out[n] = @intCast((acc << shift) & 0xff);
                n += 1;
            },
            .zero, .minimal => if (((acc << shift) & 0xff) != 0) return error.InvalidPadding,
        }
    }
    return n;
}

/// 8-bit witness-program bytes -> 5-bit bech32 data words, zero-padding the
/// final incomplete group (BIP173 encode direction). `out` must be at least
/// `(program.len * 8 + 4) / 5` long.
fn programToQuintets(program: []const u8, out: []u5) usize {
    return bytesToQuintets(program, out);
}

/// 5-bit bech32 data words -> witness-program bytes (BIP173 decode
/// direction). Rejects non-canonical padding per the spec's MUST rules.
/// `out` must be at least `max_decode_program_bytes` long (see doc comment).
fn quintetsToProgram(quintets: []const u5, out: []u8) ConvertError!usize {
    return quintetsToBytes(quintets, out, .minimal) catch |e| switch (e) {
        error.InvalidPadding => error.InvalidPadding,
        // `out` is `max_decode_program_bytes`, which the 90-character cap on
        // the whole string never exceeds.
        error.OutputTooSmall => unreachable,
    };
}

pub const SegwitError = bech32.DecodeError || ConvertError || error{
    /// Decoded HRP doesn't match the caller's expected chain HRP.
    InvalidHrp,
    /// The data part holds only the checksum — no witness version present.
    EmptyDataSection,
    /// Witness version (first data value) is > 16.
    InvalidWitnessVersion,
    /// Witness version 0 must be bech32, version 1+ must be bech32m
    /// (BIP350) — the decoded string's variant doesn't match its witver.
    InvalidVariant,
    /// Program length outside [2,40], or (for witver 0) not exactly 20/32.
    InvalidProgramLength,
};

/// A decoded segwit address: witness version + program.
pub const SegwitData = struct {
    witver: u5,
    program_buf: [max_decode_program_bytes]u8,
    program_len: u8,

    pub fn program(self: *const SegwitData) []const u8 {
        return self.program_buf[0..self.program_len];
    }
};

/// Decodes and fully validates a segwit address against `expected_hrp`
/// ("bc"/"tb"/... — must already be lowercase canonical). Fail-closed on
/// untrusted input: enforces every MUST in BIP173 "Decoding" + BIP350's
/// variant-match rule before returning.
pub fn decodeSegwit(expected_hrp: []const u8, address: []const u8) SegwitError!SegwitData {
    const decoded = try bech32.decode(address);
    if (!std.mem.eql(u8, decoded.hrp(), expected_hrp)) return error.InvalidHrp;

    const data = decoded.data();
    if (data.len == 0) return error.EmptyDataSection;

    const witver = data[0];
    if (witver > max_witver) return error.InvalidWitnessVersion;

    const expected_encoding: bech32.Encoding = if (witver == 0) .bech32 else .bech32m;
    if (decoded.encoding != expected_encoding) return error.InvalidVariant;

    var result: SegwitData = undefined;
    result.witver = witver;
    result.program_len = @intCast(try quintetsToProgram(data[1..], &result.program_buf));

    if (result.program_len < min_program_len or result.program_len > max_program_len)
        return error.InvalidProgramLength;
    if (witver == 0 and result.program_len != 20 and result.program_len != 32)
        return error.InvalidProgramLength;

    return result;
}

/// Encodes a segwit address: v0 uses bech32, v1+ uses bech32m (BIP350).
pub fn encodeSegwit(hrp: []const u8, witver: u5, program: []const u8) (bech32.EncodeError || SegwitError)!bech32.Bech32String {
    if (witver > max_witver) return error.InvalidWitnessVersion;
    if (program.len < min_program_len or program.len > max_program_len) return error.InvalidProgramLength;
    if (witver == 0 and program.len != 20 and program.len != 32) return error.InvalidProgramLength;

    var data: [1 + ((max_program_len * 8 + 4) / 5)]u5 = undefined;
    data[0] = witver;
    const n = programToQuintets(program, data[1..]);

    const encoding: bech32.Encoding = if (witver == 0) .bech32 else .bech32m;
    return bech32.encode(hrp, data[0 .. 1 + n], encoding);
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "programToQuintets/quintetsToProgram round-trip, all program lengths 2..40" {
    var program: [max_program_len]u8 = undefined;
    for (&program, 0..) |*b, i| b.* = @intCast((i * 37 + 11) % 256);

    var len: usize = min_program_len;
    while (len <= max_program_len) : (len += 1) {
        var quintets: [1 + ((max_program_len * 8 + 4) / 5)]u5 = undefined;
        const nq = programToQuintets(program[0..len], &quintets);

        var back: [max_decode_program_bytes]u8 = undefined;
        const nb = try quintetsToProgram(quintets[0..nq], &back);

        try testing.expectEqualSlices(u8, program[0..len], back[0..nb]);
    }
}

test "quintetsToBytes: padding policies, lengths and the output bound" {
    // 2 quintets = 10 bits = 1 byte + 2 leftover bits.
    var out: [4]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try quintetsToBytes(&.{ 0b11111, 0b11100 }, &out, .zero));
    try testing.expectEqual(@as(u8, 0xff), out[0]);
    try testing.expectError(error.InvalidPadding, quintetsToBytes(&.{ 0b11111, 0b11111 }, &out, .zero));
    try testing.expectError(error.InvalidPadding, quintetsToBytes(&.{ 0b11111, 0b11111 }, &out, .minimal));
    // .extend never rejects: the leftover bits are kept as the high bits of one more byte.
    try testing.expectEqual(@as(usize, 2), try quintetsToBytes(&.{ 0b11111, 0b11111 }, &out, .extend));
    try testing.expectEqual(@as(u8, 0xc0), out[1]);
    // 5 quintets = 25 bits = 3 bytes + 1 bit; 8 quintets = 40 bits = 5 bytes exactly.
    try testing.expectEqual(@as(usize, 3), quintetsToBytesLen(5, .zero));
    try testing.expectEqual(@as(usize, 4), quintetsToBytesLen(5, .extend));
    // .minimal also refuses a whole extra padding quintet (5 leftover bits: 1 quintet = 5 bits, 0 bytes).
    try testing.expectError(error.InvalidPadding, quintetsToBytes(&.{0}, &out, .minimal));
    try testing.expectEqual(@as(usize, 0), try quintetsToBytes(&.{0}, &out, .zero));
    var tiny: [1]u8 = undefined;
    try testing.expectError(error.OutputTooSmall, quintetsToBytes(&.{ 0, 0, 0, 0 }, &tiny, .zero));
    // bytes -> quintets -> bytes
    const bytes = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01 };
    var q: [8]u5 = undefined;
    try testing.expectEqual(bytesToQuintetsLen(bytes.len), bytesToQuintets(&bytes, &q));
    var back: [5]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), try quintetsToBytes(&q, &back, .minimal));
    try testing.expectEqualSlices(u8, &bytes, &back);
}

test "panic sweep: the *Len helpers are total, equal the old formula where it was defined, and saturate" {
    // Panic sweep 2026-12-04: `n * 5` / `n * 8 + 4` overflowed `usize` for a
    // large `n` (on a 32-bit target already for n > ~5e8).
    const max = std.math.maxInt(usize);
    var n: usize = 0;
    while (n < 200) : (n += 1) {
        try testing.expectEqual((n * 8 + 4) / 5, bytesToQuintetsLen(n));
        try testing.expectEqual(n * 5 / 8, quintetsToBytesLen(n, .zero));
        try testing.expectEqual(n * 5 / 8, quintetsToBytesLen(n, .minimal));
        try testing.expectEqual((n * 5 + 7) / 8, quintetsToBytesLen(n, .extend));
    }
    _ = quintetsToBytesLen(max, .zero);
    _ = quintetsToBytesLen(max, .extend);
    try testing.expectEqual(max, bytesToQuintetsLen(max));
    try testing.expectEqual(max, bytesToQuintetsLen(max / 5 * 4));
    // the 0.625 * n bound holds, so no saturation on that side
    try testing.expect(quintetsToBytesLen(max, .extend) <= max / 8 * 5 + 5);
}

test "panic sweep: quintetsToBytes with a huge-looking length accounting and exact-size buffers" {
    // `.minimal`'s residue test no longer multiplies `len * 5`.
    var out: [8]u8 = undefined;
    const q8: [8]u5 = @splat(0); // 40 bits: exactly 5 bytes, no leftover
    try testing.expectEqual(@as(usize, 5), try quintetsToBytes(&q8, &out, .minimal));
    const q13: [13]u5 = @splat(0); // 65 bits: 8 bytes + 1 bit: fine
    try testing.expectEqual(@as(usize, 8), try quintetsToBytes(&q13, &out, .minimal));
    const q5: [5]u5 = @splat(0); // 25 bits: 3 bytes + 1 bit
    try testing.expectEqual(@as(usize, 3), try quintetsToBytes(&q5, &out, .minimal));
    const q1 = [_]u5{0}; // 5 leftover bits
    try testing.expectError(error.InvalidPadding, quintetsToBytes(&q1, &out, .minimal));
    // an exactly-sized `out` is enough, one byte less is `OutputTooSmall`, an empty input is empty
    var exact: [3]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try quintetsToBytes(&q5, &exact, .minimal));
    var short: [2]u8 = undefined;
    try testing.expectError(error.OutputTooSmall, quintetsToBytes(&q5, &short, .minimal));
    try testing.expectEqual(@as(usize, 0), try quintetsToBytes(&.{}, out[0..0], .extend));
    // bytesToQuintets: the exact `bytesToQuintetsLen` buffer suffices (the checked panic is the
    // caller-contract guard for a shorter one; it cannot be asserted in-process).
    var qb: [bytesToQuintetsLen(5)]u5 = undefined;
    try testing.expectEqual(@as(usize, 8), bytesToQuintets(&.{ 1, 2, 3, 4, 5 }, &qb));
    try testing.expectEqual(@as(usize, 0), bytesToQuintets(&.{}, qb[0..0]));
}

test "encodeSegwit v0 then decodeSegwit round-trips" {
    var program: [20]u8 = undefined;
    for (&program, 0..) |*b, i| b.* = @intCast(i);

    const addr = try encodeSegwit("bc", 0, &program);
    const dec = try decodeSegwit("bc", addr.slice());
    try testing.expectEqual(@as(u5, 0), dec.witver);
    try testing.expectEqualSlices(u8, &program, dec.program());
}

test "encodeSegwit v1 (Taproot) then decodeSegwit round-trips, uses bech32m" {
    var program: [32]u8 = undefined;
    for (&program, 0..) |*b, i| b.* = @intCast(i * 3 + 1);

    const addr = try encodeSegwit("bc", 1, &program);
    const dec = try decodeSegwit("bc", addr.slice());
    try testing.expectEqual(@as(u5, 1), dec.witver);
    try testing.expectEqualSlices(u8, &program, dec.program());
}

test "decodeSegwit: wrong HRP rejected" {
    var program: [20]u8 = undefined;
    @memset(&program, 0xAB);
    const addr = try encodeSegwit("bc", 0, &program);
    try testing.expectError(error.InvalidHrp, decodeSegwit("tb", addr.slice()));
}

test "decodeSegwit: the HRP is compared whole — a chain whose HRP extends the expected one is not that chain (A1 M2)" {
    // The corpus's only negative HRP vector differs in its FIRST byte
    // (`tc` vs `bc`), so a compare weakened to a prefix test — or to the
    // first byte alone — stayed green. Regtest is `bcrt`: under a prefix
    // compare a regtest address passes as MAINNET, which is the chain-id
    // confusion the HRP exists to prevent.
    var program: [20]u8 = undefined;
    @memset(&program, 0xAB);
    const regtest = try encodeSegwit("bcrt", 0, &program);
    try testing.expectError(error.InvalidHrp, decodeSegwit("bc", regtest.slice()));
    const mainnet = try encodeSegwit("bc", 0, &program);
    try testing.expectError(error.InvalidHrp, decodeSegwit("bcrt", mainnet.slice()));
    try testing.expectError(error.InvalidHrp, decodeSegwit("b", mainnet.slice()));
    // Same first byte, different chain: testnet `tb` vs a hypothetical `tc`.
    const testnet = try encodeSegwit("tb", 0, &program);
    try testing.expectError(error.InvalidHrp, decodeSegwit("tc", testnet.slice()));
    _ = try decodeSegwit("tb", testnet.slice());
}

test "decodeSegwit: an incomplete tail group of 5 or more bits is InvalidPadding even when the bits are zero (A1 M3)" {
    // BIP173 "Decoding": the incomplete group "MUST be 4 bits or less" AND
    // "MUST be all zeroes". The official invalid vectors only exercise the
    // second half; a check weakened to `bits > 5` accepted a 20-byte
    // program carried in 33 quintets (165 bits: 160 + a whole zero
    // padding quintet), which decodes to the SAME program as the canonical
    // 32-quintet form — a second valid spelling of one address.
    var program: [20]u8 = undefined;
    @memset(&program, 0x42);
    var data: [1 + 33]u5 = undefined;
    data[0] = 0;
    const nq = programToQuintets(&program, data[1..]);
    try testing.expectEqual(@as(usize, 32), nq);
    data[1 + nq] = 0; // one extra all-zero quintet: 5 leftover bits
    const padded = try bech32.encode("bc", &data, .bech32);
    try testing.expectError(error.InvalidPadding, decodeSegwit("bc", padded.slice()));
    // The canonical spelling of the same program still decodes.
    const canonical = try bech32.encode("bc", data[0 .. 1 + nq], .bech32);
    const got = try decodeSegwit("bc", canonical.slice());
    try testing.expectEqualSlices(u8, &program, got.program());
    // And the audit's concrete instance: the BIP173 vector address with a
    // whole zero padding quintet inserted before the checksum.
    try testing.expectError(error.InvalidPadding, decodeSegwit("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kqkhhp9x"));
}

test "decodeSegwit: v0 program length must be 20 or 32" {
    var program21: [21]u8 = undefined;
    @memset(&program21, 1);
    try testing.expectError(error.InvalidProgramLength, encodeSegwit("bc", 0, &program21));
}

test "decodeSegwit: v0 program lengths 21 and 40 rejected by decodeSegwit itself, not just encodeSegwit (A1 L1)" {
    // The only official negative vector for the witver-0-specific width is
    // 16 bytes (`bc1qr508d6qejxtdg4y5r3zarvaryv98gj9p` in kat_vectors.zig);
    // 21 and 40 -- both inside the general [2,40] witness-program range --
    // are untested, so a decode-side check silently widened to accept them
    // for witver 0 too would pass the whole suite. `encodeSegwit` enforces
    // the same 20-or-32 rule, so a v0/21-or-40-byte address has to be built
    // by hand (via `programToQuintets` directly) to reach `decodeSegwit`'s
    // own check independently of the encoder's.
    inline for (.{ 21, 40 }) |len| {
        var program: [len]u8 = undefined;
        for (&program, 0..) |*b, i| b.* = @intCast((i * 13 + 5) % 256);
        var data: [1 + ((max_program_len * 8 + 4) / 5)]u5 = undefined;
        data[0] = 0; // witver 0
        const nq = programToQuintets(&program, data[1..]);
        const addr = try bech32.encode("bc", data[0 .. 1 + nq], .bech32);
        try testing.expectError(error.InvalidProgramLength, decodeSegwit("bc", addr.slice()));
    }
}

test "decodeSegwit: witver > 16 rejected" {
    var program: [20]u8 = undefined;
    @memset(&program, 1);
    try testing.expectError(error.InvalidWitnessVersion, encodeSegwit("bc", 17, &program));
}

test "decodeSegwit: bech32 address with witver 1 rejected (must be bech32m)" {
    // Hand-build a v1 address using the WRONG (bech32) checksum constant.
    var program: [32]u8 = undefined;
    @memset(&program, 0x42);
    var data: [1 + 52]u5 = undefined;
    data[0] = 1;
    const nq = programToQuintets(&program, data[1..]);
    const bad = try bech32.encode("bc", data[0 .. 1 + nq], .bech32); // wrong variant on purpose
    try testing.expectError(error.InvalidVariant, decodeSegwit("bc", bad.slice()));
}

test "decodeSegwit: malicious oversized data section fails closed, no overflow" {
    // A checksum-valid address whose data section (80 program quintets ->
    // 50 bytes, evenly divisible so padding validation trivially passes)
    // is far longer than any real witness program could produce — must be
    // rejected by length validation, not overrun `program_buf`.
    var data: [81]u5 = undefined;
    data[0] = 0; // witver 0 forces the bech32 variant
    @memset(data[1..], 5); // 80 quintets = 400 bits = exactly 50 bytes, zero remainder
    const addr = try bech32.encode("bc", &data, .bech32);
    try testing.expectError(error.InvalidProgramLength, decodeSegwit("bc", addr.slice()));
}

// ── fuzz: segwit address decode, never panics ───────────────────────────────
//
// `decodeSegwit` is the entry point a wallet calls on a raw address string a
// user pasted or a QR code produced — bech32 decode plus the witness-
// version/program-length validation the regression above targets.

/// A corpus entry in the format `Smith.slice` actually reads — a little-endian
/// `u32` length, then the address — followed by one `u64` word per octet the
/// charset knob in `fuzzDecodeSegwit` reads afterwards (`1` bends that octet
/// into the charset, `0` leaves it alone; once the words run out every
/// remaining draw is the weight minimum, i.e. `false`).
///
/// ⛔ Two defects were measured here on 2026-09-08, and both were silent.
/// (1) The corpus was a list of BARE string literals. `Smith.slice` reads a
/// little-endian `u32` length before the bytes, so the P2WPKH vector reached
/// the decoder as `"w508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"` — every seed
/// arrived minus its own first four octets, which for a segwit address takes
/// away the `bc1` prefix and the separator. **All three BIP-173/BIP-350
/// vectors were rejected before the witness-version/program-length validation
/// this harness exists to reach**: 0 of 3 accepted.
/// (2) With the seed consumed by the byte draw, `boolWeighted(1, 3)` returned
/// its weight minimum: the loop ran 135 times over the corpus and bent **0**
/// octets, so the charset-bending branch had never executed once.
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
    bendSeed("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &.{}), // v0 P2WPKH
    bendSeed("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", &.{}), // v1 P2TR
    bendSeed("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kqkhhp9x", &.{}), // the checksum near-miss
    bendSeed("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", &.{}), // HrpMismatch: testnet hrp
    // The charset knob, one word per octet: sixteen octets that are NOT in
    // the charset, every one of them bent into it — the input a tail-less
    // seed cannot produce, and the only one that reaches the loop body.
    bendSeed(&[_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, &(@as([16]u64, @splat(1)))),
    bendSeed("", &.{}), // and the input a corpus-less target runs for ever
};

const fz = @import("fuzz_test.zig");
const DecodeMark = fz.Marker(enum { accepted, refused });

test "fuzz: decodeSegwit never panics on arbitrary text" {
    try testing.fuzz({}, fuzzDecodeSegwitSmith, .{ .corpus = &decode_seeds });
}

test "fuzz driver: BECH32_FUZZ (segwit decode)" {
    try fz.fuzz_driver.run(fuzzDecodeSegwit, .{ .prefix = "BECH32_FUZZ", .name = "segwit-decode" });
}

test "fuzz harness: segwit decode, 600 seeds, reaches every outcome" {
    try DecodeMark.reach(fuzzDecodeSegwit, "segwit-decode", 600);
}

fn fuzzDecodeSegwitSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecodeSegwit(std.testing.Smith, smith, testing.allocator);
}

const fuzz_alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l1bc";

fn fuzzDecodeSegwit(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [128]u8 = undefined;
    const len = fz.drawInput(S, src, &buf, &decode_seeds); // not `bytes` + a ranged length: that always yields 0
    const bend = fz.bendInput(S, src);
    for (buf[0..len]) |*c| {
        if (bend and fz.weighted(src, 1, 3)) c.* = fuzz_alphabet[c.* % fuzz_alphabet.len];
    }
    _ = decodeSegwit("bc", buf[0..len]) catch {
        DecodeMark.mark(.refused);
        return;
    };
    DecodeMark.mark(.accepted);
}

test "corpus: every segwit seed reaches decodeSegwit, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment.
    //
    // ⛔ Not `accepted > 0`. `program_octets` is the number the collapsed
    // corpus cannot move — it only grows when a seed's own octets survive the
    // draw AND clear the checksum and the length validation — and `bent` is
    // the one a tail-less corpus cannot move.
    var nonempty: usize = 0;
    var bent: usize = 0;
    var accepted: usize = 0;
    var program_octets: usize = 0;
    var witver_total: usize = 0;
    for (decode_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [128]u8 = undefined;
        const len = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        for (buf[0..len]) |*c| {
            if (smith.boolWeighted(1, 3)) {
                c.* = fuzz_alphabet[c.* % fuzz_alphabet.len];
                bent += 1;
            }
        }
        if (decodeSegwit("bc", buf[0..len])) |d| {
            accepted += 1;
            program_octets += d.program().len;
            witver_total += d.witver;
        } else |_| {}
    }
    try testing.expectEqual(decode_seeds.len - 1, nonempty); // all but the empty string
    // Measured 2026-09-08. Before: every seed arrived four octets short of the
    // address it was written as — 0 accepted, 0 program octets, 0 bent. After:
    try testing.expectEqual(@as(usize, 16), bent);
    try testing.expectEqual(@as(usize, 2), accepted);
    try testing.expectEqual(@as(usize, 52), program_octets);
    try testing.expectEqual(@as(usize, 1), witver_total);
}
