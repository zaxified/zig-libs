// SPDX-License-Identifier: MIT
//! snarkjs JSON exporter — the piece that closes SPEC.md's one named blind
//! spot (§5, corrected below): the sibling `bn254` verifier is a complete
//! ALGEBRAIC oracle (any wrong QAP coefficient, witness index, sign, or
//! randomizer makes it reject), but it is the SAME implementation's own
//! decoder reading the SAME implementation's own encoder — it cannot see a
//! serialization convention (coordinate order, endianness, compression flag)
//! that both sides agreed on wrongly. This file renders our `bn254`-typed
//! `Proof`/`VerifyingKey`/public-input values into the JSON files
//! `snarkjs groth16 verify` reads, so an independent, foreign implementation
//! (iden3's `snarkjs`, GPL-3.0, run as a black box by `tools/snarkjs/gen.sh`,
//! never vendored, its source not read) can sit in judgment of our encoding.
//! See `snarkjs_kat_test.zig` for the frozen run and its verdict.
//!
//! ## The JSON shape, and where each part of it was observed
//!
//! Every rule below comes from RUNNING snarkjs@0.7.6 / ffjavascript@0.3.1
//! (both GPL-3.0), never from their source:
//!   - The files snarkjs itself writes (`gen.sh fixtures`: `zkey export
//!     verificationkey`, `groth16 prove`) show the field names, the
//!     `"protocol":"groth16"`/`"curve":"bn128"` pair, `"nPublic"`, a field
//!     element as a JSON string of decimal digits (no `0x`, no sign), a finite
//!     `G1` point as `[x, y, "1"]`, a finite `G2` point as
//!     `[[x.a, x.b], [y.a, y.b], ["1","0"]]`, and `public.json` as a bare
//!     array of decimal strings.
//!   - Which `Fp2` half is `a`: the verdict on OUR proof (`gen.sh ours`, frozen
//!     in `snarkjs_kat_test.zig`) — written in MATH order (`c0` = real part
//!     first), it verifies (a swapped pair is a different, generally
//!     off-curve point, so acceptance pins the order); `pi_a.x + 1` is
//!     refused, so the verdict has teeth. This is
//!     the same `(c0, c1)` order the sibling `bn254/src/groth16.zig` KAT doc
//!     comment documents for its Dark Forest vectors ("MATH order... the
//!     opposite of `g2.zig`'s EIP-197 byte-codec order").
//!   - The identity elements, which no output file in the recipe carries:
//!     `gen.sh json` asks ffjavascript's public curve API to serialize its own
//!     zeros — `G1` → `["0","1","0"]`, `G2` → `[["0","0"],["1","0"],["0","0"]]`
//!     — and to parse ours back, which it reads as zero.
//!
//! Field-element decimal conversion (`decimalBytes` below) is schoolbook
//! base-256→base-10 long division over the type's existing big-endian
//! `toBytes()` — plain bignum arithmetic, not a cryptographic operation, and
//! not routed through any external library.

const std = @import("std");
const bn254 = @import("bn254");
const field = @import("field.zig");
const Fr = field.Fr;
const Fp = bn254.Fp;
const G1 = bn254.G1;
const G2 = bn254.G2;

/// Maximum decimal digits for a 256-bit big-endian value: `ceil(256 *
/// log10(2)) = 78`, rounded up for headroom.
pub const max_decimal_digits = 80;

fn isAllZero(bytes: []const u8) bool {
    for (bytes) |b| {
        if (b != 0) return false;
    }
    return true;
}

pub const DecimalError = error{
    /// `be` is longer than `max_field_bytes` — this converts field elements,
    /// not arbitrary big integers.
    ValueTooLarge,
    /// `buf` is smaller than `max_decimal_digits`.
    BufferTooSmall,
};

/// The widest input `decimalBytes` accepts: a BN254 field element.
pub const max_field_bytes = 32;

/// Converts a big-endian byte array of at most `max_field_bytes` to a decimal
/// string written into `buf` (`buf.len >= max_decimal_digits`). Returns the
/// written slice — no leading zeros, `"0"` for an all-zero input. Repeated
/// schoolbook long division of the big-endian byte string by 10, collecting
/// remainders least-significant-digit first, then reversed.
///
/// ⚠ The doc used to say "any length" while the body copied into a private
/// 32-byte buffer behind `std.debug.assert` — compiled out in ReleaseFast, where
/// a 48-byte input was a measured SIGSEGV. Both bounds are refusals now. This
/// matters beyond the in-repo call graph: SPEC.md's **fuzz exemption** is argued
/// from every byte-accepting `pub fn` here only ever seeing "field elements THIS
/// module just computed", while the published contract invited any caller to
/// pass anything.
pub fn decimalBytes(be: []const u8, buf: []u8) DecimalError![]const u8 {
    if (buf.len < max_decimal_digits) return error.BufferTooSmall;
    var work_buf: [max_field_bytes]u8 = undefined;
    if (be.len > work_buf.len) return error.ValueTooLarge;
    @memcpy(work_buf[0..be.len], be);
    const work = work_buf[0..be.len];

    var digits: [max_decimal_digits]u8 = undefined;
    var n: usize = 0;
    while (!isAllZero(work)) {
        var rem: u16 = 0;
        for (work) |*byte| {
            const cur = rem * @as(u16, 256) + @as(u16, byte.*);
            byte.* = @intCast(cur / 10);
            rem = @intCast(cur % 10);
        }
        std.debug.assert(n < max_decimal_digits);
        digits[n] = '0' + @as(u8, @intCast(rem));
        n += 1;
    }
    if (n == 0) {
        buf[0] = '0';
        return buf[0..1];
    }
    for (0..n) |i| buf[i] = digits[n - 1 - i];
    return buf[0..n];
}

/// Decimal-string encoding of an `Fp` element (base field coordinate).
pub fn fpDecimal(fp: Fp, buf: []u8) DecimalError![]const u8 {
    return try decimalBytes(&fp.toBytes(), buf);
}

/// Decimal-string encoding of an `Fr` element (scalar / public input).
pub fn frDecimal(fr: Fr, buf: []u8) DecimalError![]const u8 {
    return try decimalBytes(&fr.toBytes(), buf);
}

fn writeFpDecimal(w: *std.Io.Writer, fp: Fp) !void {
    var buf: [max_decimal_digits]u8 = undefined;
    try w.writeAll(try fpDecimal(fp, &buf));
}

/// Writes a `G1.Affine` point as snarkjs's `[x, y, "1"]` (or `["0","1","0"]`
/// at infinity).
pub fn writeG1(w: *std.Io.Writer, p: G1.Affine) !void {
    if (p.infinity) {
        try w.writeAll("[\"0\",\"1\",\"0\"]");
        return;
    }
    try w.writeAll("[\"");
    try writeFpDecimal(w, p.x);
    try w.writeAll("\",\"");
    try writeFpDecimal(w, p.y);
    try w.writeAll("\",\"1\"]");
}

/// Writes a `G2.Affine` point as snarkjs's `[[x.c0,x.c1],[y.c0,y.c1],
/// ["1","0"]]` — `(c0, c1)` MATH order per this file's module doc comment,
/// NOT the EIP-197 byte-codec's imaginary-first order.
pub fn writeG2(w: *std.Io.Writer, p: G2.Affine) !void {
    if (p.infinity) {
        try w.writeAll("[[\"0\",\"0\"],[\"1\",\"0\"],[\"0\",\"0\"]]");
        return;
    }
    try w.writeAll("[[\"");
    try writeFpDecimal(w, p.x.c0);
    try w.writeAll("\",\"");
    try writeFpDecimal(w, p.x.c1);
    try w.writeAll("\"],[\"");
    try writeFpDecimal(w, p.y.c0);
    try w.writeAll("\",\"");
    try writeFpDecimal(w, p.y.c1);
    try w.writeAll("\"],[\"1\",\"0\"]]");
}

/// Renders `vk` as `verification_key.json`'s exact byte shape (compact, no
/// whitespace — `snarkjs`'s own JSON parser doesn't care about formatting).
/// `error.InvalidKey` for a key without an `ic[0]`.
pub fn verifyingKeyJson(allocator: std.mem.Allocator, vk: bn254.Groth16VerifyingKey) ![]u8 {
    if (vk.ic.len == 0) return error.InvalidKey; // `ic[0]` is the constant term
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    const w = &aw.writer;

    try w.writeAll("{\"protocol\":\"groth16\",\"curve\":\"bn128\",\"nPublic\":");
    try w.print("{d}", .{vk.ic.len - 1});
    try w.writeAll(",\"vk_alpha_1\":");
    try writeG1(w, vk.alpha_g1);
    try w.writeAll(",\"vk_beta_2\":");
    try writeG2(w, vk.beta_g2);
    try w.writeAll(",\"vk_gamma_2\":");
    try writeG2(w, vk.gamma_g2);
    try w.writeAll(",\"vk_delta_2\":");
    try writeG2(w, vk.delta_g2);
    try w.writeAll(",\"IC\":[");
    for (vk.ic, 0..) |p, i| {
        if (i != 0) try w.writeAll(",");
        try writeG1(w, p);
    }
    try w.writeAll("]}");

    return aw.toOwnedSlice();
}

/// Renders `proof` as `proof.json`'s exact byte shape.
pub fn proofJson(allocator: std.mem.Allocator, proof: bn254.Groth16Proof) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    const w = &aw.writer;

    try w.writeAll("{\"pi_a\":");
    try writeG1(w, proof.a);
    try w.writeAll(",\"pi_b\":");
    try writeG2(w, proof.b);
    try w.writeAll(",\"pi_c\":");
    try writeG1(w, proof.c);
    try w.writeAll(",\"protocol\":\"groth16\",\"curve\":\"bn128\"}");

    return aw.toOwnedSlice();
}

/// Renders `public_inputs` as `public.json`'s exact byte shape: a bare array
/// of decimal-digit strings, in order.
pub fn publicJson(allocator: std.mem.Allocator, public_inputs: []const Fr) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    const w = &aw.writer;

    try w.writeAll("[");
    for (public_inputs, 0..) |pi, i| {
        if (i != 0) try w.writeAll(",");
        try w.writeAll("\"");
        var buf: [max_decimal_digits]u8 = undefined;
        try w.writeAll(try frDecimal(pi, &buf));
        try w.writeAll("\"");
    }
    try w.writeAll("]");

    return aw.toOwnedSlice();
}

// ── Solidity calldata ────────────────────────────────────────────────────
//
// `snarkjs zkey export soliditycalldata public.json proof.json` prints the
// arguments of a verifier contract's `verifyProof(uint[2] a, uint[2][2] b,
// uint[2] c, uint[n] input)` as one line. Observed by running snarkjs@0.7.6
// (`gen.sh calldata`) on the committed `proof.json`/`public.json`, pinned in
// `snarkjs_files_test.zig`: every value as `0x` + 64 lowercase hex digits; the
// three proof arrays separated by `", "` inside and `,` between; the public
// array by `","`; each `Fp2` coordinate in EIP-197 order (`c1` first, the
// order the `0x08` pairing precompile reads); no trailing newline (the CLI's
// own is `console.log`'s).

fn writeHex32(w: *std.Io.Writer, be: [32]u8) std.Io.Writer.Error!void {
    try w.print("\"0x{x}\"", .{&be});
}

fn writeG1Hex(w: *std.Io.Writer, p: G1.Affine) std.Io.Writer.Error!void {
    // The EVM's point at infinity is (0, 0) (EIP-196).
    const zero: [32]u8 = @splat(0);
    try w.writeAll("[");
    try writeHex32(w, if (p.infinity) zero else p.x.toBytes());
    try w.writeAll(", ");
    try writeHex32(w, if (p.infinity) zero else p.y.toBytes());
    try w.writeAll("]");
}

fn writeFp2Hex(w: *std.Io.Writer, a: bn254.Fp2, inf: bool) std.Io.Writer.Error!void {
    const zero: [32]u8 = @splat(0);
    try w.writeAll("[");
    try writeHex32(w, if (inf) zero else a.c1.toBytes());
    try w.writeAll(", ");
    try writeHex32(w, if (inf) zero else a.c0.toBytes());
    try w.writeAll("]");
}

/// Writes `proof` and `public_inputs` as snarkjs's `zkey export
/// soliditycalldata` line (see above), ready to paste into a call of a
/// Groth16 verifier contract's `verifyProof`.
pub fn writeSolidityCalldata(w: *std.Io.Writer, proof: bn254.Groth16Proof, public_inputs: []const Fr) std.Io.Writer.Error!void {
    try writeG1Hex(w, proof.a);
    try w.writeAll(",[");
    try writeFp2Hex(w, proof.b.x, proof.b.infinity);
    try w.writeAll(",");
    try writeFp2Hex(w, proof.b.y, proof.b.infinity);
    try w.writeAll("],");
    try writeG1Hex(w, proof.c);
    try w.writeAll(",[");
    for (public_inputs, 0..) |pi, i| {
        if (i != 0) try w.writeAll(",");
        try writeHex32(w, pi.toBytes());
    }
    try w.writeAll("]");
}

/// `writeSolidityCalldata` into a fresh allocation.
pub fn solidityCalldata(allocator: std.mem.Allocator, proof: bn254.Groth16Proof, public_inputs: []const Fr) std.mem.Allocator.Error![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    errdefer aw.deinit();
    writeSolidityCalldata(&aw.writer, proof, public_inputs) catch return error.OutOfMemory;
    return aw.toOwnedSlice();
}

// ── tests ────────────────────────────────────────────────────────────────

test "decimalBytes: zero encodes as \"0\"" {
    var buf: [max_decimal_digits]u8 = undefined;
    const zero = @as([32]u8, @splat(0));
    try std.testing.expectEqualStrings("0", try decimalBytes(&zero, &buf));
}

test "decimalBytes: one encodes as \"1\"" {
    var buf: [max_decimal_digits]u8 = undefined;
    var one = @as([32]u8, @splat(0));
    one[31] = 1;
    try std.testing.expectEqualStrings("1", try decimalBytes(&one, &buf));
}

test "decimalBytes: 256 encodes as \"256\" (multi-digit, byte boundary)" {
    var buf: [max_decimal_digits]u8 = undefined;
    var v = @as([32]u8, @splat(0));
    v[30] = 1;
    v[31] = 0;
    try std.testing.expectEqualStrings("256", try decimalBytes(&v, &buf));
}

test "decimalBytes round-trips Fr.toBytes for a handful of small scalars" {
    var buf: [max_decimal_digits]u8 = undefined;
    inline for (.{ 1, 2, 5, 25, 12345 }) |n| {
        const fr = field.frFromU64(n);
        try std.testing.expectEqualStrings(
            std.fmt.comptimePrint("{d}", .{n}),
            try frDecimal(fr, &buf),
        );
    }
}

test "writeG1 renders the G1 generator as snarkjs's [x,y,\"1\"] shape" {
    const allocator = std.testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try writeG1(&aw.writer, G1.Affine.generator);
    // G1 generator is (1, 2) — EIP-196.
    try std.testing.expectEqualStrings("[\"1\",\"2\",\"1\"]", aw.writer.buffered());
}

test "writeG1 renders infinity as [\"0\",\"1\",\"0\"]" {
    const allocator = std.testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try writeG1(&aw.writer, .{ .x = Fp.zero, .y = Fp.zero, .infinity = true });
    try std.testing.expectEqualStrings("[\"0\",\"1\",\"0\"]", aw.writer.buffered());
}

test "publicJson renders a bare decimal-string array" {
    const allocator = std.testing.allocator;
    const inputs = [_]Fr{ field.frFromU64(9), field.frFromU64(16), field.frFromU64(49) };
    const json = try publicJson(allocator, &inputs);
    defer allocator.free(json);
    try std.testing.expectEqualStrings("[\"9\",\"16\",\"49\"]", json);
}

test "TEETH: decimalBytes refuses an over-long value and a too-small buffer" {
    // Both bounds were `std.debug.assert`, and the doc said "any length".
    // Measured in ReleaseFast before the fix: a 48-byte input SIGSEGV'd, because
    // the assert vanished and `@memcpy` ran past a private 32-byte array.
    var buf: [max_decimal_digits]u8 = undefined;
    const too_long = @as([48]u8, @splat(0xAB));
    try std.testing.expectError(error.ValueTooLarge, decimalBytes(&too_long, &buf));

    var small: [max_decimal_digits - 1]u8 = undefined;
    const ok_value = @as([32]u8, @splat(1));
    try std.testing.expectError(error.BufferTooSmall, decimalBytes(&ok_value, &small));

    // The boundary itself is legal in both directions — the refusals are where
    // they claim to be, not one step either side.
    const at_cap = @as([31]u8, @splat(0)) ++ [_]u8{7};
    try std.testing.expectEqualStrings("7", try decimalBytes(&at_cap, &buf));
}

test "TEETH: the G2 point-at-infinity encoding is exercised" {
    // `writeG2`'s infinity branch had NO test: replacing its literal with
    // garbage left the whole suite green, while `writeG1` has both a generator
    // and an infinity case. The frozen snarkjs KAT carries only finite points,
    // so a valid-output corpus could not reach it — the same shape as everywhere
    // else in this campaign.
    const allocator = std.testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    var inf = G2.Affine.generator;
    inf.infinity = true;
    try writeG2(&aw.writer, inf);
    // snarkjs writes the point at infinity in the same three-projective-
    // coordinate shape as a finite point, with Z = 0 — asserted literally, so a
    // mutation to any part of it is caught, not just "something was written".
    try std.testing.expectEqualStrings("[[\"0\",\"0\"],[\"1\",\"0\"],[\"0\",\"0\"]]", aw.writer.buffered());
}

// ── mutation 2026-11-28 (delta run over the calldata writer) ─────────────────

fn calldataOnce(allocator: std.mem.Allocator, proof: bn254.Groth16Proof, public_inputs: []const Fr) !void {
    allocator.free(try solidityCalldata(allocator, proof, public_inputs));
}

test "mutation 2026-11-28: solidityCalldata writes a point at infinity as zeros whatever its stored coordinates; frees on allocation failure" {
    const testing = std.testing;
    const inf1: G1.Affine = .{ .x = Fp.one, .y = Fp.one, .infinity = true };
    const both: bn254.Fp2 = .{ .c0 = Fp.one, .c1 = Fp.one };
    const inf2: G2.Affine = .{ .x = both, .y = both, .infinity = true };
    const public = [_]Fr{ Fr.one, Fr.one };
    const odd: bn254.Groth16Proof = .{ .a = inf1, .b = inf2, .c = inf1 };
    const clean: bn254.Groth16Proof = .{ .a = G1.Affine.identity, .b = G2.Affine.identity, .c = G1.Affine.identity };
    const live: bn254.Groth16Proof = .{ .a = G1.Affine.generator, .b = G2.Affine.generator, .c = G1.Affine.generator };
    const got = try solidityCalldata(testing.allocator, odd, &public);
    defer testing.allocator.free(got);
    const want = try solidityCalldata(testing.allocator, clean, &public);
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, got);
    const other = try solidityCalldata(testing.allocator, live, &public);
    defer testing.allocator.free(other);
    try testing.expect(!std.mem.eql(u8, want, other)); // control: a live point is not written as zeros
    try testing.checkAllAllocationFailures(testing.allocator, calldataOnce, .{ live, @as([]const Fr, &public) });
}
