// SPDX-License-Identifier: MIT

//! Tests through the public API that the whole-module mutation audit of
//! 2026-12-02 found missing (each names what it pins). Expected values come
//! from the server's behaviour (SPEC.md, the recorded transcripts), never
//! from this module's own output.

const std = @import("std");
const testing = std.testing;
const pgtypes = @import("root.zig");

const Writer = std.Io.Writer;
const scalar = pgtypes.scalar;
const numeric = pgtypes.numeric;
const network = pgtypes.network;
const geometric = pgtypes.geometric;
const time = pgtypes.time;
const system = pgtypes.system;

fn expectBin(comptime f: anytype, v: anytype, want: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try f(&w, v);
    try testing.expectEqualSlices(u8, want, w.buffered());
}

fn expectErrAll(comptime f: anytype, comptime err: anyerror, cases: []const []const u8) !void {
    for (cases) |s| try testing.expectError(err, f(s));
}

// ── scalar ──────────────────────────────────────────────────────────────────

test "scalar: bool text is exactly t / f (lower case)" {
    try expectErrAll(scalar.bool_.decodeText, error.InvalidText, &.{ "T", "F", "", "true", "tt" });
    try testing.expectEqual(true, try scalar.bool_.decodeText("t"));
    try testing.expectEqual(false, try scalar.bool_.decodeText("f"));
}

test "scalar: integer text refuses ':' after the digits and a 10x overflow that must not be skipped" {
    try expectErrAll(scalar.int4.decodeText, error.InvalidText, &.{ "1:", ":", "12:3" });
    try expectErrAll(scalar.oid.decodeText, error.InvalidText, &.{ "1:", "-1", "-0" });
    // 100000 overflows int2 in the multiplication step (not in the addition).
    try expectErrAll(scalar.int2.decodeText, error.InvalidText, &.{ "100000", "700000", "-100000", "99999" });
    try expectErrAll(scalar.int8.decodeText, error.InvalidText, &.{"99999999999999999999"});
    try testing.expectEqual(@as(i16, -32768), try scalar.int2.decodeText("-32768"));
}

test "scalar: float text refuses what is not a number" {
    try expectErrAll(scalar.float8.decodeText, error.InvalidText, &.{ "1.2.3", "--1", "1e", "e", "", "inf", "0x1p3", "1_0" });
    try testing.expectEqual(@as(f64, 0), try scalar.float8.decodeText("0"));
    var buf: [32]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try scalar.float8.formatText(&w, 0.0);
    try testing.expectEqualStrings("0", w.buffered());
    w = .fixed(&buf);
    try scalar.float8.formatText(&w, -0.0);
    try testing.expectEqualStrings("-0", w.buffered());
    w = .fixed(&buf);
    try scalar.float8.formatText(&w, 1.5);
    try testing.expectEqualStrings("1.5", w.buffered());
}

test "scalar: name text is at most 63 bytes" {
    const long: [64]u8 = @splat('a');
    try testing.expectError(error.InvalidText, scalar.name.decodeText(&long));
    try testing.expectError(error.InvalidBinary, scalar.name.decodeBinary(&long));
    try testing.expectEqualStrings(long[0..63], try scalar.name.decodeText(long[0..63]));
}

test "scalar: \"char\" text" {
    // A single byte >= 0x80 never appears as one byte (the output is \ooo).
    try testing.expectError(error.InvalidText, scalar.char.decodeText("\x80"));
    try testing.expectError(error.InvalidText, scalar.char.decodeText("\xff"));
    // The escape needs its backslash and octal digits only.
    try expectErrAll(scalar.char.decodeText, error.InvalidText, &.{ "0200", "\\208", "\\288", "\\ 77", "\\/77", "\\2:0", "\\177", "\\400" });
    try testing.expectEqual(@as(u8, 0x80), try scalar.char.decodeText("\\200"));
    try testing.expectEqual(@as(u8, 0xff), try scalar.char.decodeText("\\377"));
    try testing.expectEqual(@as(u8, 0x7f), try scalar.char.decodeText("\x7f"));
}

test "scalar: bytea text input refusals" {
    const a = testing.allocator;
    // The escape form carries printable bytes only (0x20..0x7e), the rest as \ooo.
    for ([_][]const u8{ "\x1f", "\x7f", "\x80", "a\x1fb" }) |s|
        try testing.expectError(error.InvalidText, scalar.bytea.decodeText(a, s));
    for ([_][]const u8{ "\\208", "\\ 77", "\\/77", "\\2:0", "\\400", "\\12", "\\x0", "\\xz0", "\\x0z", "\\xg0", "\\x0g" }) |s|
        try testing.expectError(error.InvalidText, scalar.bytea.decodeText(a, s));
    // An error after some output was produced frees that output (testing allocator).
    try testing.expectError(error.InvalidText, scalar.bytea.decodeText(a, "ab\\zzz"));
    try testing.expectError(error.InvalidText, scalar.bytea.decodeText(a, "ab\\"));
    const ok = try scalar.bytea.decodeText(a, "a\\\\\\377 ~");
    defer a.free(ok);
    try testing.expectEqualSlices(u8, "a\\\xff ~", ok);
    const hex = try scalar.bytea.decodeText(a, "\\x00fFa0");
    defer a.free(hex);
    try testing.expectEqualSlices(u8, "\x00\xff\xa0", hex);
}

test "scalar: uuid text is 36 characters, lower-case hex, dashes at 8/13/18/23" {
    const good = "00112233-4455-6677-8899-aabbccddeeff";
    const v = try scalar.uuid.decodeText(good);
    try testing.expectEqualSlices(u8, "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff", &v);
    try expectErrAll(scalar.uuid.decodeText, error.InvalidText, &.{
        good ++ "0",
        good ++ "-",
        "",
        "0011223344556677-8899-aabbccddeeff",
        "00112233_4455-6677-8899-aabbccddeeff",
        "001122330" ++ "4455-6677-8899-aabbccddeeff",
        "00112233-4455-6677-8899" ++ "0aabbccddeeff",
        "A0112233-4455-6677-8899-aabbccddeeff",
        "0A112233-4455-6677-8899-aabbccddeeff",
        "0011G233-4455-6677-8899-aabbccddeeff",
        "00112G33-4455-6677-8899-aabbccddeeff",
        "00112233-4455-6677-8899-aabbccddeefG",
        "00112233-4455-6677-8899-aabbccddeeGf",
    });
}

test "scalar: pg_lsn text is %X/%08X, upper case, no leading zero in the high half" {
    try expectErrAll(scalar.pg_lsn.decodeText, error.InvalidText, &.{
        "/00000000",
        "123456789/00000000",
        "a/00000000",
        "0/0000000a",
        "g/00000000",
        "0/0000000g",
        "0/0",
        "0/000000000",
        "00/00000000",
        "0",
        "00000000",
        "A0000000A",
        "",
    });
    try testing.expectEqual(@as(u64, 0), try scalar.pg_lsn.decodeText("0/00000000"));
    try testing.expectEqual(@as(u64, (0x1 << 32) | 0xA), try scalar.pg_lsn.decodeText("1/0000000A"));
    try testing.expectEqual(@as(u64, 0xFFFFFFFF_FFFFFFFF), try scalar.pg_lsn.decodeText("FFFFFFFF/FFFFFFFF"));
}

test "scalar: tid text needs both parentheses" {
    try expectErrAll(scalar.tid.decodeText, error.InvalidText, &.{ "x1,2)", "(1,2x", "(1,2", "1,2)", "(1;2)", "(1,2" });
    const t = try scalar.tid.decodeText("(7,9)");
    try testing.expectEqual(@as(u32, 7), t.block);
    try testing.expectEqual(@as(u16, 9), t.offset);
}

test "scalar: bit string text refusal frees, binary masks the bits past the length" {
    try testing.expectError(error.InvalidText, scalar.bits.decodeText(testing.allocator, "01x"));
    try testing.expectError(error.InvalidText, scalar.bits.decodeText(testing.allocator, "0102"));
    // bits past `len` in the last byte are cleared on the wire (a 3-bit value 111).
    try expectBin(scalar.bits.encodeBinary, scalar.Bits{ .len = 3, .bytes = &.{0xff} }, "\x00\x00\x00\x03\xe0");
    try expectBin(scalar.bits.encodeBinary, scalar.Bits{ .len = 9, .bytes = &.{ 0xff, 0xff } }, "\x00\x00\x00\x09\xff\x80");
    try expectBin(scalar.bits.encodeBinary, scalar.Bits{ .len = 8, .bytes = &.{0xff} }, "\x00\x00\x00\x08\xff");
}

// ── system ──────────────────────────────────────────────────────────────────

test "system: int2vector binary refusals (flags, short header, negative count, element length)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const hdr = "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x15";
    // flags 2 (only 0 and 1 are valid)
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, "\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x15\x00\x00\x00\x00\x00\x00\x00\x00"));
    // flags 1 is accepted
    try testing.expectEqual(@as(usize, 0), (try system.int2vector.decodeBinary(a, "\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x15\x00\x00\x00\x00\x00\x00\x00\x00")).len);
    // one dimension but the header is cut before the lower bound
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, hdr));
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, hdr ++ "\x00\x00\x00\x00"));
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, hdr ++ "\x00\x00\x00\x00\x00\x00"));
    // negative element count
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, hdr ++ "\xff\xff\xff\xff\x00\x00\x00\x00"));
    // element length prefix 4 for an int2 (the total length is still consistent)
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, hdr ++ "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01"));
    // element length prefix -1 (NULL)
    try testing.expectError(error.InvalidBinary, system.int2vector.decodeBinary(a, hdr ++ "\x00\x00\x00\x01\x00\x00\x00\x00\xff\xff\xff\xff\x00\x01"));
}

test "system: pg_snapshot drops repeats and compacts the list; text has exactly three parts" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualSlices(u64, &.{ 12, 15 }, (try system.snapshot.decodeText(a, "10:20:12,12,15")).xip);
    try testing.expectEqualSlices(u64, &.{ 11, 12, 15, 17 }, (try system.snapshot.decodeText(a, "10:20:11,11,12,12,12,15,17,17")).xip);
    const bin = "\x00\x00\x00\x03" ++ "\x00\x00\x00\x00\x00\x00\x00\x0a" ++ "\x00\x00\x00\x00\x00\x00\x00\x14" ++
        "\x00\x00\x00\x00\x00\x00\x00\x0c" ++ "\x00\x00\x00\x00\x00\x00\x00\x0c" ++ "\x00\x00\x00\x00\x00\x00\x00\x0f";
    try testing.expectEqualSlices(u64, &.{ 12, 15 }, (try system.snapshot.decodeBinary(a, bin)).xip);
    for ([_][]const u8{ "10:20:12:13", "10:20::", "10:20:12:" }) |t|
        try testing.expectError(error.InvalidText, system.snapshot.decodeText(a, t));
}

// ── numeric ─────────────────────────────────────────────────────────────────

fn raw(comptime ds: []const u16) [ds.len * 2]u8 {
    var out: [ds.len * 2]u8 = undefined;
    for (ds, 0..) |d, i| std.mem.writeInt(u16, out[2 * i ..][0..2], d, .big);
    return out;
}

fn nm(sign: numeric.Sign, weight: i16, dscale: u16, comptime ds: []const u16) numeric.Numeric {
    const S = struct {
        const r = raw(ds);
    };
    return .{ .sign = sign, .weight = weight, .dscale = dscale, .raw = &S.r };
}

fn nbin(a: std.mem.Allocator, weight: i16, sign: u16, dscale: u16, comptime ds: []const u16) ![]u8 {
    const r = comptime raw(ds);
    const out = try a.alloc(u8, 8 + r.len);
    std.mem.writeInt(i16, out[0..2], ds.len, .big);
    std.mem.writeInt(i16, out[2..4], weight, .big);
    std.mem.writeInt(u16, out[4..6], sign, .big);
    std.mem.writeInt(u16, out[6..8], dscale, .big);
    @memcpy(out[8..], &r);
    return out;
}

fn expectDigits(n: numeric.Numeric, weight: i16, dscale: u16, comptime ds: []const u16) !void {
    const r = comptime raw(ds);
    try testing.expectEqual(weight, n.weight);
    try testing.expectEqual(dscale, n.dscale);
    try testing.expectEqualSlices(u8, &r, n.raw);
}

test "numeric: compare ignores leading and trailing zero digits and the display scale" {
    const O = std.math.Order;
    // 5 spelled with a leading zero digit and as [5, 0] (5.0000).
    try testing.expectEqual(O.eq, numeric.compare(nm(.pos, 1, 0, &.{ 0, 5 }), nm(.pos, 0, 0, &.{5})));
    try testing.expectEqual(O.eq, numeric.compare(nm(.pos, 0, 4, &.{ 5, 0 }), nm(.pos, 0, 0, &.{5})));
    try testing.expectEqual(O.eq, numeric.compare(nm(.pos, 0, 0, &.{5}), nm(.pos, 0, 4, &.{ 5, 0 })));
    try testing.expectEqual(O.eq, numeric.compare(nm(.pos, 2, 0, &.{ 0, 0, 5 }), nm(.pos, 0, 0, &.{5})));
    // zero equals zero whatever the weight, sign or spelling
    try testing.expectEqual(O.eq, numeric.compare(nm(.pos, 3, 0, &.{}), nm(.pos, 0, 0, &.{})));
    try testing.expectEqual(O.eq, numeric.compare(nm(.neg, 3, 0, &.{}), nm(.pos, 0, 2, &.{0})));
    // the second digit decides
    try testing.expectEqual(O.lt, numeric.compare(nm(.pos, 1, 0, &.{ 1, 2 }), nm(.pos, 1, 0, &.{ 1, 3 })));
    try testing.expectEqual(O.gt, numeric.compare(nm(.pos, 1, 0, &.{ 1, 3 }), nm(.pos, 1, 0, &.{ 1, 2 })));
    // a prefix is smaller
    try testing.expectEqual(O.lt, numeric.compare(nm(.pos, 0, 0, &.{1}), nm(.pos, 0, 8, &.{ 1, 2 })));
    try testing.expectEqual(O.gt, numeric.compare(nm(.pos, 0, 8, &.{ 1, 2 }), nm(.pos, 0, 0, &.{1})));
    try testing.expectEqual(O.gt, numeric.compare(nm(.neg, 0, 0, &.{1}), nm(.neg, 0, 8, &.{ 1, 2 })));
    // NaN is above +Infinity, which is above every finite value
    try testing.expectEqual(O.gt, numeric.compare(nm(.nan, 0, 0, &.{}), nm(.pinf, 0, 0x20, &.{})));
    try testing.expectEqual(O.lt, numeric.compare(nm(.pinf, 0, 0x20, &.{}), nm(.nan, 0, 0, &.{})));
    try testing.expectEqual(O.eq, numeric.compare(nm(.nan, 0, 0, &.{}), nm(.nan, 0, 0, &.{})));
}

test "numeric: binary receive normalises like the server" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // trailing bytes after the digits
    try testing.expectError(error.InvalidBinary, numeric.numeric.decodeBinary(a, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"));
    try testing.expectError(error.InvalidBinary, numeric.numeric.decodeBinary(a, "\x00\x01\x00\x00\x00\x00\x00\x00"));
    // digits past dscale are cut: 1.12345678 at dscale 6 is 1.123456
    var n = try numeric.numeric.decodeBinary(a, try nbin(a, 0, 0, 6, &.{ 1, 1234, 5678 }));
    try expectDigits(n, 0, 6, &.{ 1, 1234, 5600 });
    // 1.1234 at dscale 3 is 1.123
    n = try numeric.numeric.decodeBinary(a, try nbin(a, 0, 0, 3, &.{ 1, 1234 }));
    try expectDigits(n, 0, 3, &.{ 1, 1230 });
    // the cut empties the last digit: 5.0123 at dscale 1 is 5.0
    n = try numeric.numeric.decodeBinary(a, try nbin(a, 0, 0, 1, &.{ 5, 123 }));
    try expectDigits(n, 0, 1, &.{5});
    // a trailing zero digit is dropped
    n = try numeric.numeric.decodeBinary(a, try nbin(a, 0, 0, 4, &.{ 5, 0 }));
    try expectDigits(n, 0, 4, &.{5});
    // a leading zero digit is dropped (weight follows) and the cut is applied to the kept digit
    n = try numeric.numeric.decodeBinary(a, try nbin(a, 1, 0, 3, &.{ 0, 5, 1234 }));
    try expectDigits(n, 0, 3, &.{ 5, 1230 });
    // a zero is positive with weight 0 and keeps its dscale
    n = try numeric.numeric.decodeBinary(a, try nbin(a, 3, 0x4000, 2, &.{ 0, 0 }));
    try testing.expectEqual(numeric.Sign.pos, n.sign);
    try expectDigits(n, 0, 2, &.{});
    n = try numeric.numeric.decodeBinary(a, try nbin(a, 0, 0x4000, 0, &.{ 0, 5 }));
    try testing.expectEqual(numeric.Sign.pos, n.sign);
    try expectDigits(n, 0, 0, &.{});
}

test "numeric: text input refusals and the zero's sign" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "1:", ":", "1.:", "1.-", "1./", "-", ".5", "1.", "01", "1e5", "+1" }) |s|
        try testing.expectError(error.InvalidText, numeric.numeric.decodeText(a, s));
    // dscale is 14 bits: 16383 fractional digits are the most
    const frac = try a.alloc(u8, 2 + 16384);
    @memset(frac, '0');
    frac[1] = '.';
    try testing.expectError(error.InvalidText, numeric.numeric.decodeText(a, frac));
    const n = try numeric.numeric.decodeText(a, frac[0 .. frac.len - 1]);
    try testing.expectEqual(@as(u16, 16383), n.dscale);
    // "-0.00" is a positive zero
    const z = try numeric.numeric.decodeText(a, "-0.00");
    try testing.expectEqual(numeric.Sign.pos, z.sign);
    try expectDigits(z, 0, 2, &.{});
}

test "numeric: text decode frees its scratch groups" {
    const n = try numeric.numeric.decodeText(testing.allocator, "12345.5");
    defer testing.allocator.free(n.raw);
    try expectDigits(n, 1, 1, &.{ 1, 2345, 5000 });
}

fn fmt(n: numeric.Numeric, buf: []u8) ![]const u8 {
    var w: Writer = .fixed(buf);
    try numeric.numeric.formatText(&w, n);
    return w.buffered();
}

test "numeric: formatText of unnormalised digits and of values that hide in the scale" {
    var buf: [64]u8 = undefined;
    // a leading zero digit group prints nothing
    try testing.expectEqualStrings("5", try fmt(nm(.pos, 1, 0, &.{ 0, 5 }), &buf));
    try testing.expectEqualStrings("50006", try fmt(nm(.pos, 1, 0, &.{ 5, 6 }), &buf));
    // the sign of a value that is zero at its scale is not printed
    try testing.expectEqualStrings("0", try fmt(nm(.neg, 0, 0, &.{ 0, 5 }), &buf));
    try testing.expectEqualStrings("0.0000", try fmt(nm(.neg, -2, 4, &.{5000}), &buf));
    try testing.expectEqualStrings("0.0000", try fmt(nm(.neg, -3, 4, &.{5000}), &buf));
    try testing.expectEqualStrings("0.000000", try fmt(nm(.neg, -2, 6, &.{12}), &buf));
    try testing.expectEqualStrings("0.00", try fmt(nm(.neg, 0, 2, &.{}), &buf));
    // but a visible digit keeps it
    try testing.expectEqualStrings("-0.00000012", try fmt(nm(.neg, -2, 8, &.{12}), &buf));
    try testing.expectEqualStrings("-5", try fmt(nm(.neg, 0, 0, &.{5}), &buf));
    try testing.expectEqualStrings("-0.5", try fmt(nm(.neg, -1, 1, &.{5000}), &buf));
}

test "numeric: money text has two decimals and a sign only below zero" {
    var buf: [64]u8 = undefined;
    for ([_]struct { i64, []const u8 }{ .{ 0, "0.00" }, .{ 5, "0.05" }, .{ 12345, "123.45" }, .{ -12345, "-123.45" }, .{ -5, "-0.05" }, .{ 100, "1.00" } }) |c| {
        var w: Writer = .fixed(&buf);
        try numeric.money.formatText(&w, c[0]);
        try testing.expectEqualStrings(c[1], w.buffered());
    }
}

// ── network ─────────────────────────────────────────────────────────────────

test "network: inet/cidr binary length and host bits" {
    // 6 bytes for a 4-byte address, and one byte too many
    try testing.expectError(error.InvalidBinary, network.inet.decodeBinary("\x02\x20\x00\x04\xc0\xa8"));
    try testing.expectError(error.InvalidBinary, network.inet.decodeBinary("\x02\x20\x00\x04\xc0\xa8\x01\x05\x00"));
    try testing.expectError(error.InvalidBinary, network.cidr.decodeBinary("\x02\x20\x01\x04\xc0\xa8\x01"));
    // cidr: no bit set to the right of the mask
    try testing.expectError(error.InvalidBinary, network.cidr.decodeBinary("\x02\x1f\x01\x04\x0a\x00\x00\x01")); // 10.0.0.1/31
    _ = try network.cidr.decodeBinary("\x02\x1f\x01\x04\x0a\x00\x00\x02"); // 10.0.0.2/31
    _ = try network.cidr.decodeBinary("\x02\x1c\x01\x04\x0a\x00\x00\x10"); // 10.0.0.16/28
    try testing.expectError(error.InvalidBinary, network.cidr.decodeBinary("\x02\x1c\x01\x04\x0a\x00\x00\x18")); // 10.0.0.24/28
    try testing.expectError(error.InvalidBinary, network.cidr.decodeBinary("\x02\x19\x01\x04\x0a\x00\x00\x40")); // 10.0.0.64/25
    _ = try network.cidr.decodeBinary("\x02\x19\x01\x04\x0a\x00\x00\x80"); // 10.0.0.128/25
    try testing.expectError(error.InvalidBinary, network.cidr.decodeBinary("\x02\x08\x01\x04\x0a\x00\x00\x00\x00")); // length
    try testing.expectError(error.InvalidBinary, network.cidr.decodeBinary("\x02\x08\x01\x04\x0a\x01\x00\x00")); // 10.1.0.0/8
    _ = try network.cidr.decodeBinary("\x02\x08\x01\x04\x0a\x00\x00\x00");
    // text: the same rule
    try testing.expectError(error.InvalidText, network.cidr.decodeText("10.0.0.1/31"));
    try testing.expectError(error.InvalidText, network.cidr.decodeText("10.0.0.64/25"));
    try testing.expectError(error.InvalidText, network.cidr.decodeText("10.0.0.24/28"));
    _ = try network.cidr.decodeText("10.0.0.16/28");
    _ = try network.cidr.decodeText("10.0.0.2/31");
}

test "network: an IPv6 address with only the 14th byte set prints as ::a.b.c.d" {
    var buf: [64]u8 = undefined;
    // Observed (PG 19, 2026-12-02): '::0.1.0.0'::inet::text is ::0.1.0.0, while
    // '::0.0.1.2' is ::102 and '::2' is ::2 (dotted only when word 6 is non-zero).
    const v = try network.inet.decodeBinary("\x03\x80\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00");
    var w: Writer = .fixed(&buf);
    try network.formatText(&w, v);
    try testing.expectEqualStrings("::0.1.0.0", w.buffered());
}

test "network: mac text is lower-case hex pairs separated by ':' and nothing else" {
    try expectErrAll(network.macaddr.decodeText, error.InvalidText, &.{
        "01:02:03:04:05:06:",
        "01:02:03:04:05:060",
        "01x02:03:04:05:06",
        "A1:02:03:04:05:06",
        "0A:02:03:04:05:06",
        "01:02:03:04:05:0G",
        "01:02:03:04:05",
        "",
    });
    try expectErrAll(network.macaddr8.decodeText, error.InvalidText, &.{
        "01:02:03:04:05:06:07:080",
        "01:02:03:04:05:06:07:08:",
        "01:02x03:04:05:06:07:08",
        "A1:02:03:04:05:06:07:08",
        "01:0A:03:04:05:06:07:08",
    });
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04\x05\x06", &(try network.macaddr.decodeText("01:02:03:04:05:06")));
}

// ── geometric ───────────────────────────────────────────────────────────────

fn pts4() [32]u8 {
    return f64be(1) ++ f64be(1) ++ f64be(1) ++ f64be(1);
}

fn f64be(x: f64) [8]u8 {
    var out: [8]u8 = undefined;
    std.mem.writeInt(u64, &out, @bitCast(x), .big);
    return out;
}

test "geometric: a line needs A or B above 1e-6; sizes are exact; box text is reordered" {
    // |x| <= 1e-6 counts as zero, 5e-7 too, 2e-6 does not
    try testing.expectError(error.InvalidBinary, geometric.line.decodeBinary(&(f64be(1e-6) ++ f64be(0) ++ f64be(1))));
    try testing.expectError(error.InvalidBinary, geometric.line.decodeBinary(&(f64be(0) ++ f64be(-1e-6) ++ f64be(1))));
    try testing.expectError(error.InvalidBinary, geometric.line.decodeBinary(&(f64be(5e-7) ++ f64be(0) ++ f64be(1))));
    _ = try geometric.line.decodeBinary(&(f64be(2e-6) ++ f64be(0) ++ f64be(1)));
    try testing.expectError(error.InvalidText, geometric.line.decodeText("{5e-07,0,1}"));
    try testing.expectError(error.InvalidText, geometric.line.decodeText("{1e-06,1e-06,1}"));
    _ = try geometric.line.decodeText("{2e-06,0,1}");
    // exact sizes
    try testing.expectError(error.InvalidBinary, geometric.line.decodeBinary(&(f64be(1) ++ f64be(1) ++ f64be(1) ++ [_]u8{0})));
    try testing.expectError(error.InvalidBinary, geometric.lseg.decodeBinary(&(pts4() ++ [_]u8{0})));
    _ = try geometric.lseg.decodeBinary(&(pts4()));
    try testing.expectError(error.InvalidText, geometric.lseg.decodeText("[(0,0),(1,1)]x"));
    // box text: both coordinates are reordered
    const b = try geometric.box.decodeText("(0,0),(2,3)");
    try testing.expectEqual(@as(f64, 2), b.high.x);
    try testing.expectEqual(@as(f64, 3), b.high.y);
    try testing.expectEqual(@as(f64, 0), b.low.x);
    try testing.expectEqual(@as(f64, 0), b.low.y);
    const b2 = try geometric.box.decodeText("(1,1),(2,3)");
    try testing.expectEqual(@as(f64, 3), b2.high.y);
    try testing.expectEqual(@as(f64, 1), b2.low.y);
    try testing.expectEqual(@as(f64, 2), b2.high.x);
    // a path must start with ( or [
    try testing.expectError(error.InvalidText, geometric.path.decodeText(testing.allocator, "x(0,0))"));
    try testing.expectError(error.InvalidText, geometric.path.decodeText(testing.allocator, "{(0,0)}"));
}

// ── time ────────────────────────────────────────────────────────────────────

const ts_min: i64 = -211813488000000000; // 4714-11-24 00:00:00 BC
const ts_end: i64 = 9223371331200000000; // 294277-01-01 00:00:00
const date_min: i32 = -2451545; // 4714-11-24 BC
const date_end: i32 = 2145031949; // 5874898-01-01
const Parts = @TypeOf(time.timestampToParts(0).?);

fn parts(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32, ns: u32, off: ?i32) Parts {
    return .{ .year = year, .month = month, .day = day, .hour = hour, .minute = minute, .second = second, .nanosecond = ns, .off_min = off };
}

test "time: unix conversion and its range" {
    try testing.expectEqual(@as(?i64, null), time.toUnixMicros(time.ts_infinity));
    try testing.expectEqual(@as(?i64, null), time.toUnixMicros(time.ts_neg_infinity));
    try testing.expectEqual(@as(?i64, 946_684_800_000_000), time.toUnixMicros(0));
    try testing.expectEqual(@as(?i64, 946_684_800_000_000 - 1), time.toUnixMicros(-1));
    try testing.expectEqual(@as(?i64, 0), time.fromUnixMicros(946_684_800_000_000));
    try testing.expectEqual(@as(?i64, null), time.fromUnixMicros(std.math.minInt(i64)));
    try testing.expectEqual(@as(?i64, ts_min), time.fromUnixMicros(ts_min + 946_684_800_000_000));
    try testing.expectEqual(@as(?i64, null), time.fromUnixMicros(ts_min - 1 + 946_684_800_000_000));
}

test "time: timestamp to calendar parts" {
    try testing.expectEqual(@as(?Parts, null), time.timestampToParts(time.ts_infinity));
    try testing.expectEqual(@as(?Parts, null), time.timestampToParts(time.ts_neg_infinity));
    // 2000-01-02 13:47:29.123456
    var p = time.timestampToParts(136_049_123_456).?;
    try testing.expectEqual(@as(i32, 2000), p.year);
    try testing.expectEqual(@as(u32, 1), p.month);
    try testing.expectEqual(@as(u32, 2), p.day);
    try testing.expectEqual(@as(u32, 13), p.hour);
    try testing.expectEqual(@as(u32, 47), p.minute);
    try testing.expectEqual(@as(u32, 29), p.second);
    try testing.expectEqual(@as(u32, 123_456_000), p.nanosecond);
    // one microsecond before 2000-01-01
    p = time.timestampToParts(-1).?;
    try testing.expectEqual(@as(i32, 1999), p.year);
    try testing.expectEqual(@as(u32, 12), p.month);
    try testing.expectEqual(@as(u32, 31), p.day);
    try testing.expectEqual(@as(u32, 23), p.hour);
    try testing.expectEqual(@as(u32, 59), p.minute);
    try testing.expectEqual(@as(u32, 59), p.second);
    try testing.expectEqual(@as(u32, 999_999_000), p.nanosecond);
    p = time.timestampToParts(86_399_999_999).?;
    try testing.expectEqual(@as(u32, 1), p.day);
    try testing.expectEqual(@as(u32, 23), p.hour);
    try testing.expectEqual(@as(u32, 59), p.minute);
    try testing.expectEqual(@as(u32, 59), p.second);
}

test "time: calendar parts to timestamp" {
    try testing.expectEqual(@as(?i64, 0), time.partsToTimestamp(parts(2000, 1, 1, 0, 0, 0, 0, null)));
    // the nanoseconds past the microsecond are cut
    try testing.expectEqual(@as(?i64, 136_049_123_456), time.partsToTimestamp(parts(2000, 1, 2, 13, 47, 29, 123_456_789, null)));
    try testing.expectEqual(@as(?i64, 1_500_000), time.partsToTimestamp(parts(2000, 1, 1, 0, 0, 1, 500_000_000, null)));
    try testing.expectEqual(@as(?i64, 1_000_000 * 3600), time.partsToTimestamp(parts(2000, 1, 1, 1, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i64, 1_000_000 * 60), time.partsToTimestamp(parts(2000, 1, 1, 0, 1, 0, 0, null)));
    try testing.expectEqual(@as(?i64, 1_000_000), time.partsToTimestamp(parts(2000, 1, 1, 0, 0, 1, 0, null)));
    // an offset (east of UTC) is subtracted
    try testing.expectEqual(@as(?i64, 0), time.partsToTimestamp(parts(2000, 1, 1, 5, 30, 0, 0, 330)));
    try testing.expectEqual(@as(?i64, 0), time.partsToTimestamp(parts(1999, 12, 31, 20, 0, 0, 0, -240)));
    // invalid parts and out-of-range years
    try testing.expectEqual(@as(?i64, null), time.partsToTimestamp(parts(2000, 13, 1, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i64, null), time.partsToTimestamp(parts(2000, 2, 30, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i64, null), time.partsToTimestamp(parts(1_000_000, 1, 1, 0, 0, 0, 0, null)));
    // the range ends
    try testing.expectEqual(@as(?i64, ts_min), time.partsToTimestamp(parts(-4713, 11, 24, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i64, null), time.partsToTimestamp(parts(-4713, 11, 23, 23, 59, 59, 999_999_000, null)));
    try testing.expectEqual(@as(?i64, ts_end - 1), time.partsToTimestamp(parts(294276, 12, 31, 23, 59, 59, 999_999_999, null)));
    try testing.expectEqual(@as(?i64, null), time.partsToTimestamp(parts(294277, 1, 1, 0, 0, 0, 0, null)));
}

test "time: date and calendar parts" {
    try testing.expectEqual(@as(?Parts, null), time.dateToParts(time.date_infinity));
    try testing.expectEqual(@as(?Parts, null), time.dateToParts(time.date_neg_infinity));
    var p = time.dateToParts(0).?;
    try testing.expectEqual(@as(i32, 2000), p.year);
    try testing.expectEqual(@as(u32, 1), p.month);
    try testing.expectEqual(@as(u32, 1), p.day);
    p = time.dateToParts(date_min).?;
    try testing.expectEqual(@as(i32, -4713), p.year);
    try testing.expectEqual(@as(u32, 11), p.month);
    try testing.expectEqual(@as(u32, 24), p.day);
    p = time.dateToParts(date_end - 1).?;
    try testing.expectEqual(@as(i32, 5874897), p.year);
    try testing.expectEqual(@as(u32, 12), p.month);
    try testing.expectEqual(@as(u32, 31), p.day);
    try testing.expectEqual(@as(?i32, 0), time.partsToDate(parts(2000, 1, 1, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i32, date_min), time.partsToDate(parts(-4713, 11, 24, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i32, null), time.partsToDate(parts(-4713, 11, 23, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i32, date_end - 1), time.partsToDate(parts(5874897, 12, 31, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i32, null), time.partsToDate(parts(5874898, 1, 1, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i32, null), time.partsToDate(parts(2000, 2, 30, 0, 0, 0, 0, null)));
    try testing.expectEqual(@as(?i32, null), time.partsToDate(parts(2000, 13, 1, 0, 0, 0, 0, null)));
}

test "time: Interval.eql compares every field" {
    const a: time.Interval = .{ .micros = 1, .days = 2, .months = 3 };
    try testing.expect(a.eql(a));
    try testing.expect(!a.eql(.{ .micros = 2, .days = 2, .months = 3 }));
    try testing.expect(!a.eql(.{ .micros = 1, .days = 3, .months = 3 }));
    try testing.expect(!a.eql(.{ .micros = 1, .days = 2, .months = 4 }));
}

test "time: binary ranges" {
    var buf: [12]u8 = undefined;
    // timestamp: ts_end is the first invalid value
    std.mem.writeInt(i64, buf[0..8], ts_end, .big);
    try testing.expectError(error.InvalidBinary, time.timestamp.decodeBinary(buf[0..8]));
    try testing.expectError(error.InvalidBinary, time.timestamptz.decodeBinary(buf[0..8]));
    std.mem.writeInt(i64, buf[0..8], ts_end - 1, .big);
    try testing.expectEqual(ts_end - 1, try time.timestamp.decodeBinary(buf[0..8]));
    std.mem.writeInt(i64, buf[0..8], ts_min, .big);
    try testing.expectEqual(ts_min, try time.timestamp.decodeBinary(buf[0..8]));
    std.mem.writeInt(i64, buf[0..8], ts_min - 1, .big);
    try testing.expectError(error.InvalidBinary, time.timestamp.decodeBinary(buf[0..8]));
    // timetz: 12 bytes exactly, zone within +-15:59
    std.mem.writeInt(i64, buf[0..8], 0, .big);
    std.mem.writeInt(i32, buf[8..12], 57540, .big);
    _ = try time.timetz.decodeBinary(buf[0..12]);
    std.mem.writeInt(i32, buf[8..12], 57541, .big);
    try testing.expectError(error.InvalidBinary, time.timetz.decodeBinary(buf[0..12]));
    std.mem.writeInt(i32, buf[8..12], -57540, .big);
    _ = try time.timetz.decodeBinary(buf[0..12]);
    std.mem.writeInt(i32, buf[8..12], -57541, .big);
    try testing.expectError(error.InvalidBinary, time.timetz.decodeBinary(buf[0..12]));
    std.mem.writeInt(i32, buf[8..12], 0, .big);
    try testing.expectError(error.InvalidBinary, time.timetz.decodeBinary(buf[0..11]));
    var long: [13]u8 = @splat(0);
    try testing.expectError(error.InvalidBinary, time.timetz.decodeBinary(&long));
}

test "time: time and timetz text refusals" {
    try testing.expectEqual(@as(i64, 86_400_000_000), try time.time.decodeText("24:00:00"));
    try expectErrAll(time.time.decodeText, error.InvalidText, &.{ "24:00:00.000001", "24:00:01", "00:00:00.100000", "0:00:00", "00:00:00x" });
    try expectErrAll(time.timetz.decodeText, error.InvalidText, &.{
        "24:00:00.000001+00",
        "00:00:00-15:59:01",
        "00:00:00+15:59:01",
        "00:00:00+16",
        "00:00:00+05:00",
        "00:00:00+5",
        "00:00:00+00x",
        "00:00:00",
    });
    const e = try time.timetz.decodeText("00:00:00+15:59");
    try testing.expectEqual(@as(i32, -57540), e.zone);
    const w = try time.timetz.decodeText("00:00:00-15:59");
    try testing.expectEqual(@as(i32, 57540), w.zone);
}

test "time: date text refusals" {
    try expectErrAll(time.date.decodeText, error.InvalidText, &.{ "2000-01", "2000-01-", "2000", "2000-01-01x", "2000-1-01", "2000-02-30", "5874898-01-01", "4714-11-23 BC" });
    try testing.expectEqual(date_min, try time.date.decodeText("4714-11-24 BC"));
    try testing.expectEqual(date_end - 1, try time.date.decodeText("5874897-12-31"));
}

test "time: timestamp text is canonical" {
    try expectErrAll(time.timestamp.decodeText, error.InvalidText, &.{
        "2000-01-01 00:00:00.100000",
        "2000-01-01 00:00:00.000000",
        "2000-01-01 00:00:00x",
        "2000-01-01 24:00:00",
        "2000-01-01  00:00:00",
        "2294277-01-01 00:00:00",
    });
    try testing.expectEqual(ts_min, try time.timestamp.decodeText("4714-11-24 00:00:00 BC"));
}

test "time: timestamptz text is read leniently only where the server's output allows it" {
    // timestamptz has no canonical re-check, so each refusal below is the reader's own.
    try expectErrAll(time.timestamptz.decodeText, error.InvalidText, &.{
        // trailing and wrong separators
        "2000-01-01 00:00:00+00x",
        "2000-01-01 00:00:00+00 BCx",
        "2000x01-01 00:00:00+00",
        "2000-01x01 00:00:00+00",
        "2000-01-01x00:00:00+00",
        "2000-01-01 00x00:00+00",
        "2000-01-01 00:00x00+00",
        "2000-01",
        "2000-01-01",
        "2000-01-01 00:00:00",
        // digit counts
        "2000-1-01 00:00:00+00",
        "2000-01-1 00:00:00+00",
        "2000-01-01 00:0:00+00",
        "2000-01-01 00:00:0+00",
        "2000-01-01 0:00:00+00",
        "2000-01-01 0000000000000000000:00:00+00",
        "2000-01-01 00000000000000000000:00:00+00",
        "200-01-01 00:00:00+00",
        "02000-01-01 00:00:00+00",
        "0000-01-01 00:00:00+00",
        // field ranges
        "2000-01-00 00:00:00+00",
        "2000-00-01 00:00:00+00",
        "2000-13-01 00:00:00+00",
        "2000-02-30 00:00:00+00",
        "2001-02-29 00:00:00+00",
        "1900-02-29 00:00:00+00",
        "2000-01-01 00:60:00+00",
        "2000-01-01 00:00:60+00",
        "2000-01-01 24:00:00+00",
        "2000-01-01 99999999999:00:00+00",
        // offsets
        "2000-01-01 00:00:0005",
        "2000-01-01 00:00:00+05:60",
        "2000-01-01 00:00:00+05:00:60",
        "2000-01-01 00:00:00+0",
        // huge years and the range ends
        "2147483648-01-01 00:00:00+00",
        "2147483647-01-01 00:00:00+00",
        "1000000-01-01 00:00:00+00",
        "294277-01-09 23:59:59.999999+00",
        "294277-01-08 23:59:59-15:59",
        "294277-01-01 00:00:00+00",
        "4714-11-23 00:00:00+00 BC",
    });
    try testing.expectEqual(ts_min, try time.timestamptz.decodeText("4714-11-24 00:00:00+00 BC"));
    try testing.expectEqual(ts_end - 1, try time.timestamptz.decodeText("294276-12-31 23:59:59.999999+00"));
    try testing.expectEqual(@as(i64, 0), try time.timestamptz.decodeText("2000-01-01 05:30:00+05:30"));
    try testing.expectEqual(@as(i64, 0), try time.timestamptz.decodeText("2000-01-01 05:30:15+05:30:15"));
}

test "time: interval text refusals" {
    try expectErrAll(time.interval.decodeText, error.InvalidText, &.{
        "2562047789:00:00",
        "",
        "1",
        "x day",
        "1 fortnight",
        "1 day 1 year",
        "1 day 2 days",
        "01:00:00 02:00:00",
        "2147483648 days",
        "178956971 years",
        "1 year 2147483647 mons",
        "9223372036854775807 years",
    });
    const v = try time.interval.decodeText("2562047788:00:54.775807");
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), v.micros);
}
