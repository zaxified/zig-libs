// SPDX-License-Identifier: MIT

//! numeric and money.
//!
//! numeric's binary form: `ndigits` (i16), `weight` (i16, the power of 10000
//! of the first digit), `sign` (u16: 0x0000 positive, 0x4000 negative, 0xC000
//! NaN, 0xD000 +Infinity, 0xF000 -Infinity), `dscale` (u16, the number of
//! decimal digits after the point), then `ndigits` base-10000 digits (u16
//! each, 0..9999). The value is kept in that form (`Numeric`), exact at any
//! size; conversion to `decimal` comes with the row mapping (P3.e).
//!
//! money is an int8 count of the locale's smallest unit. Its text form
//! depends on `lc_monetary` (`$1,000.50` under en_US), so only the binary
//! form is read; `formatText` writes the plain number with two decimals,
//! which is NOT the server's text.

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const Error = scalar.Error;

pub const Sign = enum(u16) {
    pos = 0x0000,
    neg = 0x4000,
    nan = 0xC000,
    pinf = 0xD000,
    ninf = 0xF000,
};

/// The dscale field the server sends with ±Infinity (observed: 0x20); NaN
/// carries 0.
const inf_dscale: u16 = 0x20;
/// dscale's valid bits.
const dscale_mask: u16 = 0x3FFF;

pub const Numeric = struct {
    sign: Sign,
    weight: i16,
    dscale: u16,
    /// The base-10000 digits, big-endian u16 each (`digit(i)`).
    raw: []const u8,

    pub fn ndigits(n: Numeric) usize {
        return n.raw.len / 2;
    }

    pub fn digit(n: Numeric, i: usize) u16 {
        return std.mem.readInt(u16, n.raw[2 * i ..][0..2], .big);
    }

    pub fn isSpecial(n: Numeric) bool {
        return n.sign == .nan or n.sign == .pinf or n.sign == .ninf;
    }

    /// The digits without leading and trailing zero digits, and the weight
    /// of the first one.
    fn trimmed(n: Numeric) struct { first: usize, last: usize, weight: i32 } {
        var first: usize = 0;
        var last = n.ndigits();
        while (first < last and n.digit(first) == 0) first += 1;
        while (last > first and n.digit(last - 1) == 0) last -= 1;
        return .{ .first = first, .last = last, .weight = @as(i32, n.weight) - @as(i32, @intCast(first)) };
    }
};

/// The server's numeric order: -Infinity < finite values < Infinity < NaN
/// (NaN equals NaN); the display scale does not matter.
pub fn compare(a: Numeric, b: Numeric) std.math.Order {
    const ra = rank(a);
    const rb = rank(b);
    if (ra != rb) return std.math.order(ra, rb);
    if (ra != 1) return .eq;
    const ta = a.trimmed();
    const tb = b.trimmed();
    const za = ta.first == ta.last;
    const zb = tb.first == tb.last;
    const sa: i2 = if (za) 0 else if (a.sign == .neg) -1 else 1;
    const sb: i2 = if (zb) 0 else if (b.sign == .neg) -1 else 1;
    if (sa != sb) return std.math.order(sa, sb);
    if (sa == 0) return .eq;
    const mag = magnitude: {
        if (ta.weight != tb.weight) break :magnitude std.math.order(ta.weight, tb.weight);
        var i: usize = 0;
        while (true) : (i += 1) {
            const ea = ta.first + i >= ta.last;
            const eb = tb.first + i >= tb.last;
            if (ea or eb) break :magnitude std.math.order(@intFromBool(!ea), @intFromBool(!eb));
            const o = std.math.order(a.digit(ta.first + i), b.digit(tb.first + i));
            if (o != .eq) break :magnitude o;
        }
    };
    return if (sa < 0) mag.invert() else mag;
}

fn rank(n: Numeric) u2 {
    return switch (n.sign) {
        .ninf => 0,
        .pos, .neg => 1,
        .pinf => 2,
        .nan => 3,
    };
}

pub const numeric = struct {
    /// Read as the server stores a received numeric (observed: a binary
    /// COPY of 1.5 with dscale 0 reads back as 1, equal to 1): digits past
    /// dscale are cut, leading and trailing zero digits dropped, and a zero
    /// is positive with weight 0. The digits are `b`'s unless the cut ends
    /// inside a digit; then they go into memory from `gpa`.
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!Numeric {
        return normalised(gpa, try decodeRaw(b));
    }

    fn decodeRaw(b: []const u8) Error!Numeric {
        if (b.len < 8) return error.InvalidBinary;
        const nd = std.mem.readInt(i16, b[0..2], .big);
        const weight = std.mem.readInt(i16, b[2..4], .big);
        const sign_raw = std.mem.readInt(u16, b[4..6], .big);
        const dscale = std.mem.readInt(u16, b[6..8], .big);
        if (nd < 0) return error.InvalidBinary;
        const sign = std.enums.fromInt(Sign, sign_raw) orelse return error.InvalidBinary;
        if (b.len != 8 + 2 * @as(usize, @intCast(nd))) return error.InvalidBinary;
        if (dscale & ~dscale_mask != 0) return error.InvalidBinary;
        const n: Numeric = .{ .sign = sign, .weight = weight, .dscale = dscale, .raw = b[8..] };
        for (0..n.ndigits()) |i| if (n.digit(i) > 9999) return error.InvalidBinary;
        return n;
    }

    fn normalised(gpa: Allocator, n: Numeric) (Error || Allocator.Error)!Numeric {
        if (n.isSpecial()) return n;
        var last = n.ndigits();
        // The last digit kept, when the cut ends inside it.
        var cut: ?u16 = null;
        for (0..last) |i| {
            // Fractional group k (1 = the first after the point) holds the
            // decimal places 4k-3 .. 4k.
            const k = @as(i32, @intCast(i)) - n.weight;
            if (k < 1) continue;
            const before = 4 * (k - 1);
            if (before >= n.dscale) {
                last = i;
                break;
            }
            const keep = @as(i32, n.dscale) - before;
            if (keep < 4) {
                const unit = std.math.pow(u16, 10, @intCast(4 - keep));
                const d = n.digit(i);
                if (d % unit != 0) cut = d - d % unit;
                last = i + 1;
                break;
            }
        }
        const lastDigit = struct {
            fn f(m: Numeric, c: ?u16, l: usize, i: usize) u16 {
                return if (c != null and i == l - 1) c.? else m.digit(i);
            }
        }.f;
        var first: usize = 0;
        while (first < last and lastDigit(n, cut, last, first) == 0) first += 1;
        var end = last;
        while (end > first and lastDigit(n, cut, last, end - 1) == 0) end -= 1;
        if (first == end) return .{ .sign = .pos, .weight = 0, .dscale = n.dscale, .raw = &.{} };
        const weight = std.math.cast(i16, @as(i32, n.weight) - @as(i32, @intCast(first))) orelse return error.InvalidBinary;
        if (cut == null or end < last) return .{ .sign = n.sign, .weight = weight, .dscale = n.dscale, .raw = n.raw[2 * first .. 2 * end] };
        const raw = try gpa.dupe(u8, n.raw[2 * first .. 2 * end]);
        std.mem.writeInt(u16, raw[raw.len - 2 ..][0..2], cut.?, .big);
        return .{ .sign = n.sign, .weight = weight, .dscale = n.dscale, .raw = raw };
    }

    /// The server's output: `NaN`, `Infinity`, `-Infinity`, or `-?d+(.d+)?`.
    /// The digits go into memory from `gpa`, normalised as the server sends
    /// them (no leading or trailing zero digit; zero has none).
    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Numeric {
        if (std.mem.eql(u8, s, "NaN")) return .{ .sign = .nan, .weight = 0, .dscale = 0, .raw = &.{} };
        if (std.mem.eql(u8, s, "Infinity")) return .{ .sign = .pinf, .weight = 0, .dscale = inf_dscale, .raw = &.{} };
        if (std.mem.eql(u8, s, "-Infinity")) return .{ .sign = .ninf, .weight = 0, .dscale = inf_dscale, .raw = &.{} };
        var rest = s;
        const neg = rest.len > 0 and rest[0] == '-';
        if (neg) rest = rest[1..];
        const dot = std.mem.indexOfScalar(u8, rest, '.');
        const int_part = rest[0 .. dot orelse rest.len];
        const frac_part = if (dot) |d| rest[d + 1 ..] else "";
        if (int_part.len == 0 or (dot != null and frac_part.len == 0)) return error.InvalidText;
        if (int_part.len > 1 and int_part[0] == '0') return error.InvalidText;
        for (int_part) |c| if (c < '0' or c > '9') return error.InvalidText;
        for (frac_part) |c| if (c < '0' or c > '9') return error.InvalidText;
        if (frac_part.len > dscale_mask) return error.InvalidText;
        // Groups of four digits aligned on the point.
        const int_groups = (int_part.len + 3) / 4;
        const frac_groups = (frac_part.len + 3) / 4;
        const total = int_groups + frac_groups;
        // The first group's weight is int_groups - 1: at most 32767, so
        // 131072 integer digits (observed: 131073 overflows on the server).
        if (int_groups > @as(usize, std.math.maxInt(i16)) + 1) return error.InvalidText;
        const groups = try gpa.alloc(u16, total);
        defer gpa.free(groups);
        for (0..int_groups) |g| {
            // Group g counts from the left; the first may be short.
            const end = int_part.len - (int_groups - 1 - g) * 4;
            const start = if (end >= 4) end - 4 else 0;
            groups[g] = parseGroup(int_part[start..end]);
        }
        for (0..frac_groups) |g| {
            var v: u16 = 0;
            for (0..4) |k| {
                const idx = g * 4 + k;
                v = v * 10 + (if (idx < frac_part.len) frac_part[idx] - '0' else 0);
            }
            groups[int_groups + g] = v;
        }
        var first: usize = 0;
        while (first < total and groups[first] == 0) first += 1;
        var last: usize = total;
        while (last > first and groups[last - 1] == 0) last -= 1;
        const weight: i16 = if (first == last) 0 else @intCast(@as(isize, @intCast(int_groups)) - 1 - @as(isize, @intCast(first)));
        const raw = try gpa.alloc(u8, 2 * (last - first));
        for (groups[first..last], 0..) |g, i| std.mem.writeInt(u16, raw[2 * i ..][0..2], g, .big);
        return .{
            .sign = if (neg and first != last) .neg else .pos,
            .weight = weight,
            .dscale = @intCast(frac_part.len),
            .raw = raw,
        };
    }

    fn parseGroup(d: []const u8) u16 {
        var v: u16 = 0;
        for (d) |c| v = v * 10 + (c - '0');
        return v;
    }

    /// The digit count is an i16: a value with more digit groups (up to
    /// 36864 from text: 131072 integer and 16383 fractional digits) has
    /// its count cut to 16 bits, as the server sends it (observed: 0x9000
    /// for 36864 groups); the server's receive, and `decodeBinary`, refuse
    /// that form.
    pub fn encodeBinary(w: *Writer, n: Numeric) Writer.Error!void {
        checkDigits(n);
        var hdr: [8]u8 = undefined;
        std.mem.writeInt(u16, hdr[0..2], @truncate(n.ndigits()), .big);
        std.mem.writeInt(i16, hdr[2..4], n.weight, .big);
        std.mem.writeInt(u16, hdr[4..6], @backingInt(n.sign), .big);
        std.mem.writeInt(u16, hdr[6..8], n.dscale, .big);
        try w.writeAll(&hdr);
        try w.writeAll(n.raw);
    }

    /// The integer part without leading zeros (at least "0"), then exactly
    /// `dscale` fractional digits (digits past it are cut, missing ones are
    /// zeros).
    pub fn formatText(w: *Writer, n: Numeric) Writer.Error!void {
        switch (n.sign) {
            .nan => return w.writeAll("NaN"),
            .pinf => return w.writeAll("Infinity"),
            .ninf => return w.writeAll("-Infinity"),
            .pos, .neg => {},
        }
        checkDigits(n);
        const nd: isize = @intCast(n.ndigits());
        // Digit index of the group with power 10000^p: weight - p.
        const groupAt = struct {
            fn f(num: Numeric, count: isize, p: isize) u16 {
                const i = @as(isize, num.weight) - p;
                return if (i >= 0 and i < count) num.digit(@intCast(i)) else 0;
            }
        }.f;
        if (n.sign == .neg and !isZeroAtScale(n)) try w.writeByte('-');
        if (n.weight < 0) {
            try w.writeByte('0');
        } else {
            var p: isize = n.weight;
            var started = false;
            while (p >= 0) : (p -= 1) {
                const g = groupAt(n, nd, p);
                if (!started) {
                    if (g == 0 and p > 0) continue;
                    try w.print("{d}", .{g});
                    started = true;
                } else try w.print("{d:0>4}", .{g});
            }
        }
        if (n.dscale == 0) return;
        try w.writeByte('.');
        var left: usize = n.dscale;
        var p: isize = -1;
        while (left > 0) : (p -= 1) {
            var buf: [4]u8 = undefined;
            _ = std.fmt.bufPrint(&buf, "{d:0>4}", .{groupAt(n, nd, p)}) catch unreachable;
            const take = @min(left, 4);
            try w.writeAll(buf[0..take]);
            left -= take;
        }
    }

    /// What decode guarantees of the digits, checked on a hand-built value:
    /// whole u16 groups, each 0..9999 (a larger one would print five digits
    /// into a group's four).
    fn checkDigits(n: Numeric) void {
        if (n.raw.len % 2 != 0) @panic("pgtypes: Numeric.raw of an odd length");
        for (0..n.ndigits()) |i| if (n.digit(i) > 9999) @panic("pgtypes: a numeric digit past 9999");
    }

    /// True when every digit shown at `dscale` is zero (a negative zero
    /// prints without its sign).
    fn isZeroAtScale(n: Numeric) bool {
        const nd = n.ndigits();
        for (0..nd) |i| {
            if (n.digit(i) == 0) continue;
            const p = @as(isize, n.weight) - @as(isize, @intCast(i));
            if (p >= 0) return false;
            // A fractional group: is any of its digits within dscale?
            const first_digit_pos: isize = (-p - 1) * 4; // decimal places before this group
            if (first_digit_pos >= n.dscale) continue;
            const visible: usize = @intCast(@min(4, @as(isize, n.dscale) - first_digit_pos));
            var div: u16 = 1;
            for (0..4 - visible) |_| div *= 10;
            if (n.digit(i) / div != 0) return false;
        }
        return true;
    }
};

pub const money = struct {
    pub const decodeBinary = scalar.int8.decodeBinary;
    pub const encodeBinary = scalar.int8.encodeBinary;

    /// The amount with two decimals and no currency symbol or grouping:
    /// a stable rendering, not the server's (locale-bound) text.
    pub fn formatText(w: *Writer, v: i64) Writer.Error!void {
        const mag = @abs(@as(i128, v));
        if (v < 0) try w.writeByte('-');
        try w.print("{d}.{d:0>2}", .{ mag / 100, mag % 100 });
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn fmtNum(n: Numeric) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try numeric.formatText(&aw.writer, n);
    return aw.toOwnedSlice();
}

fn binNum(n: Numeric) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try numeric.encodeBinary(&aw.writer, n);
    return aw.toOwnedSlice();
}

test "numeric: the server's binary and text forms (observed with numeric_send)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "12.3400", "\x00\x02\x00\x00\x00\x00\x00\x04\x00\x0c\x0d\x48" },
        .{ "0.000", "\x00\x00\x00\x00\x00\x00\x00\x03" },
        .{ "100000000000000000000", "\x00\x01\x00\x05\x00\x00\x00\x00\x00\x01" },
        .{ "-0.0001", "\x00\x01\xff\xff\x40\x00\x00\x04\x00\x01" },
        .{ "NaN", "\x00\x00\x00\x00\xc0\x00\x00\x00" },
        .{ "-Infinity", "\x00\x00\x00\x00\xf0\x00\x00\x20" },
        .{ "-0.5", "\x00\x01\xff\xff\x40\x00\x00\x01\x13\x88" },
        .{ "10000", "\x00\x01\x00\x01\x00\x00\x00\x00\x00\x01" },
        .{ "12345678.9", "\x00\x03\x00\x01\x00\x00\x00\x01\x04\xd2\x16\x2e\x23\x28" },
    };
    for (cases) |c| {
        const nb = try numeric.decodeBinary(a, c[1]);
        const t = try fmtNum(nb);
        defer testing.allocator.free(t);
        try testing.expectEqualStrings(c[0], t);
        const nt = try numeric.decodeText(a, c[0]);
        const b = try binNum(nt);
        defer testing.allocator.free(b);
        try testing.expectEqualSlices(u8, c[1], b);
    }
}

test "numeric: digits past dscale are cut, a zero at scale has no sign" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 1.23456 with dscale 2 -> "1.23"; -0.00001 with dscale 2 -> "0.00".
    const cut = try numeric.decodeBinary(a, "\x00\x03\x00\x00\x00\x00\x00\x02\x00\x01\x09\x29\x17\x70");
    const t = try fmtNum(cut);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("1.23", t);
    const z = try numeric.decodeBinary(a, "\x00\x01\xff\xfe\x40\x00\x00\x02\x03\xe8");
    const tz = try fmtNum(z);
    defer testing.allocator.free(tz);
    try testing.expectEqualStrings("0.00", tz);
    // The value is the cut one, as the server stores it: 1.23 (digits 1,
    // 2300), and the zero is positive with no digit; 1.5 with dscale 0 is 1
    // (observed through binary COPY), so it is not above 1.
    try testing.expectEqualSlices(u8, "\x00\x01\x08\xfc", cut.raw);
    try testing.expectEqual(Sign.pos, z.sign);
    try testing.expectEqual(@as(usize, 0), z.ndigits());
    const one_and_half = try numeric.decodeBinary(a, "\x00\x02\x00\x00\x00\x00\x00\x00\x00\x01\x13\x88");
    try testing.expectEqual(std.math.Order.eq, compare(one_and_half, try numeric.decodeText(a, "1")));
    // Leading and trailing zero digits go: 0000 0001 0000 weight 1 -> 1, weight 0.
    const padded = try numeric.decodeBinary(a, "\x00\x03\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00");
    try testing.expectEqual(@as(i16, 0), padded.weight);
    try testing.expectEqualSlices(u8, "\x00\x01", padded.raw);
}

test "numeric: refusals" {
    const a = testing.allocator;
    try testing.expectError(error.InvalidBinary, numeric.decodeBinary(a, "\x00\x01\x00\x00\x00\x00\x00\x00")); // short
    try testing.expectError(error.InvalidBinary, numeric.decodeBinary(a, "\x00\x00\x00\x00\x12\x34\x00\x00")); // sign
    try testing.expectError(error.InvalidBinary, numeric.decodeBinary(a, "\x00\x01\x00\x00\x00\x00\x00\x00\x27\x10")); // digit 10000
    try testing.expectError(error.InvalidBinary, numeric.decodeBinary(a, "\x00\x00\x00\x00\x00\x00\x40\x00")); // dscale bits
    for ([_][]const u8{ "", "-", "01", "1.", ".5", "1e5", "+1", "1,0", "nan" }) |s|
        try testing.expectError(error.InvalidText, numeric.decodeText(testing.allocator, s));
    // 131072 integer digits read (weight 32767, found by the fuzz harness);
    // 131073 do not.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const big = try arena.allocator().alloc(u8, 131073);
    @memset(big, '9');
    try testing.expectEqual(@as(i16, 32767), (try numeric.decodeText(arena.allocator(), big[0..131072])).weight);
    try testing.expectError(error.InvalidText, numeric.decodeText(arena.allocator(), big));
}

test "money: binary only; plain text with two decimals" {
    try testing.expectEqual(@as(i64, 100050), try money.decodeBinary("\x00\x00\x00\x00\x00\x01\x86\xd2"));
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try money.formatText(&aw.writer, -5);
    try testing.expectEqualStrings("-0.05", aw.written());
}

test "numeric: more digit groups than an i16 counts: text reads, binary as the server's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 131072 integer and 16383 fractional digits: 32768 + 4096 groups.
    const int_part = try a.alloc(u8, 131072);
    @memset(int_part, '1');
    const frac_part = try a.alloc(u8, 16383);
    @memset(frac_part, '1');
    const text = try std.mem.concat(a, u8, &.{ int_part, ".", frac_part });
    const n = try numeric.decodeText(a, text);
    try testing.expectEqual(@as(usize, 36864), n.ndigits());
    var aw: Writer.Allocating = .init(a);
    try numeric.encodeBinary(&aw.writer, n);
    // Observed: numeric_send gives \x9000 7fff 0000 3fff 0457 ...
    try testing.expectEqualSlices(u8, "\x90\x00\x7f\xff\x00\x00\x3f\xff\x04\x57", aw.written()[0..10]);
    try testing.expectError(error.InvalidBinary, numeric.decodeBinary(a, aw.written()));
}
