// SPDX-License-Identifier: MIT

//! Codecs of the scalar built-in types: bool, the integers, the OID family,
//! the floats, the character types, `"char"`, bytea and uuid.
//!
//! Every codec is a namespace with the same four functions:
//!
//!   - `decodeBinary(bytes)`: the type's binary wire form (a result column or
//!     a COPY BINARY field). It accepts exactly what the server's binary
//!     receive function accepts, so a value the server would refuse as a
//!     binary parameter is refused here too (checked live by tools/interop.zig);
//!   - `decodeText(…)`: the server's text OUTPUT (what a text result column
//!     holds), not the wider input syntax a SQL literal may use;
//!   - `encodeBinary(w, v)`: the binary form the server sends for `v`, byte for
//!     byte;
//!   - `formatText(w, v)`: the server's text output for `v`, byte for byte.
//!
//! Text values travel in the connection's client encoding and are passed
//! through unchecked; the server checks what it receives.

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// Bytes the type's binary receive function would refuse.
    InvalidBinary,
    /// Text that is not the server's output form of the type.
    InvalidText,
};

/// A length or count written into the wire's i32 field. Past 2^31-1 the
/// value was built by hand (decode never makes one): the caller's bug, a
/// checked panic in every build rather than a wrapped length.
pub fn wireLen(n: usize, comptime what: []const u8) i32 {
    return std.math.cast(i32, n) orelse @panic("pgtypes: " ++ what ++ " past 2^31-1");
}

pub const bool_ = struct {
    pub fn decodeBinary(b: []const u8) Error!bool {
        if (b.len != 1) return error.InvalidBinary;
        // The server reads any non-zero byte as true.
        return b[0] != 0;
    }

    pub fn decodeText(s: []const u8) Error!bool {
        if (s.len == 1 and s[0] == 't') return true;
        if (s.len == 1 and s[0] == 'f') return false;
        return error.InvalidText;
    }

    pub fn encodeBinary(w: *Writer, v: bool) Writer.Error!void {
        try w.writeByte(@intFromBool(v));
    }

    pub fn formatText(w: *Writer, v: bool) Writer.Error!void {
        try w.writeByte(if (v) 't' else 'f');
    }
};

/// A fixed-width big-endian integer: int2, int4, int8 (signed); oid, the
/// reg* types (binary only: their text is a name), xid, cid (u32); oid8 and
/// xid8 (u64).
pub fn Int(comptime T: type) type {
    return struct {
        pub const size = @sizeOf(T);

        pub fn decodeBinary(b: []const u8) Error!T {
            if (b.len != size) return error.InvalidBinary;
            return std.mem.readInt(T, b[0..size], .big);
        }

        /// The server's output: an optional `-` (signed types only), then
        /// decimal digits without leading zeros.
        pub fn decodeText(s: []const u8) Error!T {
            return parseDecimal(T, s) orelse error.InvalidText;
        }

        pub fn encodeBinary(w: *Writer, v: T) Writer.Error!void {
            var buf: [size]u8 = undefined;
            std.mem.writeInt(T, &buf, v, .big);
            try w.writeAll(&buf);
        }

        pub fn formatText(w: *Writer, v: T) Writer.Error!void {
            try w.print("{d}", .{v});
        }
    };
}

pub const int2 = Int(i16);
pub const int4 = Int(i32);
pub const int8 = Int(i64);
pub const oid = Int(u32);
pub const oid8 = Int(u64);

/// Decimal digits as the server prints an integer (`-` only for a negative
/// signed value, no `+`, no leading zero but for "0", no `_`).
pub fn parseDecimal(comptime T: type, s: []const u8) ?T {
    const signed = @typeInfo(T).int.signedness == .signed;
    var i: usize = 0;
    const neg = signed and s.len > 0 and s[0] == '-';
    if (neg) i = 1;
    const digits = s[i..];
    if (digits.len == 0) return null;
    if (digits.len > 1 and digits[0] == '0') return null;
    if (neg and digits.len == 1 and digits[0] == '0') return null;
    var acc: T = 0;
    for (digits) |c| {
        if (c < '0' or c > '9') return null;
        const d: T = @intCast(c - '0');
        acc = std.math.mul(T, acc, 10) catch return null;
        acc = (if (neg) std.math.sub(T, acc, d) else std.math.add(T, acc, d)) catch return null;
    }
    return acc;
}

/// float4 and float8. Text output is the server's default
/// (`extra_float_digits` 1, the default since PostgreSQL 12): the shortest
/// decimal that reads back to the same value, `NaN`, `Infinity`,
/// `-Infinity`. Fixed notation for decimal exponents -4 up to 14 (float8) or
/// 5 (float4), scientific otherwise, with a signed exponent of at least two
/// digits (`1e+15`, `1.5e-05`).
pub fn Float(comptime T: type) type {
    const U = @Int(.unsigned, @bitSizeOf(T));
    return struct {
        pub const size = @sizeOf(T);
        /// The largest decimal exponent still printed in fixed notation.
        const fixed_max_exp: i32 = if (T == f64) 14 else 5;

        pub fn decodeBinary(b: []const u8) Error!T {
            if (b.len != size) return error.InvalidBinary;
            return @bitCast(std.mem.readInt(U, b[0..size], .big));
        }

        pub fn decodeText(s: []const u8) Error!T {
            if (std.mem.eql(u8, s, "NaN")) return std.math.nan(T);
            if (std.mem.eql(u8, s, "Infinity")) return std.math.inf(T);
            if (std.mem.eql(u8, s, "-Infinity")) return -std.math.inf(T);
            if (s.len == 0) return error.InvalidText;
            // Only what the output form uses: no "inf", no hex, no `_`.
            for (s) |c| switch (c) {
                '0'...'9', '-', '+', '.', 'e' => {},
                else => return error.InvalidText,
            };
            const v = std.fmt.parseFloat(T, s) catch return error.InvalidText;
            if (std.math.isInf(v)) return error.InvalidText;
            return v;
        }

        pub fn encodeBinary(w: *Writer, v: T) Writer.Error!void {
            var buf: [size]u8 = undefined;
            std.mem.writeInt(U, &buf, @bitCast(v), .big);
            try w.writeAll(&buf);
        }

        pub fn formatText(w: *Writer, v: T) Writer.Error!void {
            if (std.math.isNan(v)) return w.writeAll("NaN");
            if (std.math.isInf(v)) return w.writeAll(if (v > 0) "Infinity" else "-Infinity");
            if (v == 0) return w.writeAll(if (std.math.signbit(v)) "-0" else "0");
            // The shortest round-trip digits, from std's scientific form
            // `d[.ddd]e[-]x`.
            var sci_buf: [64]u8 = undefined;
            const sci = std.fmt.bufPrint(&sci_buf, "{e}", .{v}) catch unreachable;
            var rest = sci;
            const neg = rest[0] == '-';
            if (neg) rest = rest[1..];
            const e_at = std.mem.indexOfScalar(u8, rest, 'e').?;
            const exp = std.fmt.parseInt(i32, rest[e_at + 1 ..], 10) catch unreachable;
            var digit_buf: [32]u8 = undefined;
            var nd: usize = 0;
            for (rest[0..e_at]) |c| {
                if (c == '.') continue;
                digit_buf[nd] = c;
                nd += 1;
            }
            while (nd > 1 and digit_buf[nd - 1] == '0') nd -= 1;
            const digits = digit_buf[0..nd];
            if (neg) try w.writeByte('-');
            if (exp < -4 or exp > fixed_max_exp) {
                try w.writeByte(digits[0]);
                if (digits.len > 1) {
                    try w.writeByte('.');
                    try w.writeAll(digits[1..]);
                }
                try w.writeByte('e');
                try w.writeByte(if (exp < 0) '-' else '+');
                const mag: u32 = @abs(exp);
                if (mag < 10) try w.writeByte('0');
                try w.print("{d}", .{mag});
            } else if (exp < 0) {
                try w.writeAll("0.");
                for (0..@intCast(-exp - 1)) |_| try w.writeByte('0');
                try w.writeAll(digits);
            } else {
                const int_len: usize = @intCast(exp + 1);
                if (digits.len <= int_len) {
                    try w.writeAll(digits);
                    for (0..int_len - digits.len) |_| try w.writeByte('0');
                } else {
                    try w.writeAll(digits[0..int_len]);
                    try w.writeByte('.');
                    try w.writeAll(digits[int_len..]);
                }
            }
        }
    };
}

pub const float4 = Float(f32);
pub const float8 = Float(f64);

/// text, varchar, bpchar, name, refcursor, xml, json: the bytes as they are,
/// in both formats. The returned slice borrows the input.
pub const text = struct {
    pub fn decodeBinary(b: []const u8) Error![]const u8 {
        return b;
    }

    pub fn decodeText(s: []const u8) Error![]const u8 {
        return s;
    }

    pub fn encodeBinary(w: *Writer, v: []const u8) Writer.Error!void {
        try w.writeAll(v);
    }

    pub fn formatText(w: *Writer, v: []const u8) Writer.Error!void {
        try w.writeAll(v);
    }
};

/// `name`: as `text`, at most 63 bytes (NAMEDATALEN - 1; the server refuses
/// a longer one in binary).
pub const name = struct {
    pub const max_len = 63;

    pub fn decodeBinary(b: []const u8) Error![]const u8 {
        if (b.len > max_len) return error.InvalidBinary;
        return b;
    }

    pub fn decodeText(s: []const u8) Error![]const u8 {
        if (s.len > max_len) return error.InvalidText;
        return s;
    }

    pub const encodeBinary = text.encodeBinary;
    pub const formatText = text.formatText;
};

/// `"char"`: one byte. Its text output is empty for 0, `\ooo` (three octal
/// digits) for a byte with the high bit set, the byte itself otherwise.
pub const char = struct {
    pub fn decodeBinary(b: []const u8) Error!u8 {
        if (b.len != 1) return error.InvalidBinary;
        return b[0];
    }

    pub fn decodeText(s: []const u8) Error!u8 {
        switch (s.len) {
            0 => return 0,
            1 => {
                if (s[0] >= 0x80) return error.InvalidText;
                return s[0];
            },
            4 => {
                if (s[0] != '\\') return error.InvalidText;
                var v: u16 = 0;
                for (s[1..]) |c| {
                    if (c < '0' or c > '7') return error.InvalidText;
                    v = v * 8 + (c - '0');
                }
                if (v < 0x80 or v > 0xff) return error.InvalidText;
                return @intCast(v);
            },
            else => return error.InvalidText,
        }
    }

    pub fn encodeBinary(w: *Writer, v: u8) Writer.Error!void {
        try w.writeByte(v);
    }

    pub fn formatText(w: *Writer, v: u8) Writer.Error!void {
        if (v == 0) return;
        if (v >= 0x80) return w.print("\\{o:0>3}", .{v});
        try w.writeByte(v);
    }
};

/// bytea. Binary is the bytes themselves (borrowed). Text output is hex
/// (`\x` + two lower-case digits per byte, `bytea_output = hex`, the
/// default) or the escape form (`bytea_output = escape`: `\\` for a
/// backslash, `\ooo` for a byte outside 0x20..0x7e); `decodeText` reads
/// both into memory from `gpa`, `formatText` writes hex.
pub const bytea = struct {
    pub fn decodeBinary(b: []const u8) Error![]const u8 {
        return b;
    }

    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)![]u8 {
        if (std.mem.startsWith(u8, s, "\\x")) {
            const hex = s[2..];
            if (hex.len % 2 != 0) return error.InvalidText;
            const out = try gpa.alloc(u8, hex.len / 2);
            errdefer gpa.free(out);
            for (out, 0..) |*o, i| o.* = (hexDigit(hex[2 * i]) orelse return error.InvalidText) << 4 |
                (hexDigit(hex[2 * i + 1]) orelse return error.InvalidText);
            return out;
        }
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        var i: usize = 0;
        while (i < s.len) {
            const c = s[i];
            if (c != '\\') {
                if (c < 0x20 or c > 0x7e) return error.InvalidText;
                try out.append(gpa, c);
                i += 1;
                continue;
            }
            if (i + 1 < s.len and s[i + 1] == '\\') {
                try out.append(gpa, '\\');
                i += 2;
                continue;
            }
            if (i + 4 > s.len) return error.InvalidText;
            var v: u16 = 0;
            for (s[i + 1 .. i + 4]) |d| {
                if (d < '0' or d > '7') return error.InvalidText;
                v = v * 8 + (d - '0');
            }
            if (v > 0xff) return error.InvalidText;
            try out.append(gpa, @intCast(v));
            i += 4;
        }
        return out.toOwnedSlice(gpa);
    }

    pub const encodeBinary = text.encodeBinary;

    pub fn formatText(w: *Writer, v: []const u8) Writer.Error!void {
        try w.writeAll("\\x");
        for (v) |b| try w.print("{x:0>2}", .{b});
    }
};

fn hexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// uuid: 16 bytes; text `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, lower case.
pub const uuid = struct {
    pub fn decodeBinary(b: []const u8) Error![16]u8 {
        if (b.len != 16) return error.InvalidBinary;
        return b[0..16].*;
    }

    pub fn decodeText(s: []const u8) Error![16]u8 {
        if (s.len != 36) return error.InvalidText;
        var out: [16]u8 = undefined;
        var j: usize = 0;
        var i: usize = 0;
        while (i < 36) {
            if (i == 8 or i == 13 or i == 18 or i == 23) {
                if (s[i] != '-') return error.InvalidText;
                i += 1;
                continue;
            }
            const hi = lowerHex(s[i]) orelse return error.InvalidText;
            const lo = lowerHex(s[i + 1]) orelse return error.InvalidText;
            out[j] = hi << 4 | lo;
            j += 1;
            i += 2;
        }
        return out;
    }

    pub fn encodeBinary(w: *Writer, v: [16]u8) Writer.Error!void {
        try w.writeAll(&v);
    }

    pub fn formatText(w: *Writer, v: [16]u8) Writer.Error!void {
        for (v, 0..) |b, i| {
            if (i == 4 or i == 6 or i == 8 or i == 10) try w.writeByte('-');
            try w.print("{x:0>2}", .{b});
        }
    }
};

fn lowerHex(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

fn upperHexValue(s: []const u8, comptime T: type) ?T {
    if (s.len == 0 or s.len > @sizeOf(T) * 2) return null;
    var v: T = 0;
    for (s) |c| {
        const d: T = switch (c) {
            '0'...'9' => c - '0',
            'A'...'F' => c - 'A' + 10,
            else => return null,
        };
        v = v << 4 | d;
    }
    return v;
}

/// pg_lsn: a u64 WAL position; text `%X/%08X` (upper-case hex, the high
/// half without leading zeros, the low half eight digits).
pub const pg_lsn = struct {
    pub const decodeBinary = oid8.decodeBinary;
    pub const encodeBinary = oid8.encodeBinary;

    pub fn decodeText(s: []const u8) Error!u64 {
        const slash = std.mem.indexOfScalar(u8, s, '/') orelse return error.InvalidText;
        const hi_s = s[0..slash];
        const lo_s = s[slash + 1 ..];
        if (lo_s.len != 8 or (hi_s.len > 1 and hi_s[0] == '0')) return error.InvalidText;
        const hi = upperHexValue(hi_s, u32) orelse return error.InvalidText;
        const lo = upperHexValue(lo_s, u32) orelse return error.InvalidText;
        return @as(u64, hi) << 32 | lo;
    }

    pub fn formatText(w: *Writer, v: u64) Writer.Error!void {
        try w.print("{X}/{X:0>8}", .{ v >> 32, v & 0xffff_ffff });
    }
};

/// tid: a tuple's block (u32) and offset (u16); text `(block,offset)`.
pub const Tid = struct { block: u32, offset: u16 };

pub const tid = struct {
    pub fn decodeBinary(b: []const u8) Error!Tid {
        if (b.len != 6) return error.InvalidBinary;
        return .{ .block = std.mem.readInt(u32, b[0..4], .big), .offset = std.mem.readInt(u16, b[4..6], .big) };
    }

    pub fn decodeText(s: []const u8) Error!Tid {
        if (s.len < 5 or s[0] != '(' or s[s.len - 1] != ')') return error.InvalidText;
        const comma = std.mem.indexOfScalar(u8, s, ',') orelse return error.InvalidText;
        return .{
            .block = parseDecimal(u32, s[1..comma]) orelse return error.InvalidText,
            .offset = parseDecimal(u16, s[comma + 1 .. s.len - 1]) orelse return error.InvalidText,
        };
    }

    pub fn encodeBinary(w: *Writer, v: Tid) Writer.Error!void {
        var buf: [6]u8 = undefined;
        std.mem.writeInt(u32, buf[0..4], v.block, .big);
        std.mem.writeInt(u16, buf[4..6], v.offset, .big);
        try w.writeAll(&buf);
    }

    pub fn formatText(w: *Writer, v: Tid) Writer.Error!void {
        try w.print("({d},{d})", .{ v.block, v.offset });
    }
};

/// bit and varbit: `len` bits, most significant first, in `ceil(len/8)`
/// bytes. Binary: the bit count (i32), then the bytes; bits past `len` in
/// the last byte are ignored (the server clears them), so `bytes` may carry
/// them and the encoder and formatter mask them. Text: one `0`/`1` per bit.
pub const Bits = struct {
    len: u32,
    bytes: []const u8,

    pub fn bit(b: Bits, i: usize) bool {
        return b.bytes[i / 8] & (@as(u8, 0x80) >> @intCast(i % 8)) != 0;
    }
};

pub const bits = struct {
    pub fn decodeBinary(b: []const u8) Error!Bits {
        if (b.len < 4) return error.InvalidBinary;
        const n = std.mem.readInt(i32, b[0..4], .big);
        if (n < 0) return error.InvalidBinary;
        const len: u32 = @intCast(n);
        if (b.len - 4 != (@as(usize, len) + 7) / 8) return error.InvalidBinary;
        return .{ .len = len, .bytes = b[4..] };
    }

    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Bits {
        if (s.len > std.math.maxInt(i32)) return error.InvalidText;
        const out = try gpa.alloc(u8, (s.len + 7) / 8);
        @memset(out, 0);
        for (s, 0..) |c, i| switch (c) {
            '0' => {},
            '1' => out[i / 8] |= @as(u8, 0x80) >> @intCast(i % 8),
            else => {
                gpa.free(out);
                return error.InvalidText;
            },
        };
        return .{ .len = @intCast(s.len), .bytes = out };
    }

    /// What decode guarantees, checked on a hand-built value.
    fn check(v: Bits) void {
        _ = wireLen(v.len, "a bit string's length");
        if (v.bytes.len < (@as(usize, v.len) + 7) / 8) @panic("pgtypes: Bits.bytes shorter than ceil(len/8)");
    }

    pub fn encodeBinary(w: *Writer, v: Bits) Writer.Error!void {
        check(v);
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(i32, &hdr, @intCast(v.len), .big);
        try w.writeAll(&hdr);
        const nbytes = (@as(usize, v.len) + 7) / 8;
        if (nbytes == 0) return;
        try w.writeAll(v.bytes[0 .. nbytes - 1]);
        const pad: u3 = @intCast((8 - v.len % 8) % 8);
        try w.writeByte(v.bytes[nbytes - 1] & (@as(u8, 0xff) << pad));
    }

    pub fn formatText(w: *Writer, v: Bits) Writer.Error!void {
        check(v);
        for (0..v.len) |i| try w.writeByte(if (v.bit(i)) '1' else '0');
    }
};

/// jsonb and jsonpath: binary is a version byte (1) and the text form; the
/// text is the server's normalised output, passed through (the server
/// validates what it receives; this module does not parse JSON).
pub const versioned_text = struct {
    pub const version: u8 = 1;

    pub fn decodeBinary(b: []const u8) Error![]const u8 {
        if (b.len < 1 or b[0] != version) return error.InvalidBinary;
        return b[1..];
    }

    pub fn encodeBinary(w: *Writer, v: []const u8) Writer.Error!void {
        try w.writeByte(version);
        try w.writeAll(v);
    }
};

// ── tests ───────────────────────────────────────────────────────────────────
// The live oracle (tools/interop.zig) holds these codecs to the server; the
// transcripts it records are replayed in value.zig. The tests here pin the
// edges a transcript cannot show by itself (what is refused).

const testing = std.testing;

fn textOf(comptime f: anytype, v: anytype) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try f(&aw.writer, v);
    return aw.toOwnedSlice();
}

test "integers: the server's output form only" {
    try testing.expectEqual(@as(i16, -32768), try int2.decodeText("-32768"));
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), try int8.decodeText("9223372036854775807"));
    for ([_][]const u8{ "", "-", "+1", "01", "-0", "1_000", " 1", "32768", "-32769", "1e3" }) |s|
        try testing.expectError(error.InvalidText, int2.decodeText(s));
    try testing.expectEqual(@as(u32, 4294967295), try oid.decodeText("4294967295"));
    try testing.expectError(error.InvalidText, oid.decodeText("-1"));
    try testing.expectError(error.InvalidBinary, int4.decodeBinary(&.{ 0, 0, 1 }));
    try testing.expectEqual(@as(i32, -2), try int4.decodeBinary(&.{ 0xff, 0xff, 0xff, 0xfe }));
}

test "bool: any non-zero byte is true; t/f text" {
    try testing.expect(try bool_.decodeBinary(&.{0x7f}));
    try testing.expect(!try bool_.decodeBinary(&.{0}));
    try testing.expectError(error.InvalidBinary, bool_.decodeBinary(&.{}));
    try testing.expectError(error.InvalidBinary, bool_.decodeBinary(&.{ 1, 1 }));
    try testing.expectError(error.InvalidText, bool_.decodeText("true"));
}

test "floats: the server's text layout" {
    const cases8 = [_]struct { f64, []const u8 }{
        .{ 0.1, "0.1" },                                        .{ 123456789012345, "123456789012345" },
        .{ 1234567890123456, "1.234567890123456e+15" },         .{ 1e-5, "1e-05" },
        .{ 0.0001, "0.0001" },                                  .{ 1.5e-5, "1.5e-05" },
        .{ 1e100, "1e+100" },                                   .{ 5e-324, "5e-324" },
        .{ -0.0, "-0" },                                        .{ 100, "100" },
        .{ 1.7976931348623157e308, "1.7976931348623157e+308" },
    };
    for (cases8) |c| {
        const s = try textOf(float8.formatText, c[0]);
        defer testing.allocator.free(s);
        try testing.expectEqualStrings(c[1], s);
        try testing.expectEqual(c[0], try float8.decodeText(c[1]));
    }
    const cases4 = [_]struct { f32, []const u8 }{
        .{ 1234567, "1.234567e+06" }, .{ 123456.0, "123456" }, .{ 1.1754944e-38, "1.1754944e-38" }, .{ 1e-45, "1e-45" },
    };
    for (cases4) |c| {
        const s = try textOf(float4.formatText, c[0]);
        defer testing.allocator.free(s);
        try testing.expectEqualStrings(c[1], s);
    }
    try testing.expect(std.math.isNan(try float8.decodeText("NaN")));
    for ([_][]const u8{ "inf", "nan", "0x1p3", "1_0", "", "1e999" }) |s|
        try testing.expectError(error.InvalidText, float8.decodeText(s));
}

test "\"char\": empty for 0, octal escape for the high half" {
    for ([_]struct { u8, []const u8 }{ .{ 0, "" }, .{ 'a', "a" }, .{ 0x80, "\\200" }, .{ 0xff, "\\377" }, .{ '\\', "\\" } }) |c| {
        const s = try textOf(char.formatText, c[0]);
        defer testing.allocator.free(s);
        try testing.expectEqualStrings(c[1], s);
        try testing.expectEqual(c[0], try char.decodeText(c[1]));
    }
    for ([_][]const u8{ "\\177", "\\400", "ab", "\\20", "\xc3" }) |s|
        try testing.expectError(error.InvalidText, char.decodeText(s));
}

test "bytea: hex and escape text" {
    const a = testing.allocator;
    const h = try bytea.decodeText(a, "\\x00ff7F");
    defer a.free(h);
    try testing.expectEqualSlices(u8, &.{ 0, 0xff, 0x7f }, h);
    const e = try bytea.decodeText(a, "a\\\\b\\000\\377");
    defer a.free(e);
    try testing.expectEqualSlices(u8, &.{ 'a', '\\', 'b', 0, 0xff }, e);
    for ([_][]const u8{ "\\x0", "\\xzz", "\\", "\\08", "\\400", "\x01" }) |s|
        try testing.expectError(error.InvalidText, bytea.decodeText(a, s));
    const s = try textOf(bytea.formatText, @as([]const u8, &.{ 0, 0xab }));
    defer a.free(s);
    try testing.expectEqualStrings("\\x00ab", s);
}

test "uuid: lower-case canonical text only" {
    const u = try uuid.decodeText("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11");
    const s = try textOf(uuid.formatText, u);
    defer testing.allocator.free(s);
    try testing.expectEqualStrings("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", s);
    try testing.expectError(error.InvalidText, uuid.decodeText("A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11"));
    try testing.expectError(error.InvalidText, uuid.decodeText("a0eebc999c0b4ef8bb6d6bb9bd380a11"));
    try testing.expectError(error.InvalidBinary, uuid.decodeBinary(&@as([15]u8, @splat(0))));
}
