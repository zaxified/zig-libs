// SPDX-License-Identifier: MIT

//! Stringprep (RFC 3454): its tables, and the SASLprep profile (RFC 4013) that SCRAM
//! (RFC 5802/7677) prepares passwords and user names with.
//!
//! The tables are RFC 3454's own (A.1 unassigned in Unicode 3.2, B.1 mapped to nothing,
//! C.1.2 to C.9 prohibited output, D.1 RandALCat, D.2 LCat), generated from the RFC by
//! `tools/ucd_gen/stringprep_gen.py` and checked there against Python's `stringprep`
//! module over every code point. Normalization is this module's NFKC (Unicode 18): the
//! NFKC of a character assigned in Unicode 3.2 is stable across versions (Unicode's
//! normalization stability policy), and SASLprep prohibits the others in stored strings.
//!
//! `saslprep` is RFC 4013 as written: map (C.1.2 to SPACE, B.1 to nothing), NFKC, then
//! the prohibited output, unassigned code points (stored strings) and the bidi rule on
//! the normalized string. `map` and `check` are its steps, for a caller that needs
//! another order (PostgreSQL checks the mapped string before it normalizes).
//! Behaviour is Python's `stringprep` tables plus the profile of RFC 4013 §2.

const std = @import("std");
const Allocator = std.mem.Allocator;
const t = @import("stringprep_tables.zig");
const norm = @import("norm.zig");
const common = @import("common.zig");

/// An RFC 3454 table.
pub const Table = enum { a1, b1, c12, c21, c22, c3, c4, c5, c6, c7, c8, c9, d1, d2 };

fn ranges(table: Table) []const [2]u21 {
    return switch (table) {
        .a1 => &t.a1,
        .b1 => &t.b1,
        .c12 => &t.c12,
        .c21 => &t.c21,
        .c22 => &t.c22,
        .c3 => &t.c3,
        .c4 => &t.c4,
        .c5 => &t.c5,
        .c6 => &t.c6,
        .c7 => &t.c7,
        .c8 => &t.c8,
        .c9 => &t.c9,
        .d1 => &t.d1,
        .d2 => &t.d2,
    };
}

/// Python `stringprep.in_table_<x>(chr(cp))`: whether `cp` is in RFC 3454 table `table`.
pub fn inTable(table: Table, cp: u21) bool {
    const r = ranges(table);
    var lo: usize = 0;
    var hi: usize = r.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (cp < r[mid][0]) {
            hi = mid;
        } else if (cp > r[mid][1]) {
            lo = mid + 1;
        } else return true;
    }
    return false;
}

/// SASLprep's prohibited output (RFC 4013 §2.3): tables C.1.2, C.2.1, C.2.2 and C.3 to C.9.
pub fn isProhibited(cp: u21) bool {
    inline for (.{ Table.c12, .c21, .c22, .c3, .c4, .c5, .c6, .c7, .c8, .c9 }) |tb| {
        if (inTable(tb, cp)) return true;
    }
    return false;
}

pub const Error = Allocator.Error || error{
    /// Not well-formed UTF-8.
    InvalidUtf8,
    /// A character SASLprep prohibits in its output (RFC 4013 §2.3), or the bidi rule
    /// of RFC 3454 §6 broken (RFC 4013 §2.4).
    Prohibited,
    /// A code point unassigned in Unicode 3.2 (table A.1), in a stored string
    /// (RFC 4013 §2.5).
    Unassigned,
    /// The prepared string would be longer than `Options.max_output`.
    TooLarge,
};

pub const Options = struct {
    /// RFC 4013 §2.5: a stored string (a password a server keeps) must not hold
    /// unassigned code points; a query (a password a client sends) may.
    unassigned: enum { prohibit, allow } = .prohibit,
    /// Cap on the prepared string, in bytes.
    max_output: usize = 1 << 20,
};

/// RFC 4013 §2.1, the mapping step: each non-ASCII space (C.1.2) to SPACE, each
/// character of B.1 to nothing. U+200B ZERO WIDTH SPACE is in both tables; C.1.2 is
/// read first, so it becomes SPACE (as PostgreSQL's pg_saslprep maps it). A new
/// string, owned by the caller.
pub fn map(gpa: Allocator, s: []const u8) Error![]u8 {
    if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.ensureTotalCapacity(gpa, s.len);
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepointSlice()) |bytes| {
        const cp = std.unicode.utf8Decode(bytes) catch unreachable;
        if (inTable(.c12, cp)) {
            out.appendAssumeCapacity(' ');
        } else if (!inTable(.b1, cp)) {
            out.appendSliceAssumeCapacity(bytes);
        }
    }
    return out.toOwnedSlice(gpa);
}

/// RFC 4013 §2.3 to §2.5 on `s` (well-formed UTF-8): no prohibited output, no
/// unassigned code point (unless `opts` allows them), and RFC 3454 §6's bidi rule —
/// a string with a RandALCat character holds no LCat character and starts and ends
/// with a RandALCat character.
pub fn check(s: []const u8, opts: Options) Error!void {
    if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
    var rand_al = false;
    var l_cat = false;
    var first: ?u21 = null;
    var last: u21 = 0;
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepoint()) |cp| {
        if (isProhibited(cp)) return error.Prohibited;
        if (opts.unassigned == .prohibit and inTable(.a1, cp)) return error.Unassigned;
        if (inTable(.d1, cp)) rand_al = true;
        if (inTable(.d2, cp)) l_cat = true;
        if (first == null) first = cp;
        last = cp;
    }
    if (rand_al) {
        if (l_cat) return error.Prohibited;
        if (!inTable(.d1, first.?) or !inTable(.d1, last)) return error.Prohibited;
    }
}

/// SASLprep (RFC 4013): `s` mapped, normalized to NFKC and checked. A new string,
/// owned by the caller. Python has no SASLprep; the RFC's §3 examples are the tests.
pub fn saslprep(gpa: Allocator, s: []const u8, opts: Options) Error![]u8 {
    const mapped = try map(gpa, s);
    defer gpa.free(mapped);
    const out = norm.normalize(gpa, mapped, .nfkc, .{ .max_output = opts.max_output }) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.TooLarge => error.TooLarge,
        error.InvalidUtf8 => unreachable, // map's output is well formed
    };
    errdefer gpa.free(out);
    try check(out, opts);
    return out;
}

const testing = std.testing;

test "the RFC 4013 §3 examples" {
    const cases = [_]struct { in: []const u8, out: ?[]const u8, err: ?Error = null }{
        // SOFT HYPHEN mapped to nothing.
        .{ .in = "I\u{00AD}X", .out = "IX" },
        .{ .in = "user", .out = "user" },
        // Case is kept.
        .{ .in = "USER", .out = "USER" },
        // FEMININE ORDINAL INDICATOR, NFKC to "a".
        .{ .in = "\u{00AA}", .out = "a" },
        // ROMAN NUMERAL NINE, NFKC to "IX".
        .{ .in = "\u{2168}", .out = "IX" },
        // BELL: prohibited.
        .{ .in = "\u{0007}", .out = null, .err = error.Prohibited },
        // ARABIC LETTER ALEF then DIGIT ONE: the bidi rule.
        .{ .in = "\u{0627}\u{0031}", .out = null, .err = error.Prohibited },
    };
    for (cases) |c| {
        if (c.out) |want| {
            const got = try saslprep(testing.allocator, c.in, .{});
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(want, got);
        } else try testing.expectError(c.err.?, saslprep(testing.allocator, c.in, .{}));
    }
}

test "map: non-ASCII spaces become SPACE, B.1 goes, the rest is kept" {
    // U+200B is in C.1.2 and B.1: SPACE. U+FEFF only in B.1: nothing.
    const got = try map(testing.allocator, "a\u{00A0}b\u{200B}c\u{3000}d\u{FEFF}\u{2168}");
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("a b c d\u{2168}", got);
    try testing.expectError(error.InvalidUtf8, map(testing.allocator, "a\xffb"));
    // The result is shorter than the input; when it cannot be shrunk in place, the copy's
    // allocation failing frees the buffer.
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1, .resize_fail_index = 0 });
    try testing.expectError(error.OutOfMemory, map(fa.allocator(), "a\u{00A0}b\u{FEFF}"));
}

test "check: prohibited output, unassigned code points, the bidi rule" {
    try check("plain ascii", .{});
    // Every C table, one member each: C.2.1 DEL, C.2.2 U+0085, C.3 private use,
    // C.4 non-character, C.5 surrogate (not encodable: skipped), C.6 U+FFFD (U+FFF9 is
    // in C.2.2 too), C.7 U+2FF0, C.8 U+200E, C.9 U+E0001, C.1.2 U+00A0.
    for ([_][]const u8{ "\x7f", "\u{0085}", "\u{E000}", "\u{FDD0}", "\u{FFFD}", "\u{2FF0}", "\u{200E}", "\u{E0001}", "\u{00A0}" }) |s| {
        try testing.expectError(error.Prohibited, check(s, .{}));
    }
    // U+0221 was unassigned in Unicode 3.2: refused in a stored string only.
    try testing.expectError(error.Unassigned, check("a\u{0221}", .{}));
    try check("a\u{0221}", .{ .unassigned = .allow });
    // RandALCat at both ends, none of LCat: allowed; else refused.
    try check("\u{05D0}\u{05D1}", .{});
    try check("\u{05D0}1\u{05D1}", .{});
    try testing.expectError(error.Prohibited, check("\u{05D0}1", .{}));
    try testing.expectError(error.Prohibited, check("1\u{05D0}", .{}));
    try testing.expectError(error.Prohibited, check("\u{05D0}a\u{05D1}", .{}));
    try testing.expectError(error.InvalidUtf8, check("\xc3", .{}));
}

test "saslprep: a code point unassigned in Unicode 3.2 is refused unless the options allow it" {
    try testing.expectError(error.Unassigned, saslprep(testing.allocator, "a\u{0221}", .{}));
    const got = try saslprep(testing.allocator, "a\u{0221}", .{ .unassigned = .allow });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("a\u{0221}", got);
}

test "inTable: the ends of a range and the gaps between" {
    // A.1 starts 0221, then 0234-024F.
    try testing.expect(inTable(.a1, 0x221));
    try testing.expect(!inTable(.a1, 0x222));
    try testing.expect(inTable(.a1, 0x234));
    try testing.expect(inTable(.a1, 0x24F));
    try testing.expect(!inTable(.a1, 0x250));
    // The last range of A.1 ends at EFFFD; nothing past the last range is in it.
    try testing.expect(inTable(.a1, 0xEFFFD));
    try testing.expect(!inTable(.a1, 0x10FFFF));
    try testing.expect(!inTable(.b1, 0));
    try testing.expect(inTable(.b1, 0xAD));
}

test "saslprep: a cap on the output, and memory running out" {
    try testing.expectError(error.TooLarge, saslprep(testing.allocator, "\u{FDFA}", .{ .max_output = 8 }));
    // U+FDFA's NFKC form is 33 bytes: a cap of 33 takes it, 32 does not.
    const fit = try saslprep(testing.allocator, "\u{FDFA}", .{ .max_output = 33 });
    testing.allocator.free(fit);
    try testing.expectError(error.TooLarge, saslprep(testing.allocator, "\u{FDFA}", .{ .max_output = 32 }));
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, saslprep(fa.allocator(), "abc", .{}));
}
