// SPDX-License-Identifier: MIT

//! Which plural form a number takes in a language: CLDR's cardinal rules
//! (1 den, 2 dny, 5 dní, 1,5 dne) and ordinal rules (1st, 2nd, 3rd, 4th).
//!
//! The category depends on the digits shown, not only on the value: English
//! says "1 day" but "1.0 days". So a number is given as an integer
//! (`Operands.fromInt`) or as the text that will be shown, with a point and
//! ASCII digits (`Operands.parse`).

const std = @import("std");
const localeid = @import("localeid");
const cldr = @import("cldr_plurals.zig");

pub const meta = .{
    .doc = "CLDR plural rules: the cardinal (1 day, 2 days) and ordinal (1st, 2nd) category of a number in 220 languages, decimals and compact exponents included, and the category of a range (1–2 days); table-driven, no allocation.",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "ICU PluralRules",
    .deps = .{"localeid"},
};

/// CLDR's names of the forms. They are names, not counts: `one` is also 21 in
/// Ukrainian, and 0 in French. Every language has `other`.
pub const Category = enum { zero, one, two, few, many, other };

/// What CLDR's rules ask of a number, its sign left out.
pub const Operands = struct {
    /// The integer part.
    i: u64 = 0,
    /// The digits after the point as a number, with and without the zeros at
    /// their end.
    f: u64 = 0,
    t: u64 = 0,
    /// How many digits after the point there are, with and without those zeros.
    v: u32 = 0,
    w: u32 = 0,
    /// The power of ten of a compact form: 6 in "1.2 million" (`1.2c6`).
    e: u32 = 0,

    /// Largest exponent `parse` reads.
    pub const max_exponent = 999;

    /// Any integer, or a `comptime_int`.
    pub fn fromInt(n: anytype) Operands {
        // an integer of one bit or none has no room for the ten below
        const abs = if (@TypeOf(n) == comptime_int) @as(u256, @abs(n)) else @as(@Int(.unsigned, @max(64, @bitSizeOf(@TypeOf(n)))), @abs(n));
        return .{ .i = if (abs < limit) @intCast(abs) else @as(u64, @intCast(abs % limit)) + limit };
    }

    /// The number as it is shown, in ASCII: `5`, `-1.50`, `1234.5`, and with a
    /// compact exponent `1.2c6` (or `1.2e6`) for 1.2 million. A sign (`-`, `+`,
    /// U+2212) is passed over. Null for anything else, also for group
    /// separators, a decimal comma, a missing integer part, and an exponent
    /// that is negative or above `max_exponent`. Any number of digits.
    pub fn parse(text: []const u8) ?Operands {
        var s = text;
        for ([_][]const u8{ "-", "+", "\u{2212}" }) |sign| if (std.mem.startsWith(u8, s, sign)) {
            s = s[sign.len..];
            break;
        };
        var r: Operands = .{};
        if (std.mem.findAny(u8, s, "ceCE")) |at| {
            const exp = s[at + 1 ..];
            if (exp.len == 0) return null;
            for (exp) |c| {
                if (!std.ascii.isDigit(c)) return null;
                r.e = r.e * 10 + (c - '0');
                if (r.e > max_exponent) return null;
            }
            s = s[0..at];
        }
        const point = std.mem.findScalar(u8, s, '.') orelse s.len;
        if (point == 0 or point + 1 == s.len) return null;
        for (s[0..point]) |c| r.i = append(r.i, c) orelse return null;
        const frac = if (point < s.len) s[point + 1 ..] else "";
        // the exponent moves the point to the right
        for (0..r.e) |k| r.i = append(r.i, if (k < frac.len) frac[k] else '0') orelse return null;
        if (frac.len > r.e) for (frac[r.e..]) |c| {
            r.f = append(r.f, c) orelse return null;
            r.v +|= 1;
            if (c != '0') {
                r.t = r.f;
                r.w = r.v;
            }
        };
        return r;
    }

    /// A number at or above this is kept as another one that is too, with the
    /// same last 17 digits. No rule asks more: their moduli are powers of ten
    /// up to a million, and the values they name are smaller still (the
    /// generator checks both).
    const limit = 100_000_000_000_000_000;

    fn append(n: u64, c: u8) ?u64 {
        if (!std.ascii.isDigit(c)) return null;
        const r = n * 10 + (c - '0');
        return if (r < limit) r else r % limit + limit;
    }
};

/// The rules of one language.
pub const Rules = struct {
    row: *const cldr.Row,

    /// The form that goes with a count: "3 days".
    pub fn cardinal(self: Rules, n: Operands) Category {
        return category(self.row.cardinal, n);
    }

    /// The form that goes with a place in an order: "3rd day". `other` for
    /// every number where CLDR has no ordinal rules (`hasOrdinals`).
    pub fn ordinal(self: Rules, n: Operands) Category {
        return category(self.row.ordinal, n);
    }

    /// Whether CLDR knows the language's ordinals: many do not change with the
    /// number, of others nobody has said.
    pub fn hasOrdinals(self: Rules) bool {
        return self.row.ordinal != null;
    }

    /// The categories some number has: the forms a translation needs.
    pub fn cardinalCategories(self: Rules) std.EnumSet(Category) {
        return categories(self.row.cardinal);
    }

    pub fn ordinalCategories(self: Rules) std.EnumSet(Category) {
        return categories(self.row.ordinal);
    }

    /// The form of a range "1-2 days" from the forms of its two ends, by CLDR's
    /// `pluralRanges.xml` (ICU `StandardPluralRanges::resolve`, ECMA-402
    /// `selectRange`). A language CLDR has no ranges of, and a pair the
    /// language's ranges do not name, give `other`, as ICU does.
    pub fn selectRange(self: Rules, start: Category, end: Category) Category {
        for (cldr.range_sets[self.row.ranges orelse return .other]) |r| {
            if (r.start == start and r.end == end) return r.result;
        }
        return .other;
    }

    /// The form of the range between two numbers: the cardinal form of each
    /// end, then `selectRange`. The ends are given as they are shown, as
    /// everywhere in this module ("1" to "2.0").
    pub fn cardinalRange(self: Rules, start: Operands, end: Operands) Category {
        return self.selectRange(self.cardinal(start), self.cardinal(end));
    }

    /// CLDR's name the rules were found under (`cs` for `cs_CZ`).
    pub fn name(self: Rules) []const u8 {
        return self.row.name;
    }
};

/// The rules of a locale (`cs`, `pt_PT`, `zh-Hant-TW`; ASCII
/// case-insensitive, `-` as `_`). A name CLDR lists no rules for drops its last
/// subtag until one matches, as CLDR says for plural rules; a POSIX suffix
/// (`cs_CZ.UTF-8`, `@euro`) is cut first. Null when CLDR does not know the
/// language's rules. No allocation.
pub fn rules(locale: []const u8) ?Rules {
    // CLDR gives plurals no parentLocales: shorter names only
    var fb: localeid.Fallback = .init(locale, '_', &.{});
    while (fb.next()) |n| {
        if (std.sort.binarySearch(cldr.Row, &cldr.rows, n, compareName)) |i| return .{ .row = &cldr.rows[i] };
    }
    return null;
}

/// `Rules.selectRange` for a locale name, as `rules` finds it. Null where
/// `rules` is null.
pub fn selectRange(locale: []const u8, start: Category, end: Category) ?Category {
    return (rules(locale) orelse return null).selectRange(start, end);
}

fn compareName(name: []const u8, row: cldr.Row) std.math.Order {
    const n = @min(name.len, row.name.len);
    for (name[0..n], row.name[0..n]) |a, b| {
        const o = std.math.order(fold(a), fold(b));
        if (o != .eq) return o;
    }
    return std.math.order(name.len, row.name.len);
}

fn fold(c: u8) u8 {
    return if (c == '-') '_' else std.ascii.toLower(c);
}

/// One text per category; `other` stands in for those not given.
pub const Forms = struct {
    zero: ?[]const u8 = null,
    one: ?[]const u8 = null,
    two: ?[]const u8 = null,
    few: ?[]const u8 = null,
    many: ?[]const u8 = null,
    other: []const u8,

    pub fn get(self: Forms, c: Category) []const u8 {
        return switch (c) {
            .other => self.other,
            inline else => |x| @field(self, @tagName(x)),
        } orelse self.other;
    }
};

// ---- the table's rules -----------------------------------------------------

/// `n % 10 = 2..4` of a rule, or with `negate` `n % 10 != 2..4`.
pub const Relation = struct {
    op: enum { n, i, v, w, f, t, e },
    /// 0: the operand itself.
    mod: u32 = 0,
    negate: bool = false,
    /// Ranges with both ends.
    in: []const [2]u32,

    fn holds(r: Relation, n: Operands) bool {
        const x: u64 = switch (r.op) {
            // a value between two integers is in no range
            .n => if (n.t != 0) return r.negate else n.i,
            .i => n.i,
            .v => n.v,
            .w => n.w,
            .f => n.f,
            .t => n.t,
            .e => n.e,
        };
        const y = if (r.mod == 0) x else x % r.mod;
        for (r.in) |range| if (range[0] <= y and y <= range[1]) return !r.negate;
        return r.negate;
    }
};

/// One line of `pluralRanges.xml`: ends of these forms make a range of the `result` form.
pub const RangeRule = struct { start: Category, end: Category, result: Category };

/// The category of a number for which all relations of one of `any` hold.
pub const Rule = struct { category: Category, any: []const []const Relation };

fn category(set: ?u8, n: Operands) Category {
    for (cldr.sets[set orelse 0]) |rule| {
        for (rule.any) |all| {
            for (all) |relation| {
                if (!relation.holds(n)) break;
            } else return rule.category;
        }
    }
    return .other;
}

fn categories(set: ?u8) std.EnumSet(Category) {
    var r: std.EnumSet(Category) = .initOne(.other);
    for (cldr.sets[set orelse 0]) |rule| r.insert(rule.category);
    return r;
}

test {
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("review_test.zig");
}
