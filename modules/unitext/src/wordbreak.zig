// SPDX-License-Identifier: MIT
//! Word boundaries (UAX #29 §4, rules WB1-WB999) over UTF-8, and the Word_Break
//! property they read.
//!
//! The property values come from `ucd_ranges.zig` (the `wb=` and `extpict` tables the
//! `regex` module also reads for `\p{wb=...}`), decoded once at compile time into one
//! sorted range list. `regex` has no word-boundary algorithm of its own (its `\b` is
//! the Unicode `\w` / non-`\w` edge, not UAX #29), so the rules exist only here.
//!
//! The rules are applied in one forward pass with the previous two non-ignorable
//! classes (WB4 skips Extend, Format and ZWJ) and a Regional_Indicator run length; the
//! three rules that look ahead (WB6, WB7b, WB12) peek past the ignorable run that
//! follows the candidate, which the pass then consumes, so the scan is linear.

const std = @import("std");
const rt = @import("ucd_ranges.zig");
const utf8 = @import("utf8.zig");

/// The Word_Break property values of UAX #29 Table 3, plus `other` (the default).
/// `ALetter` is `aletter`, `Hebrew_Letter` `hebrew_letter`, `MidNumLet` `mid_num_let`,
/// `Single_Quote` `single_quote`, `Double_Quote` `double_quote`.
pub const Class = enum {
    other,
    cr,
    lf,
    newline,
    extend,
    zwj,
    regional_indicator,
    format,
    katakana,
    hebrew_letter,
    aletter,
    single_quote,
    double_quote,
    mid_num_let,
    mid_letter,
    mid_num,
    numeric,
    extend_num_let,
    wseg_space,
};

const Range = struct { lo: u21, hi: u21, class: Class };

fn baseOf(comptime key: []const u8) u16 {
    for (rt.names) |n| if (std.mem.eql(u8, n.name, key)) return n.base;
    @compileError("ucd_ranges has no class " ++ key);
}

/// Append the ranges of table `base` to `out[n.*..]` (or only count them when `out` is
/// null), each tagged `class`.
fn decode(comptime base: u16, comptime class: Class, out: ?[]Range, n: *usize) void {
    const t = rt.bases[base];
    const bytes = rt.data[t.offset..][0..t.size];
    var i: usize = 0;
    var next_lo: u32 = 0;
    var left = t.count;
    while (left > 0) : (left -= 1) {
        var v: [2]u32 = undefined;
        for (&v) |*x| {
            var acc: u32 = 0;
            var shift: u5 = 0;
            while (true) {
                const c = bytes[i];
                i += 1;
                acc |= @as(u32, c & 0x7f) << shift;
                if (c < 0x80) break;
                shift += 7;
            }
            x.* = acc;
        }
        const lo = next_lo + v[0];
        const hi = lo + v[1];
        next_lo = hi + 1;
        if (out) |o| o[n.*] = .{ .lo = @intCast(lo), .hi = @intCast(hi), .class = class };
        n.* += 1;
    }
}

const class_keys = .{
    .{ "wb=cr", Class.cr },
    .{ "wb=lf", Class.lf },
    .{ "wb=newline", Class.newline },
    .{ "wb=extend", Class.extend },
    .{ "wb=zwj", Class.zwj },
    .{ "wb=ri", Class.regional_indicator },
    .{ "wb=format", Class.format },
    .{ "wb=katakana", Class.katakana },
    .{ "wb=hebrewletter", Class.hebrew_letter },
    .{ "wb=aletter", Class.aletter },
    .{ "wb=singlequote", Class.single_quote },
    .{ "wb=doublequote", Class.double_quote },
    .{ "wb=midnumlet", Class.mid_num_let },
    .{ "wb=midletter", Class.mid_letter },
    .{ "wb=midnum", Class.mid_num },
    .{ "wb=numeric", Class.numeric },
    .{ "wb=extendnumlet", Class.extend_num_let },
    .{ "wb=wsegspace", Class.wseg_space },
};

fn rangeLess(_: void, a: Range, b: Range) bool {
    return a.lo < b.lo;
}

/// Every non-`other` range, sorted by start (the classes are disjoint).
const ranges: []const Range = blk: {
    @setEvalBranchQuota(4_000_000);
    var count: usize = 0;
    for (class_keys) |k| decode(baseOf(k[0]), k[1], null, &count);
    var out: [count]Range = undefined;
    var n: usize = 0;
    for (class_keys) |k| decode(baseOf(k[0]), k[1], &out, &n);
    std.mem.sort(Range, &out, {}, rangeLess);
    const final = out;
    break :blk &final;
};

const pict_ranges: []const Range = blk: {
    @setEvalBranchQuota(1_000_000);
    var count: usize = 0;
    decode(baseOf("extpict"), .other, null, &count);
    var out: [count]Range = undefined;
    var n: usize = 0;
    decode(baseOf("extpict"), .other, &out, &n);
    const final = out;
    break :blk &final;
};

fn search(rs: []const Range, cp: u21) ?Class {
    var lo: usize = 0;
    var hi: usize = rs.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (cp < rs[mid].lo) hi = mid else if (cp > rs[mid].hi) lo = mid + 1 else return rs[mid].class;
    }
    return null;
}

const ascii_classes: [128]Class = blk: {
    @setEvalBranchQuota(1_000_000);
    var t: [128]Class = undefined;
    for (&t, 0..) |*c, i| c.* = search(ranges, @intCast(i)) orelse .other;
    break :blk t;
};

/// The Word_Break value of `cp` (`.other` for a value no table lists, and for an
/// argument above U+10FFFF).
pub fn classOf(cp: u21) Class {
    if (cp < 128) return ascii_classes[cp];
    return search(ranges, cp) orelse .other;
}

/// Whether `cp` has the Extended_Pictographic property (rule WB3c).
pub fn isExtendedPictographic(cp: u21) bool {
    return search(pict_ranges, cp) != null;
}

fn ignorable(c: Class) bool {
    return c == .extend or c == .format or c == .zwj;
}

fn hardBreak(c: Class) bool {
    return c == .cr or c == .lf or c == .newline;
}

fn ahLetter(c: Class) bool {
    return c == .aletter or c == .hebrew_letter;
}

/// MidLetter | MidNumLetQ (MidNumLet or Single_Quote).
fn midLetterQ(c: Class) bool {
    return c == .mid_letter or c == .mid_num_let or c == .single_quote;
}

/// MidNum | MidNumLetQ.
fn midNumQ(c: Class) bool {
    return c == .mid_num or c == .mid_num_let or c == .single_quote;
}

fn classAt(s: []const u8, i: usize, policy: utf8.InvalidUtf8) error{InvalidUtf8}!struct { class: Class, pict: bool, len: usize } {
    const u = try utf8.unit(s, i, policy);
    if (u.raw) return .{ .class = .other, .pict = false, .len = u.len };
    return .{ .class = classOf(u.cp), .pict = isExtendedPictographic(u.cp), .len = u.len };
}

/// The class of the first non-ignorable code point at or after `i` (`null` at the end).
fn lookahead(s: []const u8, from: usize, policy: utf8.InvalidUtf8) error{InvalidUtf8}!?Class {
    var i = from;
    while (i < s.len) {
        const c = try classAt(s, i, policy);
        if (!ignorable(c.class)) return c.class;
        i += c.len;
    }
    return null;
}

/// The end of the word that starts at `start` (`start < s.len`): the offset of the next
/// boundary, always greater than `start`. Ill-formed bytes follow `policy` and count as
/// one `.other` code point each stretch.
pub fn wordEnd(s: []const u8, start: usize, policy: utf8.InvalidUtf8) error{InvalidUtf8}!usize {
    std.debug.assert(start < s.len);
    var i = start;
    var pr: ?Class = null; // the raw previous code point
    var p: ?Class = null; // the previous code point WB4 does not skip
    var p2: ?Class = null; // the one before it
    var ri_run: u32 = 0; // Regional_Indicators in a row ending at `p`
    while (i < s.len) {
        const c = try classAt(s, i, policy);
        const cl = c.class;
        if (pr) |r| {
            const pe = p.?;
            const no_break = blk: {
                if (r == .cr and cl == .lf) break :blk true; // WB3
                if (hardBreak(r)) break :blk false; // WB3a
                if (hardBreak(cl)) break :blk false; // WB3b
                if (r == .zwj and c.pict) break :blk true; // WB3c
                if (r == .wseg_space and cl == .wseg_space) break :blk true; // WB3d
                if (ignorable(cl)) break :blk true; // WB4
                if (ahLetter(pe) and ahLetter(cl)) break :blk true; // WB5
                if (ahLetter(pe) and midLetterQ(cl)) { // WB6
                    const n = try lookahead(s, i + c.len, policy);
                    if (n != null and ahLetter(n.?)) break :blk true;
                }
                if (p2 != null and ahLetter(p2.?) and midLetterQ(pe) and ahLetter(cl)) break :blk true; // WB7
                if (pe == .hebrew_letter and cl == .single_quote) break :blk true; // WB7a
                if (pe == .hebrew_letter and cl == .double_quote) { // WB7b
                    const n = try lookahead(s, i + c.len, policy);
                    if (n != null and n.? == .hebrew_letter) break :blk true;
                }
                if (p2 != null and p2.? == .hebrew_letter and pe == .double_quote and cl == .hebrew_letter) break :blk true; // WB7c
                if (pe == .numeric and cl == .numeric) break :blk true; // WB8
                if (ahLetter(pe) and cl == .numeric) break :blk true; // WB9
                if (pe == .numeric and ahLetter(cl)) break :blk true; // WB10
                if (p2 != null and p2.? == .numeric and midNumQ(pe) and cl == .numeric) break :blk true; // WB11
                if (pe == .numeric and midNumQ(cl)) { // WB12
                    const n = try lookahead(s, i + c.len, policy);
                    if (n != null and n.? == .numeric) break :blk true;
                }
                if (pe == .katakana and cl == .katakana) break :blk true; // WB13
                if ((ahLetter(pe) or pe == .numeric or pe == .katakana or pe == .extend_num_let) and cl == .extend_num_let) break :blk true; // WB13a
                if (pe == .extend_num_let and (ahLetter(cl) or cl == .numeric or cl == .katakana)) break :blk true; // WB13b
                if (pe == .regional_indicator and cl == .regional_indicator and ri_run % 2 == 1) break :blk true; // WB15, WB16
                break :blk false; // WB999
            };
            if (!no_break) return i;
        }
        // Advance the state. An ignorable code point after a real one is skipped (WB4); at
        // the start of a word it stands for itself.
        if (!(ignorable(cl) and p != null)) {
            p2 = p;
            p = cl;
            ri_run = if (cl == .regional_indicator) ri_run + 1 else 0;
        }
        pr = cl;
        i += c.len;
    }
    return s.len;
}

/// Iterator over the words (UAX #29 segments, spaces and punctuation included) of a
/// UTF-8 string. The slices borrow the input.
pub const Words = struct {
    s: []const u8,
    pos: usize = 0,
    policy: utf8.InvalidUtf8 = .reject,

    pub fn init(s: []const u8, policy: utf8.InvalidUtf8) Words {
        return .{ .s = s, .policy = policy };
    }

    /// The next segment, or null at the end. `error.InvalidUtf8` under `.reject`.
    pub fn next(self: *Words) error{InvalidUtf8}!?[]const u8 {
        if (self.pos >= self.s.len) return null;
        const end = try wordEnd(self.s, self.pos, self.policy);
        defer self.pos = end;
        return self.s[self.pos..end];
    }
};
