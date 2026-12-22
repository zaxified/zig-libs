// SPDX-License-Identifier: MIT

//! Full Unicode case mapping of UTF-8 strings: lower, upper, title, capitalize,
//! swapcase, casefold, and the simple per-code-point mappings.
//!
//! Behaviour is CPython's `str` methods (3.14, Unicode 16 there, 18 here): the
//! mappings are UnicodeData's simple ones overridden by the **unconditional** entries
//! of SpecialCasing.txt (ß -> SS, ŉ -> ʼN, İ -> i̇, ligatures, Greek iota subscript),
//! lowercase applies the Final_Sigma rule, and no language-tailored rule is applied
//! (Turkish/Azeri dotted and dotless i, Lithuanian dot retention: SpecialCasing's
//! conditional entries; Python and Rust do not apply them either). Rust's
//! `str::to_lowercase` / `to_uppercase` give the same results; Go's
//! `strings.ToLower` / `ToUpper` use SIMPLE mappings (no ß -> SS), so they differ.

const std = @import("std");
const ucd = @import("ucd.zig");
const utf8 = @import("utf8.zig");
const t = @import("tables.zig");
const common = @import("common.zig");
const wordbreak = @import("wordbreak.zig");

pub const Options = common.Options;
pub const Error = common.Error;
pub const WriteError = common.WriteError;
const Emitter = common.Emitter;

pub const Mode = enum { lower, upper, title, word_title, capitalize, swapcase, casefold };

const Kind = enum { lower, upper, title, fold };

fn findSpecial(comptime list: anytype, cp: u21) ?t.Special {
    var lo: usize = 0;
    var hi: usize = list.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const e = list[mid];
        if (e.cp == cp) return e;
        if (e.cp < cp) lo = mid + 1 else hi = mid;
    }
    return null;
}

inline fn table(comptime kind: Kind) type {
    return switch (kind) {
        .lower => t.lower,
        .upper => t.upper,
        .title => t.title,
        .fold => t.fold,
    };
}

/// The simple mapping of `cp` (identity if none).
fn simple(comptime kind: Kind, cp: u21) u21 {
    const v: i32 = ucd.look(table(kind), cp);
    const d = v >> 1;
    if (d == 0) return cp;
    const r: i32 = @as(i32, cp) + d;
    return @intCast(r); // in 0..0x10FFFF by construction of the table
}

/// Emit the full mapping of `cp` (up to three code points).
fn emitFull(comptime kind: Kind, em: anytype, cp: u21) !void {
    const v: i32 = ucd.look(table(kind), cp);
    if (v & 1 != 0) {
        const sp = findSpecial(switch (kind) {
            .lower => t.special_lower,
            .upper => t.special_upper,
            .title => t.special_title,
            .fold => t.special_fold,
        }, cp);
        if (sp) |e| {
            for (e.m[0..e.len]) |m| try em.cp(@intCast(m));
            return;
        }
    }
    try em.cp(simple(kind, cp));
}

/// True if, skipping Case_Ignorable code points from `i`, the next one is Cased.
fn followedByCased(s: []const u8, start: usize) bool {
    var i = start;
    while (i < s.len) {
        const st = utf8.step(s, i);
        const fl = ucd.flags(st.cp);
        if (fl & ucd.f_ignorable == 0) return fl & ucd.f_cased != 0;
        i += st.len;
    }
    return false;
}

fn emitLower(em: anytype, s: []const u8, next: usize, cp: u21, ctx_cased: bool) !void {
    if (cp == 0x03A3) {
        // Final_Sigma (Unicode §3.13 table 3-17): preceded by a cased letter (skipping
        // case-ignorables) and not followed by one.
        const final = ctx_cased and !followedByCased(s, next);
        return em.cp(if (final) 0x03C2 else 0x03C3);
    }
    return emitFull(.lower, em, cp);
}

// Flat per-code-point copies of the three-stage tables for U+0000..U+07FF (every
// one- and two-byte sequence), filled at compile time from the same tables, so the
// hot path of Latin, Greek, Cyrillic, Hebrew and Arabic text is one load, not three
// dependent ones. Built from the generated tables: never out of step with them.
const flat_n = 0x800;

fn flatMap(comptime kind: Kind) [flat_n]i32 {
    @setEvalBranchQuota(1_000_000);
    var a: [flat_n]i32 = undefined;
    for (&a, 0..) |*e, cp| e.* = ucd.look(table(kind), @intCast(cp));
    return a;
}

fn flatFlags() [flat_n]u16 {
    @setEvalBranchQuota(1_000_000);
    var a: [flat_n]u16 = undefined;
    for (&a, 0..) |*e, cp| e.* = ucd.flags(@intCast(cp));
    return a;
}

const flat_flags = flatFlags();
const flat_lower = flatMap(.lower);
const flat_upper = flatMap(.upper);
const flat_fold = flatMap(.fold);

inline fn flatOrLook(comptime kind: Kind, cp: u21) i32 {
    if (cp < flat_n) return switch (kind) {
        .lower => flat_lower[cp],
        .upper => flat_upper[cp],
        .fold => flat_fold[cp],
        .title => ucd.look(t.title, cp),
    };
    return ucd.look(table(kind), cp);
}

inline fn flagsOf(cp: u21) u16 {
    return if (cp < flat_n) flat_flags[cp] else ucd.flags(cp);
}

/// ASCII: bit 0 Cased, bit 1 Case_Ignorable (the Final_Sigma context of `lower`).
const ascii_ctx: [128]u8 = blk: {
    var a: [128]u8 = undefined;
    for (&a, 0..) |*e, c| {
        const fl = ucd.flags(@intCast(c));
        e.* = @as(u8, @intFromBool(fl & ucd.f_cased != 0)) | (@as(u8, @intFromBool(fl & ucd.f_ignorable != 0)) << 1);
    }
    break :blk a;
};

/// Map `s` with `mode` into `out` (a `common` sink).
pub fn mapTo(comptime mode: Mode, out: anytype, s: []const u8, policy: utf8.InvalidUtf8) !void {
    const Out = @typeInfo(@TypeOf(out)).pointer.child;
    var em: Emitter(Out) = .{ .out = out };
    var i: usize = 0;
    var ctx_cased = false; // the last non-case-ignorable code point was Cased (Final_Sigma context)
    var prev_cased = false; // Python title(): the previous code point was Cased
    var first = true;
    var word_end: usize = 0; // word_title: where the current UAX #29 word ends
    var word_titled = false; // word_title: its first cased code point is done
    // lower / upper / casefold carry no state but `ctx_cased` (lower only): a fast path
    // below takes ASCII runs and well-formed two- and three-byte sequences with a plain
    // simple mapping; everything else (Σ, special casing, other lengths, invalid bytes)
    // falls through to the general body, which sees untouched state.
    const fast = mode == .lower or mode == .upper or mode == .casefold;
    const kind: Kind = switch (mode) {
        .upper => .upper,
        .casefold => .fold,
        else => .lower,
    };
    while (i < s.len) {
        if (fast) {
            const b0 = s[i];
            if (b0 < 0x80) {
                if (em.n == em.buf.len) try em.flush();
                const room = em.buf.len - em.n;
                const end = i + @min(s.len - i, room);
                var j = i;
                var o = em.n;
                var cc = ctx_cased;
                while (j < end) : (j += 1) {
                    const c = s[j];
                    if (c >= 0x80) break;
                    em.buf[o] = switch (kind) {
                        .upper => if (c >= 'a' and c <= 'z') c - 0x20 else c,
                        else => if (c >= 'A' and c <= 'Z') c + 0x20 else c,
                    };
                    o += 1;
                    if (mode == .lower) {
                        const x = ascii_ctx[c];
                        cc = if (x & 2 != 0) cc else x & 1 != 0;
                    }
                }
                em.n = o;
                ctx_cased = cc;
                i = j;
                prev_cased = false;
                first = false;
                continue;
            }
            var cp: u21 = undefined;
            var len: usize = undefined;
            if (b0 >= 0xC2 and b0 <= 0xDF and i + 1 < s.len and s[i + 1] & 0xC0 == 0x80) {
                cp = (@as(u21, b0 & 0x1F) << 6) | (s[i + 1] & 0x3F);
                len = 2;
            } else if (b0 >= 0xE1 and b0 <= 0xEF and b0 != 0xED and i + 2 < s.len and s[i + 1] & 0xC0 == 0x80 and s[i + 2] & 0xC0 == 0x80) {
                cp = (@as(u21, b0 & 0x0F) << 12) | (@as(u21, s[i + 1] & 0x3F) << 6) | (s[i + 2] & 0x3F);
                len = 3;
            } else cp = 0xFFFFF; // sentinel: general path
            if (cp != 0xFFFFF and !(mode == .lower and cp == 0x03A3)) {
                const v = flatOrLook(kind, cp);
                if (v & 1 == 0) {
                    if (em.n + 4 > em.buf.len) try em.flush();
                    const d = v >> 1;
                    if (d == 0) {
                        em.buf[em.n] = b0;
                        em.buf[em.n + 1] = s[i + 1];
                        if (len == 3) em.buf[em.n + 2] = s[i + 2];
                        em.n += len;
                    } else {
                        em.n += utf8.encode(@intCast(@as(i32, cp) + d), em.buf[em.n..][0..4]);
                    }
                    if (mode == .lower) {
                        const fl = flagsOf(cp);
                        if (fl & ucd.f_ignorable == 0) ctx_cased = fl & ucd.f_cased != 0;
                    }
                    prev_cased = false;
                    first = false;
                    i += len;
                    continue;
                }
            }
        }
        const u = try utf8.unit(s, i, policy);
        const next = i + u.len;
        if (u.raw) {
            try em.bytes(s[i..next]);
            ctx_cased = false;
            prev_cased = false;
            first = false;
            i = next;
            continue;
        }
        const c = u.cp;
        const fl = ucd.flags(c);
        if (mode == .word_title and i >= word_end) {
            word_end = try wordbreak.wordEnd(s, i, policy);
            word_titled = false;
        }
        switch (mode) {
            .lower => try emitLower(&em, s, next, c, ctx_cased),
            .upper => try emitFull(.upper, &em, c),
            .casefold => try emitFull(.fold, &em, c),
            .title => if (prev_cased) try emitLower(&em, s, next, c, ctx_cased) else try emitFull(.title, &em, c),
            .word_title => if (!word_titled and fl & ucd.f_cased != 0) {
                try emitFull(.title, &em, c);
                word_titled = true;
            } else try emitLower(&em, s, next, c, ctx_cased),
            .capitalize => if (first) try emitFull(.title, &em, c) else try emitLower(&em, s, next, c, ctx_cased),
            .swapcase => if (fl & ucd.f_upper != 0)
                try emitLower(&em, s, next, c, ctx_cased)
            else if (fl & ucd.f_lower != 0)
                try emitFull(.upper, &em, c)
            else
                try em.cp(c),
        }
        if (fl & ucd.f_ignorable == 0) ctx_cased = fl & ucd.f_cased != 0;
        prev_cased = fl & ucd.f_cased != 0;
        first = false;
        i = next;
    }
    try em.flush();
}

fn toWriter(comptime mode: Mode, w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    var o: common.WriterOut = .{ .w = w };
    return mapTo(mode, &o, s, opts.invalid_utf8);
}

fn toOwned(comptime mode: Mode, a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    var o: common.ListOut = .{ .a = a, .cap = opts.max_output };
    errdefer o.deinit();
    try o.list.ensureTotalCapacity(a, @min(s.len, opts.max_output));
    try mapTo(mode, &o, s, opts.invalid_utf8);
    return o.toOwned();
}

// ── public API ──────────────────────────────────────────────────────────────

/// Python `str.lower()` / Rust `str::to_lowercase()`: full lowercase mapping with the
/// Final_Sigma rule (Σ -> ς at the end of a word, else σ); İ -> i̇ (two code points).
pub fn lower(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.lower, a, s, opts);
}
/// Writer form of `lower`; allocates nothing.
pub fn lowerTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.lower, w, s, opts);
}

/// Python `str.upper()` / Rust `str::to_uppercase()`: full uppercase mapping (ß -> SS,
/// ŉ -> ʼN, ǰ -> J̌, ligatures and the Greek iota-subscript forms expand).
pub fn upper(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.upper, a, s, opts);
}
/// Writer form of `upper`; allocates nothing.
pub fn upperTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.upper, w, s, opts);
}

/// Python `str.title()`: the first Cased code point of each run of Cased code points
/// gets its full titlecase mapping, the rest their lowercase one (with Final_Sigma).
/// "Run" is Python's: any non-Cased code point (a digit, an apostrophe, a hyphen) ends
/// it, so `"they're"` becomes `"They'Re"`. polars `str.to_titlecase` and ICU's word
/// breaking differ (see SPEC.md, Backlog).
pub fn title(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.title, a, s, opts);
}
/// Writer form of `title`; allocates nothing.
pub fn titleTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.title, w, s, opts);
}

/// Titlecase by words (Unicode Standard §3.13 `toTitlecase`; Go `cases.Title`, ICU's
/// titlecasing with a word break iterator): cut the text into UAX #29 words, titlecase
/// (full mapping) the first Cased code point of each word and lowercase the rest of it
/// (with Final_Sigma). `they're` -> `They're` (the apostrophe does not end the word),
/// `1st` becomes `1St` (a digit does not end a word, the first *cased* code point is the
/// `s`); `title` (CPython's rule) gives `They'Re` for the first. Ill-formed bytes follow `opts.invalid_utf8` and each stretch is a
/// word of its own.
pub fn titleWords(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.word_title, a, s, opts);
}
/// Writer form of `titleWords`; allocates nothing.
pub fn titleWordsTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.word_title, w, s, opts);
}

/// Python `str.capitalize()` (3.8+): the first code point titlecased (`ǆ` -> `ǅ`, `ß` ->
/// `Ss`), the rest lowercased. pandas `Series.str.capitalize` is this; Rust has no
/// equivalent.
pub fn capitalize(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.capitalize, a, s, opts);
}
/// Writer form of `capitalize`; allocates nothing.
pub fn capitalizeTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.capitalize, w, s, opts);
}

/// Python `str.swapcase()`: Uppercase code points lowercased (full, with Final_Sigma),
/// Lowercase ones uppercased (full); everything else (titlecase `ǅ`, uncased) unchanged.
/// Note that `s.swapcase().swapcase() == s` does not always hold (ß -> SS -> ss).
pub fn swapcase(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.swapcase, a, s, opts);
}
/// Writer form of `swapcase`; allocates nothing.
pub fn swapcaseTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.swapcase, w, s, opts);
}

/// Python `str.casefold()`: full case folding (CaseFolding.txt status C and F): ß -> ss,
/// ﬁ -> fi, ς -> σ. For caseless matching, not display. Rust's std has no casefold.
pub fn casefold(a: std.mem.Allocator, s: []const u8, opts: Options) Error![]u8 {
    return toOwned(.casefold, a, s, opts);
}
/// Writer form of `casefold`; allocates nothing.
pub fn casefoldTo(w: *std.Io.Writer, s: []const u8, opts: Options) WriteError!void {
    return toWriter(.casefold, w, s, opts);
}

/// Simple lowercase mapping of one code point (UnicodeData field 13; Rust's `char::to_lowercase`
/// is the full mapping; Go's `unicode.ToLower` is this). Identity above U+10FFFF.
pub fn toLowerCp(cp: u21) u21 {
    return simple(.lower, cp);
}
/// Simple uppercase mapping (UnicodeData field 12; Go's `unicode.ToUpper`). `ß` maps to itself.
pub fn toUpperCp(cp: u21) u21 {
    return simple(.upper, cp);
}
/// Simple titlecase mapping (UnicodeData field 14; Go's `unicode.ToTitle`).
pub fn toTitleCp(cp: u21) u21 {
    return simple(.title, cp);
}
/// Full case folding of one code point (CaseFolding.txt status C and F), the mapping
/// `casefold` applies to it: `buf[0..n]`, n in 1..3.
pub fn foldFullCp(cp: u21, buf: *[3]u21) usize {
    const v: i32 = ucd.look(t.fold, cp);
    if (v & 1 != 0) {
        if (findSpecial(t.special_fold, cp)) |e| {
            for (e.m[0..e.len], buf[0..e.len]) |m, *o| o.* = @intCast(m);
            return e.len;
        }
    }
    buf[0] = simple(.fold, cp);
    return 1;
}

/// Simple case folding (CaseFolding.txt status C and S; Go's `unicode.SimpleFold` is an
/// orbit step, not this; Python has no per-character equivalent).
pub fn foldCp(cp: u21) u21 {
    return simple(.fold, cp);
}

test "fast path agrees with the general decode on random byte soup (upper, lower without sigma, casefold)" {
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xca5e);
    const r = prng.random();
    const alphabet = [_]u8{ 'a', 'Z', '0', ' ', 0xC3, 0xA9, 0xC2, 0x80, 0xE2, 0x82, 0xAC, 0xE1, 0xBA, 0x9E, 0xED, 0xA0, 0xF0, 0x9F, 0x98, 0x80, 0xC0, 0xFF, 0xCF, 0x83, 0xCE, 0xA3, 0xC7, 0x85, 0xEF, 0xAC, 0x80, 0xE0 };
    var buf: [40]u8 = undefined;
    for (0..20000) |_| {
        const n = r.uintLessThan(usize, buf.len);
        for (buf[0..n]) |*b| b.* = alphabet[r.uintLessThan(usize, alphabet.len)];
        const s = buf[0..n];
        inline for (.{ Mode.upper, Mode.lower, Mode.casefold }) |mode| {
            inline for (.{ utf8.InvalidUtf8.replace, utf8.InvalidUtf8.pass_through }) |pol| {
                var got: common.ListOut = .{ .a = a, .cap = 1 << 20 };
                defer got.deinit();
                try mapTo(mode, &got, s, pol);
                var want: common.ListOut = .{ .a = a, .cap = 1 << 20 };
                defer want.deinit();
                var em: Emitter(common.ListOut) = .{ .out = &want };
                var i: usize = 0;
                var ctx = false;
                while (i < s.len) {
                    const u = try utf8.unit(s, i, pol);
                    const next = i + u.len;
                    if (u.raw) {
                        try em.bytes(s[i..next]);
                        ctx = false;
                    } else {
                        switch (mode) {
                            .upper => try emitFull(.upper, &em, u.cp),
                            .casefold => try emitFull(.fold, &em, u.cp),
                            else => try emitLower(&em, s, next, u.cp, ctx),
                        }
                        const fl = ucd.flags(u.cp);
                        if (fl & ucd.f_ignorable == 0) ctx = fl & ucd.f_cased != 0;
                    }
                    i = next;
                }
                try em.flush();
                try std.testing.expectEqualSlices(u8, want.list.items, got.list.items);
            }
        }
    }
}

test "flat tables and flagsOf equal the three-stage lookup across the flat boundary" {
    var cp: u21 = 0;
    while (cp < flat_n + 0x180) : (cp += 1) {
        try std.testing.expectEqual(ucd.look(t.lower, cp), flatOrLook(.lower, cp));
        try std.testing.expectEqual(ucd.look(t.upper, cp), flatOrLook(.upper, cp));
        try std.testing.expectEqual(ucd.look(t.fold, cp), flatOrLook(.fold, cp));
        try std.testing.expectEqual(ucd.look(t.title, cp), flatOrLook(.title, cp));
        try std.testing.expectEqual(ucd.flags(cp), flagsOf(cp));
    }
    for ([_]u21{ 0x1E9E, 0xFFFF, 0x10400, 0x10FFFF }) |c| {
        try std.testing.expectEqual(ucd.look(t.lower, c), flatOrLook(.lower, c));
        try std.testing.expectEqual(ucd.look(t.upper, c), flatOrLook(.upper, c));
        try std.testing.expectEqual(ucd.look(t.fold, c), flatOrLook(.fold, c));
        try std.testing.expectEqual(ucd.flags(c), flagsOf(c));
    }
}

test "fast path crosses the 256-byte emit buffer at every offset (ASCII runs and 2/3-byte units)" {
    const a = std.testing.allocator;
    const Unit = struct { in: []const u8, up: []const u8, lo: []const u8 };
    const units = [_]Unit{
        .{ .in = "a", .up = "A", .lo = "a" },
        .{ .in = "Q", .up = "Q", .lo = "q" },
        .{ .in = "7", .up = "7", .lo = "7" },
        .{ .in = "\u{e9}", .up = "\u{c9}", .lo = "\u{e9}" },
        .{ .in = "\u{c9}", .up = "\u{c9}", .lo = "\u{e9}" },
        .{ .in = "\u{20ac}", .up = "\u{20ac}", .lo = "\u{20ac}" },
        .{ .in = "\u{1d79}", .up = "\u{a77d}", .lo = "\u{1d79}" }, // 3-byte, maps to a 3-byte letter
        .{ .in = "\u{1c4}", .up = "\u{1c4}", .lo = "\u{1c6}" },
    };
    var prng = std.Random.DefaultPrng.init(0x256);
    const r = prng.random();
    var in: std.ArrayList(u8) = .empty;
    defer in.deinit(a);
    var up: std.ArrayList(u8) = .empty;
    defer up.deinit(a);
    var lo: std.ArrayList(u8) = .empty;
    defer lo.deinit(a);
    for (0..6) |round| {
        in.clearRetainingCapacity();
        up.clearRetainingCapacity();
        lo.clearRetainingCapacity();
        // round 0: pure ASCII run; others: random mixes, long enough to cross the buffer many times
        for (0..1500) |_| {
            const u = if (round == 0) units[r.uintLessThan(usize, 3)] else units[r.uintLessThan(usize, units.len)];
            try in.appendSlice(a, u.in);
            try up.appendSlice(a, u.up);
            try lo.appendSlice(a, u.lo);
        }
        const gu = try upper(a, in.items, .{});
        defer a.free(gu);
        try std.testing.expectEqualSlices(u8, up.items, gu);
        const gl = try lower(a, in.items, .{});
        defer a.free(gl);
        try std.testing.expectEqualSlices(u8, lo.items, gl);
        const gf = try casefold(a, in.items, .{});
        defer a.free(gf);
        try std.testing.expectEqualSlices(u8, lo.items, gf);
    }
}
