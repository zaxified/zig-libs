// SPDX-License-Identifier: MIT

//! PostgreSQL's regular expressions on the `regex` module. `~`, `SIMILAR TO`,
//! `substring` and the `regexp_*` functions compile an advanced regular
//! expression (ARE, Henry Spencer's engine in `src/backend/regex/`); this
//! file reads one after the server's lexer (`regc_lex.c`) and parser
//! (`regcomp.c`) and writes the same language in the `regex` module's Rust
//! grammar: every character and class as explicit code points, so that no
//! rule of the other grammar decides anything. What the engine cannot do
//! exactly is `error.Unsupported`, never an approximation.
//!
//! `similarEscape` is the server's `similar_to_escape`: SQL's pattern of
//! `SIMILAR TO` as an ARE.

const std = @import("std");
const Allocator = std.mem.Allocator;
const regex = @import("regex");
const unitext = @import("unitext");
const CaseMapping = @import("ast.zig").CaseMapping;

pub const Error = error{
    /// A pattern the server reads and this module does not match exactly.
    Unsupported,
    /// A pattern, flag or SIMILAR escape the server refuses (2201B,
    /// 22023, 2200C): its error, when the row reaches it.
    Invalid,
    OutOfMemory,
};

/// Options a pattern is compiled with: `~*` and the flags of the `regexp_*`
/// functions; the pattern's own `***=` and `(?…)` may change them.
pub const Flags = struct {
    icase: bool = false,
    /// `q`: the pattern is a literal text.
    quote: bool = false,
};

/// A pattern ready to match, and what the caller must know of it.
pub const Program = struct {
    /// Leftmost-longest, over explicit code points.
    re: regex.Regex,
    /// Capturing parentheses.
    groups: u32,
    /// The whole expression prefers the longest match (Spencer's greediness
    /// rules); false: the shortest, which the engine does not compute.
    longest: bool,
    /// A class whose members past ASCII the collation decides: `[:alpha:]`,
    /// `\d`, `\s`, `\w` and their kin.
    locale: bool,
    /// A word constraint (`\m`, `\M`, `\y`, `\Y`, `[[:<:]]`, `[[:>:]]`).
    words: bool,
    /// Any constraint: `^`, `$`, `\A`, `\Z` or a word one.
    constraints: bool,

    /// Whether the program can be asked about `text`: valid UTF-8 (a
    /// database holds nothing else), and nothing past ASCII where the
    /// collation would decide a class or a word.
    pub fn check(p: *const Program, text: []const u8, case: CaseMapping) error{Unsupported}!void {
        if (!std.unicode.utf8ValidateSlice(text)) return error.Unsupported;
        if (p.words or (p.locale and case != .ascii)) {
            for (text) |c| if (c >= 0x80) return error.Unsupported;
        }
    }
};

/// What a caller asks of a pattern.
pub const Use = enum {
    /// Whether it matches (`~`, `SIMILAR TO`, `regexp_like`).
    match,
    /// Where its matches lie (`regexp_count`, `regexp_instr`, `regexp_substr`).
    span,
    /// `span`, and the `g` flag is allowed (`regexp_replace`).
    replace,
    /// What the whole match covers (`substring(x FROM pattern)`).
    substring,
};

/// Refuses what `use` would compute differently from the server: the
/// shortest match, and the match of parentheses, which follow Spencer's
/// rules rather than the engine's.
pub fn fitFor(p: *const Program, use: Use, reason: ?*[]const u8) Error!void {
    const why: []const u8 = if (use != .match and !p.longest)
        "a pattern whose match is the shortest (a non-greedy quantifier first)"
    else if (use == .substring and p.groups > 0)
        "SUBSTRING of a pattern with parentheses: what they match follows Spencer's rules"
    else
        return;
    if (reason) |r| r.* = why;
    return error.Unsupported;
}

/// The flags argument of the `regexp_*` functions (`parse_re_flags`).
pub const Parsed = struct { flags: Flags = .{}, global: bool = false };

/// Reads `s` as the server reads a flags argument. The newline-sensitive
/// modes, expanded syntax and the other grammars are refused; a letter the
/// server does not know is its error 22023.
pub fn parseFlags(s: []const u8) Error!Parsed {
    var r: Parsed = .{};
    for (s) |c| switch (c) {
        'g' => r.global = true,
        'c' => r.flags.icase = false,
        'i' => r.flags.icase = true,
        'q' => r.flags.quote = true,
        's', 't' => {},
        'b', 'e', 'm', 'n', 'p', 'w', 'x' => return error.Unsupported,
        else => return error.Invalid,
    };
    return r;
}

/// Most code points the case-insensitive ranges of one pattern may walk
/// (`[a-z]` is 26): each one is asked for its counterparts, as the server
/// does; past this the pattern is refused, which bounds the time a pattern
/// from a row takes to compile.
pub const max_case_range = 100_000;

/// Compiles `pattern` as the server would with `flags`. `reason` learns why
/// a pattern is refused.
pub fn compile(a: Allocator, pattern: []const u8, flags: Flags, case: CaseMapping, reason: ?*[]const u8) Error!Program {
    var t: Translator = .{ .a = a, .src = pattern, .icase = flags.icase, .quote = flags.quote, .case = case };
    const greed = t.run() catch |e| {
        if (reason) |r| r.* = t.reason;
        return e;
    };
    const re = regex.Regex.compileOptions(a, t.out.items, .{ .syntax = .rust, .longest = true }) catch |e| {
        if (e == error.OutOfMemory) return error.OutOfMemory;
        if (reason) |r| r.* = "a regular expression too large for the engine";
        return error.Unsupported;
    };
    return .{
        .re = re,
        .groups = t.groups,
        .longest = greed != .lazy,
        .locale = t.locale,
        .words = t.words,
        .constraints = t.constraints,
    };
}

/// Spencer's greediness of an expression: none, the longest, the shortest.
const Greed = enum { none, greedy, lazy };

const Range = struct { lo: u21, hi: u21 };

/// A set of code points.
const Set = struct {
    items: std.ArrayList(Range) = .empty,

    fn add(s: *Set, a: Allocator, lo: u21, hi: u21) Error!void {
        try s.items.append(a, .{ .lo = lo, .hi = hi });
    }

    fn addSet(s: *Set, a: Allocator, o: Set) Error!void {
        try s.items.appendSlice(a, o.items.items);
    }

    fn lessThan(_: void, x: Range, y: Range) bool {
        return x.lo < y.lo;
    }

    /// Sorted, without overlaps or neighbours.
    fn normalize(s: *Set) void {
        const xs = s.items.items;
        std.mem.sort(Range, xs, {}, lessThan);
        var n: usize = 0;
        for (xs) |r| {
            if (n > 0 and @as(u32, r.lo) <= @as(u32, xs[n - 1].hi) + 1) {
                xs[n - 1].hi = @max(xs[n - 1].hi, r.hi);
            } else {
                xs[n] = r;
                n += 1;
            }
        }
        s.items.items.len = n;
    }

    /// Every code point not in `s` (which is normalized).
    fn complement(s: Set, a: Allocator) Error!Set {
        var out: Set = .{};
        var next: u32 = 0;
        for (s.items.items) |r| {
            if (r.lo > next) try out.add(a, @intCast(next), r.lo - 1);
            next = @as(u32, r.hi) + 1;
        }
        if (next <= max_cp) try out.add(a, @intCast(next), max_cp);
        return out;
    }
};

const max_cp: u21 = 0x10FFFF;

/// The character classes of `regc_locale.c`.
const Class = enum { alnum, alpha, ascii, blank, cntrl, digit, graph, lower, print, punct, space, upper, xdigit, word };

/// Members of `c` as the C locale has them; for the classes the server asks
/// the collation about (`isLocale`), these are its members within ASCII.
fn classSet(a: Allocator, c: Class) Error!Set {
    var s: Set = .{};
    const R = [2]u21;
    const ranges: []const R = switch (c) {
        .alnum => &.{ .{ '0', '9' }, .{ 'A', 'Z' }, .{ 'a', 'z' } },
        .alpha => &.{ .{ 'A', 'Z' }, .{ 'a', 'z' } },
        // hard-wired in the server, whatever the collation
        .ascii => &.{.{ 0, 0x7F }},
        .blank => &.{ .{ '\t', '\t' }, .{ ' ', ' ' } },
        .cntrl => &.{ .{ 0, 0x1F }, .{ 0x7F, 0x9F } },
        .xdigit => &.{ .{ '0', '9' }, .{ 'A', 'F' }, .{ 'a', 'f' } },
        .digit => &.{.{ '0', '9' }},
        .graph => &.{.{ 0x21, 0x7E }},
        .lower => &.{.{ 'a', 'z' }},
        .print => &.{.{ 0x20, 0x7E }},
        .punct => &.{ .{ 0x21, 0x2F }, .{ 0x3A, 0x40 }, .{ 0x5B, 0x60 }, .{ 0x7B, 0x7E } },
        .space => &.{ .{ 0x09, 0x0D }, .{ ' ', ' ' } },
        .upper => &.{.{ 'A', 'Z' }},
        .word => &.{ .{ '0', '9' }, .{ 'A', 'Z' }, .{ '_', '_' }, .{ 'a', 'z' } },
    };
    for (ranges) |r| try s.add(a, r[0], r[1]);
    return s;
}

/// Whether the server asks the collation about members of `c`.
fn isLocale(c: Class) bool {
    return switch (c) {
        .ascii, .blank, .cntrl, .xdigit => false,
        else => true,
    };
}

const Translator = struct {
    a: Allocator,
    src: []const u8,
    pos: usize = 0,
    out: std.ArrayList(u8) = .empty,
    icase: bool,
    quote: bool,
    case: CaseMapping,
    groups: u32 = 0,
    locale: bool = false,
    words: bool = false,
    constraints: bool = false,
    depth: u32 = 0,
    /// Code points the case-insensitive ranges have walked so far.
    walked: u32 = 0,
    reason: []const u8 = "",

    fn refuse(t: *Translator, why: []const u8) Error {
        if (t.reason.len == 0) t.reason = why;
        return error.Unsupported;
    }

    /// What the server refuses too (its 2201B).
    fn bad(t: *Translator, why: []const u8) Error {
        if (t.reason.len == 0) t.reason = why;
        return error.Invalid;
    }

    // ---- reading code points -------------------------------------------

    fn peekAt(t: *Translator, at: usize) Error!?u21 {
        if (at >= t.src.len) return null;
        const n = std.unicode.utf8ByteSequenceLength(t.src[at]) catch return t.refuse("a pattern that is no UTF-8");
        if (at + n > t.src.len) return t.refuse("a pattern that is no UTF-8");
        return std.unicode.utf8Decode(t.src[at..][0..n]) catch t.refuse("a pattern that is no UTF-8");
    }

    fn peek(t: *Translator) Error!?u21 {
        return t.peekAt(t.pos);
    }

    fn take(t: *Translator) Error!?u21 {
        const c = try t.peek() orelse return null;
        t.pos += std.unicode.utf8CodepointSequenceLength(c) catch unreachable;
        return c;
    }

    fn rest(t: *const Translator) []const u8 {
        return t.src[t.pos..];
    }

    /// `(?#…)` comments, which the lexer drops between tokens (an
    /// unfinished one runs to the end of the pattern).
    fn skipComments(t: *Translator) void {
        while (std.mem.startsWith(u8, t.rest(), "(?#")) {
            const close = std.mem.findScalarPos(u8, t.src, t.pos + 3, ')');
            t.pos = if (close) |c| c + 1 else t.src.len;
        }
    }

    /// The next token's first code point at the expression level.
    fn tok(t: *Translator) Error!?u21 {
        t.skipComments();
        return t.peek();
    }

    // ---- writing --------------------------------------------------------

    fn emit(t: *Translator, s: []const u8) Error!void {
        try t.out.appendSlice(t.a, s);
    }

    fn emitCp(t: *Translator, c: u21) Error!void {
        try t.out.print(t.a, "\\x{{{X}}}", .{c});
    }

    /// A class of explicit code points; surrogates are no code points of
    /// a text and stay out of the ranges.
    fn emitSet(t: *Translator, s: Set) Error!void {
        if (s.items.items.len == 0) return t.refuse("a bracket expression that matches nothing");
        try t.emit("[");
        for (s.items.items) |r| {
            const parts = [2]Range{ .{ .lo = r.lo, .hi = @min(r.hi, 0xD7FF) }, .{ .lo = @max(r.lo, 0xE000), .hi = r.hi } };
            for (parts) |q| {
                if (q.lo > q.hi) continue;
                try t.emitCp(q.lo);
                if (q.hi != q.lo) {
                    try t.emit("-");
                    try t.emitCp(q.hi);
                }
            }
        }
        try t.emit("]");
    }

    fn lower(t: *const Translator, c: u21) u21 {
        return switch (t.case) {
            .ascii => if (c < 0x80) std.ascii.toLower(@intCast(c)) else c,
            .simple, .full => unitext.toLowerCp(c),
        };
    }

    fn upper(t: *const Translator, c: u21) u21 {
        return switch (t.case) {
            .ascii => if (c < 0x80) std.ascii.toUpper(@intCast(c)) else c,
            .simple, .full => unitext.toUpperCp(c),
        };
    }

    /// `allcases`: the lower and the upper case of `c`, not `c` itself
    /// when it is neither (a title-case letter such as `ǅ`).
    fn allCases(t: *Translator, s: *Set, c: u21) Error!void {
        const l = t.lower(c);
        try s.add(t.a, l, l);
        const u = t.upper(c);
        try s.add(t.a, u, u);
    }

    /// A character of the pattern, and its case counterparts under `i`.
    fn literal(t: *Translator, c: u21) Error!void {
        if (!t.icase) return t.emitCp(c);
        var s: Set = .{};
        try t.allCases(&s, c);
        s.normalize();
        try t.emitSet(s);
    }

    fn class(t: *Translator, c: Class) Error!Set {
        // the case-insensitive upper and lower are alpha (`cclasscvec`)
        const k: Class = if (t.icase and (c == .lower or c == .upper)) .alpha else c;
        if (isLocale(k)) {
            // ICU counts the ASCII symbols out of punct, and FS..US into space
            if (t.case == .full and (k == .punct or k == .space)) return t.refuse("a class ICU and libc disagree on within ASCII");
            t.locale = true;
        }
        return classSet(t.a, k);
    }

    // ---- the grammar ------------------------------------------------------

    fn run(t: *Translator) Error!Greed {
        if (!t.quote) try t.prefixes();
        if (t.quote) {
            while (try t.take()) |c| try t.literal(c);
            return .none;
        }
        const g = try t.alternation();
        if (t.pos < t.src.len) return t.bad("a closing parenthesis without its opening one");
        return g;
    }

    /// `***=`, `***:` and the embedded options at the start (`prefixes`).
    fn prefixes(t: *Translator) Error!void {
        if (t.src.len >= 4 and std.mem.startsWith(u8, t.src, "***")) {
            switch (t.src[3]) {
                '=' => {
                    t.pos = 4;
                    t.quote = true;
                    return;
                },
                ':' => t.pos = 4,
                else => return t.bad("a director the server refuses"),
            }
        }
        const r = t.rest();
        if (r.len >= 3 and r[0] == '(' and r[1] == '?' and std.ascii.isAlphabetic(r[2])) {
            t.pos += 2;
            while (t.pos < t.src.len and std.ascii.isAlphabetic(t.src[t.pos])) : (t.pos += 1) switch (t.src[t.pos]) {
                'c' => t.icase = false,
                'i' => t.icase = true,
                'q' => t.quote = true,
                's', 't' => {},
                'm', 'n', 'p', 'w' => return t.refuse("a newline-sensitive mode"),
                'x' => return t.refuse("the expanded syntax"),
                'b', 'e' => return t.refuse("an embedded option of another grammar"),
                else => return t.bad("an embedded option the server does not have"),
            };
            if (t.pos >= t.src.len or t.src[t.pos] != ')') return t.bad("embedded options without their parenthesis");
            t.pos += 1;
        }
    }

    fn alternation(t: *Translator) Error!Greed {
        var branches: u32 = 0;
        var g: Greed = .none;
        while (true) {
            const bg = try t.branch();
            if (branches == 0) g = bg;
            branches += 1;
            if (try t.tok() == '|') {
                t.pos += 1;
                try t.emit("|");
                continue;
            }
            break;
        }
        // two branches or more are greedy, whatever they hold
        return if (branches > 1) .greedy else g;
    }

    /// A branch has the greediness of its first piece that has one.
    fn branch(t: *Translator) Error!Greed {
        var g: Greed = .none;
        while (try t.tok()) |c| {
            if (c == '|' or c == ')') break;
            const pg = try t.piece();
            if (g == .none) g = pg;
        }
        return g;
    }

    const Atom = struct { greed: Greed = .none, quantifiable: bool = true };

    const Quant = struct { min: u32, max: ?u32, lazy: bool, fixed: bool };

    fn piece(t: *Translator) Error!Greed {
        const start = t.out.items.len;
        const atom_ = try t.atom();
        const q = try t.quantifier() orelse return atom_.greed;
        if (!atom_.quantifiable) return t.bad("a quantifier after a constraint");
        try t.out.insertSlice(t.a, start, "(?:");
        try t.emit(")");
        if (q.max) |m| {
            if (q.fixed) try t.out.print(t.a, "{{{d}}}", .{q.min}) else try t.out.print(t.a, "{{{d},{d}}}", .{ q.min, m });
        } else try t.out.print(t.a, "{{{d},}}", .{q.min});
        if (q.lazy) try t.emit("?");
        // a quantifier right after this one is the server's error too: the
        // next atom finds it with nothing before it
        if (q.fixed) return atom_.greed;
        return if (q.lazy) .lazy else .greedy;
    }

    fn boundFollows(t: *const Translator) bool {
        return t.pos + 1 < t.src.len and std.ascii.isDigit(t.src[t.pos + 1]);
    }

    fn quantifier(t: *Translator) Error!?Quant {
        const c = try t.tok() orelse return null;
        var q: Quant = switch (c) {
            '*' => .{ .min = 0, .max = null, .lazy = false, .fixed = false },
            '+' => .{ .min = 1, .max = null, .lazy = false, .fixed = false },
            '?' => .{ .min = 0, .max = 1, .lazy = false, .fixed = false },
            '{' => {
                if (!t.boundFollows()) return null;
                t.pos += 1;
                const m = try t.number();
                var b: Quant = .{ .min = m, .max = m, .lazy = false, .fixed = true };
                if (t.pos < t.src.len and t.src[t.pos] == ',') {
                    t.pos += 1;
                    b.fixed = false;
                    b.max = if (t.pos < t.src.len and std.ascii.isDigit(t.src[t.pos])) try t.number() else null;
                    if (b.max) |n| if (m > n) return t.bad("a bound whose minimum is above its maximum");
                }
                if (t.pos >= t.src.len or t.src[t.pos] != '}') return t.bad("a bound the server cannot read");
                t.pos += 1;
                if (t.pos < t.src.len and t.src[t.pos] == '?') {
                    t.pos += 1;
                    b.lazy = true;
                }
                return b;
            },
            else => return null,
        };
        t.pos += 1;
        if (t.pos < t.src.len and t.src[t.pos] == '?') {
            t.pos += 1;
            q.lazy = true;
        }
        return q;
    }

    /// A count of a bound, at most 255 (`DUPMAX`). Leading zeros count
    /// for nothing (`scannum`: `{0001}` is 1), so the value saturates
    /// instead of the digits being counted.
    fn number(t: *Translator) Error!u32 {
        var n: u32 = 0;
        while (t.pos < t.src.len and std.ascii.isDigit(t.src[t.pos])) : (t.pos += 1) {
            n = @min(n * 10 + (t.src[t.pos] - '0'), 256);
        }
        if (n > 255) return t.bad("a bound above 255");
        return n;
    }

    fn atom(t: *Translator) Error!Atom {
        const c = (try t.tok()).?;
        switch (c) {
            '(' => {
                t.pos += 1;
                var capture = true;
                if (t.pos < t.src.len and t.src[t.pos] == '?') {
                    if (t.pos + 1 < t.src.len and t.src[t.pos + 1] == ':') {
                        t.pos += 2;
                        capture = false;
                    } else if (t.pos + 1 < t.src.len and (t.src[t.pos + 1] == '=' or t.src[t.pos + 1] == '!' or t.src[t.pos + 1] == '<')) {
                        return t.refuse("a lookahead or lookbehind constraint");
                    } else return t.bad("a parenthesis the server refuses");
                }
                t.depth += 1;
                if (t.depth > 100) return t.refuse("parentheses nested too deep");
                defer t.depth -= 1;
                if (capture) t.groups += 1;
                try t.emit(if (capture) "(" else "(?:");
                const g = try t.alternation();
                if (try t.tok() != ')') return t.bad("a parenthesis without its closing one");
                t.pos += 1;
                try t.emit(")");
                return .{ .greed = g };
            },
            '[' => {
                if (std.mem.startsWith(u8, t.rest(), "[[:<:]]") or std.mem.startsWith(u8, t.rest(), "[[:>:]]")) {
                    const start = t.src[t.pos + 3] == '<';
                    t.pos += 7;
                    return t.constraint(if (start) "\\<" else "\\>", true);
                }
                try t.bracket();
                return .{};
            },
            '.' => {
                t.pos += 1;
                try t.emit("(?s:.)");
                return .{};
            },
            '^' => {
                t.pos += 1;
                return t.constraint("^", false);
            },
            '$' => {
                t.pos += 1;
                return t.constraint("$", false);
            },
            '*', '+', '?' => return t.bad("a quantifier without anything before it"),
            '{' => {
                if (t.boundFollows()) return t.bad("a quantifier without anything before it");
                t.pos += 1;
                try t.literal('{');
                return .{};
            },
            '\\' => {
                t.pos += 1;
                switch (try t.escape(false)) {
                    .char => |x| try t.literal(x),
                    .class => |k| {
                        var s = try t.class(k.class);
                        s.normalize();
                        if (k.negate) s = try s.complement(t.a);
                        try t.emitSet(s);
                    },
                    .constraint => |k| return t.constraint(k.rust, k.word),
                }
                return .{};
            },
            else => {
                _ = try t.take();
                try t.literal(c);
                return .{};
            },
        }
    }

    fn constraint(t: *Translator, rust: []const u8, word: bool) Error!Atom {
        try t.emit(rust);
        t.constraints = true;
        if (word) t.words = true;
        return .{ .quantifiable = false };
    }

    const Escape = union(enum) {
        char: u21,
        class: struct { class: Class, negate: bool },
        constraint: struct { rust: []const u8, word: bool },
    };

    /// An escape after its backslash (`lexescape`).
    fn escape(t: *Translator, in_bracket: bool) Error!Escape {
        const c = try t.take() orelse return t.bad("a backslash at the end of the pattern");
        // anything but an ASCII letter or digit stands for itself
        if (c >= 0x80 or !std.ascii.isAlphanumeric(@intCast(c))) return .{ .char = c };
        const r: Escape = switch (c) {
            'a' => .{ .char = 0x07 },
            'b' => .{ .char = 0x08 },
            'B' => .{ .char = '\\' },
            'c' => .{ .char = (try t.take() orelse return t.bad("\\c at the end of the pattern")) & 0x1F },
            'e' => .{ .char = 0x1B },
            'f' => .{ .char = 0x0C },
            'n' => .{ .char = '\n' },
            'r' => .{ .char = '\r' },
            't' => .{ .char = '\t' },
            'v' => .{ .char = 0x0B },
            'u' => .{ .char = try t.hex(4, 4) },
            'U' => .{ .char = try t.hex(8, 8) },
            'x' => .{ .char = try t.hex(1, 8) },
            '0' => blk: {
                // up to three octal digits, the 0 among them
                var n: u21 = 0;
                var digits: usize = 1;
                while (digits < 3 and t.pos < t.src.len and t.src[t.pos] >= '0' and t.src[t.pos] <= '7') : (digits += 1) {
                    n = n * 8 + (t.src[t.pos] - '0');
                    t.pos += 1;
                }
                break :blk .{ .char = n };
            },
            '1'...'9' => return t.refuse("a back reference"),
            'd' => .{ .class = .{ .class = .digit, .negate = false } },
            'D' => .{ .class = .{ .class = .digit, .negate = true } },
            's' => .{ .class = .{ .class = .space, .negate = false } },
            'S' => .{ .class = .{ .class = .space, .negate = true } },
            'w' => .{ .class = .{ .class = .word, .negate = false } },
            'W' => .{ .class = .{ .class = .word, .negate = true } },
            'A' => .{ .constraint = .{ .rust = "\\A", .word = false } },
            'Z' => .{ .constraint = .{ .rust = "\\z", .word = false } },
            'm' => .{ .constraint = .{ .rust = "\\<", .word = true } },
            'M' => .{ .constraint = .{ .rust = "\\>", .word = true } },
            'y' => .{ .constraint = .{ .rust = "\\b", .word = true } },
            'Y' => .{ .constraint = .{ .rust = "\\B", .word = true } },
            else => return t.bad("an escape the server refuses"),
        };
        if (in_bracket and r == .constraint) return t.bad("a constraint in a bracket expression");
        return r;
    }

    /// `\u`, `\U`, `\x`: hexadecimal digits, a code point of a text.
    fn hex(t: *Translator, min: usize, max: usize) Error!u21 {
        var n: u64 = 0;
        var digits: usize = 0;
        while (t.pos < t.src.len and std.ascii.isHex(t.src[t.pos])) : (t.pos += 1) {
            if (digits == max) {
                // the server reads up to 255 digits for \x and wraps at 32 bits
                if (min == 1) return t.refuse("\\x with more than eight digits");
                break;
            }
            n = n * 16 + (std.fmt.charToDigit(t.src[t.pos], 16) catch unreachable);
            digits += 1;
        }
        if (digits < min) return t.bad("an escape with too few digits");
        if (n > max_cp or (n >= 0xD800 and n <= 0xDFFF)) return t.refuse("an escape that is no character of a text");
        return @intCast(n);
    }

    /// A bracket expression (`bracket`, `cbracket`, `brackpart`); the
    /// position is at its `[`.
    fn bracket(t: *Translator) Error!void {
        t.pos += 1;
        var negate = false;
        if (t.pos < t.src.len and t.src[t.pos] == '^') {
            negate = true;
            t.pos += 1;
        }
        var set: Set = .{};
        var first = true;
        while (true) {
            const c = try t.take() orelse return t.bad("a bracket expression without its end");
            var start: u21 = undefined;
            switch (c) {
                ']' => if (first) {
                    start = c;
                } else break,
                '\\' => switch (try t.escape(true)) {
                    .char => |x| start = x,
                    .class => |k| {
                        var s = try t.class(k.class);
                        if (k.negate) {
                            s.normalize();
                            s = try s.complement(t.a);
                        }
                        try set.addSet(t.a, s);
                        first = false;
                        continue;
                    },
                    .constraint => unreachable,
                },
                '-' => if (first or try t.peek() == ']') {
                    start = c;
                } else return t.bad("a range the server refuses"),
                '[' => {
                    const n = try t.peek() orelse return t.bad("a bracket expression without its end");
                    if (n == '.' or n == '=') return t.refuse("a collating element or an equivalence class");
                    if (n == ':') {
                        t.pos += 1;
                        const end = std.mem.findPos(u8, t.src, t.pos, ":]") orelse return t.bad("a bracket expression without its end");
                        const name = t.src[t.pos..end];
                        t.pos = end + 2;
                        const k = std.meta.stringToEnum(Class, name) orelse return t.bad("a class the server does not have");
                        try set.addSet(t.a, try t.class(k));
                        first = false;
                        continue;
                    }
                    start = c;
                },
                else => start = c,
            }
            first = false;
            // a range: `-` not before the closing bracket
            if (try t.peek() == '-' and try t.peekAt(t.pos + 1) != ']') {
                t.pos += 1;
                const e = try t.take() orelse return t.bad("a bracket expression without its end");
                const end: u21 = switch (e) {
                    '\\' => switch (try t.escape(true)) {
                        .char => |x| x,
                        else => return t.bad("a range that ends with a class"),
                    },
                    '[' => blk: {
                        const n = try t.peek() orelse return t.bad("a bracket expression without its end");
                        // `[a-[.z.]]` is a range to a collating element (`brackpart`)
                        if (n == '.') return t.refuse("a collating element or an equivalence class");
                        if (n == '=' or n == ':') return t.bad("a range that ends with a class");
                        break :blk e;
                    },
                    else => e,
                };
                if (end < start) return t.bad("a range whose end is before its start");
                try t.range(&set, start, end);
            } else if (t.icase) {
                try t.allCases(&set, start);
            } else try set.add(t.a, start, start);
        }
        set.normalize();
        if (negate) set = try set.complement(t.a);
        try t.emitSet(set);
    }

    /// `range`: the code points from `lo` to `hi`, and under `i` the case
    /// counterparts of each outside it. (The server's REG_ETOOBIG for more
    /// counterparts than room, at least 100, is out of reach: Unicode has
    /// fewer than 100 code points with two counterparts.)
    fn range(t: *Translator, set: *Set, lo: u21, hi: u21) Error!void {
        try set.add(t.a, lo, hi);
        if (!t.icase) return;
        // the module walks every code point, the server too but without a cap on the total
        t.walked += @as(u32, hi - lo) + 1;
        if (t.walked > max_case_range) return t.refuse("case-insensitive ranges over too many characters");
        var c: u32 = lo;
        while (c <= hi) : (c += 1) {
            const x: u21 = @intCast(c);
            for ([_]u21{ t.lower(x), t.upper(x) }) |m| if (m < lo or m > hi) try set.add(t.a, m, m);
        }
    }
};

/// What `similar_to_escape` made of a SQL pattern.
pub const Similar = struct {
    /// The whole ARE: `^(?:…)$`, with its parts as below.
    text: []const u8,
    /// How many escape-double-quotes divided the pattern (0 to 2).
    quotes: u8,
    /// The pattern's parts as AREs; the empty ones past `quotes`.
    parts: [3][]const u8,
};

/// `similar_to_escape(pattern [, escape])` (`similar_escape_internal`):
/// `escape` null is the default backslash, empty none. An escape of more
/// than one character is 22025 (`error.InvalidPattern`); more than two
/// escape-double-quotes the server's 2200C (`error.Invalid`).
pub fn similarEscape(a: Allocator, pat: []const u8, escape: ?[]const u8) (Error || error{InvalidPattern})!Similar {
    const e: ?[]const u8 = if (escape) |x| (if (x.len == 0) null else x) else "\\";
    if (e) |x| {
        if (!std.unicode.utf8ValidateSlice(x)) return error.Unsupported;
        if ((std.unicode.utf8CountCodepoints(x) catch unreachable) > 1) return error.InvalidPattern;
    }
    if (!std.unicode.utf8ValidateSlice(pat)) return error.Unsupported;
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, "^(?:");
    var starts: [3]usize = .{ out.items.len, 0, 0 };
    var ends: [3]usize = .{ 0, 0, 0 };
    var quotes: u8 = 0;
    var after = false;
    var depth: u32 = 0;
    var class_pos: u32 = 0;
    var it = std.unicode.Utf8View.initUnchecked(pat).iterator();
    while (it.nextCodepointSlice()) |ch| {
        const c = ch[0];
        if (after) {
            if (std.mem.eql(u8, ch, "\"") and depth < 1) {
                // the server's 2200C
                if (quotes == 2) return error.Invalid;
                ends[quotes] = out.items.len;
                try out.appendSlice(a, if (quotes == 0) "){1,1}?(" else "){1,1}(?:");
                quotes += 1;
                starts[quotes] = out.items.len;
            } else {
                try out.append(a, '\\');
                try out.appendSlice(a, ch);
                class_pos = 3;
            }
            after = false;
        } else if (e != null and std.mem.eql(u8, ch, e.?)) {
            after = true;
        } else if (depth > 0) {
            if (c == '\\') try out.append(a, '\\');
            try out.appendSlice(a, ch);
            if (c == ']' and class_pos > 2) {
                depth -= 1;
            } else if (c == '[') {
                depth += 1;
                class_pos = 3;
            } else if (c == '^') {
                class_pos += 1;
            } else class_pos = 3;
        } else if (c == '[') {
            try out.append(a, '[');
            depth = 1;
            class_pos = 1;
        } else if (c == '%') {
            try out.appendSlice(a, ".*");
        } else if (c == '_') {
            try out.append(a, '.');
        } else if (c == '(') {
            try out.appendSlice(a, "(?:");
        } else if (c == '\\' or c == '.' or c == '^' or c == '$') {
            try out.append(a, '\\');
            try out.append(a, c);
        } else try out.appendSlice(a, ch);
    }
    ends[quotes] = out.items.len;
    try out.appendSlice(a, ")$");
    var parts: [3][]const u8 = .{ "", "", "" };
    for (0..@as(usize, quotes) + 1) |i| parts[i] = out.items[starts[i]..ends[i]];
    return .{ .text = out.items, .quotes = quotes, .parts = parts };
}

/// `substring(x SIMILAR p ESCAPE e)` compiled: the whole pattern and, with
/// escape-double-quotes, its parts to find the middle one.
pub const SimilarSubstring = struct {
    whole: Program,
    quotes: u8,
    /// quotes > 0: the first part; the second and third together; the
    /// second; the third.
    first: Program = undefined,
    rest: Program = undefined,
    middle: Program = undefined,
    last: Program = undefined,

    /// Longest text the parts are searched in: the search takes the square
    /// of its length.
    pub const max_text = 2048;

    pub fn init(a: Allocator, s: Similar, case: CaseMapping, reason: ?*[]const u8) Error!SimilarSubstring {
        var r: SimilarSubstring = .{ .whole = try compile(a, s.text, .{}, case, reason), .quotes = s.quotes };
        if (s.quotes == 0) return r;
        const p3 = if (s.quotes == 2) s.parts[2] else "";
        r.first = try part(a, s.parts[0], case, reason);
        r.middle = try part(a, s.parts[1], case, reason);
        r.last = try part(a, p3, case, reason);
        r.rest = try part(a, try std.mem.concat(a, u8, &.{ "(?:", s.parts[1], ")(?:", p3, ")" }), case, reason);
        return r;
    }

    fn part(a: Allocator, text: []const u8, case: CaseMapping, reason: ?*[]const u8) Error!Program {
        const p = try compile(a, text, .{}, case, reason);
        // a part is matched on its own: a constraint would see another context
        if (p.constraints or p.groups > 0) {
            if (reason) |r| r.* = "a constraint or a parenthesis across the parts of a SIMILAR pattern";
            return error.Unsupported;
        }
        return p;
    }

    /// The text the server's SUBSTRING returns (Spencer's dissection of
    /// `^(?:p1){1,1}?(p2){1,1}(?:p3)$`: the shortest first part after which
    /// the rest matches, then the longest middle part), or null.
    pub fn run(s: *const SimilarSubstring, text: []const u8, case: CaseMapping) error{Unsupported}!?[]const u8 {
        try s.whole.check(text, case);
        if (!s.whole.re.isMatch(text)) return null;
        if (s.quotes == 0) return text;
        if (text.len > max_text) return error.Unsupported;
        var i: usize = 0;
        while (true) {
            if (s.first.re.fullMatch(text[0..i]) and s.rest.re.fullMatch(text[i..])) {
                var j = text.len;
                while (true) {
                    if (s.middle.re.fullMatch(text[i..j]) and s.last.re.fullMatch(text[j..])) return text[i..j];
                    if (j == i) break;
                    j -= 1;
                    while (j > i and text[j] & 0xC0 == 0x80) j -= 1;
                }
                return null;
            }
            if (i == text.len) return null;
            i += std.unicode.utf8ByteSequenceLength(text[i]) catch unreachable;
        }
    }
};

/// The matches the `regexp_*` functions walk (`setup_regexp_matches`): from
/// `from` (a byte offset), each search where the last match ended, one
/// character further after an empty one.
pub const Walk = struct {
    m: regex.Matcher,
    text: []const u8,
    pos: usize,
    done: bool = false,

    pub fn init(a: Allocator, p: *const Program, text: []const u8, from: usize) Allocator.Error!Walk {
        return .{ .m = try regex.Matcher.init(a, &p.re), .text = text, .pos = from, .done = from > text.len };
    }

    pub fn next(w: *Walk) ?regex.Span {
        if (w.done) return null;
        const s = w.m.find(w.text, w.pos) orelse {
            w.done = true;
            return null;
        };
        w.pos = s.end;
        if (s.start == s.end) {
            if (w.pos >= w.text.len) w.done = true else w.pos += std.unicode.utf8ByteSequenceLength(w.text[w.pos]) catch 1;
        }
        return s;
    }
};

test "an ARE becomes explicit code points" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "ab", "\\x{61}\\x{62}" },
        .{ "a.b", "\\x{61}(?s:.)\\x{62}" },
        .{ "a*?", "(?:\\x{61}){0,}?" },
        .{ "[^a-c]", "[\\x{0}-\\x{60}\\x{64}-\\x{D7FF}\\x{E000}-\\x{10FFFF}]" },
        .{ "\\y\\Z", "\\b\\z" },
        .{ "(?:x)", "(?:\\x{78})" },
        .{ "***=a.", "\\x{61}\\x{2E}" },
    };
    for (cases) |c| {
        var t: Translator = .{ .a = a, .src = c[0], .icase = false, .quote = false, .case = .simple };
        _ = try t.run();
        try std.testing.expectEqualStrings(c[1], t.out.items);
    }
}
