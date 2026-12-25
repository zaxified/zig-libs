// SPDX-License-Identifier: MIT
//! Postcode checks per ISO 3166-1 alpha-2 country, the patterns of
//! go-playground/validator's `postcode_iso3166_alpha2` and
//! `postcode_iso3166_alpha2_field` (`postcode_regexes.go`, v10.30.6, MIT,
//! Copyright (c) 2015 Dean Karn), in `postcode_table.zig`.
//!
//! The patterns are compiled here at compile time, by a small compiler for
//! exactly the regex dialect the table uses (the collection's `regex` module
//! was built and measured instead, and costs a program that has no other use
//! for it about 35 s of compile time and 150 KB more: SPEC.md *Postcodes*) (literals, `\d`, `[...]` classes with ranges and escapes, `( )`,
//! `(?: )`, `|`, `?` `*` `+` `{n}` `{n,}` `{n,m}`, `^`, `$`) into a program for
//! a Pike VM: linear time in the input, no backtracking, no allocation, a
//! bounded stack. `matches` answers as Go's `regexp.MatchString` does, which
//! is an UNANCHORED search: a pattern that carries no `^`/`$` on some
//! alternative matches inside the string, as in Go (v10.30.6 has none).
//!
//! Nothing here is referenced by the rest of the module. A program that never
//! names `validate.postcode` does not contain the table or the matcher.
//!
//! Use:
//! - `Rule{ .field = "zip", .pattern = .{ .matcher = validate.postcode.matcher("US") } }`
//!   is `postcode_iso3166_alpha2=US`;
//! - `Rule{ .field = "zip", .cross = &.{.{ .op = .match_field, .other = "country", .match = validate.postcode.matches }} }`
//!   is `postcode_iso3166_alpha2_field=Country`: the country is the sibling's
//!   text.
//! - `validate.postcode.matches("US", "12345")` outright.
//!
//! An unknown country code (including lowercase, which the table does not
//! hold) matches nothing, as in Go. The match is on the bytes of the string; no
//! pattern holds a non-ASCII character or a negated class, so UTF-8 decoding
//! could not change a verdict.

const std = @import("std");
const table = @import("postcode_table.zig");
const Matcher = @import("root.zig").Matcher;

const Op = enum(u8) { char, class, split, jmp, bol, eol, match };

const Inst = struct {
    op: Op,
    /// char: the byte. class: index into `Prog.classes`. split/jmp: target.
    x: u16 = 0,
    /// split: the second target.
    y: u16 = 0,
};

const Prog = struct {
    insts: []const Inst,
    classes: []const u256,
};

const max_build_insts = 4096;
const max_build_classes = 128;

/// The pattern compiler. All of it runs at compile time.
const Compiler = struct {
    pat: []const u8,
    insts: [max_build_insts]Inst = undefined,
    n: usize = 0,
    classes: [max_build_classes]u256 = undefined,
    nc: usize = 0,

    fn emit(c: *Compiler, i: Inst) usize {
        if (c.n == max_build_insts) @compileError("postcode pattern too large");
        c.insts[c.n] = i;
        c.n += 1;
        return c.n - 1;
    }

    /// Index just past the `)` that closes the group opened at `open`.
    fn groupEnd(c: *const Compiler, open: usize) usize {
        var depth: usize = 0;
        var i = open;
        while (i < c.pat.len) : (i += 1) switch (c.pat[i]) {
            '\\' => i += 1,
            '[' => i = c.classEnd(i) - 1,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if (depth == 0) return i + 1;
            },
            else => {},
        };
        @compileError("unbalanced ( in postcode pattern");
    }

    /// Index just past the `]` that closes the class opened at `open`.
    fn classEnd(c: *const Compiler, open: usize) usize {
        var i = open + 1;
        if (i < c.pat.len and c.pat[i] == '^') i += 1;
        while (i < c.pat.len) : (i += 1) switch (c.pat[i]) {
            '\\' => i += 1,
            ']' => return i + 1,
            else => {},
        };
        @compileError("unterminated [ in postcode pattern");
    }

    /// The top-level `|` of `[lo, hi)`, if any.
    fn findBar(c: *const Compiler, lo: usize, hi: usize) ?usize {
        var i = lo;
        while (i < hi) : (i += 1) switch (c.pat[i]) {
            '\\' => i += 1,
            '[' => i = c.classEnd(i) - 1,
            '(' => i = c.groupEnd(i) - 1,
            '|' => return i,
            else => {},
        };
        return null;
    }

    fn patch(c: *Compiler, at: usize, x: usize, y: usize) void {
        c.insts[at].x = @intCast(x);
        c.insts[at].y = @intCast(y);
    }

    fn emitAlt(c: *Compiler, lo: usize, hi: usize) void {
        const bar = c.findBar(lo, hi) orelse return c.emitConcat(lo, hi);
        const sp = c.emit(.{ .op = .split });
        c.emitConcat(lo, bar);
        const j = c.emit(.{ .op = .jmp });
        c.patch(sp, sp + 1, c.n);
        c.emitAlt(bar + 1, hi);
        c.insts[j].x = @intCast(c.n);
    }

    const Quant = struct { min: usize, max: ?usize, end: usize };

    fn number(c: *const Compiler, at: *usize) usize {
        var v: usize = 0;
        const start = at.*;
        while (at.* < c.pat.len and c.pat[at.*] >= '0' and c.pat[at.*] <= '9') : (at.* += 1) v = v * 10 + (c.pat[at.*] - '0');
        if (at.* == start) @compileError("bad repetition count in postcode pattern");
        return v;
    }

    fn quantAt(c: *const Compiler, i: usize, hi: usize) ?Quant {
        if (i >= hi) return null;
        switch (c.pat[i]) {
            '?' => return .{ .min = 0, .max = 1, .end = i + 1 },
            '*' => return .{ .min = 0, .max = null, .end = i + 1 },
            '+' => return .{ .min = 1, .max = null, .end = i + 1 },
            '{' => {
                var p = i + 1;
                const lo = c.number(&p);
                var q: Quant = .{ .min = lo, .max = lo, .end = 0 };
                if (c.pat[p] == ',') {
                    p += 1;
                    q.max = if (c.pat[p] == '}') null else c.number(&p);
                }
                if (c.pat[p] != '}') @compileError("bad repetition in postcode pattern");
                q.end = p + 1;
                return q;
            },
            else => return null,
        }
    }

    fn emitConcat(c: *Compiler, lo: usize, hi: usize) void {
        var i = lo;
        while (i < hi) {
            const a0 = i;
            const a1: usize = switch (c.pat[i]) {
                '(' => c.groupEnd(i),
                '[' => c.classEnd(i),
                '\\' => i + 2,
                else => i + 1,
            };
            if (c.quantAt(a1, hi)) |q| {
                c.emitRepeat(a0, a1, q);
                i = q.end;
            } else {
                c.emitAtom(a0, a1);
                i = a1;
            }
        }
    }

    fn emitRepeat(c: *Compiler, a0: usize, a1: usize, q: Quant) void {
        for (0..q.min) |_| c.emitAtom(a0, a1);
        if (q.max) |m| {
            // (m - min) nested optionals, every one jumping to the same end.
            var splits: [64]usize = undefined;
            const extra = m - q.min;
            if (extra > splits.len) @compileError("repetition too large in postcode pattern");
            for (0..extra) |k| {
                splits[k] = c.emit(.{ .op = .split });
                c.emitAtom(a0, a1);
            }
            for (0..extra) |k| c.patch(splits[k], splits[k] + 1, c.n);
        } else {
            // x*: the loop after the mandatory copies.
            const sp = c.emit(.{ .op = .split });
            c.emitAtom(a0, a1);
            _ = c.emit(.{ .op = .jmp, .x = @intCast(sp) });
            c.patch(sp, sp + 1, c.n);
        }
    }

    fn emitAtom(c: *Compiler, a0: usize, a1: usize) void {
        switch (c.pat[a0]) {
            '^' => _ = c.emit(.{ .op = .bol }),
            '$' => _ = c.emit(.{ .op = .eol }),
            '(' => {
                var lo = a0 + 1;
                if (c.pat[lo] == '?') {
                    if (c.pat[lo + 1] != ':') @compileError("unsupported group flag in postcode pattern");
                    lo += 2;
                }
                c.emitAlt(lo, a1 - 1);
            },
            '[' => {
                const idx = c.nc;
                if (idx == max_build_classes) @compileError("too many classes in postcode pattern");
                c.classes[idx] = c.parseClass(a0, a1);
                c.nc += 1;
                _ = c.emit(.{ .op = .class, .x = @intCast(idx) });
            },
            '\\' => {
                if (c.pat[a0 + 1] == 'd') {
                    const idx = c.nc;
                    c.classes[idx] = digits;
                    c.nc += 1;
                    _ = c.emit(.{ .op = .class, .x = @intCast(idx) });
                } else _ = c.emit(.{ .op = .char, .x = c.pat[a0 + 1] });
            },
            '.', '|', ')', '*', '+', '?', '{' => @compileError("unsupported regex construct in postcode pattern"),
            else => _ = c.emit(.{ .op = .char, .x = c.pat[a0] }),
        }
    }

    const digits: u256 = blk: {
        var s: u256 = 0;
        for ('0'..'9' + 1) |b| s |= @as(u256, 1) << @intCast(b);
        break :blk s;
    };

    fn parseClass(c: *const Compiler, a0: usize, a1: usize) u256 {
        var set: u256 = 0;
        var i = a0 + 1;
        const end = a1 - 1;
        if (c.pat[i] == '^') @compileError("negated classes are not used by the postcode table");
        while (i < end) {
            var lo: u8 = c.pat[i];
            if (lo == '\\') {
                i += 1;
                if (c.pat[i] == 'd') {
                    set |= digits;
                    i += 1;
                    continue;
                }
                lo = c.pat[i];
            }
            i += 1;
            var hi_b = lo;
            if (i + 1 < end and c.pat[i] == '-') {
                hi_b = c.pat[i + 1];
                if (hi_b == '\\') {
                    hi_b = c.pat[i + 2];
                    i += 1;
                }
                i += 2;
            }
            if (hi_b < lo) @compileError("reversed range in postcode pattern");
            for (lo..@as(usize, hi_b) + 1) |b| set |= @as(u256, 1) << @intCast(b);
        }
        return set;
    }
};

fn compile(comptime pat: []const u8) Compiler {
    @setEvalBranchQuota(2_000_000);
    var c: Compiler = .{ .pat = pat };
    c.emitAlt(0, pat.len);
    _ = c.emit(.{ .op = .match });
    return c;
}

fn progOf(comptime pat: []const u8) Prog {
    const c = comptime compile(pat);
    const insts: [c.n]Inst = c.insts[0..c.n].*;
    const classes: [c.nc]u256 = c.classes[0..c.nc].*;
    return .{ .insts = &insts, .classes = &classes };
}

/// One compiled program per table row, in table order.
const progs = blk: {
    @setEvalBranchQuota(10_000_000);
    var out: [table.entries.len]Prog = undefined;
    for (table.entries, 0..) |e, i| out[i] = progOf(e.pattern);
    break :blk out;
};

/// The longest program: the size of the Pike VM's state sets.
const max_insts = blk: {
    var m: usize = 0;
    for (progs) |p| m = @max(m, p.insts.len);
    break :blk m;
};

const States = std.StaticBitSet(max_insts);

/// Add the thread at `pc` and everything reachable without consuming input.
/// True when `match` is reachable: the pattern has matched.
fn add(p: Prog, set: *States, pc: usize, pos: usize, len: usize) bool {
    if (set.isSet(pc)) return false;
    set.set(pc);
    const in = p.insts[pc];
    switch (in.op) {
        .match => return true,
        .jmp => return add(p, set, in.x, pos, len),
        .split => return add(p, set, in.x, pos, len) or add(p, set, in.y, pos, len),
        .bol => return pos == 0 and add(p, set, pc + 1, pos, len),
        .eol => return pos == len and add(p, set, pc + 1, pos, len),
        .char, .class => return false,
    }
}

/// Go's `regexp.MatchString`: does the program match anywhere in `s`?
fn run(p: Prog, s: []const u8) bool {
    var cur = States.empty;
    var pos: usize = 0;
    while (true) {
        // An unanchored search starts a new thread at every position.
        if (add(p, &cur, 0, pos, s.len)) return true;
        if (pos == s.len) return false;
        var next = States.empty;
        const b = s[pos];
        var it = cur.iterator(.{});
        while (it.next()) |pc| {
            const in = p.insts[pc];
            const hit = switch (in.op) {
                .char => in.x == b,
                .class => (p.classes[in.x] >> @intCast(b)) & 1 != 0,
                else => false,
            };
            if (hit and add(p, &next, pc + 1, pos + 1, s.len)) return true;
        }
        cur = next;
        pos += 1;
    }
}

fn find(country: []const u8) ?usize {
    var lo: usize = 0;
    var hi: usize = table.entries.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        switch (std.mem.order(u8, table.entries[mid].country, country)) {
            .eq => return mid,
            .lt => lo = mid + 1,
            .gt => hi = mid,
        }
    }
    return null;
}

/// `postcode_iso3166_alpha2=<country>` on the text `s`. False for a country
/// the table does not hold (upper case only, as in Go).
pub fn matches(country: []const u8, s: []const u8) bool {
    const i = find(country) orelse return false;
    return run(progs[i], s);
}

/// The pattern text of `country` as go-playground states it, or null.
pub fn source(country: []const u8) ?[]const u8 {
    const i = find(country) orelse return null;
    return table.entries[i].pattern;
}

/// A `Pattern.matcher` for one country: `postcode_iso3166_alpha2=<country>`.
/// A country the table lacks is a compile error. The `source` is go's regex
/// text (also valid ECMA-262), which is what the exported JSON Schema's
/// `pattern` says; because Go's match is unanchored, a few countries' patterns
/// (GB, CR, LI) accept more than the schema's `pattern` keyword would read
/// from the same text -- both read the same unanchored text, so they agree.
pub fn matcher(comptime country: []const u8) Matcher {
    const src = comptime source(country) orelse @compileError("no postcode pattern for country " ++ country);
    return .{
        .source = src,
        .matchFn = struct {
            fn f(_: ?*const anyopaque, s: []const u8) bool {
                return matches(country, s);
            }
        }.f,
    };
}

/// Every country code the table holds, sorted.
pub fn countries() [table.entries.len][]const u8 {
    var out: [table.entries.len][]const u8 = undefined;
    for (table.entries, 0..) |e, i| out[i] = e.country;
    return out;
}

// ── the pattern compiler, construct by construct ────────────────────────────
// The table uses only some of the dialect; these rows give each construct its
// answer as Go's `regexp.MatchString` (RE2 syntax) gives it.

fn dialect(comptime pat: []const u8, s: []const u8) bool {
    return run(comptime progOf(pat), s);
}

test "dialect: repetition counts, ?, * and +" {
    const t = std.testing;
    try t.expect(dialect("^a+$", "a") and dialect("^a+$", "aaa") and !dialect("^a+$", "") and !dialect("^a+$", "ab"));
    try t.expect(dialect("^a*$", "") and dialect("^a*$", "aaa") and !dialect("^a*$", "b"));
    try t.expect(dialect("^ba*c$", "bc") and dialect("^ba*c$", "baac") and !dialect("^ba*c$", "bac" ++ "x"));
    try t.expect(dialect("^ab?c$", "ac") and dialect("^ab?c$", "abc") and !dialect("^ab?c$", "abbc"));
    try t.expect(dialect("^a{3}$", "aaa") and !dialect("^a{3}$", "aa") and !dialect("^a{3}$", "aaaa"));
    try t.expect(dialect("^a{10}$", "aaaaaaaaaa") and !dialect("^a{10}$", "aaaaaaaaa"));
    try t.expect(dialect("^a{2,}$", "aa") and dialect("^a{2,}$", "aaaaa") and !dialect("^a{2,}$", "a"));
    try t.expect(dialect("^a{2,4}$", "aa") and dialect("^a{2,4}$", "aaa") and dialect("^a{2,4}$", "aaaa") and !dialect("^a{2,4}$", "a") and !dialect("^a{2,4}$", "aaaaa"));
    try t.expect(dialect("^a{12,14}$", "aaaaaaaaaaaa") and dialect("^a{12,14}$", "aaaaaaaaaaaaaa") and !dialect("^a{12,14}$", "aaaaaaaaaaa") and !dialect("^a{12,14}$", "aaaaaaaaaaaaaaa"));
    try t.expect(dialect("^(ab){2}$", "abab") and !dialect("^(ab){2}$", "ab") and !dialect("^(ab){2}$", "ababab"));
    try t.expect(dialect("^(?:ab)+$", "ab") and dialect("^(?:ab)+$", "abab") and !dialect("^(?:ab)+$", "aba"));
    try t.expect(dialect("^(ab)?c$", "c") and dialect("^(ab)?c$", "abc") and !dialect("^(ab)?c$", "ac"));
}

test "dialect: alternation, anchors and the unanchored search" {
    const t = std.testing;
    try t.expect(dialect("^(a|bc|d)$", "a") and dialect("^(a|bc|d)$", "bc") and dialect("^(a|bc|d)$", "d") and !dialect("^(a|bc|d)$", "b") and !dialect("^(a|bc|d)$", "ad"));
    try t.expect(dialect("^a$|^b$", "a") and dialect("^a$|^b$", "b") and !dialect("^a$|^b$", "ab"));
    // No anchor: a match anywhere counts (Go), with `^` and `$` each on its own.
    try t.expect(dialect("ab", "xxabyy") and !dialect("ab", "xaxb"));
    try t.expect(dialect("^ab", "abyy") and !dialect("^ab", "xab"));
    try t.expect(dialect("ab$", "xxab") and !dialect("ab$", "abx"));
    try t.expect(dialect("^$", "") and !dialect("^$", "a"));
    try t.expect(dialect("a|^b", "xxa") and dialect("a|^b", "bxx") and !dialect("a|^b", "xbx"));
    // An escaped metacharacter is itself.
    try t.expect(dialect("^a\\-b$", "a-b") and !dialect("^a\\-b$", "ab") and dialect("^\\(\\)$", "()"));
}

test "dialect: classes" {
    const t = std.testing;
    try t.expect(dialect("^\\d\\d$", "42") and !dialect("^\\d\\d$", "4x") and !dialect("^\\d$", "d"));
    try t.expect(dialect("^[A-C]$", "A") and dialect("^[A-C]$", "C") and !dialect("^[A-C]$", "D") and !dialect("^[A-C]$", "@"));
    try t.expect(dialect("^[A-CX-Z]$", "Y") and !dialect("^[A-CX-Z]$", "M"));
    try t.expect(dialect("^[A-C0-9]{3}$", "A9C") and !dialect("^[A-C0-9]{3}$", "A9D"));
    try t.expect(dialect("^[\\d ]+$", "1 2") and !dialect("^[\\d ]+$", "1x"));
    try t.expect(dialect("^[()]+$", "()") and dialect("^[()]+$", ")") and !dialect("^[()]+$", "(a"));
    try t.expect(dialect("^([)]a)+$", ")a)a") and !dialect("^([)]a)+$", ")a)") and dialect("^([(]a|b)$", "b") and dialect("^([(]a|b)$", "(a"));
    // A range may end in an escaped byte, and an escaped dash is a member.
    try t.expect(dialect("^[!-\\-]$", "$") and dialect("^[!-\\-]$", "-") and !dialect("^[!-\\-]$", "."));
    try t.expect(dialect("^[a\\-z]$", "-") and dialect("^[a\\-z]$", "z") and !dialect("^[a\\-z]$", "b"));
    try t.expect(dialect("^[ \\-]$", "-") and dialect("^[ \\-]$", " ") and !dialect("^[ \\-]$", "x"));
}
