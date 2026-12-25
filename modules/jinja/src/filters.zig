// SPDX-License-Identifier: MIT
//! The built-in filters, tests and value methods.
//!
//! Every name here is resolved at **compile time** by the parser, so a template
//! that mentions a filter this table does not have fails when it is compiled,
//! never mid-render. README.md carries the full table of what is present and
//! SPEC.md the table of what is deliberately absent; nothing is silently
//! approximated.

const std = @import("std");
const value = @import("value.zig");
const keyedhash = @import("keyedhash");
const ut = @import("unitext");
const jsontext = @import("jsontext");
const pytext = @import("pytext.zig");
const urlize_mod = @import("urlize.zig");
const pprint_mod = @import("pprint.zig");

const Value = value.Value;

pub const Error = value.Error;

pub const Kwarg = struct {
    name: []const u8,
    value: Value,
};

pub const Args = struct {
    pos: []const Value = &.{},
    kw: []const Kwarg = &.{},

    /// The `i`-th positional argument, or the keyword of that name.
    pub fn get(self: Args, i: usize, name: []const u8) ?Value {
        if (i < self.pos.len) return self.pos[i];
        for (self.kw) |k| if (std.mem.eql(u8, k.name, name)) return k.value;
        return null;
    }

    /// `error.BadArgument` unless between `min` and `max` positional arguments
    /// were given and no keyword (the shape of most host functions).
    pub fn expect(self: Args, min: usize, max: usize) Error!void {
        if (self.pos.len < min or self.pos.len > max or self.kw.len != 0) return error.BadArgument;
    }

    pub fn byName(self: Args, name: []const u8) ?Value {
        for (self.kw) |k| if (std.mem.eql(u8, k.name, name)) return k.value;
        return null;
    }
};

pub const Ctx = struct {
    arena: std.mem.Allocator,
    autoescape: bool,
    /// Under the strict policy a filter must refuse an undefined input rather
    /// than quietly turning it into `""`.
    strict: bool,
    user: *const anyopaque,
    callFilter: *const fn (ctx: *Ctx, name: []const u8, input: Value, args: Args) Error!Value,
    callTest: *const fn (ctx: *Ctx, name: []const u8, input: Value, args: Args) Error!bool,
    /// Whether the environment has a filter / test of that name (the `filter`
    /// and `test` tests). Outside a render there is no environment: false.
    hasFilter: *const fn (ctx: *Ctx, name: []const u8) bool = noName,
    hasTest: *const fn (ctx: *Ctx, name: []const u8) bool = noName,
    /// The render's seeded PRNG (`random`); null outside a render.
    prng: ?*std.Random.DefaultPrng = null,
    /// `Ctx.call`'s implementation; outside a render there is nothing to call.
    callValue: *const fn (ctx: *Ctx, callee: Value, args: Args) Error!Value = noCall,
    /// `Ctx.failWith`'s sink: stores the (already bounded) text as the reason
    /// the renderer will put in the diagnostic. Outside a render: dropped.
    setMessage: *const fn (ctx: *Ctx, text: []const u8) void = noMessage,

    /// Longest reason text `failWith` keeps; longer text is cut.
    pub const message_cap = 200;

    fn noCall(ctx: *Ctx, callee: Value, args: Args) Error!Value {
        _ = ctx;
        _ = callee;
        _ = args;
        return error.NotCallable;
    }

    fn noMessage(ctx: *Ctx, text: []const u8) void {
        _ = ctx;
        _ = text;
    }

    /// Call a macro or a host function value — the `caller` of a
    /// `{% call f() %}` block, a macro handed to `f` as an argument, a function
    /// found in a map. Works from a filter or a test as well. The call takes
    /// the same slot of `max_call_depth` and the same count of `max_host_calls`
    /// as a call written in the template, so recursion through here ends in
    /// `error.TooDeep`. A value is valid only for the render that produced it.
    ///
    /// The caller may CATCH the error and carry on; the render then goes on
    /// too. What holds afterwards: the renderer's own state (output sink,
    /// scopes, depth and call counters) is as before the call; the diagnostic
    /// is as before the call once the function, filter or test returns
    /// successfully; the render budget stays spent (`max_render_bytes` and
    /// `max_host_calls` are never refunded), so a catch can delay a limit but
    /// not escape it.
    pub fn call(self: *Ctx, callee: Value, args: Args) Error!Value {
        return self.callValue(self, callee, args);
    }

    /// Record why the function is about to fail, then return `err` for the
    /// caller to `return`. The text may be built from template data: it is
    /// formatted into a fixed buffer, cut at `message_cap` bytes on a UTF-8
    /// boundary, never an error of its own.
    pub fn failWith(self: *Ctx, err: Error, comptime fmt: []const u8, args: anytype) Error {
        var buf: [message_cap]u8 = undefined;
        const s = std.mem.print(&buf, fmt, args) catch buf[0..];
        self.setMessage(self, cutUtf8(s));
        return err;
    }

    fn noName(ctx: *Ctx, name: []const u8) bool {
        _ = ctx;
        _ = name;
        return false;
    }

    /// `str(v)`, refusing undefined when the policy is strict. This is the one
    /// place the undefined policy reaches the filter library.
    pub fn toStr(self: *Ctx, v: Value) Error![]const u8 {
        if (v == .undef and self.strict) return error.UndefinedValue;
        return value.strAlloc(self.arena, v);
    }
};

/// `s` without a trailing partial UTF-8 sequence (a cut in the middle of a
/// code point). Bytes that are not UTF-8 at all are kept as they are.
pub fn cutUtf8(s: []const u8) []const u8 {
    var i = s.len;
    var back: usize = 0;
    while (i > 0 and back < 4) : (back += 1) {
        i -= 1;
        const b = s[i];
        if (b & 0xC0 == 0x80) continue; // continuation byte: keep looking for its lead
        const need: usize = if (b >= 0xF0) 4 else if (b >= 0xE0) 3 else if (b >= 0xC0) 2 else 1;
        return if (s.len - i < need) s[0..i] else s;
    }
    return s;
}

/// A host function: what a template reaches by calling a name (`{{ f(1, k=2) }}`).
/// `user` is the pointer given at registration. The result must be a Value that
/// lives as long as the render (`ctx.arena`, a static, or a context value); a
/// string is unsafe text unless it is built with `Value.markup`. The function
/// checks its own arguments (`BadArgument` for a wrong count or kind).
pub const HostFn = *const fn (user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value;

pub const Function = struct {
    name: []const u8,
    func: HostFn,
    user: ?*anyopaque = null,
};

pub const Fn = *const fn (ctx: *Ctx, input: Value, args: Args) Error!Value;
pub const TestFn = *const fn (ctx: *Ctx, input: Value, args: Args) Error!bool;

pub const Entry = struct { name: []const u8, func: Fn };
pub const TestEntry = struct { name: []const u8, func: TestFn };

// ── helpers ─────────────────────────────────────────────────────────────────

/// A float in a position that needs an integer. The reference refuses one
/// outright here (`range(1e300)` → `TypeError`); this module is deliberately
/// more permissive and truncates, but a magnitude `i64` cannot hold is a named
/// error rather than a `@intFromFloat` that traps in ReleaseSafe and produces a
/// junk integer in ReleaseFast.
pub fn intFromFloatChecked(f: f64) Error!i64 {
    if (!std.math.isFinite(f)) return error.BadArgument;
    const t = @trunc(f);
    // Both bounds are exactly representable: -2^63 and +2^63.
    if (t < -9223372036854775808.0 or t >= 9223372036854775808.0) return error.OutOfRange;
    return @intFromFloat(t);
}

/// `.undef` is NOT `.none`. Folding the two together made an undefined
/// numeric argument silently become the default under EVERY policy, including
/// the module's default `.strict` one: `{{ 'a'|center(x) }}` padded to 80
/// columns, `{{ [1,2]|batch(x) }}` batched by 1, `{{ x|int }}` answered 0.
/// The reference raises `UndefinedError`/`TypeError` for all of them, under
/// `Undefined` and `StrictUndefined` alike (verified against live Jinja2
/// 3.1.6) — and a silent `0` where a VLAN id or an MTU belonged is exactly
/// the failure mode this module's undefined policy exists to prevent
/// (W2 re-audit, `jinja` F-C2).
fn intArg(v: Value, dflt: i64) Error!i64 {
    return switch (v) {
        .integer => |i| i,
        .boolean => |b| @intFromBool(b),
        .float => |f| intFromFloatChecked(f),
        .undef => error.UndefinedValue,
        .none => dflt,
        else => error.BadArgument,
    };
}

fn boolArg(args: Args, i: usize, name: []const u8, dflt: bool) bool {
    const v = args.get(i, name) orelse return dflt;
    return v.truthy();
}

fn strArg(ctx: *Ctx, args: Args, i: usize, name: []const u8, dflt: []const u8) Error![]const u8 {
    const v = args.get(i, name) orelse return dflt;
    return ctx.toStr(v);
}

/// The markup bit of a filter whose result is built **only out of the input's
/// own bytes** — a case fold, a trim, a reversal, a prefix removal. markupsafe
/// does exactly this (`Markup.upper()`, `Markup.strip()`, `Markup.removeprefix()`
/// all return `Markup` without escaping anything).
///
/// **Never use this for a result that splices a caller-supplied ARGUMENT in.**
/// The argument is ordinary data — attacker-reachable in every documented use —
/// and re-marking the result as markup emits it unescaped, which is an
/// autoescape bypass reachable without any `|safe` in the template, because a
/// `{% filter %}`/`{% set %}` block body is markup by construction
/// (`render.zig:310`, `:324`). The rule markupsafe actually holds to is: a
/// markup result may only be assembled from operands that are *themselves*
/// markup or have been escaped. `fReplace`, `fJoin` and `binary(.add)` do that;
/// this helper cannot, because it never sees the argument.
fn markupAware(ctx: *Ctx, input: Value, bytes: []const u8) Value {
    const safe = ctx.autoescape and input == .string and input.string.safe;
    return .{ .string = .{ .bytes = bytes, .safe = safe } };
}

fn isMarkup(v: Value) bool {
    return v == .string and v.string.safe;
}

/// The elements a sequence filter works on.
fn seq(ctx: *Ctx, v: Value) Error![]const Value {
    // Matches the reference: its default `Undefined` is an empty iterable, so
    // `missing|list` is `[]`; `StrictUndefined` refuses.
    if (v == .undef) return if (ctx.strict) error.UndefinedValue else &.{};
    return value.iterate(ctx.arena, v);
}

/// `attribute=` support, shared by sort/min/max/sum/unique/map/groupby-likes.
/// A dotted path (`a.b`) and an integer index both work, as in the reference.
fn attrOf(ctx: *Ctx, item: Value, spec: Value) Error!Value {
    switch (spec) {
        .integer => |i| {
            const items = value.iterate(ctx.arena, item) catch return .{ .undef = .{ .name = "index" } };
            if (i < 0 or i >= items.len) return .{ .undef = .{ .name = "index" } };
            return items[@intCast(i)];
        },
        .string => |s| {
            var cur = item;
            var it = std.mem.splitScalar(u8, s.bytes, '.');
            while (it.next()) |part| {
                if (std.fmt.parseInt(i64, part, 10) catch null) |idx| {
                    const items = value.iterate(ctx.arena, cur) catch return .{ .undef = .{ .name = part } };
                    if (idx < 0 or idx >= items.len) return .{ .undef = .{ .name = part } };
                    cur = items[@intCast(idx)];
                    continue;
                }
                cur = switch (cur) {
                    .map => |m| m.get(part) orelse return .{ .undef = .{ .name = part } },
                    .namespace => |ns| ns.get(part) orelse return .{ .undef = .{ .name = part } },
                    .tuple => |t| groupAttr(t, part) orelse return .{ .undef = .{ .name = part } },
                    else => return .{ .undef = .{ .name = part } },
                };
            }
            return cur;
        },
        else => return error.BadArgument,
    }
}

// ── string filters ──────────────────────────────────────────────────────────

/// Unicode case mapping (CPython's `str.upper()`/`lower()`/`title()`/
/// `capitalize()`, which is what Jinja2 calls) through `unitext`. Ill-formed
/// UTF-8 passes through unchanged instead of failing: a template engine that
/// refuses a context string for its bytes would turn a case filter into a
/// render error, and the reference cannot see such bytes at all.
const case_opts: ut.Options = .{ .invalid_utf8 = .pass_through, .max_output = value.max_alloc };

fn caseErr(e: ut.Error) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.TooLarge => error.OutOfRange,
        // Unreachable with `.pass_through`; kept total.
        error.InvalidUtf8 => error.BadArgument,
    };
}

fn lowerStr(ctx: *Ctx, s: []const u8) Error![]u8 {
    return ut.lower(ctx.arena, s, case_opts) catch |e| return caseErr(e);
}

fn upperStr(ctx: *Ctx, s: []const u8) Error![]u8 {
    return ut.upper(ctx.arena, s, case_opts) catch |e| return caseErr(e);
}

fn fUpper(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const s = try ctx.toStr(input);
    return markupAware(ctx, input, try upperStr(ctx, s));
}

fn fLower(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const s = try ctx.toStr(input);
    return markupAware(ctx, input, try lowerStr(ctx, s));
}

// W2-A1/A2-jinja-F6: `do_capitalize` is `soft_str(s).capitalize()`, and
// `soft_str` returns a `Markup` argument unchanged (it only wraps non-`str`
// values). `str.capitalize()` on a `Markup` receiver returns a `Markup`
// result — verified live: `Markup('<b>x</b>').capitalize()` is
// `<class 'markupsafe.Markup'>`, not `str`. So the reference PRESERVES
// markup through `capitalize`, unlike `chars()`'s per-character loss above.
// `SPEC.md`'s "case-changing filters preserve markup" claim was accurate for
// this filter; only `fCapitalize`'s own code didn't act on it.
fn fCapitalize(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const s = try ctx.toStr(input);
    const out = ut.capitalize(ctx.arena, s, case_opts) catch |e| return caseErr(e);
    return markupAware(ctx, input, out);
}

/// W2-A1-jinja-F7: the boundary set Jinja2's `do_title` actually splits on
/// (`jinja2/filters.py`'s `_word_beginning_split_re`, verified live:
/// `re.compile(r"([-\s({\[<]+)").pattern`) — a run of `-`, whitespace, `(`,
/// `{`, `[` or `<`. Anything else (`/`, `.`, `:`, `>`, `)`, `}`, `]`, digits,
/// `'`) is an ordinary mid-word byte and does not start a new titlecased
/// word — unlike the "any non-alphabetic byte" rule this replaced, which
/// diverged on ordinary configuration data (paths, FQDNs, interface names).
fn isTitleBoundaryCp(c: u21) bool {
    return switch (c) {
        '-', '(', '{', '[', '<' => true,
        // Python's `\s` on `str`: `str.isspace()` characters.
        else => ut.isSpaceCp(c),
    };
}

// W2-A1/A2-jinja-F6/F7: `do_title` (the `|title` FILTER) runs
// `_word_beginning_split_re.split(...)` (a capturing split, so the boundary
// runs themselves are also items) and applies
// `item[0].upper() + item[1:].lower()` to every non-empty item —
// equivalently, "at every point where byte membership in the boundary set
// changes (including position 0), uppercase; everywhere else, lowercase".
// Boundary characters have no case, so applying that rule to a boundary
// character or a text character is uniformly correct byte-for-byte.
//
// **Unlike `capitalize`, this does NOT preserve markup** — audit F6's claim
// that "title" belongs on the markup-preserving list does not survive a live
// check: `(s|safe)|title` renders fully escaped in Jinja2 3.1.6/markupsafe
// 3.0.3 (`&lt;B&gt;x&lt;/b&gt;` for `s = "<b>x</b>"`). The reason is
// `do_title` rebuilds the result with a **plain** `"".join(...)` (`str`'s
// `join`, not `Markup`'s), which discards every item's markup bit regardless
// of the receiver's — the opposite of `capitalize`/`center`, which call the
// receiver's own `.capitalize()`/`.center()` method directly and inherit
// whatever type `soft_str(s)` was. See `titleMethod` below for `.title()` as
// a *method* call, which goes through the real method and does preserve it.
fn fTitle(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const s = try ctx.toStr(input);
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) {
        // One piece = a maximal run of boundary or of non-boundary code points.
        const first = pieceStart(s, i);
        var j = i + first.len;
        while (j < s.len) {
            const nx = pieceStart(s, j);
            if (nx.boundary != first.boundary) break;
            j += nx.len;
        }
        const piece = s[i..j];
        // `item[0].upper() + item[1:].lower()` (a boundary run has no case).
        try out.appendSlice(ctx.arena, try upperStr(ctx, piece[0..first.len]));
        try out.appendSlice(ctx.arena, try lowerStr(ctx, piece[first.len..]));
        if (out.items.len > value.max_alloc) return error.OutOfRange;
        i = j;
    }
    return Value.str(out.items);
}

const Piece = struct { len: usize, boundary: bool };

/// The code point at `i` (one byte for ill-formed input, which is no boundary).
fn pieceStart(s: []const u8, i: usize) Piece {
    const n = std.unicode.utf8ByteSequenceLength(s[i]) catch return .{ .len = 1, .boundary = false };
    if (i + n > s.len) return .{ .len = 1, .boundary = false };
    const cp = std.unicode.utf8Decode(s[i .. i + n]) catch return .{ .len = 1, .boundary = false };
    return .{ .len = n, .boundary = isTitleBoundaryCp(cp) };
}

// `.title()` as a METHOD call is a different function from the filter above:
// it goes through `str.title()`/`Markup.title()` directly, which (a) uses
// the built-in Unicode title-casing boundary rule — ANY non-alphabetic byte,
// not the filter's `[-\s({[<]+` set (verified live: `"it's ok".title()` is
// `"It'S Ok"` — the apostrophe *is* a boundary here, unlike the filter's
// set) — and (b) DOES preserve markup on a `Markup` receiver (verified live:
// `(s|safe).title()` stays unescaped), because it is the real method, not a
// plain-`str`-reconstructing filter.
fn titleMethod(ctx: *Ctx, input: Value) Error!Value {
    const s = try ctx.toStr(input);
    const out = ut.title(ctx.arena, s, case_opts) catch |e| return caseErr(e);
    return markupAware(ctx, input, out);
}

fn fTrim(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const s = try ctx.toStr(input);
    const cut = try strArg(ctx, args, 0, "chars", " \t\r\n\x0b\x0c");
    return markupAware(ctx, input, try stripChars(ctx, s, cut, .both));
}

/// `str.strip`, `lstrip` and `rstrip` with the characters to take away: by
/// character, not by byte (the octets of `é` are no reason to touch `è`), and
/// in one pass whatever `cut` holds, since both come from the template.
fn stripChars(ctx: *Ctx, s: []const u8, cut: []const u8, side: enum { both, start, end }) Error![]const u8 {
    var ascii: [128]bool = @splat(false);
    var wide_len: usize = 0;
    var i: usize = 0;
    while (i < cut.len) {
        const c = charAt(cut[i..]);
        if (c.code < 128) ascii[c.code] = true else wide_len += 1;
        i += c.len;
    }
    // Sorted: no hash a template could aim at.
    const wide = try ctx.arena.alloc(u32, wide_len);
    if (wide_len != 0) {
        var n: usize = 0;
        i = 0;
        while (i < cut.len) {
            const c = charAt(cut[i..]);
            if (c.code >= 128) {
                wide[n] = c.code;
                n += 1;
            }
            i += c.len;
        }
        std.mem.sortUnstable(u32, wide, {}, std.sort.asc(u32));
    }

    var from: usize = 0;
    var to = s.len;
    if (side != .end) while (from < to) {
        const c = charAt(s[from..to]);
        if (!inCut(&ascii, wide, c.code)) break;
        from += c.len;
    };
    if (side != .start) while (from < to) {
        const c = lastChar(s[from..to]);
        if (!inCut(&ascii, wide, c.code)) break;
        to -= c.len;
    };
    return s[from..to];
}

fn inCut(ascii: *const [128]bool, wide: []const u32, code: u32) bool {
    if (code < 128) return ascii[code];
    return std.sort.binarySearch(u32, wide, code, struct {
        fn order(a: u32, b: u32) std.math.Order {
            return std.math.order(a, b);
        }
    }.order) != null;
}

/// A character and its octets; an octet that is not UTF-8 stands for itself,
/// beyond every code point.
const Char = struct { code: u32, len: usize };

fn charAt(s: []const u8) Char {
    const raw: Char = .{ .code = @as(u32, 0x110000) + s[0], .len = 1 };
    const len = std.unicode.utf8ByteSequenceLength(s[0]) catch return raw;
    if (len == 1) return .{ .code = s[0], .len = 1 };
    if (len > s.len) return raw;
    return .{ .code = std.unicode.utf8Decode(s[0..len]) catch return raw, .len = len };
}

fn lastChar(s: []const u8) Char {
    const last = s[s.len - 1];
    if (last < 0x80) return .{ .code = last, .len = 1 };
    var len: usize = 1;
    while (len < @min(s.len, 4) and s[s.len - len] & 0xc0 == 0x80) len += 1;
    const c = charAt(s[s.len - len ..]);
    if (c.len == len and len != 1) return c;
    return .{ .code = @as(u32, 0x110000) + last, .len = 1 };
}

/// `|replace` — Jinja2's `do_replace`, escaping included.
///
/// MATCH THE REFERENCE, and here the reference is also where the security
/// property lives. `do_replace` (jinja2/filters.py, 3.1.6) under autoescape is
///
///     if hasattr(old, "__html__") or hasattr(new, "__html__") and not hasattr(s, "__html__"):
///         s = escape(s)
///     else:
///         s = soft_str(s)
///     return s.replace(soft_str(old), soft_str(new), count)
///
/// and `Markup.replace` (markupsafe 3.0.3) is
/// `self.__class__(super().replace(old, self.escape(new), count))` — **`new` is
/// escaped, `old` is not**: `old` is matched against the raw markup bytes.
/// Composing the two gives one rule, which is the rule for every markup-valued
/// operation: *the result is markup iff some operand is markup, and every
/// operand that is not already markup is escaped on the way in.*
///
/// Splicing `new` in raw while re-marking the result as markup — what
/// `markupAware` did here — is an autoescape bypass that needs no `|safe`
/// anywhere in the template, because `{% filter replace('x', data) %}` and
/// `{% set b %}…{% endset %}{{ b|replace('x', data) }}` both have a markup
/// body by construction. Verified case for case against Jinja2 3.1.6 +
/// markupsafe 3.0.3 on this host, both autoescape settings; the corpus pins
/// the whole matrix (`escape_replace_*`).
fn fReplace(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const old_v = args.get(0, "old") orelse Value.empty_string;
    const new_v = args.get(1, "new") orelse Value.empty_string;
    // `escape(s)` when either argument is markup, `soft_str(s)` otherwise —
    // which is markup exactly when one of the three operands already was.
    const markup = ctx.autoescape and (isMarkup(input) or isMarkup(old_v) or isMarkup(new_v));
    const s = if (markup) try escapedBytes(ctx, input) else try ctx.toStr(input);
    const old = try ctx.toStr(old_v);
    const new = if (markup) try escapedBytes(ctx, new_v) else try ctx.toStr(new_v);
    return replaceCore(ctx, s, old, new, args.get(2, "count"), markup);
}

/// The splice itself, shared by the filter and the `.replace()` method, which
/// differ only in how they decide what to escape.
fn replaceCore(ctx: *Ctx, s: []const u8, old: []const u8, new: []const u8, count_v: ?Value, markup: bool) Error!Value {
    // MATCH THE REFERENCE. `str.replace(old, new, count)` treats *any* negative
    // count as "every occurrence", and `{{ x|replace('a','b',-1) }}` is an
    // ordinary Jinja2 spelling: 3.1.6 renders `'aaa'|replace('a','b',-1)` and
    // `…,-5)` both as `bbb`, and `…,0)` as `aaa`.
    const limit: usize = if (count_v == null or count_v.? == .none)
        std.math.maxInt(usize)
    else blk: {
        const c = try intArg(count_v.?, 0);
        break :blk if (c < 0) std.math.maxInt(usize) else @intCast(c);
    };
    // MATCH THE REFERENCE. An empty `old` is not "nothing to do": Python's
    // `str.replace` treats it as a match at every gap, so `'abc'.replace('','X')`
    // is `'XaXbXcX'`, `''.replace('','X')` is `'X'`, and `count` clips from the
    // left (`'abc'.replace('','X',2)` is `'XaXbc'`). Jinja2 3.1.6 inherits all of
    // it verbatim, in both autoescape settings — checked on this host. Returning
    // the input unchanged (what this did) is a silent no-op in a filter whose
    // arguments routinely come from context data, so the divergence is not
    // reachable only from template text (audit BD-06).
    //
    // The gaps are between CODEPOINTS, not bytes: Python replaces over
    // characters, so `'áb'.replace('','X')` is `'XáXbX'` — three insertions, not
    // four — and splicing between the bytes of a multi-byte sequence would also
    // emit invalid UTF-8.
    var out: std.ArrayList(u8) = .empty;
    if (old.len == 0) {
        var i: usize = 0;
        var done: usize = 0;
        while (i < s.len) {
            if (done < limit) {
                try out.appendSlice(ctx.arena, new);
                done += 1;
            }
            const n = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
            const end = @min(i + n, s.len);
            try out.appendSlice(ctx.arena, s[i..end]);
            i = end;
        }
        if (done < limit) try out.appendSlice(ctx.arena, new);
        return .{ .string = .{ .bytes = out.items, .safe = markup } };
    }

    var i: usize = 0;
    var done: usize = 0;
    // Leftmost non-overlapping matches, found by a linear search (a per-position `startsWith` is
    // O(s * old) when `s` nearly matches `old` everywhere).
    while (i < s.len and done < limit) {
        const at = value.findFrom(s, i, old) orelse break;
        try out.appendSlice(ctx.arena, s[i..at]);
        try out.appendSlice(ctx.arena, new);
        i = at + old.len;
        done += 1;
    }
    try out.appendSlice(ctx.arena, s[i..]);
    return .{ .string = .{ .bytes = out.items, .safe = markup } };
}

/// `.replace()` as a **method**, which is not the same function as the filter:
/// the method is markupsafe's `Markup.replace` when the receiver is markup and
/// plain `str.replace` when it is not. `do_replace`'s "escape `s` when an
/// argument is markup" rule belongs to the filter alone, and the method's
/// escaping of `new` is driven by the receiver, not by `autoescape` — with
/// autoescape off, Jinja2 3.1.6 renders `{{ (s|safe).replace('x', evil) }}`
/// with the entities visible, and `{{ s.replace('x', evil) }}` raw.
fn replaceMethod(ctx: *Ctx, s: value.Str, args: Args) Error!Value {
    const new_v = args.get(1, "new") orelse Value.empty_string;
    const old = try strArg(ctx, args, 0, "old", "");
    const new = if (s.safe) try escapedBytes(ctx, new_v) else try ctx.toStr(new_v);
    return replaceCore(ctx, s.bytes, old, new, args.get(2, "count"), s.safe);
}

fn fIndent(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const s = try ctx.toStr(input);
    const width_v = args.get(0, "width") orelse Value{ .integer = 4 };
    const indention: []const u8 = switch (width_v) {
        // MATCH THE REFERENCE, INCLUDING ITS SHARP EDGE. `do_indent` does
        // `indention = Markup(indention)` when the input is markup, and
        // `Markup(x)` marks x safe *without* escaping it — so a string `width`
        // is spliced raw into a markup result. Jinja2 3.1.6 renders
        // `{% filter indent(data, true) %}q{% endfilter %}` under autoescape
        // with `data` unescaped, and so do we (corpus:
        // `escape_indent_string_width_splices_raw`). This is the one remaining
        // route from context data to unescaped output that does not spell
        // `|safe`, and it is the reference's, not ours; diverging here would
        // cost byte-exactness against the only oracle this module has.
        .string => |x| x.bytes,
        else => blk: {
            // MATCH THE REFERENCE. `do_indent` builds `" " * width`, and in
            // Python that is `""` for any negative width: Jinja2 3.1.6 renders
            // `'a\nb'|indent(-1, true)` as `a\nb`, unchanged.
            const w = try intArg(width_v, 4);
            const n: usize = if (w < 0) 0 else @intCast(w);
            if (n > value.max_alloc) return error.OutOfRange;
            const buf = try ctx.arena.alloc(u8, n);
            @memset(buf, ' ');
            break :blk buf;
        },
    };
    const first = boolArg(args, 1, "first", false);
    const blank = boolArg(args, 2, "blank", false);

    var out: std.ArrayList(u8) = .empty;
    if (first) try out.appendSlice(ctx.arena, indention);
    var it = std.mem.splitScalar(u8, s, '\n');
    var idx: usize = 0;
    while (it.next()) |line| : (idx += 1) {
        if (idx != 0) {
            try out.append(ctx.arena, '\n');
            if (line.len != 0 or blank) try out.appendSlice(ctx.arena, indention);
        }
        try out.appendSlice(ctx.arena, line);
    }
    return markupAware(ctx, input, out.items);
}

fn fCenter(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const s = try ctx.toStr(input);
    // MATCH THE REFERENCE. `str.center(w)` returns the string unchanged for
    // every `w <= len`, negatives included: Jinja2 3.1.6 renders
    // `'ab'|center(-1)` and `'ab'|center(0)` both as `ab`. Folding a negative
    // width to 0 reproduces that exactly, because the `len >= width` branch
    // below is the same early return.
    const width_i = try intArg(args.get(0, "width") orelse Value{ .integer = 80 }, 80);
    const width: usize = if (width_i < 0) 0 else @intCast(width_i);
    const len = std.unicode.utf8CountCodepoints(s) catch s.len;
    // W2-A1/A2-jinja-F6: `do_center` is `soft_str(value).center(width)`, and
    // `str.center()` on a `Markup` receiver returns `Markup` (verified live:
    // `Markup('<b>x</b>').center(12)` is `<class 'markupsafe.Markup'>`) —
    // both the early return and the padded result must preserve it.
    if (len >= width) return markupAware(ctx, input, s);
    const total = width - len;
    if (total > value.max_alloc) return error.OutOfRange;
    // CPython's exact rule (`Objects/stringlib/transmute.h`): the odd space
    // goes LEFT when both the margin and the width are odd.
    const left = total / 2 + (total & width & 1);
    const right = total - left;
    var out: std.ArrayList(u8) = .empty;
    try out.appendNTimes(ctx.arena, ' ', left);
    try out.appendSlice(ctx.arena, s);
    try out.appendNTimes(ctx.arena, ' ', right);
    return markupAware(ctx, input, out.items);
}

fn fTruncate(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const s = try ctx.toStr(input);
    const length_i = try intArg(args.get(0, "length") orelse Value{ .integer = 255 }, 255);
    const killwords = boolArg(args, 1, "killwords", false);
    const end_v = args.get(2, "end") orelse Value.str("...");
    const end_raw = try ctx.toStr(end_v);
    const leeway_i = try intArg(args.get(3, "leeway") orelse Value{ .integer = 5 }, 5);
    // TYPED ERROR. `do_truncate` opens with `assert length >= len(end)` and
    // `assert leeway >= 0`, so a negative either way raises in the reference
    // (Jinja2 3.1.6: `'abcdefghijklmnop'|truncate(-1)` → AssertionError,
    // `…|truncate(5, true, '...', -1)` → AssertionError). There is no defined
    // output to match, so it is a named error here.
    if (length_i < 0 or leeway_i < 0) return error.BadArgument;
    const length: usize = @intCast(length_i);
    const leeway: usize = @intCast(leeway_i);
    // W2-A1/A2-jinja-F6: `do_truncate` returns `s` itself untouched when it's
    // short enough, and otherwise builds `s[:n] + end`. `str.__add__` on a
    // `Markup` receiver (`str.center`'s sibling rule) escapes a non-markup
    // right operand and returns `Markup` — the same splice rule `fReplace`
    // already applies to its own argument. A non-markup receiver stays
    // unmarked either way, so the whole result (including `end`) is escaped
    // on render, matching the reference.
    if (s.len <= length +| leeway) return markupAware(ctx, input, s);
    if (length < end_raw.len) return error.BadArgument;
    const markup = ctx.autoescape and isMarkup(input);
    const end = if (markup) try escapedBytes(ctx, end_v) else end_raw;
    const keep = length - end_raw.len;
    var cut = s[0..keep];
    if (!killwords) {
        // `do_truncate` is `s[:length-len(end)].rsplit(" ", 1)[0]`, and
        // `rsplit` on a string with no space returns `[whole]` — so the whole
        // prefix is kept, not dropped. Emptying it silently truncated every
        // spaceless string to nothing: a URL, a hostname, an interface name,
        // base64 (W2 re-audit, `jinja` F-C1).
        if (std.mem.findScalarLast(u8, cut, ' ')) |sp| cut = cut[0..sp];
    }
    return .{ .string = .{ .bytes = try std.mem.concat(ctx.arena, u8, &.{ cut, end }), .safe = markup } };
}

/// `do_wordcount` is `len(_word_re.findall(soft_str(s)))` with
/// `_word_re = re.compile(r"\w+")` — RUNS OF WORD CHARACTERS, not
/// whitespace-separated tokens. Splitting on whitespace answered `1` for
/// `a-b-c` where the reference answers `3`, and `1` for `<b>x</b>` where it
/// answers `3` (W2 re-audit, `jinja` F-D2).
///
/// Bytes >= 0x80 count as word characters, which is right for letters
/// (`ěščř` is one word in both) and wrong for non-ASCII punctuation — the
/// same ASCII-only residue `|upper` already carries (SPEC divergence D4).
fn fWordcount(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const s = try ctx.toStr(input);
    var n: i64 = 0;
    var in_word = false;
    for (s) |c| {
        const word = std.ascii.isAlphanumeric(c) or c == '_' or c >= 0x80;
        if (word and !in_word) n += 1;
        in_word = word;
    }
    return .{ .integer = n };
}

fn fStriptags(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const s = try ctx.toStr(input);
    var stripped: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    // Once a scan for `>` fails there is none after any later `<` either: do not rescan to the end
    // for each of them (a run of `<` was quadratic).
    var no_close = false;
    while (i < s.len) {
        if (s[i] == '<' and !no_close) {
            // An UNTERMINATED `<` is not a tag. `break` here dropped the whole
            // rest of the string — `'a<b'|striptags` answered `a` where the
            // reference answers `a<b`, silent data loss on ordinary text
            // (W2 re-audit, `jinja` F-D2).
            if (std.mem.findScalarPos(u8, s, i, '>')) |close| {
                i = close + 1;
                continue;
            }
            no_close = true;
        }
        try stripped.append(ctx.arena, s[i]);
        i += 1;
    }
    const unescaped = try unescapeEntities(ctx.arena, stripped.items);
    // Collapse runs of whitespace, then strip.
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeAny(u8, unescaped, " \t\r\n\x0b\x0c");
    var first = true;
    while (it.next()) |w| {
        if (!first) try out.append(ctx.arena, ' ');
        try out.appendSlice(ctx.arena, w);
        first = false;
    }
    return Value.str(out.items);
}

fn unescapeEntities(arena: std.mem.Allocator, s: []const u8) Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '&') {
            const table = .{
                .{ "&amp;", "&" },   .{ "&lt;", "<" },   .{ "&gt;", ">" },
                .{ "&quot;", "\"" }, .{ "&#34;", "\"" }, .{ "&#39;", "'" },
                .{ "&apos;", "'" },
            };
            var matched = false;
            inline for (table) |e| {
                if (!matched and std.mem.startsWith(u8, s[i..], e[0])) {
                    try out.appendSlice(arena, e[1]);
                    i += e[0].len;
                    matched = true;
                }
            }
            if (matched) continue;
        }
        try out.append(arena, s[i]);
        i += 1;
    }
    return out.items;
}

fn fEscape(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    if (input == .string and input.string.safe) return input;
    if (input == .undef and ctx.strict) return error.UndefinedValue;
    const s = try value.strAlloc(ctx.arena, input);
    return .{ .string = .{ .bytes = try value.escapeAlloc(ctx.arena, s), .safe = true } };
}

fn fForceEscape(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    if (input == .undef and ctx.strict) return error.UndefinedValue;
    const s = try value.strAlloc(ctx.arena, input);
    return .{ .string = .{ .bytes = try value.escapeAlloc(ctx.arena, s), .safe = true } };
}

fn fSafe(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    if (input == .undef and ctx.strict) return error.UndefinedValue;
    const s = try value.strAlloc(ctx.arena, input);
    return .{ .string = .{ .bytes = s, .safe = true } };
}

fn fString(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    if (input == .string) return input;
    const s = try ctx.toStr(input);
    return Value.str(s);
}

fn fUrlencode(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    switch (input) {
        .map, .namespace => {
            const pairs: []const value.Pair = switch (input) {
                .map => |m| m.pairs,
                .namespace => |ns| ns.pairs.items,
                else => unreachable,
            };
            var out: std.ArrayList(u8) = .empty;
            for (pairs, 0..) |p, i| {
                if (i != 0) try out.append(ctx.arena, '&');
                try quoteIntoQs(ctx, &out, try ctx.toStr(p.key), "", true);
                try out.append(ctx.arena, '=');
                try quoteIntoQs(ctx, &out, try ctx.toStr(p.value), "", true);
            }
            return Value.str(out.items);
        },
        // `do_urlencode` accepts an ITERABLE OF PAIRS as well as a mapping —
        // `[('a', 'b c')]` is `a=b+c` there. This module rendered the Python
        // repr of the list and percent-encoded that
        // (W2 re-audit, `jinja` F-D2).
        .list, .tuple => |items| {
            if (items.len != 0 and allPairs(items)) {
                var out: std.ArrayList(u8) = .empty;
                for (items, 0..) |it, i| {
                    const kv = switch (it) {
                        .list, .tuple => |p| p,
                        else => unreachable,
                    };
                    if (i != 0) try out.append(ctx.arena, '&');
                    try quoteIntoQs(ctx, &out, try ctx.toStr(kv[0]), "", true);
                    try out.append(ctx.arena, '=');
                    try quoteIntoQs(ctx, &out, try ctx.toStr(kv[1]), "", true);
                }
                return Value.str(out.items);
            }
            const s = try ctx.toStr(input);
            var out: std.ArrayList(u8) = .empty;
            try quoteInto(ctx, &out, s, "/");
            return Value.str(out.items);
        },
        else => {
            const s = try ctx.toStr(input);
            var out: std.ArrayList(u8) = .empty;
            try quoteInto(ctx, &out, s, "/");
            return Value.str(out.items);
        },
    }
}

fn allPairs(items: []const Value) bool {
    for (items) |it| switch (it) {
        .list, .tuple => |p| if (p.len != 2) return false,
        else => return false,
    };
    return true;
}

fn quoteInto(ctx: *Ctx, out: *std.ArrayList(u8), s: []const u8, extra_safe: []const u8) Error!void {
    return quoteIntoQs(ctx, out, s, extra_safe, false);
}

/// `for_qs` is `url_quote(..., for_qs=True)`: inside a query string a space is
/// `+`, not `%20`. `do_urlencode` uses the query-string form for a mapping and
/// the plain form for a bare string (W2 re-audit, `jinja` F-D2).
fn quoteIntoQs(ctx: *Ctx, out: *std.ArrayList(u8), s: []const u8, extra_safe: []const u8, for_qs: bool) Error!void {
    for (s) |c| {
        if (for_qs and c == ' ') {
            try out.append(ctx.arena, '+');
            continue;
        }
        const unreserved = std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '-' or c == '~' or
            std.mem.findScalar(u8, extra_safe, c) != null;
        if (unreserved) {
            try out.append(ctx.arena, c);
        } else {
            var buf: [3]u8 = undefined;
            const hex = std.mem.print(&buf, "%{X:0>2}", .{c}) catch unreachable;
            try out.appendSlice(ctx.arena, hex);
        }
    }
}

/// `do_xmlattr`'s `re.compile(r"[\s/>=]", re.ASCII)`: ASCII whitespace, `/`,
/// `>` and `=` cannot appear in an attribute name.
fn invalidAttrKey(key: []const u8) bool {
    for (key) |c| switch (c) {
        ' ', '\t', '\n', '\r', 0x0b, 0x0c, '/', '>', '=' => return true,
        else => {},
    };
    // An empty key is NOT refused: `do_xmlattr({'': '1'})` renders ` ="1"`,
    // verified against live Jinja2 3.1.6.
    return false;
}

fn fXmlattr(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const autospace = boolArg(args, 0, "autospace", true);
    const pairs: []const value.Pair = switch (input) {
        .map => |m| m.pairs,
        .namespace => |ns| ns.pairs.items,
        else => return error.TypeMismatch,
    };
    var out: std.ArrayList(u8) = .empty;
    var first = true;
    for (pairs) |p| {
        if (p.value == .none or p.value == .undef) continue;
        if (!first or autospace) try out.append(ctx.arena, ' ');
        first = false;
        const key = try ctx.toStr(p.key);
        // `escapeTo` is markupsafe's set — `& < > " '` — and a dict key is
        // attacker-controlled context data. Space, tab, newline, `/` and `=`
        // pass through it untouched, so a key could close this attribute and
        // open a live event handler: `{{ d|xmlattr }}` with the key
        // `a onmouseover=alert(1) b` rendered `<img a onmouseover=alert(1) b="1">`
        // out of an autoescaped template with no `|safe` anywhere. The
        // reference refuses the key outright (`ValueError`), which is what
        // CVE-2024-22195 added; this module never got that half
        // (W2 re-audit, `jinja` F-A1).
        if (invalidAttrKey(key)) return error.BadArgument;
        var aw: std.Io.Writer.Allocating = .init(ctx.arena);
        try value.escapeTo(&aw.writer, key);
        try out.appendSlice(ctx.arena, aw.written());
        try out.appendSlice(ctx.arena, "=\"");
        var vw: std.Io.Writer.Allocating = .init(ctx.arena);
        try value.escapeTo(&vw.writer, try ctx.toStr(p.value));
        try out.appendSlice(ctx.arena, vw.written());
        try out.append(ctx.arena, '"');
    }
    return .{ .string = .{ .bytes = out.items, .safe = true } };
}

// ── numeric filters ─────────────────────────────────────────────────────────

fn fAbs(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = ctx;
    _ = args;
    return switch (input) {
        .integer => |i| .{ .integer = if (i < 0) (std.math.negate(i) catch return error.OutOfRange) else i },
        .float => |f| .{ .float = @abs(f) },
        .boolean => |b| .{ .integer = @intFromBool(b) },
        .undef => error.UndefinedValue,
        else => error.TypeMismatch,
    };
}

fn fInt(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const dflt = args.get(0, "default") orelse Value{ .integer = 0 };
    // MATCH THE REFERENCE. `int(s, base)` accepts only 0 and 2..36; any other
    // base raises there, and `do_int` catches it and falls through to its
    // `int(float(value))` branch — Jinja2 3.1.6 renders `'10'|int(0,-1)` and
    // `'10'|int(0,99999999999)` both as `10`. So an out-of-range base is not an
    // error, it is a base no integer parse will accept.
    const base_i = try intArg(args.get(1, "base") orelse Value{ .integer = 10 }, 10);
    const base: ?u8 = if (base_i == 0 or (base_i >= 2 and base_i <= 36)) @intCast(base_i) else null;
    _ = ctx;
    return switch (input) {
        .integer => input,
        .boolean => |b| .{ .integer = @intFromBool(b) },
        // TYPED ERROR on magnitude: the reference answers `1e300|int` with an
        // arbitrary-precision integer this module has no type for, and
        // returning `default` instead would be a wrong answer rather than a
        // refusal.
        .float => |f| if (std.math.isNan(f) or std.math.isInf(f)) dflt else .{ .integer = try intFromFloatChecked(f) },
        // See `intArg`: `{{ x|int }}` on an undefined `x` answered 0 under the
        // strict policy. The reference raises (F-C2).
        .undef => error.UndefinedValue,
        .string => |s| blk: {
            const t = std.mem.trim(u8, s.bytes, " \t\r\n");
            if (base) |b| {
                // Base 0 means "read the prefix": `std.fmt.parseInt` does that
                // itself, and the hand-rolled strip below removed the prefix
                // FIRST, so base 0 saw a bare digit string — `'0b101'|int(0,0)`
                // answered 101 where the reference answers 5, and `'0x1f'`
                // answered the default (W2 re-audit, `jinja` F-D1).
                const strip = b != 0 and b != 10 and t.len > 2 and t[0] == '0' and !std.ascii.isDigit(t[1]);
                const stripped = if (strip) t[2..] else t;
                if (std.fmt.parseInt(i64, stripped, b)) |v| break :blk .{ .integer = v } else |_| {}
            }
            if (base == null or base.? == 10) {
                if (std.fmt.parseFloat(f64, t)) |f| break :blk .{ .integer = try intFromFloatChecked(f) } else |_| {}
            }
            break :blk dflt;
        },
        else => dflt,
    };
}

fn fFloat(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = ctx;
    const dflt = args.get(0, "default") orelse Value{ .float = 0.0 };
    return switch (input) {
        .float => input,
        .integer => |i| .{ .float = @floatFromInt(i) },
        .boolean => |b| .{ .float = if (b) 1.0 else 0.0 },
        .undef => error.UndefinedValue,
        .string => |s| blk: {
            const t = std.mem.trim(u8, s.bytes, " \t\r\n");
            if (std.fmt.parseFloat(f64, t)) |f| break :blk .{ .float = f } else |_| {}
            break :blk dflt;
        },
        else => dflt,
    };
}

fn fRound(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = ctx;
    // MATCH THE REFERENCE, by a clamp that is value-preserving rather than a
    // guess: for `f64` every precision past ±400 decimal places gives the same
    // answer as ±400 (17 significant digits, magnitudes 5e-324 … 1.8e308), and
    // that answer is the reference's — Jinja2 3.1.6 renders
    // `1.5|round(10000000000)` as `1.5` and `1.5|round(-10000000000)` as `0.0`.
    // `roundHalfEven`/`roundIntHalfEven` handle the two saturated ends exactly.
    const precision: i32 = @intCast(std.math.clamp(try intArg(args.get(0, "precision") orelse Value{ .integer = 0 }, 0), -400, 400));
    const method_v = args.get(1, "method");
    const method: []const u8 = if (method_v) |m| switch (m) {
        .string => |s| s.bytes,
        else => return error.BadArgument,
    } else "common";

    const x: f64 = switch (input) {
        .float => |f| f,
        .integer => |i| @floatFromInt(i),
        .boolean => |b| if (b) 1.0 else 0.0,
        .undef => return error.UndefinedValue,
        else => return error.TypeMismatch,
    };
    if (std.mem.eql(u8, method, "common")) {
        // Python's `round(int, p)` stays an int; `round(float, p)` stays a
        // float. Both reach templates, and the two render differently.
        if (input == .integer or input == .boolean) {
            const iv: i64 = if (input == .boolean) @intFromBool(input.boolean) else input.integer;
            return .{ .integer = try roundIntHalfEven(iv, precision) };
        }
        return .{ .float = roundHalfEven(x, precision) };
    }
    // `ceil`/`floor` are what the reference does verbatim: scale, apply the
    // math function, scale back.
    const scale = powTen(precision);
    // `math.ceil(value * 10**precision)` is what the reference computes, and it
    // raises (`OverflowError`) once `10**precision` leaves `f64` — there is no
    // defined output to match, and an unguarded `inf`/`0` scale here would
    // silently produce NaN.
    if (!std.math.isFinite(scale) or scale == 0) return error.OutOfRange;
    const scaled = x * scale;
    const r: f64 = if (std.mem.eql(u8, method, "ceil"))
        @ceil(scaled)
    else if (std.mem.eql(u8, method, "floor"))
        @floor(scaled)
    else
        return error.BadArgument;
    return .{ .float = r / scale };
}

/// `round(int, p)`. A non-negative precision leaves an integer alone; a
/// negative one rounds to a multiple of `10^-p`, ties to even.
fn roundIntHalfEven(x: i64, p: i32) Error!i64 {
    if (p >= 0) return x;
    // `|i64| < 5e19`, so rounding to a multiple of `10^20` or coarser is 0 for
    // every input — which is what the reference gives (`round(15, -400)` → 0).
    if (p <= -20) return 0;
    const d: i128 = @intCast(mulPow10(1, @intCast(-p)) orelse return error.OutOfRange);
    const neg = x < 0;
    const a: i128 = if (neg) -@as(i128, x) else @as(i128, x);
    const q = @divTrunc(a, d);
    const r = @rem(a, d);
    var res = q;
    if (r * 2 > d) {
        res += 1;
    } else if (r * 2 == d and @rem(q, 2) != 0) {
        res += 1;
    }
    res *= d;
    const signed = if (neg) -res else res;
    return std.math.cast(i64, signed) orelse error.OutOfRange;
}

/// An exact power of ten. `std.math.pow(10, 2)` can come back as
/// 100.00000000000001, which is enough to move a rounding decision.
fn powTen(p: i32) f64 {
    var acc: f64 = 1.0;
    var n = @abs(p);
    while (n > 0) : (n -= 1) acc *= 10.0;
    return if (p < 0) 1.0 / acc else acc;
}

/// Python's `round(x, p)`: banker's rounding of the value's **exact** binary
/// magnitude, not of its printed form.
///
/// The obvious `@round(x * 10^p) / 10^p` is wrong in a way that shows: `2.675`
/// is really 2.67499999999999982…, so the exact answer at two places is 2.67,
/// yet `2.675 * 100` rounds *up* to exactly 267.5 in f64 and any tie rule then
/// says 2.68. Formatting to 25 digits does not help either — Zig pads the
/// shortest round-trip form with zeros, reproducing "2.6750000…".
///
/// So the comparison is done on integers. Every finite f64 is exactly
/// `m · 2^e`; the question "which side of the midpoint is `m · 2^e · 10^p`"
/// is then a shift and a remainder, with no rounding anywhere until the final
/// decimal string is parsed back (once, correctly rounded). Inputs that would
/// overflow `u128` fall back to the scaled form — they are past the precision
/// f64 can express anyway.
fn roundHalfEven(x: f64, p: i32) f64 {
    if (x == 0 or std.math.isNan(x) or std.math.isInf(x)) return x;
    const neg = x < 0;
    // Saturated precision. At 400 decimal places the correction is below half
    // an ulp for every finite `f64`, so the value is unchanged; at -400 every
    // finite `f64` is below half of `10^400`, so the answer is zero. Both agree
    // with the reference, and both keep the exact path below out of the
    // `mulPow10` overflow fallback, which degenerates to NaN at this scale.
    if (p >= 400) return x;
    if (p <= -400) return if (neg) -0.0 else 0.0;
    const mag = @abs(x);

    const bits: u64 = @bitCast(mag);
    const raw_exp: u32 = @truncate((bits >> 52) & 0x7ff);
    var m: u128 = bits & ((@as(u64, 1) << 52) - 1);
    var e: i32 = undefined;
    if (raw_exp == 0) {
        e = -1074;
    } else {
        m |= @as(u128, 1) << 52;
        e = @as(i32, @intCast(raw_exp)) - 1075;
    }

    const n = scaledRoundHalfEven(m, e, p) orelse {
        const scale = powTen(p);
        const scaled = mag * scale;
        const f = @floor(scaled);
        const diff = scaled - f;
        const r = if (diff > 0.5) f + 1 else if (diff < 0.5) f else (if (@mod(f, 2.0) == 0.0) f else f + 1);
        return if (neg) -(r / scale) else r / scale;
    };

    var buf: [64]u8 = undefined;
    const text = std.mem.print(&buf, "{d}e{d}", .{ n, -p }) catch return x;
    const out = std.fmt.parseFloat(f64, text) catch return x;
    return if (neg) -out else out;
}

/// `round_half_even(m · 2^e · 10^p)` as an exact integer, or null when it does
/// not fit in `u128`.
fn scaledRoundHalfEven(m: u128, e: i32, p: i32) ?u128 {
    // numerator / denominator, both exact.
    var num: u128 = m;
    var den: u128 = 1;
    if (p >= 0) {
        num = mulPow10(num, @intCast(p)) orelse return null;
    } else {
        den = mulPow10(1, @intCast(-p)) orelse return null;
    }
    if (e >= 0) {
        if (e >= 127) return null;
        num = std.math.shlExact(u128, num, @intCast(e)) catch return null;
    } else {
        const k: u32 = @intCast(-e);
        // Denominator beyond u128: the magnitude is far below half a unit in
        // the last place asked for, so the answer is 0 either way.
        if (k >= 127) return 0;
        den = std.math.shlExact(u128, den, @intCast(k)) catch return 0;
    }
    const q = num / den;
    const r = num % den;
    const twice = std.math.mul(u128, r, 2) catch return if (r > den / 2) q + 1 else q;
    if (twice > den) return q + 1;
    if (twice < den) return q;
    return if (q % 2 == 0) q else q + 1;
}

fn mulPow10(v: u128, p: u32) ?u128 {
    var acc = v;
    var i: u32 = 0;
    while (i < p) : (i += 1) acc = std.math.mul(u128, acc, 10) catch return null;
    return acc;
}

fn fSum(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const attribute = args.get(0, "attribute");
    var acc: Value = args.get(1, "start") orelse Value{ .integer = 0 };
    for (items) |it| {
        const v = if (attribute != null and attribute.? != .none) try attrOf(ctx, it, attribute.?) else it;
        acc = try value.binary(ctx.arena, .add, acc, v);
    }
    return acc;
}

// ── sequence filters ────────────────────────────────────────────────────────

fn fLength(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = ctx;
    _ = args;
    return .{ .integer = @intCast(try value.length(input)) };
}

fn fList(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    return .{ .list = try seq(ctx, input) };
}

/// `urlize(trim_url_limit=None, nofollow=False, target=None, rel=None, extra_schemes=None)`.
/// `rel` carries the environment policy's default, `noopener`, as the reference's does.
fn fUrlize(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const text = switch (input) {
        .undef => if (ctx.strict) return error.UndefinedValue else "",
        else => try ctx.toStr(input),
    };
    const limit: ?usize = blk: {
        const v = args.get(0, "trim_url_limit") orelse break :blk null;
        if (v == .none) break :blk null;
        const n = try intArg(v, 0);
        // A negative limit trims to nothing but the ellipsis, as a slice does
        // not in Python (`x[:-1]`); refuse what has no single meaning.
        if (n < 0) return error.BadArgument;
        break :blk @intCast(n);
    };
    const nofollow = boolArg(args, 1, "nofollow", false);
    const target: []const u8 = blk: {
        const v = args.get(2, "target") orelse break :blk "";
        if (v == .none) break :blk "";
        break :blk try ctx.toStr(v);
    };
    // rel parts: the argument's words, `nofollow`, and the policy's `noopener`,
    // sorted and unique.
    var parts: std.ArrayList([]const u8) = .empty;
    if (args.get(3, "rel")) |v| if (v != .none) {
        var it = std.mem.tokenizeAny(u8, try ctx.toStr(v), " \t\r\n\x0b\x0c");
        while (it.next()) |w| try parts.append(ctx.arena, w);
    };
    if (nofollow) try parts.append(ctx.arena, "nofollow");
    try parts.append(ctx.arena, "noopener");
    std.mem.sort([]const u8, parts.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    var rel: std.ArrayList(u8) = .empty;
    for (parts.items, 0..) |w, i| {
        if (i > 0 and std.mem.eql(u8, w, parts.items[i - 1])) continue;
        if (rel.items.len != 0) try rel.append(ctx.arena, ' ');
        try rel.appendSlice(ctx.arena, w);
    }
    var schemes: std.ArrayList([]const u8) = .empty;
    if (args.get(4, "extra_schemes")) |v| if (v != .none) {
        for (try seq(ctx, v)) |sv| {
            const sch = try ctx.toStr(sv);
            // `^([\w.+-]{2,}:(/){0,2})$`
            var k: usize = 0;
            while (k < sch.len and (std.ascii.isAlphanumeric(sch[k]) or sch[k] == '_' or sch[k] >= 0x80 or sch[k] == '.' or sch[k] == '+' or sch[k] == '-')) k += 1;
            const rest = sch[k..];
            const ok = k >= 2 and rest.len >= 1 and rest[0] == ':' and rest.len <= 3 and
                std.mem.count(u8, rest[1..], "/") == rest.len - 1;
            if (!ok) return error.BadArgument;
            try schemes.append(ctx.arena, sch);
        }
    };
    const escaped: []const u8 = if (input == .string and input.string.safe) text else try value.escapeAlloc(ctx.arena, text);
    const out = try urlize_mod.urlize(ctx.arena, escaped, .{
        .trim_url_limit = limit,
        .rel = rel.items,
        .target = target,
        .extra_schemes = schemes.items,
    });
    return .{ .string = .{ .bytes = out, .safe = ctx.autoescape } };
}

/// `pprint`: `pprint.pformat(value)`.
fn fPprint(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    if (input == .undef and ctx.strict) return error.UndefinedValue;
    return .{ .string = .{ .bytes = try pprint_mod.pformat(ctx.arena, input), .safe = false } };
}

/// `random`: one item of the sequence, from the render's seeded PRNG.
/// Empty gives an undefined value, as the reference's `IndexError` path does.
fn fRandom(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const items = try seq(ctx, input);
    if (items.len == 0) return .{ .undef = .{ .name = "random" } };
    const prng = ctx.prng orelse return error.BadArgument;
    return items[prng.random().uintLessThan(usize, items.len)];
}

fn fFirst(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const items = try seq(ctx, input);
    return if (items.len == 0) .{ .undef = .{ .name = "first" } } else items[0];
}

fn fLast(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const items = try seq(ctx, input);
    if (items.len == 0) return .{ .undef = .{ .name = "last" } };
    const last = items[items.len - 1];
    // W2-A1/A2-jinja-F6: `do_last` is `next(iter(reversed(seq)))`. `str`
    // (and `Markup`) define no `__reversed__`, so `reversed()` falls back to
    // the index-based sequence protocol (`seq[len-1]`, `seq[len-2]`, ...),
    // which — unlike `__iter__` (see `value.chars()`'s doc comment) —
    // *does* preserve `Markup` on a single-character result: verified live,
    // `list(reversed(Markup('<b>x</b>')))[0]` is `Markup`, not `str`.
    // `first` (`next(iter(seq))`) goes through `__iter__` and has no such
    // fallback, so it stays plain — the two filters genuinely disagree.
    if (input == .string and last == .string) return markupAware(ctx, input, last.string.bytes);
    return last;
}

fn fReverse(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    if (input == .string) {
        // Reversed by codepoint, like Python's `s[::-1]`.
        const cs = try value.chars(ctx.arena, input.string);
        var out: std.ArrayList(u8) = .empty;
        var i = cs.len;
        while (i > 0) {
            i -= 1;
            try out.appendSlice(ctx.arena, cs[i].string.bytes);
        }
        return markupAware(ctx, input, out.items);
    }
    const items = try seq(ctx, input);
    const out = try ctx.arena.alloc(Value, items.len);
    for (items, 0..) |it, i| out[items.len - 1 - i] = it;
    return .{ .list = out };
}

fn fJoin(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const sep_val = args.get(0, "d") orelse Value.empty_string;
    const attribute = args.byName("attribute");

    var parts: std.ArrayList(Value) = .empty;
    for (items) |it| {
        const v = if (attribute != null and attribute.? != .none) try attrOf(ctx, it, attribute.?) else it;
        try parts.append(ctx.arena, v);
    }
    if (!ctx.autoescape) {
        var out: std.ArrayList(u8) = .empty;
        const sep = try ctx.toStr(sep_val);
        for (parts.items, 0..) |p, i| {
            if (i != 0) try out.appendSlice(ctx.arena, sep);
            try out.appendSlice(ctx.arena, try ctx.toStr(p));
        }
        return Value.str(out.items);
    }
    // Autoescaping: every non-markup part is escaped and the result is markup.
    var out: std.ArrayList(u8) = .empty;
    const sep_esc = try escapedBytes(ctx, sep_val);
    for (parts.items, 0..) |p, i| {
        if (i != 0) try out.appendSlice(ctx.arena, sep_esc);
        try out.appendSlice(ctx.arena, try escapedBytes(ctx, p));
    }
    return .{ .string = .{ .bytes = out.items, .safe = true } };
}

fn escapedBytes(ctx: *Ctx, v: Value) Error![]const u8 {
    if (v == .string and v.string.safe) return v.string.bytes;
    return value.escapeAlloc(ctx.arena, try ctx.toStr(v));
}

fn fBatch(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const n_i = try intArg(args.get(0, "linecount") orelse return error.BadArgument, 1);
    if (n_i == 0) return error.BadArgument;
    // MATCH THE REFERENCE. `do_batch`'s `if len(tmp) == linecount` can never
    // fire for a negative count, so every item lands in a single batch and
    // `fill_with` never applies: Jinja2 3.1.6 renders `[1,2,3]|batch(-1)` and
    // `[1,2,3]|batch(-1,'x')` both as `[[1, 2, 3]]`, and `[]|batch(-1)` as `[]`.
    if (n_i < 0) {
        if (items.len == 0) return .{ .list = &.{} };
        const rows = try ctx.arena.alloc(Value, 1);
        rows[0] = .{ .list = try ctx.arena.dupe(Value, items) };
        return .{ .list = rows };
    }
    const n: usize = @intCast(n_i);
    // A `fill_with` row is padded up to `n`, so `n` is an allocation size.
    if (n > value.max_items) return error.OutOfRange;
    const fill = args.get(1, "fill_with");
    var rows: std.ArrayList(Value) = .empty;
    var i: usize = 0;
    while (i < items.len) : (i += n) {
        const end = @min(i + n, items.len);
        var row: std.ArrayList(Value) = .empty;
        try row.appendSlice(ctx.arena, items[i..end]);
        if (fill != null and fill.? != .none) {
            while (row.items.len < n) try row.append(ctx.arena, fill.?);
        }
        try rows.append(ctx.arena, .{ .list = row.items });
    }
    return .{ .list = rows.items };
}

fn fSlice(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const n_i = try intArg(args.get(0, "slices") orelse return error.BadArgument, 1);
    if (n_i == 0) return error.BadArgument;
    // MATCH THE REFERENCE. `do_slice` iterates `range(slices)`, which is empty
    // for a negative count: Jinja2 3.1.6 renders `[1,2,3]|slice(-1)` and
    // `[1,2,3]|slice(-2,'x')` both as `[]`.
    if (n_i < 0) return .{ .list = &.{} };
    const n: usize = @intCast(n_i);
    // `n` is the row count, so it is an allocation size.
    if (n > value.max_items) return error.OutOfRange;
    const fill = args.get(1, "fill_with");
    const per = items.len / n;
    const extra = items.len % n;
    var rows: std.ArrayList(Value) = .empty;
    var idx: usize = 0;
    while (idx < n) : (idx += 1) {
        const start = idx * per + @min(idx, extra);
        var end = start + per;
        if (idx < extra) end += 1;
        var row: std.ArrayList(Value) = .empty;
        try row.appendSlice(ctx.arena, items[start..@min(end, items.len)]);
        if (fill != null and fill.? != .none and idx >= extra and extra != 0)
            try row.append(ctx.arena, fill.?);
        try rows.append(ctx.arena, .{ .list = row.items });
    }
    return .{ .list = rows.items };
}

const SortKey = struct {
    idx: usize,
    num: f64 = 0,
    text: []const u8 = "",
};

fn lessNum(_: void, a: SortKey, b: SortKey) bool {
    return a.num < b.num;
}

fn lessText(_: void, a: SortKey, b: SortKey) bool {
    return std.mem.order(u8, a.text, b.text) == .lt;
}

/// Build the comparison keys for sort/min/max/unique. Returns null when the
/// values are not uniformly numeric or uniformly textual — the reference would
/// raise a `TypeError` there and so do we.
fn sortKeys(ctx: *Ctx, items: []const Value, attribute: ?Value, case_sensitive: bool) Error!struct {
    keys: []SortKey,
    numeric: bool,
} {
    const keys = try ctx.arena.alloc(SortKey, items.len);
    var numeric = true;
    var textual = true;
    for (items, 0..) |it, i| {
        const v = if (attribute != null and attribute.? != .none) try attrOf(ctx, it, attribute.?) else it;
        keys[i] = .{ .idx = i };
        switch (v) {
            .integer => |n| keys[i].num = @floatFromInt(n),
            .float => |f| keys[i].num = f,
            .boolean => |b| keys[i].num = if (b) 1 else 0,
            else => numeric = false,
        }
        switch (v) {
            .string => |s| {
                if (case_sensitive) {
                    keys[i].text = s.bytes;
                } else {
                    keys[i].text = try lowerStr(ctx, s.bytes);
                }
            },
            else => textual = false,
        }
    }
    if (!numeric and !textual) return error.TypeMismatch;
    return .{ .keys = keys, .numeric = numeric };
}

fn fSort(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const reverse = boolArg(args, 0, "reverse", false);
    const case_sensitive = boolArg(args, 1, "case_sensitive", false);
    const attribute = args.get(2, "attribute");
    const k = try sortKeys(ctx, items, attribute, case_sensitive);
    if (k.numeric) std.sort.block(SortKey, k.keys, {}, lessNum) else std.sort.block(SortKey, k.keys, {}, lessText);
    const out = try ctx.arena.alloc(Value, items.len);
    for (k.keys, 0..) |key, i| out[if (reverse) items.len - 1 - i else i] = items[key.idx];
    return .{ .list = out };
}

fn extremum(ctx: *Ctx, input: Value, args: Args, want_max: bool) Error!Value {
    const items = try seq(ctx, input);
    if (items.len == 0) return .{ .undef = .{ .name = if (want_max) "max" else "min" } };
    const case_sensitive = boolArg(args, 0, "case_sensitive", false);
    const attribute = args.get(1, "attribute");
    const k = try sortKeys(ctx, items, attribute, case_sensitive);
    var best: usize = 0;
    for (k.keys[1..]) |key| {
        const better = if (k.numeric)
            (if (want_max) key.num > k.keys[best].num else key.num < k.keys[best].num)
        else
            (if (want_max)
                std.mem.order(u8, key.text, k.keys[best].text) == .gt
            else
                std.mem.order(u8, key.text, k.keys[best].text) == .lt);
        if (better) best = key.idx;
    }
    return items[k.keys[best].idx];
}

fn fMin(ctx: *Ctx, input: Value, args: Args) Error!Value {
    return extremum(ctx, input, args, false);
}

fn fMax(ctx: *Ctx, input: Value, args: Args) Error!Value {
    return extremum(ctx, input, args, true);
}

fn fUnique(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const case_sensitive = boolArg(args, 0, "case_sensitive", false);
    const attribute = args.get(1, "attribute");
    var out: std.ArrayList(Value) = .empty;
    // Hash set, so a long list is linear: the hash only has to agree with `valueEql`. It is
    // structural and keyed, because the items are context data: with `std`'s fixed hash they
    // can be chosen to collide, and every list and map used to hash alike.
    var memo: UniqueCtx.Memo = .empty;
    var too_deep = false;
    const hasher: UniqueCtx = .{ .key = .local(), .arena = ctx.arena, .memo = &memo, .too_deep = &too_deep };
    var seen: std.HashMapUnmanaged(Value, void, UniqueCtx, 80) = .empty;
    for (items) |it| {
        var key = if (attribute != null and attribute.? != .none) try attrOf(ctx, it, attribute.?) else it;
        if (!case_sensitive and key == .string) {
            key = Value.str(try lowerStr(ctx, key.string.bytes));
        }
        // A NaN equals nothing, itself included: kept, and never put in the set, where every
        // NaN would share one hash and none of them be found.
        if (key != .float or !std.math.isNan(key.float)) {
            const gop = try seen.getOrPutContext(ctx.arena, key, hasher);
            if (too_deep) return error.OutOfRange;
            if (gop.found_existing) continue;
        }
        try out.append(ctx.arena, it);
    }
    return .{ .list = out.items };
}

const UniqueCtx = struct {
    key: keyedhash.Key,
    arena: std.mem.Allocator,
    /// Hash of each list, tuple or map slice seen, so that one shared many times
    /// (a template can build `[x, x]` over and over) is walked once.
    memo: *Memo,

    /// A value deeper than `value.max_value_depth` was met: the context's two
    /// functions cannot fail, so `fUnique` asks here.
    too_deep: *bool,

    const Memo = std.AutoHashMapUnmanaged([2]usize, u64);

    pub fn hash(self: UniqueCtx, v: Value) u64 {
        return self.hashAt(v, 0);
    }

    fn hashAt(self: UniqueCtx, v: Value, depth: usize) u64 {
        if (depth > value.max_value_depth) {
            self.too_deep.* = true;
            return 0;
        }
        if (value.isNumeric(v)) {
            // Through f64, as `valueEql` compares an int with a float.
            var x = value.asFloat(v).?;
            if (x == 0) x = 0; // -0.0 == 0.0 and must hash alike
            return self.tagged('n', std.mem.asBytes(&x));
        }
        return switch (v) {
            .string => |s| self.tagged('s', s.bytes),
            .list => |l| self.sequence('l', l, depth),
            .tuple => |l| self.sequence('t', l, depth),
            .map => |m| self.mapping(m.pairs, depth),
            .namespace => |p| self.tagged('p', std.mem.asBytes(&@intFromPtr(p))),
            .loop => |p| self.tagged('o', std.mem.asBytes(&@intFromPtr(p))),
            .gadget => |p| self.tagged('g', std.mem.asBytes(&@intFromPtr(p))),
            .macro => |m| self.tagged('m', std.mem.asBytes(&@intFromPtr(m.impl))),
            .function => |f| self.tagged('f', std.mem.asBytes(&@intFromPtr(f.impl))),
            .none => self.tagged('z', ""),
            else => self.tagged('u', ""),
        };
    }

    fn tagged(self: UniqueCtx, tag: u8, bytes: []const u8) u64 {
        var h = self.key.hasher();
        h.update(&.{tag});
        h.update(bytes);
        return h.finalInt();
    }

    fn sequence(self: UniqueCtx, tag: u8, items: []const Value, depth: usize) u64 {
        const id: [2]usize = .{ @intFromPtr(items.ptr), items.len *% 2 };
        if (self.memo.get(id)) |h| if (items.len != 0) return h +% tag;
        var h = self.key.hasher();
        for (items) |x| {
            const c = self.hashAt(x, depth + 1);
            h.update(std.mem.asBytes(&c));
        }
        const r = h.finalInt();
        // Out of memory only loses the shortcut.
        if (items.len != 0) self.memo.put(self.arena, id, r) catch {};
        return r +% tag;
    }

    /// `valueEql` ignores the order of a map's pairs: the pair hashes are summed.
    fn mapping(self: UniqueCtx, pairs: []const value.Pair, depth: usize) u64 {
        const id: [2]usize = .{ @intFromPtr(pairs.ptr), pairs.len *% 2 +% 1 };
        if (self.memo.get(id)) |h| if (pairs.len != 0) return h;
        var sum: u64 = 0;
        for (pairs) |p| {
            const both: [2]u64 = .{ self.hashAt(p.key, depth + 1), self.hashAt(p.value, depth + 1) };
            sum +%= self.tagged('e', std.mem.asBytes(&both));
        }
        const r = self.tagged('d', std.mem.asBytes(&sum));
        if (pairs.len != 0) self.memo.put(self.arena, id, r) catch {};
        return r;
    }

    pub fn eql(self: UniqueCtx, a: Value, b: Value) bool {
        keyedhash.countCompare();
        return value.valueEql(a, b) catch {
            self.too_deep.* = true;
            return false;
        };
    }
};

fn fItems(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    const pairs: []const value.Pair = switch (input) {
        .map => |m| m.pairs,
        .namespace => |ns| ns.pairs.items,
        .undef => return error.UndefinedValue,
        else => return error.TypeMismatch,
    };
    return pairsToList(ctx, pairs);
}

fn pairsToList(ctx: *Ctx, pairs: []const value.Pair) Error!Value {
    const out = try ctx.arena.alloc(Value, pairs.len);
    for (pairs, 0..) |p, i| {
        const two = try ctx.arena.alloc(Value, 2);
        two[0] = p.key;
        two[1] = p.value;
        out[i] = .{ .tuple = two };
    }
    return .{ .list = out };
}

fn fDictsort(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const pairs: []const value.Pair = switch (input) {
        .map => |m| m.pairs,
        .namespace => |ns| ns.pairs.items,
        .undef => return error.UndefinedValue,
        else => return error.TypeMismatch,
    };
    const case_sensitive = boolArg(args, 0, "case_sensitive", false);
    const by = try strArg(ctx, args, 1, "by", "key");
    const reverse = boolArg(args, 2, "reverse", false);
    const use_value = std.mem.eql(u8, by, "value");
    if (!use_value and !std.mem.eql(u8, by, "key")) return error.BadArgument;

    const picked = try ctx.arena.alloc(Value, pairs.len);
    for (pairs, 0..) |p, i| picked[i] = if (use_value) p.value else p.key;
    const k = try sortKeys(ctx, picked, null, case_sensitive);
    if (k.numeric) std.sort.block(SortKey, k.keys, {}, lessNum) else std.sort.block(SortKey, k.keys, {}, lessText);

    const ordered = try ctx.arena.alloc(value.Pair, pairs.len);
    for (k.keys, 0..) |key, i| ordered[if (reverse) pairs.len - 1 - i else i] = pairs[key.idx];
    return pairsToList(ctx, ordered);
}

fn fDefault(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = ctx;
    const dflt = args.get(0, "default_value") orelse Value.empty_string;
    const boolean = boolArg(args, 1, "boolean", false);
    if (input == .undef) return dflt;
    if (boolean and !input.truthy()) return dflt;
    return input;
}

fn fMap(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const out = try ctx.arena.alloc(Value, items.len);
    if (args.byName("attribute")) |attribute| {
        const dflt = args.byName("default");
        for (items, 0..) |it, i| {
            const v = try attrOf(ctx, it, attribute);
            out[i] = if (v == .undef and dflt != null) dflt.? else v;
        }
        return .{ .list = out };
    }
    if (args.pos.len == 0) return error.BadArgument;
    const name = switch (args.pos[0]) {
        .string => |s| s.bytes,
        else => return error.BadArgument,
    };
    const rest: Args = .{ .pos = args.pos[1..], .kw = args.kw };
    for (items, 0..) |it, i| out[i] = try ctx.callFilter(ctx, name, it, rest);
    return .{ .list = out };
}

fn selectLike(ctx: *Ctx, input: Value, args: Args, keep: bool, by_attr: bool) Error!Value {
    const items = try seq(ctx, input);
    var out: std.ArrayList(Value) = .empty;
    var attribute: ?Value = null;
    var pos = args.pos;
    if (by_attr) {
        if (pos.len == 0) return error.BadArgument;
        attribute = pos[0];
        pos = pos[1..];
    }
    const test_name: ?[]const u8 = if (pos.len == 0) null else switch (pos[0]) {
        .string => |s| s.bytes,
        else => return error.BadArgument,
    };
    const rest: Args = .{ .pos = if (pos.len == 0) &.{} else pos[1..], .kw = args.kw };

    for (items) |it| {
        const subject = if (attribute) |a| try attrOf(ctx, it, a) else it;
        const ok = if (test_name) |n| try ctx.callTest(ctx, n, subject, rest) else subject.truthy();
        if (ok == keep) try out.append(ctx.arena, it);
    }
    return .{ .list = out.items };
}

fn fSelect(ctx: *Ctx, input: Value, args: Args) Error!Value {
    return selectLike(ctx, input, args, true, false);
}
fn fReject(ctx: *Ctx, input: Value, args: Args) Error!Value {
    return selectLike(ctx, input, args, false, false);
}
fn fSelectattr(ctx: *Ctx, input: Value, args: Args) Error!Value {
    return selectLike(ctx, input, args, true, true);
}
fn fRejectattr(ctx: *Ctx, input: Value, args: Args) Error!Value {
    return selectLike(ctx, input, args, false, true);
}

// ── tojson ──────────────────────────────────────────────────────────────────

fn fTojson(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const indent_v = args.get(0, "indent");
    // MATCH THE REFERENCE. `json.dumps(indent=n)` spells the pad as `' ' * n`,
    // so a negative indent still switches on the newlines but emits no spaces:
    // Jinja2 3.1.6 renders `{'a':1,'b':2}|tojson(-1)` identically to
    // `…|tojson(0)`, as `{\n"a": 1,\n"b": 2\n}`.
    const indent: ?usize = if (indent_v == null or indent_v.? == .none)
        null
    else blk: {
        const n = try intArg(indent_v.?, 0);
        if (n > value.max_alloc) return error.OutOfRange;
        break :blk if (n < 0) 0 else @as(usize, @intCast(n));
    };
    var aw: std.Io.Writer.Allocating = .init(ctx.arena);
    try jsonWrite(ctx, &aw.writer, input, indent, 0);
    // `jsonString` already escaped the four characters that could break out of a <script>
    // or an attribute (they occur nowhere but inside strings); mark the result safe.
    return .{ .string = .{ .bytes = aw.written(), .safe = true } };
}

fn jsonWrite(ctx: *Ctx, w: *std.Io.Writer, v: Value, indent: ?usize, depth: usize) Error!void {
    // `depth` was carried for indentation only and checked against nothing:
    // 200 000 levels of nested list from context data was a SIGSEGV in
    // ReleaseFast (W2 re-audit, `jinja` F-A3).
    if (depth > value.max_value_depth) return error.OutOfRange;
    switch (v) {
        .undef => return error.UndefinedValue,
        .none => w.writeAll("null") catch return error.OutOfMemory,
        .boolean => |b| w.writeAll(if (b) "true" else "false") catch return error.OutOfMemory,
        .integer => |i| w.print("{d}", .{i}) catch return error.OutOfMemory,
        .float => |f| {
            if (std.math.isNan(f) or std.math.isInf(f)) return error.BadArgument;
            try value.floatTo(w, f);
        },
        .string => |s| try jsonString(w, s.bytes),
        .list, .tuple => |items| {
            w.writeAll("[") catch return error.OutOfMemory;
            for (items, 0..) |e, i| {
                if (i != 0) w.writeAll(",") catch return error.OutOfMemory;
                try jsonSep(w, indent, depth + 1, i != 0);
                try jsonWrite(ctx, w, e, indent, depth + 1);
            }
            if (items.len != 0 and indent != null) try jsonSep(w, indent, depth, true);
            w.writeAll("]") catch return error.OutOfMemory;
        },
        .map, .namespace => {
            const pairs: []const value.Pair = switch (v) {
                .map => |m| m.pairs,
                .namespace => |ns| ns.pairs.items,
                else => unreachable,
            };
            // The reference's default policy sorts object keys.
            const order = try ctx.arena.alloc(SortKey, pairs.len);
            for (pairs, 0..) |p, i| {
                order[i] = .{ .idx = i, .text = switch (p.key) {
                    .string => |s| s.bytes,
                    else => return error.BadArgument,
                } };
            }
            std.sort.block(SortKey, order, {}, lessText);
            w.writeAll("{") catch return error.OutOfMemory;
            for (order, 0..) |o, i| {
                if (i != 0) w.writeAll(",") catch return error.OutOfMemory;
                try jsonSep(w, indent, depth + 1, i != 0);
                try jsonString(w, pairs[o.idx].key.string.bytes);
                w.writeAll(": ") catch return error.OutOfMemory;
                try jsonWrite(ctx, w, pairs[o.idx].value, indent, depth + 1);
            }
            if (pairs.len != 0 and indent != null) try jsonSep(w, indent, depth, true);
            w.writeAll("}") catch return error.OutOfMemory;
        },
        .loop, .macro, .gadget, .function => return error.BadArgument,
    }
}

fn jsonSep(w: *std.Io.Writer, indent: ?usize, depth: usize, comma: bool) Error!void {
    if (indent) |n| {
        w.writeAll("\n") catch return error.OutOfMemory;
        w.splatByteAll(' ', n * depth) catch return error.OutOfMemory;
    } else if (comma) {
        w.writeAll(" ") catch return error.OutOfMemory;
    }
}

/// `ensure_ascii=True` is the reference's default (non-ASCII becomes `\uXXXX`, a surrogate pair
/// above the BMP; DEL too), and `htmlsafe_json_dumps` then escapes `<`, `>`, `&` and `'`.
/// Text that is not UTF-8 cannot come out of the reference (it only sees `str`): any ill-formed
/// byte is `error.BadArgument`.
fn jsonString(w: *std.Io.Writer, s: []const u8) Error!void {
    jsontext.writeString(w, s, .{
        .ascii_only = true,
        .escape_del = true,
        .invalid_utf8 = .reject,
        .escape_chars = "<>&'",
    }) catch |e| switch (e) {
        error.WriteFailed => return error.OutOfMemory,
        error.InvalidUtf8 => return error.BadArgument,
    };
}

// ── format / wordwrap / filesizeformat / groupby ────────────────────────────

/// `do_format`: `soft_str(value) % (kwargs or args)`; both at once is the
/// reference's `FilterArgumentError`. A markup format string is `Markup %`,
/// which escapes its `%s`/`%r` operands and yields markup.
fn fFormat(ctx: *Ctx, input: Value, args: Args) Error!Value {
    if (args.pos.len != 0 and args.kw.len != 0) return error.BadArgument;
    const fmt = try ctx.toStr(input);
    const markup = ctx.autoescape and isMarkup(input);
    var named: ?value.Map = null;
    if (args.kw.len != 0) {
        const pairs = try ctx.arena.alloc(value.Pair, args.kw.len);
        for (args.kw, 0..) |k, i| pairs[i] = .{ .key = Value.str(k.name), .value = k.value };
        named = .{ .pairs = pairs };
    }
    const out = try pytext.percentFormat(ctx.arena, fmt, args.pos, named, markup, ctx.strict);
    return .{ .string = .{ .bytes = out, .safe = markup } };
}

fn fWordwrap(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const s = try ctx.toStr(input);
    const width = try intArg(args.get(0, "width") orelse Value{ .integer = 79 }, 79);
    const break_long = boolArg(args, 1, "break_long_words", true);
    const wrapstring: []const u8 = blk: {
        const v = args.get(2, "wrapstring") orelse break :blk "\n";
        if (v == .none) break :blk "\n";
        break :blk try ctx.toStr(v);
    };
    const hyphens = boolArg(args, 3, "break_on_hyphens", true);
    const out = try pytext.wordwrap(ctx.arena, s, width, break_long, wrapstring, hyphens);
    return Value.str(out);
}

fn fFilesizeformat(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const binary = boolArg(args, 0, "binary", false);
    const f: f64 = switch (input) {
        .integer => |i| @floatFromInt(i),
        .float => |x| x,
        .boolean => |b| if (b) 1.0 else 0.0,
        .string => |sv| std.fmt.parseFloat(f64, std.mem.trim(u8, sv.bytes, " \t\r\n\x0b\x0c")) catch return error.BadArgument,
        .undef => return error.UndefinedValue,
        else => return error.TypeMismatch,
    };
    return Value.str(try pytext.fileSize(ctx.arena, f, binary));
}

/// `_GroupTuple` is a named tuple `(grouper, list)`. This model has no named
/// tuples, so a 2-tuple whose second item is a list answers `.grouper` and
/// `.list` (SPEC D23).
pub fn groupAttr(t: []const Value, name: []const u8) ?Value {
    if (t.len != 2 or t[1] != .list) return null;
    if (std.mem.eql(u8, name, "grouper")) return t[0];
    if (std.mem.eql(u8, name, "list")) return t[1];
    return null;
}

fn groupLess(keys: []const Value, a: usize, b: usize) bool {
    return value.compare(.lt, keys[a], keys[b]) catch false;
}

fn fGroupby(ctx: *Ctx, input: Value, args: Args) Error!Value {
    const items = try seq(ctx, input);
    const attr = args.get(0, "attribute") orelse return error.BadArgument;
    const dflt: Value = args.get(1, "default") orelse .none;
    const case_sensitive = boolArg(args, 2, "case_sensitive", false);
    const keys = try ctx.arena.alloc(Value, items.len);
    // The grouper is the FIRST item's own attribute value, not the folded
    // sort key (checked against Jinja2 3.1.6: `A, a` group as `A`).
    const raw = try ctx.arena.alloc(Value, items.len);
    for (items, 0..) |it, i| {
        var k = try attrOf(ctx, it, attr);
        if (k == .undef) k = dflt;
        raw[i] = k;
        if (!case_sensitive and k == .string) k = Value.str(try lowerStr(ctx, k.string.bytes));
        keys[i] = k;
    }
    // `sorted(…, key=expr)` raises `TypeError` for keys that do not order.
    if (keys.len > 1) {
        const numeric = keys[0] == .integer or keys[0] == .float or keys[0] == .boolean;
        for (keys) |k| {
            const n = k == .integer or k == .float or k == .boolean;
            if (numeric) {
                if (!n) return error.TypeMismatch;
            } else if (keys[0] != .string or k != .string) return error.TypeMismatch;
        }
    }
    const order = try ctx.arena.alloc(usize, items.len);
    for (order, 0..) |*o, i| o.* = i;
    std.sort.block(usize, order, keys, groupLess);
    var out: std.ArrayList(Value) = .empty;
    var i: usize = 0;
    while (i < order.len) {
        var j = i + 1;
        while (j < order.len and try value.valueEql(keys[order[i]], keys[order[j]])) j += 1;
        const members = try ctx.arena.alloc(Value, j - i);
        for (members, order[i..j]) |*m, idx| m.* = items[idx];
        const pair = try ctx.arena.alloc(Value, 2);
        pair[0] = raw[order[i]];
        pair[1] = .{ .list = members };
        try out.append(ctx.arena, .{ .tuple = pair });
        i = j;
    }
    return .{ .list = out.items };
}

// ── registry ────────────────────────────────────────────────────────────────

pub const builtin_filters = [_]Entry{
    .{ .name = "abs", .func = fAbs },
    .{ .name = "batch", .func = fBatch },
    .{ .name = "capitalize", .func = fCapitalize },
    .{ .name = "center", .func = fCenter },
    .{ .name = "count", .func = fLength },
    .{ .name = "d", .func = fDefault },
    .{ .name = "default", .func = fDefault },
    .{ .name = "dictsort", .func = fDictsort },
    .{ .name = "e", .func = fEscape },
    .{ .name = "escape", .func = fEscape },
    .{ .name = "filesizeformat", .func = fFilesizeformat },
    .{ .name = "first", .func = fFirst },
    .{ .name = "float", .func = fFloat },
    .{ .name = "forceescape", .func = fForceEscape },
    .{ .name = "format", .func = fFormat },
    .{ .name = "groupby", .func = fGroupby },
    .{ .name = "indent", .func = fIndent },
    .{ .name = "int", .func = fInt },
    .{ .name = "items", .func = fItems },
    .{ .name = "join", .func = fJoin },
    .{ .name = "last", .func = fLast },
    .{ .name = "length", .func = fLength },
    .{ .name = "list", .func = fList },
    .{ .name = "lower", .func = fLower },
    .{ .name = "map", .func = fMap },
    .{ .name = "max", .func = fMax },
    .{ .name = "min", .func = fMin },
    .{ .name = "reject", .func = fReject },
    .{ .name = "rejectattr", .func = fRejectattr },
    .{ .name = "replace", .func = fReplace },
    .{ .name = "reverse", .func = fReverse },
    .{ .name = "round", .func = fRound },
    .{ .name = "safe", .func = fSafe },
    .{ .name = "select", .func = fSelect },
    .{ .name = "selectattr", .func = fSelectattr },
    .{ .name = "slice", .func = fSlice },
    .{ .name = "sort", .func = fSort },
    .{ .name = "string", .func = fString },
    .{ .name = "striptags", .func = fStriptags },
    .{ .name = "sum", .func = fSum },
    .{ .name = "title", .func = fTitle },
    .{ .name = "tojson", .func = fTojson },
    .{ .name = "trim", .func = fTrim },
    .{ .name = "truncate", .func = fTruncate },
    .{ .name = "random", .func = fRandom },
    .{ .name = "pprint", .func = fPprint },
    .{ .name = "urlize", .func = fUrlize },
    .{ .name = "unique", .func = fUnique },
    .{ .name = "upper", .func = fUpper },
    .{ .name = "urlencode", .func = fUrlencode },
    .{ .name = "wordcount", .func = fWordcount },
    .{ .name = "wordwrap", .func = fWordwrap },
    .{ .name = "xmlattr", .func = fXmlattr },
};

// ── tests ───────────────────────────────────────────────────────────────────

fn tDefined(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input != .undef;
}
fn tUndefined(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .undef;
}
fn tNone(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .none;
}
fn tBoolean(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .boolean;
}
fn tTrue(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .boolean and input.boolean;
}
fn tFalse(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .boolean and !input.boolean;
}
fn tInteger(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .integer;
}
fn tFloatTest(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .float;
}
fn tNumber(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .integer or input == .float or input == .boolean;
}
fn tString(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .string;
}
fn tMapping(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .map or input == .namespace;
}
fn tSequence(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return switch (input) {
        .list, .string, .map, .namespace => true,
        else => false,
    };
}
fn tIterable(ctx: *Ctx, input: Value, args: Args) Error!bool {
    return tSequence(ctx, input, args);
}
fn tEscaped(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    return input == .string and input.string.safe;
}
fn tEven(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    if (input != .integer) return error.TypeMismatch;
    return @mod(input.integer, 2) == 0;
}
fn tOdd(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    if (input != .integer) return error.TypeMismatch;
    return @mod(input.integer, 2) != 0;
}
fn tDivisibleby(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    const by = args.get(0, "num") orelse return error.BadArgument;
    if (input != .integer or by != .integer) return error.TypeMismatch;
    if (by.integer == 0) return error.DivisionByZero;
    // `@mod(minInt(i64), -1)` traps — SIGFPE in ReleaseFast. Everything is
    // divisible by -1 (W2 re-audit, `jinja` F-A2).
    if (by.integer == -1) return true;
    return @mod(input.integer, by.integer) == 0;
}
fn tUpperTest(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = args;
    const s = try ctx.toStr(input);
    return ut.isUpper(s, case_opts) catch false;
}
fn tLowerTest(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = args;
    const s = try ctx.toStr(input);
    return ut.isLower(s, case_opts) catch false;
}

fn cmpTest(comptime op: value.CmpOp) TestFn {
    return struct {
        fn f(ctx: *Ctx, input: Value, args: Args) Error!bool {
            _ = ctx;
            const other = args.get(0, "other") orelse return error.BadArgument;
            return value.compare(op, input, other);
        }
    }.f;
}

fn tCallable(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = args;
    // A macro (and the `loop` object, whose `__call__` always exists) are the
    // only callables a value can be here.
    return input == .macro or input == .loop or input == .function or (input == .gadget and input.gadget.kind == .joiner);
}

/// `is sameas`: Python `is`. `None`, booleans and small scalars are
/// singletons/interned in CPython, so they compare by value; containers and
/// the mutable objects by identity.
fn tSameas(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    const other = args.get(0, "other") orelse return error.BadArgument;
    return switch (input) {
        .undef => other == .undef,
        .none => other == .none,
        .boolean => |b| other == .boolean and other.boolean == b,
        .integer => |i| other == .integer and other.integer == i,
        .float => false,
        .string => |sv| other == .string and sv.safe == other.string.safe and std.mem.eql(u8, sv.bytes, other.string.bytes),
        .list => |l| l.len != 0 and other == .list and l.ptr == other.list.ptr and l.len == other.list.len,
        .tuple => |l| l.len != 0 and other == .tuple and l.ptr == other.tuple.ptr and l.len == other.tuple.len,
        .map => |m| m.pairs.len != 0 and other == .map and m.pairs.ptr == other.map.pairs.ptr and m.pairs.len == other.map.pairs.len,
        .namespace => |n| other == .namespace and n == other.namespace,
        .loop => |n| other == .loop and n == other.loop,
        .gadget => |g| other == .gadget and g == other.gadget,
        .macro => |m| other == .macro and m.impl == other.macro.impl,
        .function => |g| other == .function and g.impl == other.function.impl,
    };
}

/// `is filter` / `is test` (Jinja2 3.1): true when the environment has a
/// filter / test of that name. Only a string can name one; any other value is
/// false (Python: `value in environment.filters`).
fn tFilter(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = args;
    if (input != .string) return false;
    return ctx.hasFilter(ctx, input.string.bytes);
}
fn tTest(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = args;
    if (input != .string) return false;
    return ctx.hasTest(ctx, input.string.bytes);
}

fn tIn(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    const container = args.get(0, "seq") orelse return error.BadArgument;
    return value.contains(container, input);
}

pub const builtin_tests = [_]TestEntry{
    .{ .name = "boolean", .func = tBoolean },
    .{ .name = "callable", .func = tCallable },
    .{ .name = "defined", .func = tDefined },
    .{ .name = "divisibleby", .func = tDivisibleby },
    // Symbolic spellings are registered like Jinja2's TESTS table, so
    // `select(">", 2)` finds them; `x is >` stays a syntax error, as there.
    .{ .name = "==", .func = cmpTest(.eq) },
    .{ .name = "!=", .func = cmpTest(.ne) },
    .{ .name = ">", .func = cmpTest(.gt) },
    .{ .name = ">=", .func = cmpTest(.ge) },
    .{ .name = "<", .func = cmpTest(.lt) },
    .{ .name = "<=", .func = cmpTest(.le) },
    .{ .name = "eq", .func = cmpTest(.eq) },
    .{ .name = "equalto", .func = cmpTest(.eq) },
    .{ .name = "escaped", .func = tEscaped },
    .{ .name = "even", .func = tEven },
    .{ .name = "false", .func = tFalse },
    .{ .name = "filter", .func = tFilter },
    .{ .name = "float", .func = tFloatTest },
    .{ .name = "ge", .func = cmpTest(.ge) },
    .{ .name = "greaterthan", .func = cmpTest(.gt) },
    .{ .name = "gt", .func = cmpTest(.gt) },
    .{ .name = "in", .func = tIn },
    .{ .name = "integer", .func = tInteger },
    .{ .name = "iterable", .func = tIterable },
    .{ .name = "le", .func = cmpTest(.le) },
    .{ .name = "lessthan", .func = cmpTest(.lt) },
    .{ .name = "lower", .func = tLowerTest },
    .{ .name = "lt", .func = cmpTest(.lt) },
    .{ .name = "mapping", .func = tMapping },
    .{ .name = "ne", .func = cmpTest(.ne) },
    .{ .name = "none", .func = tNone },
    .{ .name = "number", .func = tNumber },
    .{ .name = "odd", .func = tOdd },
    .{ .name = "sameas", .func = tSameas },
    .{ .name = "sequence", .func = tSequence },
    .{ .name = "string", .func = tString },
    .{ .name = "test", .func = tTest },
    .{ .name = "true", .func = tTrue },
    .{ .name = "undefined", .func = tUndefined },
    .{ .name = "upper", .func = tUpperTest },
};

// ── value methods (`s.upper()`, `d.items()`, …) ─────────────────────────────

/// `error.Unsupported` means "no such method on this type", which the renderer
/// turns into a message naming both.
pub fn callMethod(
    arena: std.mem.Allocator,
    obj: Value,
    name: []const u8,
    args: Args,
    autoescape: bool,
) Error!Value {
    var ctx: Ctx = .{
        .arena = arena,
        .autoescape = autoescape,
        .strict = true,
        .user = undefined,
        .callFilter = unavailableFilter,
        .callTest = unavailableTest,
    };
    switch (obj) {
        .undef => return error.UndefinedValue,
        .string => |s| return stringMethod(&ctx, s, name, args),
        .map, .namespace => {
            const pairs: []const value.Pair = switch (obj) {
                .map => |m| m.pairs,
                .namespace => |ns| ns.pairs.items,
                else => unreachable,
            };
            if (std.mem.eql(u8, name, "items")) return pairsToList(&ctx, pairs);
            if (std.mem.eql(u8, name, "keys")) {
                const out = try arena.alloc(Value, pairs.len);
                for (pairs, 0..) |p, i| out[i] = p.key;
                return .{ .list = out };
            }
            if (std.mem.eql(u8, name, "values")) {
                const out = try arena.alloc(Value, pairs.len);
                for (pairs, 0..) |p, i| out[i] = p.value;
                return .{ .list = out };
            }
            if (std.mem.eql(u8, name, "get")) {
                const key = args.get(0, "key") orelse return error.BadArgument;
                for (pairs) |p| if (try value.valueEql(p.key, key)) return p.value;
                return args.get(1, "default") orelse .none;
            }
            return error.Unsupported;
        },
        .list, .tuple => |items| {
            if (std.mem.eql(u8, name, "count")) {
                const needle = args.get(0, "value") orelse return error.BadArgument;
                var n: i64 = 0;
                for (items) |e| if (try value.valueEql(e, needle)) {
                    n += 1;
                };
                return .{ .integer = n };
            }
            if (std.mem.eql(u8, name, "index")) {
                const needle = args.get(0, "value") orelse return error.BadArgument;
                for (items, 0..) |e, i| if (try value.valueEql(e, needle)) return .{ .integer = @intCast(i) };
                return error.BadArgument;
            }
            return error.Unsupported;
        },
        else => return error.Unsupported,
    }
}

fn unavailableFilter(ctx: *Ctx, name: []const u8, input: Value, args: Args) Error!Value {
    _ = ctx;
    _ = name;
    _ = input;
    _ = args;
    return error.Unsupported;
}

fn unavailableTest(ctx: *Ctx, name: []const u8, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = name;
    _ = input;
    _ = args;
    return error.Unsupported;
}

fn stringMethod(ctx: *Ctx, s: value.Str, name: []const u8, args: Args) Error!Value {
    const input: Value = .{ .string = s };
    if (std.mem.eql(u8, name, "upper")) return fUpper(ctx, input, args);
    if (std.mem.eql(u8, name, "lower")) return fLower(ctx, input, args);
    if (std.mem.eql(u8, name, "title")) return titleMethod(ctx, input);
    if (std.mem.eql(u8, name, "capitalize")) return fCapitalize(ctx, input, args);
    if (std.mem.eql(u8, name, "strip")) return fTrim(ctx, input, args);
    if (std.mem.eql(u8, name, "replace")) return replaceMethod(ctx, s, args);
    if (std.mem.eql(u8, name, "lstrip")) {
        const cut = try strArg(ctx, args, 0, "chars", " \t\r\n\x0b\x0c");
        return markupAware(ctx, input, try stripChars(ctx, s.bytes, cut, .start));
    }
    if (std.mem.eql(u8, name, "rstrip")) {
        const cut = try strArg(ctx, args, 0, "chars", " \t\r\n\x0b\x0c");
        return markupAware(ctx, input, try stripChars(ctx, s.bytes, cut, .end));
    }
    if (std.mem.eql(u8, name, "startswith")) {
        const p = try strArg(ctx, args, 0, "prefix", "");
        return .{ .boolean = std.mem.startsWith(u8, s.bytes, p) };
    }
    if (std.mem.eql(u8, name, "endswith")) {
        const p = try strArg(ctx, args, 0, "suffix", "");
        return .{ .boolean = std.mem.endsWith(u8, s.bytes, p) };
    }
    if (std.mem.eql(u8, name, "count")) {
        const p = try strArg(ctx, args, 0, "sub", "");
        if (p.len == 0) return error.BadArgument;
        var n: i64 = 0;
        var i: usize = 0;
        while (value.findFrom(s.bytes, i, p)) |at| : (i = at + p.len) n += 1;
        return .{ .integer = n };
    }
    if (std.mem.eql(u8, name, "find")) {
        const p = try strArg(ctx, args, 0, "sub", "");
        const at = value.findFrom(s.bytes, 0, p) orelse return .{ .integer = -1 };
        return .{ .integer = @intCast(at) };
    }
    // W2-A1/A2-jinja-F6: `str.split()`/`str.splitlines()` on a `Markup`
    // receiver return `Markup` parts (verified live: `Markup('<b>x</b>')
    // .split('x')` is `[Markup('<b>'), Markup('</b>')]`) — the opposite of
    // `value.chars()`'s per-character iteration, which loses the mark (see
    // its doc comment). Two different reference behaviours for two
    // different ways of breaking a markup string apart.
    if (std.mem.eql(u8, name, "split")) {
        const sep_v = args.get(0, "sep");
        var out: std.ArrayList(Value) = .empty;
        if (sep_v == null or sep_v.? == .none) {
            var it = std.mem.tokenizeAny(u8, s.bytes, " \t\r\n\x0b\x0c");
            while (it.next()) |part| try out.append(ctx.arena, markupAware(ctx, input, part));
        } else {
            const sep = try ctx.toStr(sep_v.?);
            if (sep.len == 0) return error.BadArgument;
            var start: usize = 0;
            while (value.findFrom(s.bytes, start, sep)) |at| : (start = at + sep.len)
                try out.append(ctx.arena, markupAware(ctx, input, s.bytes[start..at]));
            try out.append(ctx.arena, markupAware(ctx, input, s.bytes[start..]));
        }
        return .{ .list = out.items };
    }
    if (std.mem.eql(u8, name, "splitlines")) {
        var out: std.ArrayList(Value) = .empty;
        var it = std.mem.splitScalar(u8, s.bytes, '\n');
        var pending: ?[]const u8 = null;
        while (it.next()) |part| {
            if (pending) |pv| try out.append(ctx.arena, markupAware(ctx, input, pv));
            pending = std.mem.trimEnd(u8, part, "\r");
        }
        if (pending) |pv| if (pv.len != 0) try out.append(ctx.arena, markupAware(ctx, input, pv));
        return .{ .list = out.items };
    }
    if (std.mem.eql(u8, name, "join")) {
        const items = args.get(0, "iterable") orelse return error.BadArgument;
        return fJoin(ctx, items, .{ .pos = &.{input} });
    }
    if (std.mem.eql(u8, name, "isdigit")) {
        if (s.bytes.len == 0) return .{ .boolean = false };
        for (s.bytes) |c| if (!std.ascii.isDigit(c)) return .{ .boolean = false };
        return .{ .boolean = true };
    }
    if (std.mem.eql(u8, name, "isalpha")) {
        if (s.bytes.len == 0) return .{ .boolean = false };
        for (s.bytes) |c| if (!std.ascii.isAlphabetic(c)) return .{ .boolean = false };
        return .{ .boolean = true };
    }
    if (std.mem.eql(u8, name, "removeprefix")) {
        const p = try strArg(ctx, args, 0, "prefix", "");
        if (std.mem.startsWith(u8, s.bytes, p)) return markupAware(ctx, input, s.bytes[p.len..]);
        return input;
    }
    if (std.mem.eql(u8, name, "removesuffix")) {
        const p = try strArg(ctx, args, 0, "suffix", "");
        if (p.len != 0 and std.mem.endsWith(u8, s.bytes, p))
            return markupAware(ctx, input, s.bytes[0 .. s.bytes.len - p.len]);
        return input;
    }
    return error.Unsupported;
}

test "hash flooding: unique keeps lists, maps and colliding strings apart cheaply" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const n = 2000;
    const items = try a.alloc(Value, 4 * n);
    var have: usize = 0;
    var i: u64 = 0;
    while (have < n) : (i += 1) {
        var name: [8]u8 = undefined;
        var x = i;
        for (&name) |*c| {
            c.* = 'a' + @as(u8, @intCast(x % 26));
            x /= 26;
        }
        // One probe chain under the Wyhash seed strings used to be hashed with.
        if (std.hash.Wyhash.hash(1, &name) & 0xfff != 0) continue;
        items[have] = Value.str(try a.dupe(u8, &name));
        have += 1;
    }
    for (0..n) |k| {
        const one = try a.alloc(Value, 1);
        one[0] = .{ .integer = @intCast(k) };
        items[n + k] = .{ .list = one };
        items[2 * n + k] = .{ .tuple = one };
        const pairs = try a.alloc(value.Pair, 1);
        pairs[0] = .{ .key = Value.str("k"), .value = one[0] };
        items[3 * n + k] = .{ .map = .{ .pairs = pairs } };
    }
    var memo: UniqueCtx.Memo = .empty;
    var too_deep = false;
    const hasher: UniqueCtx = .{ .key = .{ .bytes = @splat(3) }, .arena = a, .memo = &memo, .too_deep = &too_deep };
    var seen: std.HashMapUnmanaged(Value, void, UniqueCtx, 80) = .empty;
    keyedhash.test_compares = 0;
    for (items) |it| _ = try seen.getOrPutContext(a, it, hasher);
    try std.testing.expectEqual(@as(u32, 4 * n), seen.count());
    try std.testing.expect(keyedhash.test_compares < n);

    // Equal values hash alike: 1, 1.0 and true; a map in either pair order.
    try std.testing.expectEqual(hasher.hash(.{ .integer = 1 }), hasher.hash(.{ .float = 1.0 }));
    try std.testing.expectEqual(hasher.hash(.{ .integer = 1 }), hasher.hash(.{ .boolean = true }));
    const p: [2]value.Pair = .{ .{ .key = Value.str("a"), .value = .none }, .{ .key = Value.str("b"), .value = .{ .integer = 2 } } };
    const q: [2]value.Pair = .{ p[1], p[0] };
    try std.testing.expectEqual(hasher.hash(.{ .map = .{ .pairs = &p } }), hasher.hash(.{ .map = .{ .pairs = &q } }));
    // A value shared over and over is walked once.
    var v: Value = .{ .integer = 7 };
    for (0..64) |_| {
        const two = try a.alloc(Value, 2);
        @memcpy(two, &[_]Value{ v, v });
        v = .{ .list = two };
    }
    _ = hasher.hash(v);
    var m: Value = .{ .integer = 7 };
    for (0..64) |_| {
        const pairs = try a.alloc(value.Pair, 2);
        pairs[0] = .{ .key = Value.str("a"), .value = m };
        pairs[1] = .{ .key = Value.str("b"), .value = m };
        m = .{ .map = .{ .pairs = pairs } };
    }
    _ = hasher.hash(m);
}

test "hash flooding: unique over NaN items compares nothing and keeps each of them" {
    const a = std.testing.allocator;
    const n = 2000;
    const items = try a.alloc(Value, n);
    defer a.free(items);
    @memset(items, .{ .float = std.math.nan(f64) });
    var pairs = [_]value.Pair{.{ .key = Value.str("x"), .value = .{ .list = items } }};
    keyedhash.test_compares = 0;
    const out = try @import("root.zig").renderAlloc(a, "{{ x|unique|list|length }}", .{ .map = .{ .pairs = &pairs } }, .{}, null);
    defer a.free(out);
    try std.testing.expectEqualStrings("2000", out);
    try std.testing.expect(keyedhash.test_compares < n);
}

test "strip and trim take characters, not octets" {
    // Expected: Python 3 `str.strip` and Jinja2 3.1.6.
    const cases = [_]struct { t: []const u8, want: []const u8 }{
        .{ .t = "{{ 'é'|trim('è') }}", .want = "é" },
        .{ .t = "{{ 'éaéb'|trim('é') }}", .want = "aéb" },
        .{ .t = "{{ 'xéaéx'.strip('éx') }}", .want = "a" },
        .{ .t = "{{ 'éa€'.lstrip('€é') }}", .want = "a€" },
        .{ .t = "{{ 'éa€'.rstrip('€é') }}", .want = "éa" },
        .{ .t = "{{ '𝄞é a €𝄞'.strip('€𝄞é') }}", .want = " a " },
        .{ .t = "{{ 'abc'.strip('') }}", .want = "abc" },
        .{ .t = "{{ 'aaa'.strip('a') }}", .want = "" },
        .{ .t = "{{ ''.strip('a') }}", .want = "" },
        .{ .t = "{{ ' \\t x \\n'.strip() }}", .want = "x" },
    };
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c.t});
        const out = try @import("root.zig").renderAlloc(std.testing.allocator, c.t, .{ .map = .{ .pairs = &.{} } }, .{}, null);
        defer std.testing.allocator.free(out);
        try std.testing.expectEqualStrings(c.want, out);
    }
    // Octets that are no UTF-8 are their own characters.
    try std.testing.expectEqual(Char{ .code = 0x1100a9, .len = 1 }, lastChar("\xa9"));
    try std.testing.expectEqual(Char{ .code = 0x110080, .len = 1 }, lastChar("\xc3\xa9\x80"));
    try std.testing.expectEqual(Char{ .code = 0xe9, .len = 2 }, lastChar("a\xc3\xa9"));
    try std.testing.expectEqual(Char{ .code = 0x1100c3, .len = 1 }, charAt("\xc3"));
}
