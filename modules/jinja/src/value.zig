// SPDX-License-Identifier: MIT
//! The render-time value model, plus the Python-compatible textual rendering
//! and operator semantics the reference implementation exposes to templates.
//!
//! Why this type exists at all is argued in SPEC.md §2: neither `std.json.Value`
//! nor `yaml.Value` can express the two distinctions Jinja *requires* at render
//! time — "undefined" as something other than null, and "this string is already
//! markup" as something other than a string. Both are load-bearing (one decides
//! whether a missing variable is an error, the other decides whether output is
//! escaped), so the render value is ours; ingress from caller data is a
//! conversion (`from`, `fromJson`), not a second value model.

const std = @import("std");
const unitext = @import("unitext");

pub const Error = error{
    OutOfMemory,
    /// An operation that an undefined value does not support.
    UndefinedValue,
    /// Operand types the operator does not accept (Python `TypeError`).
    TypeMismatch,
    DivisionByZero,
    /// An integer left `i64`, or a construction exceeded a documented cap.
    OutOfRange,
    /// A filter/test/method argument was wrong in kind or count.
    BadArgument,
    /// Reached a corner this engine deliberately does not implement; the
    /// divergence table in SPEC.md names every one.
    Unsupported,
    /// A host function (`Environment.addFunction`) failed for a reason of its
    /// own: not a bad argument, not an arithmetic fault, just "no".
    HostFailed,
    /// A depth cap was hit: template nesting, macro calls, host calls, `loop()`.
    /// Part of this set (not only the renderer's) so that a host function that
    /// re-enters the template through `Ctx.call` can pass it on unchanged.
    TooDeep,
    /// The render exceeded `max_render_bytes` or `max_host_calls`. Same reason.
    RenderBudgetExceeded,
    /// A value that is not a macro or a host function was called.
    NotCallable,
};

/// A string plus the one bit markupsafe carries: whether it is already markup
/// and must not be escaped again. `|safe` sets it, `|escape` produces it.
pub const Str = struct {
    bytes: []const u8,
    safe: bool = false,
};

pub const Pair = struct {
    key: Value,
    value: Value,
};

/// An **ordered** mapping — a slice of pairs in insertion order, never a hash
/// map. Config output order is frequently significant, and both candidate
/// ingress types (`std.json.Value.object` is a `StringArrayHashMap`,
/// `yaml.Value.mapping` is a pair slice) are insertion-ordered, so preserving
/// order here loses nothing and flattening it would.
pub const Map = struct {
    pairs: []const Pair,

    pub fn get(self: Map, key: []const u8) ?Value {
        for (self.pairs) |p| switch (p.key) {
            .string => |s| if (std.mem.eql(u8, s.bytes, key)) return p.value,
            else => {},
        };
        return null;
    }
};

/// A `namespace()` object: the one mutable value in the model, and the only
/// way a `{% set %}` inside a `{% for %}` body can outlive the loop's scope.
pub const Namespace = struct {
    pairs: std.ArrayList(Pair) = .empty,

    pub fn get(self: *const Namespace, key: []const u8) ?Value {
        for (self.pairs.items) |p| switch (p.key) {
            .string => |s| if (std.mem.eql(u8, s.bytes, key)) return p.value,
            else => {},
        };
        return null;
    }

    pub fn set(self: *Namespace, gpa: std.mem.Allocator, key: []const u8, v: Value) !void {
        for (self.pairs.items) |*p| switch (p.key) {
            .string => |s| if (std.mem.eql(u8, s.bytes, key)) {
                p.value = v;
                return;
            },
            else => {},
        };
        try self.pairs.append(gpa, .{ .key = .{ .string = .{ .bytes = key } }, .value = v });
    }
};

/// The `loop` object of a `{% for %}` body. Mutable because `loop.changed()`
/// and `loop.cycle()` are stateful in the reference implementation.
pub const Loop = struct {
    items: []const Value,
    index0: usize = 0,
    depth0: usize = 0,
    last_changed: ?[]const Value = null,
    /// The `ast.For` of a `recursive` loop (what `loop(...)` re-enters); null
    /// for any other loop. Type-erased: the value layer sits below the syntax tree.
    rec: ?*const anyopaque = null,
};

/// The two stateful callable globals of Jinja2 3.1, `cycler(*items)` and
/// `joiner(sep=", ")` (`jinja2.utils.Cycler` / `Joiner`). Mutable like
/// `Namespace` and `Loop`: one per call of the global, shared by identity.
pub const Gadget = struct {
    kind: Kind,
    /// Cycler: the (non-empty) items to walk through.
    items: []const Value = &.{},
    /// Cycler: index of the current item.
    pos: usize = 0,
    /// Joiner: the separator returned from the second call on.
    sep: Str = .{ .bytes = ", " },
    /// Joiner: set by the first call.
    used: bool = false,

    pub const Kind = enum { cycler, joiner };
};

/// A missing name, or the result of an operation the reference implementation
/// answers with `Undefined`. `name` is what the message will blame.
pub const Undefined = struct {
    name: []const u8 = "",
};

/// A macro — a `{% macro %}`, or the body a `{% call %}` block hands to
/// `caller()` — closed over the scope it was defined in.
///
/// The payload is **opaque here on purpose**. A macro necessarily refers to
/// syntax (`ast`) and to live scopes (`render`), and both of those sit above
/// this file in the import graph; making `Value` name them would put a cycle at
/// the very bottom of the module. `render.zig` allocates the implementation and
/// owns the only casts of `impl`, so the unsafety is one file wide. `name` is
/// carried in the clear because `repr()` and `macro.name` need it without a
/// cast.
pub const MacroRef = struct {
    name: []const u8,
    impl: *const anyopaque,
};

/// A host function (`Environment.addFunction`, or a function placed in the
/// context). The payload is opaque for the reason `MacroRef`'s is: the real
/// type (`filters.Function`) names `filters.Ctx`, which sits above this file.
/// `root.zig` converts both ways.
pub const FunctionRef = struct {
    name: []const u8,
    impl: *const anyopaque,
};

pub const Value = union(enum) {
    undef: Undefined,
    none,
    boolean: bool,
    integer: i64,
    float: f64,
    string: Str,
    list: []const Value,
    /// Distinct from `list` because Python's `repr` is — `('a', 1)` rather
    /// than `['a', 1]` — and `dictsort`/`items` produce tuples that templates
    /// routinely render directly.
    tuple: []const Value,
    map: Map,
    namespace: *Namespace,
    loop: *Loop,
    macro: MacroRef,
    gadget: *Gadget,
    function: FunctionRef,

    pub const empty_string: Value = .{ .string = .{ .bytes = "" } };

    pub fn str(bytes: []const u8) Value {
        return .{ .string = .{ .bytes = bytes } };
    }

    pub fn markup(bytes: []const u8) Value {
        return .{ .string = .{ .bytes = bytes, .safe = true } };
    }

    pub fn isUndefined(self: Value) bool {
        return self == .undef;
    }

    /// Python truthiness: 0, 0.0, "", [], {}, None, False are falsey.
    /// Undefined is falsey under the lenient policy; the strict policy refuses
    /// the question before it reaches here (see render.zig).
    pub fn truthy(self: Value) bool {
        return switch (self) {
            .undef => false,
            .none => false,
            .boolean => |b| b,
            .integer => |i| i != 0,
            .float => |f| f != 0.0,
            .string => |s| s.bytes.len != 0,
            .list, .tuple => |l| l.len != 0,
            .map => |m| m.pairs.len != 0,
            .namespace => true,
            .loop => |l| l.items.len != 0,
            .macro, .gadget, .function => true,
        };
    }

    /// The Python type name, for error messages and the `is` tests.
    pub fn typeName(self: Value) []const u8 {
        return switch (self) {
            .undef => "undefined",
            .none => "NoneType",
            .boolean => "bool",
            .integer => "int",
            .float => "float",
            .string => "str",
            .list => "list",
            .tuple => "tuple",
            .macro => "macro",
            .function => "function",
            .gadget => |g| if (g.kind == .cycler) "Cycler" else "Joiner",
            .map, .namespace, .loop => "dict",
        };
    }
};

// ── ingress ─────────────────────────────────────────────────────────────────

/// Build a `Value` from ordinary Zig data at comptime-known types. Structs
/// become **ordered** maps in field-declaration order, `[]const u8` becomes a
/// string (not a list of ints), optionals become `none` when null, enums become
/// their tag name, and a `Value` passes through untouched.
///
/// Everything is allocated from `arena`; nothing is copied that does not have
/// to be (string bytes are borrowed from `v`, so `v`'s backing memory must
/// outlive the render).
pub fn from(arena: std.mem.Allocator, v: anytype) Error!Value {
    return fromDepth(arena, v, 0);
}

/// `depth`: a Zig type that holds itself (a tree node with a slice of nodes) is
/// data too, and may be deep or, through pointers, a cycle.
fn fromDepth(arena: std.mem.Allocator, v: anytype, depth: usize) Error!Value {
    if (depth > max_value_depth) return error.OutOfRange;
    const T = @TypeOf(v);
    if (T == Value) return v;
    if (T == Str) return .{ .string = v };
    return switch (@typeInfo(T)) {
        .null, .void => .none,
        .bool => .{ .boolean = v },
        .int, .comptime_int => .{ .integer = std.math.cast(i64, v) orelse return error.OutOfRange },
        .float, .comptime_float => .{ .float = @floatCast(v) },
        .@"enum" => Value.str(@tagName(v)),
        .enum_literal => Value.str(@tagName(v)),
        .optional => if (v) |inner| try fromDepth(arena, inner, depth + 1) else .none,
        .array => try fromSlice(arena, &v, depth),
        .pointer => |p| switch (p.size) {
            .one => switch (@typeInfo(p.child)) {
                .array => try fromSlice(arena, @as([]const std.meta.Elem(p.child), v), depth),
                else => try fromDepth(arena, v.*, depth + 1),
            },
            .slice => try fromSlice(arena, v, depth),
            else => error.Unsupported,
        },
        .@"struct" => |s| blk: {
            if (s.is_tuple) {
                var items = try arena.alloc(Value, s.field_names.len);
                inline for (s.field_names, 0..) |fname, i| items[i] = try fromDepth(arena, @field(v, fname), depth + 1);
                break :blk .{ .tuple = items };
            }
            var pairs = try arena.alloc(Pair, s.field_names.len);
            inline for (s.field_names, 0..) |fname, i| {
                pairs[i] = .{ .key = Value.str(fname), .value = try fromDepth(arena, @field(v, fname), depth + 1) };
            }
            break :blk .{ .map = .{ .pairs = pairs } };
        },
        else => error.Unsupported,
    };
}

fn fromSlice(arena: std.mem.Allocator, s: anytype, depth: usize) Error!Value {
    const Elem = std.meta.Elem(@TypeOf(s));
    if (Elem == u8) return Value.str(s);
    var items = try arena.alloc(Value, s.len);
    for (s, 0..) |e, i| items[i] = try fromDepth(arena, e, depth + 1);
    return .{ .list = items };
}

/// Adapter for `std.json.Value` — std only, so using it costs no module
/// dependency. Object order is preserved (`ObjectMap` is a
/// `StringArrayHashMap`). JSON has no undefined and no markup, so every string
/// arrives unsafe, which is the correct default for untrusted data.
pub fn fromJson(arena: std.mem.Allocator, v: std.json.Value) Error!Value {
    return fromJsonDepth(arena, v, 0);
}

fn fromJsonDepth(arena: std.mem.Allocator, v: std.json.Value, depth: usize) Error!Value {
    if (depth > max_value_depth) return error.OutOfRange;
    return switch (v) {
        .null => .none,
        .bool => |b| .{ .boolean = b },
        .integer => |i| .{ .integer = i },
        .float => |f| .{ .float = f },
        .number_string => |s| Value.str(s),
        .string => |s| Value.str(s),
        .array => |a| blk: {
            const items = try arena.alloc(Value, a.items.len);
            for (a.items, 0..) |e, i| items[i] = try fromJsonDepth(arena, e, depth + 1);
            break :blk .{ .list = items };
        },
        .object => |o| blk: {
            const pairs = try arena.alloc(Pair, o.count());
            var it = o.iterator();
            var i: usize = 0;
            while (it.next()) |e| : (i += 1) {
                pairs[i] = .{ .key = Value.str(e.key_ptr.*), .value = try fromJsonDepth(arena, e.value_ptr.*, depth + 1) };
            }
            break :blk .{ .map = .{ .pairs = pairs } };
        },
    };
}

// ── textual rendering (Python `str()` / `repr()`) ────────────────────────────

/// markupsafe's escape set, exactly: `&<>` plus **numeric** entities for the
/// two quotes (`&#34;`/`&#39;`, not `&quot;`/`&#x27;`).
pub fn escapeTo(writer: *std.Io.Writer, bytes: []const u8) Error!void {
    for (bytes) |c| {
        const rep: ?[]const u8 = switch (c) {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&#34;",
            '\'' => "&#39;",
            else => null,
        };
        if (rep) |r| writer.writeAll(r) catch return error.OutOfMemory else writer.writeByte(c) catch return error.OutOfMemory;
    }
}

pub fn escapeAlloc(arena: std.mem.Allocator, bytes: []const u8) Error![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    try escapeTo(&aw.writer, bytes);
    return aw.written();
}

fn w(writer: *std.Io.Writer, bytes: []const u8) Error!void {
    writer.writeAll(bytes) catch return error.OutOfMemory;
}

/// `str(v)` — what `{{ v }}` puts in the output before escaping. Undefined
/// renders as the empty string (the lenient policy; the strict policy never
/// gets here).
pub fn strTo(writer: *std.Io.Writer, v: Value) Error!void {
    return strToDepth(writer, v, 0);
}

/// `max_nesting_depth` bounds the **source** tree, and so bounds the parser
/// and the evaluator. It does not bound the depth of a `Value`, which a
/// template can build at render time (`{% set ns.v = [ns.v] %}` in a loop) or
/// a caller can hand in as context (`fromJson` over nested JSON). These three
/// walkers recursed over that depth with nothing stopping them: 70 000 levels
/// was a **SIGSEGV** in ReleaseFast, from a 103-byte template
/// (W2 re-audit, `jinja` F-A3).
pub const max_value_depth: usize = 256;

fn strToDepth(writer: *std.Io.Writer, v: Value, depth: usize) Error!void {
    if (depth > max_value_depth) return error.OutOfRange;
    switch (v) {
        .undef => {},
        .none => try w(writer, "None"),
        .boolean => |b| try w(writer, if (b) "True" else "False"),
        .integer => |i| writer.print("{d}", .{i}) catch return error.OutOfMemory,
        .float => |f| try floatTo(writer, f),
        .string => |s| try w(writer, s.bytes),
        else => try reprToDepth(writer, v, depth),
    }
}

pub fn strAlloc(arena: std.mem.Allocator, v: Value) Error![]const u8 {
    if (v == .string) return v.string.bytes;
    var aw: std.Io.Writer.Allocating = .init(arena);
    try strTo(&aw.writer, v);
    return aw.written();
}

/// `repr(v)` — the form used for elements *inside* a container, which is why
/// `{{ ['a'] }}` renders `['a']` and not `[a]`.
pub fn reprTo(writer: *std.Io.Writer, v: Value) Error!void {
    return reprToDepth(writer, v, 0);
}

fn reprToDepth(writer: *std.Io.Writer, v: Value, depth: usize) Error!void {
    if (depth > max_value_depth) return error.OutOfRange;
    switch (v) {
        .string => |s| try reprStrTo(writer, s.bytes),
        .list => |items| {
            try w(writer, "[");
            for (items, 0..) |e, i| {
                if (i != 0) try w(writer, ", ");
                try reprToDepth(writer, e, depth + 1);
            }
            try w(writer, "]");
        },
        .tuple => |items| {
            try w(writer, "(");
            for (items, 0..) |e, i| {
                if (i != 0) try w(writer, ", ");
                try reprToDepth(writer, e, depth + 1);
            }
            // Python disambiguates a 1-tuple from a parenthesised value.
            if (items.len == 1) try w(writer, ",");
            try w(writer, ")");
        },
        .map => |m| try reprPairs(writer, m.pairs, depth + 1),
        .namespace => |ns| try reprPairs(writer, ns.pairs.items, depth + 1),
        .loop => try w(writer, "<loop>"),
        .gadget => |g| try w(writer, if (g.kind == .cycler) "<Cycler>" else "<Joiner>"),
        .function => |f| {
            try w(writer, "<function '");
            try w(writer, f.name);
            try w(writer, "'>");
        },
        .macro => |m| {
            try w(writer, "<Macro '");
            try w(writer, m.name);
            try w(writer, "'>");
        },
        else => try strToDepth(writer, v, depth),
    }
}

fn reprPairs(writer: *std.Io.Writer, pairs: []const Pair, depth: usize) Error!void {
    if (depth > max_value_depth) return error.OutOfRange;
    try w(writer, "{");
    for (pairs, 0..) |p, i| {
        if (i != 0) try w(writer, ", ");
        try reprToDepth(writer, p.key, depth + 1);
        try w(writer, ": ");
        try reprToDepth(writer, p.value, depth + 1);
    }
    try w(writer, "}");
}

/// Python string repr: single quotes, switching to double quotes when the text
/// holds a `'` but no `"`. A valid UTF-8 sequence is printed verbatim when its
/// code point is printable (`str.isprintable`, `unitext.isPrintableCp`), else
/// escaped as CPython does: `\xNN` below U+0100, `\uNNNN`, `\UNNNNNNNN`
/// (U+0085 is `\x85`, U+2028 `\u2028`, U+00A0 `\xa0`; 2026-11-27). Bytes that
/// are not valid UTF-8 pass through (a Python str cannot hold them).
fn reprStrTo(writer: *std.Io.Writer, bytes: []const u8) Error!void {
    var has_single = false;
    var has_double = false;
    for (bytes) |c| {
        if (c == '\'') has_single = true;
        if (c == '"') has_double = true;
    }
    const q: u8 = if (has_single and !has_double) '"' else '\'';
    writer.writeByte(q) catch return error.OutOfMemory;
    var i: usize = 0;
    while (i < bytes.len) {
        const c = bytes[i];
        if (c >= 0x80) {
            const n = std.unicode.utf8ByteSequenceLength(c) catch 0;
            const cp: ?u21 = if (n != 0 and i + n <= bytes.len) std.unicode.utf8Decode(bytes[i..][0..n]) catch null else null;
            if (cp) |v| {
                if (unitext.isPrintableCp(v)) {
                    writer.writeAll(bytes[i..][0..n]) catch return error.OutOfMemory;
                } else if (v < 0x100) {
                    writer.print("\\x{x:0>2}", .{v}) catch return error.OutOfMemory;
                } else if (v < 0x10000) {
                    writer.print("\\u{x:0>4}", .{v}) catch return error.OutOfMemory;
                } else {
                    writer.print("\\U{x:0>8}", .{v}) catch return error.OutOfMemory;
                }
                i += n;
            } else {
                writer.writeByte(c) catch return error.OutOfMemory;
                i += 1;
            }
            continue;
        }
        i += 1;
        try reprAsciiByte(writer, c, q);
    }
    writer.writeByte(q) catch return error.OutOfMemory;
}

fn reprAsciiByte(writer: *std.Io.Writer, c: u8, q: u8) Error!void {
    switch (c) {
        '\\' => try w(writer, "\\\\"),
        '\n' => try w(writer, "\\n"),
        '\r' => try w(writer, "\\r"),
        '\t' => try w(writer, "\\t"),
        else => {
            if (c == q) {
                writer.writeByte('\\') catch return error.OutOfMemory;
                writer.writeByte(c) catch return error.OutOfMemory;
            } else if (c < 0x20 or c == 0x7f) {
                writer.print("\\x{x:0>2}", .{c}) catch return error.OutOfMemory;
            } else {
                writer.writeByte(c) catch return error.OutOfMemory;
            }
        },
    }
}

/// CPython's `repr(float)`: shortest round-trip digits, rendered fixed unless
/// the decimal exponent is `< -4` or `>= 16`, and always carrying a `.0` when
/// there is no fractional part. `1e15` is `1000000000000000.0`; `1e16` is
/// `1e+16`; `1e-5` is `1e-05`.
pub fn floatTo(writer: *std.Io.Writer, f: f64) Error!void {
    if (std.math.isNan(f)) return w(writer, "nan");
    if (std.math.isInf(f)) return w(writer, if (f < 0) "-inf" else "inf");

    var buf: [64]u8 = undefined;
    // Zig's `{e}` is shortest-round-trip scientific: `[-]D[.DDDD]e[-]E`.
    const sci = std.mem.print(&buf, "{e}", .{f}) catch return error.OutOfRange;
    const e_at = std.mem.findScalar(u8, sci, 'e').?;
    var mant = sci[0..e_at];
    const exp = std.fmt.parseInt(i32, sci[e_at + 1 ..], 10) catch return error.OutOfRange;

    var neg = false;
    if (mant.len > 0 and mant[0] == '-') {
        neg = true;
        mant = mant[1..];
    }
    // Digits of the mantissa, dot removed: `1.25` -> `125`.
    var digits: [32]u8 = undefined;
    var n: usize = 0;
    for (mant) |c| if (c != '.') {
        digits[n] = c;
        n += 1;
    };

    if (neg) writer.writeByte('-') catch return error.OutOfMemory;
    if (exp < -4 or exp >= 16) {
        writer.writeByte(digits[0]) catch return error.OutOfMemory;
        if (n > 1) {
            writer.writeByte('.') catch return error.OutOfMemory;
            try w(writer, digits[1..n]);
        }
        writer.print("e{c}{d:0>2}", .{ @as(u8, if (exp < 0) '-' else '+'), @abs(exp) }) catch return error.OutOfMemory;
        return;
    }
    if (exp < 0) {
        try w(writer, "0.");
        var z: i32 = -1;
        while (z > exp) : (z -= 1) writer.writeByte('0') catch return error.OutOfMemory;
        try w(writer, digits[0..n]);
        return;
    }
    const int_len: usize = @intCast(exp + 1);
    if (n >= int_len) {
        try w(writer, digits[0..int_len]);
        if (n > int_len) {
            writer.writeByte('.') catch return error.OutOfMemory;
            try w(writer, digits[int_len..n]);
        } else {
            try w(writer, ".0");
        }
    } else {
        try w(writer, digits[0..n]);
        var pad = int_len - n;
        while (pad > 0) : (pad -= 1) writer.writeByte('0') catch return error.OutOfMemory;
        try w(writer, ".0");
    }
}

// ── operators ───────────────────────────────────────────────────────────────

pub const BinOp = enum { add, sub, mul, div, floordiv, mod, pow, concat };
pub const CmpOp = enum { eq, ne, lt, le, gt, ge, in, not_in };

pub fn asFloat(v: Value) ?f64 {
    return switch (v) {
        .integer => |i| @floatFromInt(i),
        .float => |f| f,
        .boolean => |b| if (b) 1.0 else 0.0,
        else => null,
    };
}

fn asInt(v: Value) ?i64 {
    return switch (v) {
        .integer => |i| i,
        .boolean => |b| @intFromBool(b),
        else => null,
    };
}

pub fn isNumeric(v: Value) bool {
    return v == .integer or v == .float or v == .boolean;
}

/// Arithmetic with Python 3 semantics: `/` is always float, `//` and `%` floor
/// (so `-7 // 2 == -4` and `-7 % 2 == 1`), `**` stays integral only for a
/// non-negative integer exponent, `+` concatenates strings and lists, and `*`
/// repeats a string or list by an integer.
///
/// `autoescape` only reaches markup propagation: joining a safe string with an
/// unsafe one escapes the unsafe half, mirroring `Markup.__add__`.
pub fn binary(arena: std.mem.Allocator, op: BinOp, a: Value, b: Value) Error!Value {
    if (a == .undef or b == .undef) return error.UndefinedValue;

    if (op == .concat) return concat(arena, &.{ a, b }, false);

    if (op == .add) {
        if (a == .string and b == .string) return joinStrings(arena, a.string, b.string);
        if (a == .list and b == .list) {
            const out = try arena.alloc(Value, a.list.len + b.list.len);
            @memcpy(out[0..a.list.len], a.list);
            @memcpy(out[a.list.len..], b.list);
            return .{ .list = out };
        }
        if (a == .tuple and b == .tuple) {
            const out = try arena.alloc(Value, a.tuple.len + b.tuple.len);
            @memcpy(out[0..a.tuple.len], a.tuple);
            @memcpy(out[a.tuple.len..], b.tuple);
            return .{ .tuple = out };
        }
    }
    if (op == .mul) {
        if (a == .string and isNumeric(b) and b != .float) return repeatStr(arena, a.string, asInt(b).?);
        if (b == .string and isNumeric(a) and a != .float) return repeatStr(arena, b.string, asInt(a).?);
        if (a == .list and isNumeric(b) and b != .float) return repeatList(arena, a.list, asInt(b).?);
        if (b == .list and isNumeric(a) and a != .float) return repeatList(arena, b.list, asInt(a).?);
        if (a == .tuple and isNumeric(b) and b != .float) return repeatTuple(arena, a.tuple, asInt(b).?);
        if (b == .tuple and isNumeric(a) and a != .float) return repeatTuple(arena, b.tuple, asInt(a).?);
    }

    if (!isNumeric(a) or !isNumeric(b)) return error.TypeMismatch;

    const both_int = a != .float and b != .float;
    if (op == .div) {
        const y = asFloat(b).?;
        if (y == 0.0) return error.DivisionByZero;
        return .{ .float = asFloat(a).? / y };
    }
    if (both_int) {
        const x = asInt(a).?;
        const y = asInt(b).?;
        return switch (op) {
            .add => intOf(std.math.add(i64, x, y)),
            .sub => intOf(std.math.sub(i64, x, y)),
            .mul => intOf(std.math.mul(i64, x, y)),
            .floordiv => if (y == 0) error.DivisionByZero else pyFloorDiv(x, y),
            .mod => if (y == 0) error.DivisionByZero else pyMod(x, y),
            .pow => intPow(x, y),
            .div, .concat => unreachable,
        };
    }
    const x = asFloat(a).?;
    const y = asFloat(b).?;
    return switch (op) {
        .add => .{ .float = x + y },
        .sub => .{ .float = x - y },
        .mul => .{ .float = x * y },
        .floordiv => if (y == 0.0) error.DivisionByZero else .{ .float = @floor(x / y) },
        .mod => if (y == 0.0) error.DivisionByZero else .{ .float = pyFmod(x, y) },
        // Zero to a negative power is `ZeroDivisionError` in Python, not `inf`
        // — see `intPow`. `x == 0.0` is also true for `-0.0` (Python agrees:
        // `(-0.0) ** -1` raises), and `y < 0` is false for `-0.0` (Python
        // agrees: `0.0 ** -0.0` is `1.0`).
        .pow => if (x == 0.0 and y < 0) error.DivisionByZero else .{ .float = std.math.pow(f64, x, y) },
        .div, .concat => unreachable,
    };
}

fn intOf(r: anytype) Error!Value {
    return .{ .integer = r catch return error.OutOfRange };
}

/// Python's `//` and `%`: the quotient floors and the remainder takes the sign
/// of the DIVISOR, so `-7 // 2 == -4` and `7 % -2 == -1`. Zig's `@mod`/`@divFloor`
/// are only defined for a positive divisor, so this is spelled out.
///
/// Both return an error union rather than an `i64`: `minInt(i64) // -1` and
/// `minInt(i64) % -1` are not representable, and `@divTrunc`/`@rem` TRAP on
/// them — a SIGFPE in ReleaseFast, reachable from ordinary context data
/// (`{{ a // b }}` with `a = -9223372036854775808, b = -1`). Their siblings
/// `.add`/`.sub`/`.mul` went through `std.math` and reported `OutOfRange`
/// from the start; these two were the ones left with a non-failing signature
/// (W2 re-audit, `jinja` F-A2).
fn pyFloorDiv(x: i64, y: i64) Error!Value {
    if (x == std.math.minInt(i64) and y == -1) return error.OutOfRange;
    const q = @divTrunc(x, y);
    const r = @rem(x, y);
    return .{ .integer = if (r != 0 and ((r < 0) != (y < 0))) q - 1 else q };
}

fn pyMod(x: i64, y: i64) Error!Value {
    if (x == std.math.minInt(i64) and y == -1) return .{ .integer = 0 };
    const r = @rem(x, y);
    return .{ .integer = if (r != 0 and ((r < 0) != (y < 0))) r + y else r };
}

fn pyFmod(x: f64, y: f64) f64 {
    const r = @rem(x, y);
    return if (r != 0 and ((r < 0) != (y < 0))) r + y else r;
}

fn intPow(x: i64, y: i64) Error!Value {
    if (y < 0) {
        // MATCH THE REFERENCE. `0 ** -1` is `ZeroDivisionError("zero to a
        // negative power")` in Python, and Jinja2 3.1.6 propagates it — checked
        // on this host. Taking the float path here produced `inf` instead, which
        // is worse than a wrong number: `{{ 1 / 0 }}` and `{{ 1 % 0 }}` already
        // abort the render, so a template that Jinja2 refuses would quietly emit
        // `inf` into whatever this engine is generating (audit BD-07). The float
        // branch of `binary` has the same guard for `0.0 ** -1`.
        if (x == 0) return error.DivisionByZero;
        const fx: f64 = @floatFromInt(x);
        const fy: f64 = @floatFromInt(y);
        return .{ .float = std.math.pow(f64, fx, fy) };
    }
    // The three bases that never overflow, answered in closed form.
    //
    // This is not a resource cap bolted on top — it is what the reference
    // computes, and it is the only thing that makes the loop below terminate at
    // all. `acc` escapes that loop *only* by overflowing, and |x| <= 1 cannot
    // overflow, so `{{ 1 ** 500000000 }}` used to spin for ~7 s of pure CPU and
    // `{{ 1 ** 9223372036854775807 }}` for geological time — producing no
    // output, which is exactly why `max_output_bytes` never saw it. The
    // exponent is reachable from context data (`{{ a ** b }}`), not only from
    // template text. Python: `1 ** 500000000` = 1, `0 ** 500000000` = 0,
    // `0 ** 0` = 1, `(-1) ** 500000000` = 1, `(-1) ** 500000001` = -1, each
    // instant.
    switch (x) {
        0 => return .{ .integer = if (y == 0) 1 else 0 },
        1 => return .{ .integer = 1 },
        -1 => return .{ .integer = if (@rem(y, 2) == 0) 1 else -1 },
        else => {},
    }
    // With |x| >= 2 the loop is bounded by construction: |acc| at least doubles
    // every step, so it overflows `i64` within 63 of them whatever `y` is.
    var acc: i64 = 1;
    var i: i64 = 0;
    while (i < y) : (i += 1) {
        acc = std.math.mul(i64, acc, x) catch return error.OutOfRange;
    }
    return .{ .integer = acc };
}

fn joinStrings(arena: std.mem.Allocator, a: Str, b: Str) Error!Value {
    // Markup semantics: if either side is markup the result is markup and the
    // other half is escaped on the way in.
    if (a.safe or b.safe) {
        const ab = if (a.safe) a.bytes else try escapeAlloc(arena, a.bytes);
        const bb = if (b.safe) b.bytes else try escapeAlloc(arena, b.bytes);
        return .{ .string = .{ .bytes = try std.mem.concat(arena, u8, &.{ ab, bb }), .safe = true } };
    }
    return Value.str(try std.mem.concat(arena, u8, &.{ a.bytes, b.bytes }));
}

fn repeatStr(arena: std.mem.Allocator, s: Str, times: i64) Error!Value {
    if (times <= 0) return .{ .string = .{ .bytes = "", .safe = s.safe } };
    const n: usize = @intCast(times);
    // The product is checked *before* it is formed. `s.bytes.len * n` wraps in
    // ReleaseFast, so a guard written over the product itself passes for a
    // request that overflows `usize` and `arena.alloc` then hands the `@memcpy`
    // loop below an undersized buffer — an out-of-bounds write, not a panic.
    const total = std.math.mul(usize, s.bytes.len, n) catch return error.OutOfRange;
    if (total > max_alloc) return error.OutOfRange;
    // An empty operand repeated any number of times is empty: do not run the copy loop `n` times.
    if (total == 0) return .{ .string = .{ .bytes = "", .safe = s.safe } };
    const out = try arena.alloc(u8, total);
    var i: usize = 0;
    while (i < n) : (i += 1) @memcpy(out[i * s.bytes.len ..][0..s.bytes.len], s.bytes);
    return .{ .string = .{ .bytes = out, .safe = s.safe } };
}

fn repeatList(arena: std.mem.Allocator, l: []const Value, times: i64) Error!Value {
    if (times <= 0) return .{ .list = &.{} };
    const n: usize = @intCast(times);
    // Same shape as `repeatStr`: form the product only after it is known to fit.
    const total = std.math.mul(usize, l.len, n) catch return error.OutOfRange;
    if (total > max_items) return error.OutOfRange;
    if (total == 0) return .{ .list = &.{} };
    const out = try arena.alloc(Value, total);
    var i: usize = 0;
    while (i < n) : (i += 1) @memcpy(out[i * l.len ..][0..l.len], l);
    return .{ .list = out };
}

fn repeatTuple(arena: std.mem.Allocator, l: []const Value, times: i64) Error!Value {
    const as_list = try repeatList(arena, l, times);
    return .{ .tuple = as_list.list };
}

/// Guardrails on the two operations that can multiply memory from a template
/// literal (`'x' * n`, `range(n)`), so a hostile template cannot exhaust the
/// arena in one expression. Documented in SPEC.md §6.
pub const max_alloc: usize = 1 << 26;
pub const max_items: usize = 1 << 22;

/// `~` (and the autoescape-aware join underneath it). With `autoescape` on this
/// is markupsafe's `markup_join`: every non-markup part is escaped and the
/// result is markup; with it off it is a plain `str.join`.
pub fn concat(arena: std.mem.Allocator, parts: []const Value, autoescape: bool) Error!Value {
    var aw: std.Io.Writer.Allocating = .init(arena);
    for (parts) |p| {
        if (p == .undef) return error.UndefinedValue;
        if (autoescape and !(p == .string and p.string.safe)) {
            var tmp: std.Io.Writer.Allocating = .init(arena);
            try strTo(&tmp.writer, p);
            try escapeTo(&aw.writer, tmp.written());
        } else {
            try strTo(&aw.writer, p);
        }
    }
    return .{ .string = .{ .bytes = aw.written(), .safe = autoescape } };
}

/// `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not in`.
///
/// Equality never raises: mismatched types are simply unequal, exactly as in
/// Python. Ordering does raise on mismatched types — `1 < 'a'` is a
/// `TypeError` in Python 3 and `error.TypeMismatch` here.
pub fn compare(op: CmpOp, a: Value, b: Value) Error!bool {
    switch (op) {
        .in, .not_in => {
            const found = try contains(b, a);
            return if (op == .in) found else !found;
        },
        .eq, .ne => {
            const e = try valueEql(a, b);
            return if (op == .eq) e else !e;
        },
        else => {},
    }
    const ord = try order(a, b, 0);
    return switch (op) {
        .lt => ord == .lt,
        .le => ord != .gt,
        .gt => ord == .gt,
        .ge => ord != .lt,
        else => unreachable,
    };
}

/// The ordering behind `<` and friends, capped like `valueEql`. Lists of
/// unequal length at every level are told apart by the equality test at once,
/// so it is this walk that would follow them down.
fn order(a: Value, b: Value, depth: usize) Error!std.math.Order {
    if (depth > max_value_depth) return error.OutOfRange;
    if (a == .undef or b == .undef) return error.UndefinedValue;

    return blk: {
        if (isNumeric(a) and isNumeric(b)) {
            if (a != .float and b != .float) break :blk std.math.order(asInt(a).?, asInt(b).?);
            break :blk std.math.order(asFloat(a).?, asFloat(b).?);
        }
        if (a == .string and b == .string) break :blk std.mem.order(u8, a.string.bytes, b.string.bytes);
        if (a == .list and b == .list) break :blk try orderLists(a.list, b.list, depth);
        if (a == .tuple and b == .tuple) break :blk try orderLists(a.tuple, b.tuple, depth);
        return error.TypeMismatch;
    };
}

fn orderLists(a: []const Value, b: []const Value, depth: usize) Error!std.math.Order {
    var i: usize = 0;
    while (i < a.len and i < b.len) : (i += 1) {
        if (try valueEql(a[i], b[i])) continue;
        return if (try order(a[i], b[i], depth + 1) == .lt) .lt else .gt;
    }
    return std.math.order(a.len, b.len);
}

/// Python `==`. Numbers compare across int/float/bool; everything else must
/// match in kind. Two undefineds are equal (mirroring `Undefined.__eq__`),
/// and an undefined equals nothing else. Like the other walkers it stops at
/// `max_value_depth` (`error.OutOfRange`): a template can build a value deep
/// enough to overflow the stack.
pub fn valueEql(a: Value, b: Value) Error!bool {
    return eqlDepth(a, b, 0);
}

fn eqlDepth(a: Value, b: Value, depth: usize) Error!bool {
    if (depth > max_value_depth) return error.OutOfRange;
    if (a == .undef or b == .undef) return a == .undef and b == .undef;
    if (isNumeric(a) and isNumeric(b)) {
        if (a != .float and b != .float) return asInt(a).? == asInt(b).?;
        return asFloat(a).? == asFloat(b).?;
    }
    return switch (a) {
        .none => b == .none,
        .string => |s| b == .string and std.mem.eql(u8, s.bytes, b.string.bytes),
        .list => |l| b == .list and try listEql(l, b.list, depth),
        .tuple => |l| b == .tuple and try listEql(l, b.tuple, depth),
        .map => |m| b == .map and try pairsEql(m.pairs, b.map.pairs, depth),
        .namespace => |n| b == .namespace and n == b.namespace,
        .loop => |l| b == .loop and l == b.loop,
        .gadget => |g| b == .gadget and g == b.gadget,
        .macro => |m| b == .macro and m.impl == b.macro.impl,
        .function => |f| b == .function and f.impl == b.function.impl,
        else => false,
    };
}

fn listEql(a: []const Value, b: []const Value, depth: usize) Error!bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!try eqlDepth(x, y, depth + 1)) return false;
    return true;
}

fn pairsEql(a: []const Pair, b: []const Pair, depth: usize) Error!bool {
    if (a.len != b.len) return false;
    // Python dict equality ignores order.
    for (a) |p| {
        var found = false;
        for (b) |q| {
            if (try eqlDepth(p.key, q.key, depth + 1)) {
                if (!try eqlDepth(p.value, q.value, depth + 1)) return false;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

/// First index `>= begin` where `needle` occurs in `hay`, or null. Worst case O(hay.len) time and
/// no allocation (Crochemore–Perrin two-way matching): `std.mem.find` is Boyer–Moore–Horspool,
/// which costs O(hay.len * needle.len) on a haystack that nearly matches at every position, and
/// both strings come from a template. An empty needle matches at `begin`.
pub fn findFrom(hay: []const u8, begin: usize, needle: []const u8) ?usize {
    if (begin > hay.len) return null;
    if (needle.len == 0) return begin;
    if (needle.len == 1) return std.mem.findScalarPos(u8, hay, begin, needle[0]);
    if (hay.len - begin < needle.len) return null;
    const y = hay[begin..];
    const x = needle;
    const m = x.len;
    const n = y.len;
    // Critical factorisation: the larger of the maximal suffixes under `<` and under `>`.
    const a = maxSuffix(x, false);
    const b = maxSuffix(x, true);
    const ell: isize = if (a.ms > b.ms) a.ms else b.ms;
    const p0: usize = if (a.ms > b.ms) a.period else b.period;
    const el: usize = @intCast(ell + 1); // length of the left part
    var j: usize = 0;
    if (std.mem.eql(u8, x[0..el], x[p0..][0..el])) {
        // x is periodic with period p0: keep the matched prefix in `memory` so no byte is compared twice.
        var memory: usize = 0; // number of leading bytes known to match
        while (j <= n - m) {
            var i: usize = @max(el, memory);
            while (i < m and x[i] == y[i + j]) i += 1;
            if (i >= m) {
                var k: usize = el;
                while (k > memory and x[k - 1] == y[k - 1 + j]) k -= 1;
                if (k <= memory) return begin + j;
                j += p0;
                memory = m - p0;
            } else {
                j += i - el + 1;
                memory = 0;
            }
        }
    } else {
        const per = @max(el, m - el) + 1;
        while (j <= n - m) {
            var i: usize = el;
            while (i < m and x[i] == y[i + j]) i += 1;
            if (i >= m) {
                var k: usize = el;
                while (k > 0 and x[k - 1] == y[k - 1 + j]) k -= 1;
                if (k == 0) return begin + j;
                j += per;
            } else {
                j += i - el + 1;
            }
        }
    }
    return null;
}

const Suffix = struct { ms: isize, period: usize };

/// Maximal suffix of `x` under the order `<` (`rev` false) or its reverse, as the index before its
/// first byte (-1: the whole string) and its period.
fn maxSuffix(x: []const u8, rev: bool) Suffix {
    var ms: isize = -1;
    var j: isize = 0;
    var k: isize = 1;
    var p: isize = 1;
    const m: isize = @intCast(x.len);
    while (j + k < m) {
        const c = x[@intCast(j + k)];
        const d = x[@intCast(ms + k)];
        const less = if (rev) c > d else c < d;
        if (less) {
            j += k;
            k = 1;
            p = j - ms;
        } else if (c == d) {
            if (k != p) {
                k += 1;
            } else {
                j += p;
                k = 1;
            }
        } else {
            ms = j;
            j = ms + 1;
            k = 1;
            p = 1;
        }
    }
    return .{ .ms = ms, .period = @intCast(p) };
}

/// `needle in haystack`: substring for strings, membership for lists, **key**
/// membership for maps.
pub fn contains(haystack: Value, needle: Value) Error!bool {
    return switch (haystack) {
        .string => |s| blk: {
            if (needle != .string) return error.TypeMismatch;
            break :blk findFrom(s.bytes, 0, needle.string.bytes) != null;
        },
        .list, .tuple => |l| blk: {
            for (l) |e| if (try valueEql(e, needle)) break :blk true;
            break :blk false;
        },
        .map => |m| blk: {
            for (m.pairs) |p| if (try valueEql(p.key, needle)) break :blk true;
            break :blk false;
        },
        .namespace => |ns| blk: {
            for (ns.pairs.items) |p| if (try valueEql(p.key, needle)) break :blk true;
            break :blk false;
        },
        .undef => error.UndefinedValue,
        else => error.TypeMismatch,
    };
}

/// Split a string into its characters the way Python does — by **codepoint**,
/// not by byte, so `len('ěš') == 2`. Invalid UTF-8 degrades to one byte per
/// character rather than failing; a template engine must not reject data it
/// merely has to copy through.
///
/// W2-A1/A2-jinja-F6: each character is **never** marked safe, even when `s`
/// is. This is not an oversight — it matches the reference exactly:
/// `markupsafe.Markup` is a `str` subclass and does not override `__iter__`,
/// so CPython's C-implemented `str` iteration yields plain `str` characters,
/// not `Markup` ones (`list(Markup('<b>'))[0]` is `<class 'str'>`, verified
/// live against markupsafe 3.0.3). A caller-marked-safe string therefore
/// loses that mark the moment something iterates it one character at a time
/// — `{{ (s|safe)|first }}` under autoescape renders the **escaped** first
/// character (`&lt;` for `s = "<b>x</b>"`), even though slicing or a
/// whole-string filter on the same `s` would have stayed unescaped. Contrast
/// `split` (`filters.zig`'s string-method dispatcher), which *does* preserve
/// `.safe` per part — `Markup.split()` returns `Markup` parts, verified the
/// same way. Two different reference behaviours for two different ways of
/// breaking a markup string apart; both are pinned in `corpus.zig`.
pub fn chars(arena: std.mem.Allocator, s: Str) Error![]const Value {
    var out: std.ArrayList(Value) = .empty;
    var i: usize = 0;
    while (i < s.bytes.len) {
        const n = std.unicode.utf8ByteSequenceLength(s.bytes[i]) catch 1;
        const end = @min(i + n, s.bytes.len);
        try out.append(arena, Value.str(s.bytes[i..end]));
        i = end;
    }
    return out.items;
}

/// The sequence a `{% for %}` or a sequence filter walks.
pub fn iterate(arena: std.mem.Allocator, v: Value) Error![]const Value {
    return switch (v) {
        .list, .tuple => |l| l,
        .string => |s| try chars(arena, s),
        .map => |m| blk: {
            const out = try arena.alloc(Value, m.pairs.len);
            for (m.pairs, 0..) |p, i| out[i] = p.key;
            break :blk out;
        },
        .namespace => |ns| blk: {
            const out = try arena.alloc(Value, ns.pairs.items.len);
            for (ns.pairs.items, 0..) |p, i| out[i] = p.key;
            break :blk out;
        },
        .undef => error.UndefinedValue,
        else => error.TypeMismatch,
    };
}

/// `len(v)`. Strings count **codepoints**, matching Python.
pub fn length(v: Value) Error!usize {
    return switch (v) {
        .string => |s| std.unicode.utf8CountCodepoints(s.bytes) catch s.bytes.len,
        .list, .tuple => |l| l.len,
        .map => |m| m.pairs.len,
        .namespace => |ns| ns.pairs.items.len,
        .undef => error.UndefinedValue,
        else => error.TypeMismatch,
    };
}

test "findFrom agrees with a naive search on every haystack, needle and start over a small alphabet" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    var hay: [24]u8 = undefined;
    var nd: [9]u8 = undefined;
    var iter: usize = 0;
    while (iter < 20000) : (iter += 1) {
        const alpha: u8 = 2 + r.uintLessThan(u8, 2); // 'a'..'b' or 'a'..'c': periodic needles are common
        const hl = r.uintAtMost(usize, hay.len);
        const nl = r.uintAtMost(usize, nd.len);
        for (hay[0..hl]) |*c| c.* = 'a' + r.uintLessThan(u8, alpha);
        for (nd[0..nl]) |*c| c.* = 'a' + r.uintLessThan(u8, alpha);
        if (nl > 0 and nl <= hl and r.boolean()) @memcpy(hay[r.uintAtMost(usize, hl - nl)..][0..nl], nd[0..nl]);
        var begin: usize = 0;
        while (begin <= hl + 1) : (begin += 1) {
            const want: ?usize = if (begin > hl) null else std.mem.findPos(u8, hay[0..hl], begin, nd[0..nl]);
            try std.testing.expectEqual(want, findFrom(hay[0..hl], begin, nd[0..nl]));
        }
    }
    // A haystack that nearly matches everywhere (the case BMH needs O(n*m) for) is one linear pass.
    var big: [4096]u8 = undefined;
    @memset(&big, 'a');
    var needle: [2049]u8 = undefined;
    @memset(&needle, 'a');
    needle[1024] = 'b';
    try std.testing.expectEqual(@as(?usize, null), findFrom(&big, 0, &needle));
    big[3000] = 'b';
    try std.testing.expectEqual(@as(?usize, 3000 - 1024), findFrom(&big, 0, &needle));
}
