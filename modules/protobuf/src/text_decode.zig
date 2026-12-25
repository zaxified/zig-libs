// SPDX-License-Identifier: MIT

//! Reading the text format. See `text_format.zig`.
//!
//! The grammar is that of protobuf.dev's "Text Format Language Specification".
//! It is read by recursive descent over the bytes, with no token buffer; the
//! only recursion is over `{`/`<`, which `max_depth` bounds.

const std = @import("std");
const schema = @import("schema.zig");
const wkt = @import("wkt.zig");
const text_format = @import("text_format.zig");
const names = @import("json_names.zig");
const wire_encode = @import("encode.zig");
const wire_decode = @import("decode.zig");

const Allocator = std.mem.Allocator;
const Kind = schema.Kind;

pub const Options = struct {
    /// Skip a field the schema does not have (by name, by number, or an
    /// extension in brackets; the number of a field it does have is still
    /// refused), and an enum value whose name it does not know
    /// (the field stays unset, a list or map loses that element). Off, both are
    /// errors, as the specification asks. What is skipped must still be well
    /// formed.
    ignore_unknown: bool = false,
    /// Maximum nesting of messages (every `{` or `<` is one level), skipped
    /// ones included. The input controls the depth: a hard cap.
    max_depth: u8 = 64,
    /// Copy strings into the arena. Off, a string in one piece and without an
    /// escape is a slice of the input, which must then outlive the value.
    copy_strings: bool = true,
    /// Cap on all memory of one decode, which bounds the size of repeated
    /// fields and strings; beyond it `OutOfMemory`.
    max_arena_bytes: usize = wire_decode.default_max_arena_bytes,
    /// The types an `Any` may be written expanded for.
    any_types: []const text_format.AnyType = &.{},
    /// Filled when `decode` fails.
    diagnostics: ?*Diagnostics = null,
};

/// Where a decode failed.
pub const Diagnostics = struct {
    /// Byte offset in the input.
    offset: usize = 0,
    /// The same as line and column (of bytes), both from 1.
    line: usize = 1,
    column: usize = 1,
    /// The Zig name of the field being read, empty before the first one.
    field: []const u8 = "",
};

pub const Error = error{
    /// Not the text format: a missing `:` or bracket, a bad escape or number
    /// syntax, a line break in a string.
    InvalidSyntax,
    /// A well-formed value the field's type does not take.
    InvalidValue,
    /// An integer its type cannot hold.
    OutOfRange,
    /// A string that is not UTF-8.
    InvalidUtf8,
    /// An enum name the schema does not have, or a number outside an exhaustive
    /// Zig enum.
    InvalidEnumValue,
    /// A field the schema does not have.
    UnknownField,
    /// A field that is not repeated, given twice.
    DuplicateField,
    /// Two members of one `oneof`.
    OneofConflict,
    /// An expanded `Any` next to `type_url`, `value` or another expansion.
    InvalidAny,
    /// An expanded `Any` of a type that is not in `any_types`.
    UnresolvedAny,
    /// Nesting beyond `max_depth`.
    DepthExceeded,
    OutOfMemory,
};

/// Read `input`, a whole document in the text format, as message `T`. The
/// result owns its memory. On any error nothing is leaked.
///
/// ⚠ A text message has no closing mark: a document cut after a field is a
/// shorter valid one.
pub fn decode(comptime T: type, gpa: Allocator, input: []const u8, options: Options) Error!wire_decode.Decoded(T) {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    var budget: wire_decode.CappedAllocator = .{ .child = arena.allocator(), .remaining = options.max_arena_bytes };
    var in: In = .{ .input = input, .budget = &budget, .gpa = gpa, .options = options };
    var out: T = .{};
    message(T, &in, &out, null, 0) catch |err| {
        if (options.diagnostics) |d| d.* = in.where();
        return err;
    };
    return .{ .value = out, .arena = arena };
}

/// A field name.
const Name = union(enum) {
    /// An identifier.
    ident: []const u8,
    /// A field number.
    number: u31,
    /// What stood in `[…]`, without its spaces and comments.
    bracket: []const u8,
};

const Number = struct {
    negative: bool,
    radix: enum { decimal, octal, hex, float },
    /// The digits: without sign, `0x` or the `f` suffix.
    digits: []const u8,
};

const Scalar = union(enum) {
    string: []const u8,
    word: struct { negative: bool, text: []const u8 },
    number: Number,
};

pub const In = struct {
    input: []const u8,
    pos: usize = 0,
    /// Where the last token started.
    at: usize = 0,
    field: []const u8 = "",
    /// Memory for the value being built; `anyReader` puts another one here.
    budget: *wire_decode.CappedAllocator,
    gpa: Allocator,
    options: Options,

    fn where(in: *const In) Diagnostics {
        const before = in.input[0..@min(in.at, in.input.len)];
        const line_start = if (std.mem.findScalarLast(u8, before, '\n')) |i| i + 1 else 0;
        return .{
            .offset = before.len,
            .line = 1 + std.mem.countScalar(u8, before, '\n'),
            .column = 1 + before.len - line_start,
            .field = in.field,
        };
    }

    fn arena(in: *In) Allocator {
        return in.budget.allocator();
    }

    /// Past white space and comments.
    fn space(in: *In) void {
        while (in.pos < in.input.len) {
            switch (in.input[in.pos]) {
                ' ', '\t', '\n', '\r', 0x0b, 0x0c => in.pos += 1,
                '#' => in.pos = std.mem.findScalarPos(u8, in.input, in.pos, '\n') orelse in.input.len,
                else => return,
            }
        }
    }

    /// The first byte of the next token, `null` at the end.
    fn peek(in: *In) ?u8 {
        in.space();
        in.at = in.pos;
        return if (in.pos < in.input.len) in.input[in.pos] else null;
    }

    fn eat(in: *In, c: u8) bool {
        if (in.peek() != c) return false;
        in.pos += 1;
        return true;
    }

    fn byteAt(in: *const In, i: usize) u8 {
        return if (i < in.input.len) in.input[i] else 0;
    }

    fn run(in: *In, comptime class: fn (u8) bool) []const u8 {
        const start = in.pos;
        while (in.pos < in.input.len and class(in.input[in.pos])) in.pos += 1;
        return in.input[start..in.pos];
    }

    fn identByte(c: u8) bool {
        return std.ascii.isAlphanumeric(c) or c == '_';
    }

    /// A number or identifier ends here: `10bar` and `1-2` are not two tokens.
    fn delimited(in: *In) Error!void {
        const c = in.byteAt(in.pos);
        if (identByte(c) or c == '-' or c == '+' or c == '.') return error.InvalidSyntax;
    }

    fn name(in: *In) Error!Name {
        const c = in.peek() orelse return error.InvalidSyntax;
        if (c == '[') return .{ .bracket = try in.typeName() };
        if (std.ascii.isAlphabetic(c) or c == '_') {
            const ident = in.run(identByte);
            try in.delimited();
            return .{ .ident = ident };
        }
        if (std.ascii.isDigit(c)) {
            const digits = in.run(std.ascii.isDigit);
            try in.delimited();
            if (digits.len > 1 and digits[0] == '0') return error.InvalidSyntax;
            const n = std.fmt.parseInt(u31, digits, 10) catch return error.InvalidSyntax;
            return .{ .number = n };
        }
        return error.InvalidSyntax;
    }

    /// `[ pkg.Name ]` or `[ prefix/pkg.Name ]`; spaces and comments may stand
    /// anywhere inside.
    fn typeName(in: *In) Error![]const u8 {
        in.pos += 1; // [
        var out: std.ArrayList(u8) = .empty;
        while (true) {
            const c = in.peek() orelse return error.InvalidSyntax;
            in.pos += 1;
            switch (c) {
                ']' => break,
                'a'...'z', 'A'...'Z', '0'...'9', '-', '_', '.', '/', '~', '!', '$', '&', '(', ')', '*', '+', ',', ';', '=' => try out.append(in.arena(), c),
                '%' => {
                    const a = in.byteAt(in.pos);
                    const b = in.byteAt(in.pos + 1);
                    if (!std.ascii.isHex(a) or !std.ascii.isHex(b)) return error.InvalidSyntax;
                    try out.appendSlice(in.arena(), &.{ '%', a, b });
                    in.pos += 2;
                },
                else => return error.InvalidSyntax,
            }
        }
        const full = out.items;
        const slash = std.mem.findScalarLast(u8, full, '/');
        if (slash != null and full[0] == '/' and slash.? != 0) return error.InvalidSyntax;
        var parts = std.mem.splitScalar(u8, full[if (slash) |s| s + 1 else 0..], '.');
        while (parts.next()) |part| {
            if (part.len == 0) return error.InvalidSyntax;
            for (part) |c| if (!identByte(c) and c != '-') return error.InvalidSyntax;
        }
        return full;
    }

    /// One scalar value. A string may still point into the input.
    fn scalarToken(in: *In) Error!Scalar {
        const first = in.peek() orelse return error.InvalidSyntax;
        if (first == '"' or first == '\'') return .{ .string = try in.strings() };
        const start = in.at;
        defer in.at = start;
        const negative = first == '-';
        if (negative) {
            in.pos += 1;
            in.space();
        }
        const c = in.byteAt(in.pos);
        if (std.ascii.isAlphabetic(c) or c == '_') {
            const word = in.run(identByte);
            try in.delimited();
            return .{ .word = .{ .negative = negative, .text = word } };
        }
        return .{ .number = try in.number(negative) };
    }

    fn number(in: *In, negative: bool) Error!Number {
        var out: Number = .{ .negative = negative, .radix = .decimal, .digits = undefined };
        var start = in.pos;
        const c = in.byteAt(in.pos);
        const d = in.byteAt(in.pos + 1);
        if (c == '0' and (d == 'x' or d == 'X')) {
            in.pos += 2;
            out.digits = in.run(std.ascii.isHex);
            if (out.digits.len == 0) return error.InvalidSyntax;
            out.radix = .hex;
        } else if (c == '0' and d >= '0' and d <= '7') {
            in.pos += 1;
            start = in.pos;
            while (in.byteAt(in.pos) >= '0' and in.byteAt(in.pos) <= '7') in.pos += 1;
            out.digits = in.input[start..in.pos];
            out.radix = .octal;
        } else {
            const int = in.run(std.ascii.isDigit);
            if (int.len > 1 and int[0] == '0') return error.InvalidSyntax;
            var digits = int.len;
            if (in.byteAt(in.pos) == '.') {
                in.pos += 1;
                digits += in.run(std.ascii.isDigit).len;
                out.radix = .float;
            }
            if (digits == 0) return error.InvalidSyntax;
            if (in.byteAt(in.pos) == 'e' or in.byteAt(in.pos) == 'E') {
                in.pos += 1;
                if (in.byteAt(in.pos) == '+' or in.byteAt(in.pos) == '-') in.pos += 1;
                if (in.run(std.ascii.isDigit).len == 0) return error.InvalidSyntax;
                out.radix = .float;
            }
            out.digits = in.input[start..in.pos];
            if (in.byteAt(in.pos) == 'f' or in.byteAt(in.pos) == 'F') {
                in.pos += 1;
                out.radix = .float;
            }
        }
        try in.delimited();
        return out;
    }

    /// Adjacent quoted pieces, joined. A slice of the input when there is one
    /// piece without an escape.
    fn strings(in: *In) Error![]const u8 {
        const first = in.at;
        var buf: std.ArrayList(u8) = .empty;
        const head = try in.piece(&buf);
        var more = in.peek() orelse 0;
        if (more != '"' and more != '\'') {
            in.at = first;
            return head orelse buf.items;
        }
        if (head) |h| try buf.appendSlice(in.arena(), h);
        while (more == '"' or more == '\'') : (more = in.peek() orelse 0) {
            if (try in.piece(&buf)) |p| try buf.appendSlice(in.arena(), p);
        }
        in.at = first;
        return buf.items;
    }

    /// One quoted piece at `pos`: the slice of the input when it has no escape,
    /// else `null` and the bytes appended to `buf`.
    fn piece(in: *In, buf: *std.ArrayList(u8)) Error!?[]const u8 {
        const quote = in.input[in.pos];
        in.pos += 1;
        var start = in.pos;
        var escaped = false;
        while (true) {
            if (in.pos >= in.input.len) return error.InvalidSyntax;
            const c = in.input[in.pos];
            if (c == quote) break;
            if (c == '\n' or c == 0) {
                in.at = in.pos;
                return error.InvalidSyntax;
            }
            if (c != '\\') {
                in.pos += 1;
                continue;
            }
            escaped = true;
            try in.verbatim(buf, start);
            in.at = in.pos;
            try in.escape(buf);
            start = in.pos;
        }
        const tail = in.input[start..in.pos];
        if (!escaped) {
            if (!std.unicode.utf8ValidateSlice(tail)) return error.InvalidUtf8;
            in.pos += 1;
            return tail;
        }
        try in.verbatim(buf, start);
        in.pos += 1;
        return null;
    }

    /// The unescaped run from `start`: raw bytes of the input must be UTF-8.
    fn verbatim(in: *In, buf: *std.ArrayList(u8), start: usize) Error!void {
        const run_bytes = in.input[start..in.pos];
        if (!std.unicode.utf8ValidateSlice(run_bytes)) return error.InvalidUtf8;
        try buf.appendSlice(in.arena(), run_bytes);
    }

    fn escape(in: *In, buf: *std.ArrayList(u8)) Error!void {
        const c = in.byteAt(in.pos + 1);
        in.pos += 2;
        const byte: u8 = switch (c) {
            'a' => 0x07,
            'b' => 0x08,
            'f' => 0x0c,
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => 0x0b,
            '"', '\'', '\\', '?' => c,
            '0'...'7' => blk: {
                var v: u16 = c - '0';
                for (0..2) |_| {
                    const d = in.byteAt(in.pos);
                    if (d < '0' or d > '7') break;
                    v = v * 8 + (d - '0');
                    in.pos += 1;
                }
                break :blk std.math.cast(u8, v) orelse return error.InvalidSyntax;
            },
            'x' => blk: {
                var v: u8 = std.fmt.charToDigit(in.byteAt(in.pos), 16) catch return error.InvalidSyntax;
                in.pos += 1;
                if (std.fmt.charToDigit(in.byteAt(in.pos), 16)) |low| {
                    v = v * 16 + low;
                    in.pos += 1;
                } else |_| {}
                break :blk v;
            },
            'u', 'U' => {
                const n: usize = if (c == 'u') 4 else 8;
                var v: u32 = 0;
                for (0..n) |_| {
                    v = v * 16 + (std.fmt.charToDigit(in.byteAt(in.pos), 16) catch return error.InvalidSyntax);
                    in.pos += 1;
                    if (v > 0x10ffff) return error.InvalidSyntax;
                }
                var utf8: [4]u8 = undefined;
                // Refuses a surrogate, half of a pair or both halves.
                const len = std.unicode.utf8Encode(@intCast(v), &utf8) catch return error.InvalidSyntax;
                return buf.appendSlice(in.arena(), utf8[0..len]);
            },
            else => return error.InvalidSyntax,
        };
        try buf.append(in.arena(), byte);
    }

    /// `{` or `<`; returns the byte that closes it.
    fn open(in: *In) Error!u8 {
        const c = in.peek() orelse return error.InvalidSyntax;
        const close: u8 = switch (c) {
            '{' => '}',
            '<' => '>',
            else => return error.InvalidSyntax,
        };
        in.pos += 1;
        return close;
    }

    /// After a field: one `,` or `;` at most.
    fn separator(in: *In) void {
        if (!in.eat(',')) _ = in.eat(';');
    }

    /// The value of a field nobody takes, in a message at `depth`. It must be
    /// well formed all the same.
    fn skipField(in: *In, depth: u8) Error!void {
        const colon = in.eat(':');
        if (!in.eat('[')) return in.skipValue(colon, depth);
        if (in.eat(']')) return;
        while (true) {
            try in.skipValue(colon, depth);
            if (in.eat(']')) return;
            if (!in.eat(',')) return error.InvalidSyntax;
        }
    }

    fn skipValue(in: *In, colon: bool, depth: u8) Error!void {
        const c = in.peek() orelse return error.InvalidSyntax;
        if (c != '{' and c != '<') {
            if (!colon) return error.InvalidSyntax;
            _ = try in.scalarToken();
            return;
        }
        if (depth >= in.options.max_depth) return error.DepthExceeded;
        const close = try in.open();
        while (!in.eat(close)) {
            _ = try in.name();
            try in.skipField(depth + 1);
            in.separator();
        }
    }
};

/// The fields of a message at `depth` up to and with `close` (`null`: up to the
/// end of the input).
fn message(comptime T: type, in: *In, out: *T, close: ?u8, depth: u8) Error!void {
    const infos = comptime schema.infos(T);
    var seen: std.StaticBitSet(infos.len) = .empty;
    // The capacity behind each repeated field, which grows in place in `out`.
    var capacity: [infos.len]usize = @splat(0);
    var expanded = false;
    while (true) {
        const c = in.peek() orelse {
            if (close != null) return error.InvalidSyntax;
            break;
        };
        if (close) |end| if (c == end) {
            in.pos += 1;
            break;
        };
        switch (try in.name()) {
            .ident => |ident| if (fieldIndex(T).get(ident)) |i| {
                if (expanded) return error.InvalidAny;
                if (infos.len == 0) unreachable;
                switch (@as(usize, i)) {
                    inline 0...infos.len -| 1 => |f| if (infos.len != 0) {
                        in.field = infos[f].name;
                        if (infos[f].card != .repeated) {
                            if (seen.isSet(f)) return error.DuplicateField;
                        }
                        seen.set(f);
                        try field(T, infos[f], in, out, &capacity[f], depth);
                    },
                    else => unreachable,
                }
            } else if (isReserved(T, ident) or in.options.ignore_unknown) {
                try in.skipField(depth);
            } else return error.UnknownField,
            // A number of a known field is not skipped: that would drop a value
            // the schema has.
            .number => |n| if (in.options.ignore_unknown and !hasNumber(T, n)) try in.skipField(depth) else return error.UnknownField,
            .bracket => |full| if (T == wkt.Any and std.mem.findScalar(u8, full, '/') != null) {
                if (expanded or seen.count() != 0) return error.InvalidAny;
                expanded = true;
                const t = text_format.AnyType.find(in.options.any_types, full[std.mem.findScalarLast(u8, full, '/').? + 1 ..]) orelse
                    return error.UnresolvedAny;
                _ = in.eat(':');
                if (depth >= in.options.max_depth) return error.DepthExceeded;
                const end = try in.open();
                out.type_url = full;
                out.value = try t.readFn(in, end, depth + 1);
            } else if (in.options.ignore_unknown) try in.skipField(depth) else return error.UnknownField,
        }
        in.separator();
    }
    inline for (infos, 0..) |info, i| {
        if (info.card == .repeated) {
            if (comptime schema.isMapEntry(info.Elem)) {
                if (seen.isSet(i)) {
                    const f = &@field(out.*, info.name);
                    f.* = try wire_decode.dedupeMap(info.Elem, in.arena(), @constCast(f.*));
                }
            }
        }
    }
}

/// Field name to the index in `infos`. Built only for a message that is read.
fn fieldIndex(comptime T: type) type {
    return struct {
        const map: std.StaticStringMap(u16) = blk: {
            @setEvalBranchQuota(8_000_000);
            const infos = schema.infos(T);
            var entries: [infos.len]struct { []const u8, u16 } = undefined;
            for (infos, &entries, 0..) |info, *e, i| e.* = .{ info.name, i };
            const frozen = entries;
            break :blk .initComptime(frozen);
        };

        fn get(key: []const u8) ?u16 {
            return map.get(key);
        }
    };
}

fn hasNumber(comptime T: type, number: u32) bool {
    inline for (comptime schema.infos(T)) |info| {
        if (info.number == number) return true;
    }
    return false;
}

fn isReserved(comptime T: type, ident: []const u8) bool {
    if (!@hasDecl(T, "pb_reserved_names")) return false;
    inline for (T.pb_reserved_names) |reserved| {
        if (comptime fieldIndex(T).map.has(reserved))
            @compileError("protobuf: " ++ @typeName(T) ++ " reserves the name of a field, \"" ++ reserved ++ "\"");
        if (std.mem.eql(u8, ident, reserved)) return true;
    }
    return false;
}

/// What follows the name of a field.
fn field(comptime T: type, comptime info: schema.Info, in: *In, out: *T, capacity: *usize, depth: u8) Error!void {
    const E = info.Elem;
    const colon = in.eat(':');
    if (info.kind != .message and !colon) return error.InvalidSyntax;
    if (info.card == .repeated) {
        const f = &@field(out.*, info.name);
        var items: std.ArrayList(E) = .empty;
        if (capacity.* != 0) {
            items.items = @constCast(f.*);
            items.capacity = capacity.*;
        }
        if (in.eat('[')) {
            if (!in.eat(']')) while (true) {
                try append(info, in, &items, depth);
                if (in.eat(']')) break;
                if (!in.eat(',')) return error.InvalidSyntax;
            };
        } else try append(info, in, &items, depth);
        // Nothing appended and nothing there before: the default stays.
        if (items.capacity != 0) {
            f.* = items.items;
            capacity.* = items.capacity;
        }
        return;
    }
    const f = &@field(out.*, if (info.card == .oneof) info.oneof_field else info.name);
    switch (info.card) {
        .singular => _ = try value(info.kind, E, in, f, depth),
        .optional => if (info.boxed) {
            const boxed = try in.arena().create(E);
            boxed.* = .{};
            _ = try value(info.kind, E, in, boxed, depth);
            f.* = boxed;
        } else if (info.kind == .message) {
            f.* = .{};
            _ = try value(info.kind, E, in, &f.*.?, depth);
        } else {
            var v: E = undefined;
            if (try value(info.kind, E, in, &v, depth)) f.* = v;
        },
        .oneof => {
            if (f.* != null) return error.OneofConflict;
            const U = @typeInfo(@TypeOf(f.*)).optional.child;
            var v: E = if (info.kind == .message) .{} else undefined;
            if (try value(info.kind, E, in, &v, depth)) f.* = @unionInit(U, info.name, v);
        },
        .repeated => comptime unreachable,
    }
}

fn append(comptime info: schema.Info, in: *In, items: *std.ArrayList(info.Elem), depth: u8) Error!void {
    var v: info.Elem = if (info.kind == .message) .{} else undefined;
    if (try value(info.kind, info.Elem, in, &v, depth)) try items.append(in.arena(), v);
}

/// One value in a message at `depth`. `false`: an enum name nobody knows, to be
/// ignored.
fn value(comptime kind: Kind, comptime E: type, in: *In, out: *E, depth: u8) Error!bool {
    if (kind == .message) {
        if (depth >= in.options.max_depth) return error.DepthExceeded;
        const close = try in.open();
        const outer = in.field;
        try message(E, in, out, close, depth + 1);
        in.field = outer;
        return true;
    }
    const token = try in.scalarToken();
    switch (kind) {
        .int32, .uint32, .sint32, .fixed32, .sfixed32, .int64, .uint64, .sint64, .fixed64, .sfixed64 => {
            if (token != .number) return error.InvalidValue;
            out.* = try integer(E, token.number);
        },
        .float, .double => out.* = try float(E, token),
        .bool => out.* = switch (token) {
            .word => |w| if (w.negative)
                return error.InvalidValue
            else if (eqlAny(w.text, &.{ "true", "True", "t" }))
                true
            else if (eqlAny(w.text, &.{ "false", "False", "f" }))
                false
            else
                return error.InvalidValue,
            .number => |n| switch (try integer(u1, n)) {
                0 => false,
                1 => true,
            },
            .string => return error.InvalidValue,
        },
        .string => {
            if (token != .string) return error.InvalidValue;
            if (!std.unicode.utf8ValidateSlice(token.string)) return error.InvalidUtf8;
            out.* = try keep(in, token.string);
        },
        .bytes => {
            if (token != .string) return error.InvalidValue;
            out.* = try keep(in, token.string);
        },
        .@"enum" => switch (token) {
            .word => |w| {
                if (w.negative) return error.InvalidValue;
                out.* = names.EnumNames(E).map.get(w.text) orelse
                    return if (in.options.ignore_unknown) false else error.InvalidEnumValue;
            },
            .number => |n| {
                const x = try integer(i32, n);
                out.* = if (@typeInfo(E).@"enum".mode == .exhaustive)
                    std.enums.fromInt(E, x) orelse return error.InvalidEnumValue
                else
                    @fromBackingInt(@intCast(x));
            },
            .string => return error.InvalidValue,
        },
        .message => comptime unreachable,
    }
    return true;
}

/// A string of the input is copied when `copy_strings` asks for it; one that was
/// put together is in the arena already.
fn keep(in: *In, s: []const u8) Error![]const u8 {
    const from_input = @intFromPtr(s.ptr) >= @intFromPtr(in.input.ptr) and
        @intFromPtr(s.ptr) < @intFromPtr(in.input.ptr) + in.input.len;
    return if (from_input and in.options.copy_strings) try in.arena().dupe(u8, s) else s;
}

fn eqlAny(s: []const u8, list: []const []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, s, x)) return true;
    return false;
}

/// Decimal, octal and hexadecimal. `-` is not for an unsigned type, `-0`
/// included.
fn integer(comptime I: type, n: Number) Error!I {
    const base: u8 = switch (n.radix) {
        .decimal => 10,
        .octal => 8,
        .hex => 16,
        .float => return error.InvalidValue,
    };
    if (n.negative and @typeInfo(I).int.signedness == .unsigned) return error.InvalidValue;
    const magnitude = std.fmt.parseInt(u64, n.digits, base) catch |err| switch (err) {
        error.Overflow => return error.OutOfRange,
        error.InvalidCharacter => return error.InvalidSyntax,
    };
    const signed: i128 = if (n.negative) -@as(i128, magnitude) else magnitude;
    return std.math.cast(I, signed) orelse error.OutOfRange;
}

/// A decimal integer or float, or `inf`, `infinity`, `nan` in any case; too
/// large is infinity.
fn float(comptime F: type, token: Scalar) Error!F {
    switch (token) {
        .word => |w| {
            if (std.ascii.eqlIgnoreCase(w.text, "inf") or std.ascii.eqlIgnoreCase(w.text, "infinity"))
                return if (w.negative) -std.math.inf(F) else std.math.inf(F);
            if (std.ascii.eqlIgnoreCase(w.text, "nan") and !w.negative) return std.math.nan(F);
            return error.InvalidValue;
        },
        .number => |n| {
            if (n.radix == .octal or n.radix == .hex) return error.InvalidValue;
            const x = std.fmt.parseFloat(F, n.digits) catch return error.InvalidSyntax;
            return if (n.negative) -x else x;
        },
        .string => return error.InvalidValue,
    }
}

/// `AnyType.readFn` for message `T`: the fields up to `close` as the wire bytes
/// of a `T`.
pub fn anyReader(comptime T: type) *const fn (*In, u8, u8) Error![]const u8 {
    return struct {
        fn read(in: *In, close: u8, depth: u8) Error![]const u8 {
            // The message is needed only until it is encoded, so it gets an
            // arena of its own. It is still charged to the one budget.
            var temp: std.heap.ArenaAllocator = .init(in.gpa);
            defer temp.deinit();
            const outer = in.budget;
            const outer_copy = in.options.copy_strings;
            var budget: wire_decode.CappedAllocator = .{ .child = temp.allocator(), .remaining = outer.remaining };
            in.budget = &budget;
            in.options.copy_strings = false;
            defer {
                in.budget = outer;
                in.options.copy_strings = outer_copy;
            }
            var v: T = .{};
            try message(T, in, &v, close, depth);
            outer.remaining = budget.remaining;
            return wire_encode.encodeAlloc(outer.allocator(), v, .{ .max_depth = 255 });
        }
    }.read;
}
