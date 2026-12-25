// SPDX-License-Identifier: MIT

//! Reading the JSON mapping. See `json.zig`.

const std = @import("std");
const schema = @import("schema.zig");
const wkt = @import("wkt.zig");
const json = @import("json.zig");
const names = @import("json_names.zig");
const text = @import("json_text.zig");
const wire_encode = @import("encode.zig");
const wire_decode = @import("decode.zig");
const uniqueKeys = @import("json_encode.zig").uniqueKeys;

const Allocator = std.mem.Allocator;
const Scanner = std.json.Scanner;
const Kind = schema.Kind;

pub const Options = struct {
    /// Skip a member the schema does not have, and an enum value whose name it
    /// does not know (the field stays unset, a list or map loses that element).
    /// Off, both are errors, as the specification asks of a parser.
    ignore_unknown: bool = false,
    /// Maximum nesting of messages, `Struct`s and `ListValue`s, counted into
    /// skipped values too. The input controls the depth: a hard cap.
    max_depth: u8 = 64,
    /// Copy strings into the arena. Off, a string without an escape is a slice
    /// of the input, which must then outlive the value.
    copy_strings: bool = true,
    /// Cap on all memory of one decode; beyond it `OutOfMemory`.
    max_arena_bytes: usize = wire_decode.default_max_arena_bytes,
    /// The types an `Any` may hold.
    any_types: []const json.AnyType = &.{},
    /// Filled when `decode` fails.
    diagnostics: ?*Diagnostics = null,
};

/// Where a decode failed.
pub const Diagnostics = struct {
    /// Byte offset in the input of the token that was refused, or of the last
    /// one read before the error was found.
    offset: usize = 0,
    /// The Zig name of the field being read, empty before the first one.
    field: []const u8 = "",
};

pub const Error = error{
    /// Not JSON (RFC 8259): syntax, invalid UTF-8, a lone surrogate, text after
    /// the value.
    InvalidJson,
    /// A JSON value of a kind the field does not take, `null` in a list too.
    WrongType,
    /// The right kind of JSON value with a content the field does not take: a
    /// fraction in an integer, bad base64, a malformed timestamp.
    InvalidValue,
    /// A number, `Timestamp` or `Duration` its type cannot hold.
    OutOfRange,
    /// An enum name the schema does not have, or a number outside an exhaustive
    /// Zig enum.
    InvalidEnumValue,
    /// A member the schema does not have.
    UnknownField,
    /// A field given twice, under either of its names.
    DuplicateField,
    /// A key given twice in a map or a `Struct`.
    DuplicateKey,
    /// Two members of one `oneof`.
    OneofConflict,
    /// An `Any` without a usable `@type`, or without the `value` its type needs.
    InvalidAny,
    /// An `Any` of a type that is not in `any_types`.
    UnresolvedAny,
    /// Nesting beyond `max_depth`.
    DepthExceeded,
    OutOfMemory,
};

/// Read `input`, one JSON value, as message `T`. The result owns its memory. On
/// any error nothing is leaked.
pub fn decode(comptime T: type, gpa: Allocator, input: []const u8, options: Options) Error!wire_decode.Decoded(T) {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    var budget: wire_decode.CappedAllocator = .{ .child = arena.allocator(), .remaining = options.max_arena_bytes };
    var in: In = .{
        .s = .initCompleteInput(budget.allocator(), input),
        .budget = &budget,
        .gpa = gpa,
        .options = options,
    };
    var out: T = .{};
    in.document(T, &out) catch |err| {
        if (options.diagnostics) |d| d.* = .{ .offset = in.at, .field = in.field };
        return err;
    };
    return .{ .value = out, .arena = arena };
}

pub const In = struct {
    s: Scanner,
    /// Memory for the value being built; `payload` puts another one here.
    budget: *wire_decode.CappedAllocator,
    gpa: Allocator,
    options: Options,
    at: usize = 0,
    field: []const u8 = "",

    fn document(in: *In, comptime T: type, out: *T) Error!void {
        try message(T, in, out, 0);
        in.at = in.s.cursor;
        switch (in.s.next() catch return error.InvalidJson) {
            .end_of_document => {},
            else => return error.InvalidJson,
        }
    }

    fn arena(in: *In) Allocator {
        return in.budget.allocator();
    }

    fn peek(in: *In) Error!std.json.TokenType {
        const t = in.s.peekNextTokenType() catch {
            in.at = in.s.cursor;
            return error.InvalidJson;
        };
        in.at = in.s.cursor;
        return t;
    }

    fn next(in: *In) Error!std.json.Token {
        // Without the explicit maximum std refuses a string over 4 MiB.
        return in.s.nextAllocMax(in.arena(), .alloc_if_needed, std.math.maxInt(usize)) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidJson,
        };
    }

    /// The next token, which must open an object or array.
    fn begin(in: *In, comptime t: std.json.TokenType) Error!void {
        const got = try in.peek();
        if (got != t) return unexpected(got);
        _ = try in.next();
    }

    /// The next key, or `null` at the end of the object. Lives as long as the
    /// input or the arena; `keep` copies it out of the input when
    /// `copy_strings` asks for that.
    fn key(in: *In, keep: bool) Error!?[]const u8 {
        switch (try in.peek()) {
            .object_end => {
                _ = try in.next();
                return null;
            },
            .string => return try in.str(keep),
            else => return error.InvalidJson,
        }
    }

    /// Consumes the `]` when there is no further element.
    fn listEnd(in: *In) Error!bool {
        if (try in.peek() != .array_end) return false;
        _ = try in.next();
        return true;
    }

    fn str(in: *In, keep: bool) Error![]const u8 {
        const got = try in.peek();
        if (got != .string) return unexpected(got);
        return switch (try in.next()) {
            .string => |s| if (keep and in.options.copy_strings) try in.arena().dupe(u8, s) else s,
            .allocated_string => |s| s,
            else => unreachable,
        };
    }

    fn eatNull(in: *In) Error!bool {
        if (try in.peek() != .null) return false;
        _ = try in.next();
        return true;
    }

    /// A number, bare or in a string. `null`: a string that is not one, left in
    /// `other.*`.
    fn number(in: *In, other: ?*[]const u8) Error!?text.Number {
        const s = switch (try in.peek()) {
            .number => switch (try in.next()) {
                .number, .allocated_number => |n| n,
                else => unreachable,
            },
            .string => try in.str(false),
            else => |got| return unexpected(got),
        };
        if (text.Number.parse(s)) |n| return n;
        if (other) |o| o.* = s;
        return null;
    }

    /// Skip one value that belongs to a message at `depth`.
    fn skip(in: *In, depth: u8) Error!void {
        return in.skipNested(@as(usize, in.options.max_depth -| depth) -| 1);
    }

    /// Skip one value with at most `limit` objects and arrays inside one another.
    fn skipNested(in: *In, limit: usize) Error!void {
        var open: usize = 0;
        while (true) {
            switch (in.s.next() catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidJson) {
                .object_begin, .array_begin => {
                    if (open >= limit) return error.DepthExceeded;
                    open += 1;
                },
                .object_end, .array_end => {
                    open -= 1;
                    if (open == 0) return;
                },
                .true, .false, .null, .number, .string => if (open == 0) return,
                .end_of_document => return error.InvalidJson,
                else => {}, // pieces of a string with escapes; its end is a `.string`
            }
        }
    }
};

/// `got` stands where a value of another kind belongs. A closing bracket or the
/// end of the input is no value at all.
fn unexpected(got: std.json.TokenType) Error {
    return switch (got) {
        .object_end, .array_end, .end_of_document => error.InvalidJson,
        else => error.WrongType,
    };
}

fn message(comptime T: type, in: *In, out: *T, depth: u8) Error!void {
    const form = comptime names.formOf(T);
    // A `Value` is the JSON value itself, not a level around it.
    if (form != .value and depth >= in.options.max_depth) return error.DepthExceeded;
    switch (form) {
        .fields => {
            try in.begin(.object_begin);
            try fields(T, in, out, depth, false);
        },
        .any => try any(in, out, depth),
        .timestamp => out.* = try text.parseTimestamp(try in.str(false)),
        .duration => out.* = try text.parseDuration(try in.str(false)),
        .field_mask => out.paths = try fieldMask(in),
        .@"struct" => out.fields = try map(wkt.Struct.FieldsEntry, in, depth),
        .list_value => out.values = try list(.message, wkt.Value, in, depth),
        .value => switch (try in.peek()) {
            .null => {
                _ = try in.next();
                out.kind = .{ .null_value = .null_value };
            },
            .true, .false => out.kind = .{ .bool_value = try in.next() == .true },
            .number => out.kind = .{ .number_value = try (try in.number(null)).?.toFloat(f64) },
            .string => out.kind = .{ .string_value = try in.str(true) },
            .object_begin => {
                out.kind = .{ .struct_value = .{} };
                try message(wkt.Struct, in, &out.kind.?.struct_value, depth);
            },
            .array_begin => {
                out.kind = .{ .list_value = .{} };
                try message(wkt.ListValue, in, &out.kind.?.list_value, depth);
            },
            else => return error.InvalidJson,
        },
        .wrapper => {
            const info = comptime schema.infos(T)[0];
            _ = try scalar(info.kind, info.Elem, in, &out.value);
        },
    }
}

/// The members of a message up to and with the `}`. In an `Any` (`typed`) one
/// `@type` is not a field.
fn fields(comptime T: type, in: *In, out: *T, depth: u8, typed: bool) Error!void {
    const infos = comptime schema.infos(T);
    var seen: std.StaticBitSet(infos.len) = .empty;
    var type_seen = false;
    while (try in.key(false)) |k| {
        if (typed and std.mem.eql(u8, k, "@type")) {
            if (type_seen) return error.DuplicateField;
            type_seen = true;
            try in.skip(depth);
            continue;
        }
        const i = names.Names(T).map.get(k) orelse {
            if (!in.options.ignore_unknown) return error.UnknownField;
            try in.skip(depth);
            continue;
        };
        if (seen.isSet(i)) return error.DuplicateField;
        seen.set(i);
        if (infos.len == 0) unreachable;
        switch (@as(usize, i)) {
            inline 0...infos.len -| 1 => |c| if (infos.len != 0) {
                in.field = infos[c].name;
                try fieldValue(T, infos[c], in, out, depth);
            },
            else => unreachable,
        }
    }
}

fn fieldValue(comptime T: type, comptime info: schema.Info, in: *In, out: *T, depth: u8) Error!void {
    const E = info.Elem;
    // `null` leaves a field unset, except where `null` is one of its values.
    if (info.card == .repeated or comptime !names.nullIsValue(E)) {
        if (try in.eatNull()) return;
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
        .repeated => f.* = if (comptime schema.isMapEntry(E))
            try map(E, in, depth)
        else
            try list(info.kind, E, in, depth),
    }
}

fn list(comptime kind: Kind, comptime E: type, in: *In, depth: u8) Error![]const E {
    try in.begin(.array_begin);
    var items: std.ArrayList(E) = .empty;
    while (!try in.listEnd()) {
        const slot = try items.addOne(in.arena());
        if (kind == .message) slot.* = .{};
        if (!try value(kind, E, in, slot, depth)) _ = items.pop();
    }
    return items.toOwnedSlice(in.arena());
}

fn map(comptime E: type, in: *In, depth: u8) Error![]const E {
    const key_info = comptime names.entryField(E, 1);
    const val_info = comptime names.entryField(E, 2);
    try in.begin(.object_begin);
    var entries: std.ArrayList(E) = .empty;
    while (try in.key(key_info.kind == .string)) |k| {
        const entry = try entries.addOne(in.arena());
        entry.* = .{};
        entry.key = switch (key_info.kind) {
            .string => k,
            .bool => if (std.mem.eql(u8, k, "true")) true else if (std.mem.eql(u8, k, "false")) false else return error.InvalidValue,
            else => try text.parseKey(key_info.Elem, k),
        };
        if (!try value(val_info.kind, val_info.Elem, in, &entry.value, depth)) _ = entries.pop();
    }
    const items = try entries.toOwnedSlice(in.arena());
    try uniqueKeys(E, in.arena(), items);
    return items;
}

/// `false`: an enum name nobody knows, to be ignored.
fn value(comptime kind: Kind, comptime E: type, in: *In, out: *E, depth: u8) Error!bool {
    if (kind != .message) return scalar(kind, E, in, out);
    try message(E, in, out, depth + 1);
    return true;
}

fn scalar(comptime kind: Kind, comptime E: type, in: *In, out: *E) Error!bool {
    switch (kind) {
        .int32, .uint32, .sint32, .fixed32, .sfixed32, .int64, .uint64, .sint64, .fixed64, .sfixed64 => {
            const n = try in.number(null) orelse return error.InvalidValue;
            out.* = try n.toInt(E);
        },
        .float, .double => {
            var name: []const u8 = undefined;
            out.* = if (try in.number(&name)) |n|
                try n.toFloat(E)
            else if (std.mem.eql(u8, name, "NaN"))
                std.math.nan(E)
            else if (std.mem.eql(u8, name, "Infinity"))
                std.math.inf(E)
            else if (std.mem.eql(u8, name, "-Infinity"))
                -std.math.inf(E)
            else
                return error.InvalidValue;
        },
        .bool => switch (try in.peek()) {
            .true, .false => out.* = try in.next() == .true,
            else => |got| return unexpected(got),
        },
        .string => out.* = try in.str(true),
        .bytes => out.* = try text.decodeBase64(in.arena(), try in.str(false)),
        .@"enum" => switch (try in.peek()) {
            .string => out.* = names.EnumNames(E).map.get(try in.str(false)) orelse
                return if (in.options.ignore_unknown) false else error.InvalidEnumValue,
            .number => {
                const n = try (try in.number(null)).?.toInt(i32);
                out.* = if (@typeInfo(E).@"enum".mode == .exhaustive)
                    std.enums.fromInt(E, n) orelse return error.InvalidEnumValue
                else
                    @fromBackingInt(@intCast(n));
            },
            .null => {
                if (E != wkt.NullValue) return error.WrongType;
                _ = try in.next();
                out.* = @fromBackingInt(@intCast(0));
            },
            else => |got| return unexpected(got),
        },
        .message => comptime unreachable,
    }
    return true;
}

fn fieldMask(in: *In) Error![]const []const u8 {
    const all = std.mem.trim(u8, try in.str(false), &std.ascii.whitespace);
    if (all.len == 0) return &.{};
    const paths = try in.arena().alloc([]const u8, std.mem.countScalar(u8, all, ',') + 1);
    var it = std.mem.splitScalar(u8, all, ',');
    for (paths) |*path| path.* = try text.parseMaskPath(in.arena(), it.next().?);
    return paths;
}

fn any(in: *In, out: *wkt.Any, depth: u8) Error!void {
    const got = try in.peek();
    if (got != .object_begin) return unexpected(got);
    const start = in.at;
    _ = try in.next();
    const url = switch (try findType(in, start, depth)) {
        .url => |url| url,
        .empty => {
            _ = try in.key(false); // the `}`
            return;
        },
        .missing => {
            if (!in.options.ignore_unknown) return error.InvalidAny;
            while (try in.key(false)) |_| try in.skip(depth);
            return;
        },
    };
    out.type_url = url;
    if (std.mem.findScalar(u8, url, '/') == null) return error.InvalidAny;
    const t = json.AnyType.find(in.options.any_types, out.typeName()) orelse return error.UnresolvedAny;
    out.value = try t.readFn(in, depth);
}

/// The `@type` of the object at `start`, wherever in it it stands: a second
/// scanner runs ahead over the same input and stops there.
fn findType(in: *In, start: usize, depth: u8) Error!union(enum) { url: []const u8, empty, missing } {
    var ahead: In = in.*;
    ahead.s = .initCompleteInput(in.arena(), in.s.input);
    ahead.s.cursor = start;
    defer ahead.s.deinit();
    errdefer in.at = ahead.at;
    _ = try ahead.next();
    var empty = true;
    while (try ahead.key(false)) |k| {
        if (std.mem.eql(u8, k, "@type")) {
            if (try ahead.peek() != .string) return error.InvalidAny;
            return .{ .url = try ahead.str(true) };
        }
        empty = false;
        // Only looking for `@type`; the reading that follows counts the levels
        // of what is kept. A level there is at most two containers here (a
        // repeated or map field and the message in it), so this refuses
        // nothing that reading would take and still bounds the nesting.
        try ahead.skipNested(2 * @as(usize, in.options.max_depth -| depth));
    }
    return if (empty) .empty else .missing;
}

/// `AnyType.readFn` for message `T`: the rest of the object as the wire bytes
/// of a `T`.
pub fn anyReader(comptime T: type) *const fn (*In, u8) Error![]const u8 {
    return struct {
        fn read(in: *In, depth: u8) Error![]const u8 {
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
            // `Empty` has no special form, so nobody has to write a `value` for
            // it; `"value":{}` is taken as protobuf-go takes it.
            if (comptime names.formOf(T) == .fields and T != wkt.Empty)
                try fields(T, in, &v, depth, true)
            else
                try valueMember(in, &v, depth);
            outer.remaining = budget.remaining;
            // The wire has up to three levels for one here; a payload deeper
            // than the wire codec can count is `DepthExceeded`.
            return wire_encode.encodeAlloc(outer.allocator(), v, .{ .max_depth = 255 });
        }

        fn valueMember(in: *In, v: *T, depth: u8) Error!void {
            var type_seen = false;
            var value_seen = false;
            while (try in.key(false)) |k| {
                if (std.mem.eql(u8, k, "@type")) {
                    if (type_seen) return error.DuplicateField;
                    type_seen = true;
                    try in.skip(depth);
                } else if (std.mem.eql(u8, k, "value")) {
                    if (value_seen) return error.DuplicateField;
                    value_seen = true;
                    try message(T, in, v, depth + 1);
                } else {
                    if (!in.options.ignore_unknown) return error.UnknownField;
                    try in.skip(depth);
                }
            }
            if (!value_seen and T != wkt.Empty) return error.InvalidAny;
        }
    }.read;
}
