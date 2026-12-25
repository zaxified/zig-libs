// SPDX-License-Identifier: MIT

//! Writing the JSON mapping. See `json.zig`.

const std = @import("std");
const schema = @import("schema.zig");
const wkt = @import("wkt.zig");
const json = @import("json.zig");
const names = @import("json_names.zig");
const text = @import("json_text.zig");
const wire_encode = @import("encode.zig");
const wire_decode = @import("decode.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Kind = schema.Kind;

pub const Options = struct {
    /// What to write for a field that holds nothing. A member of a `oneof` and
    /// an unset `optional` scalar (`?T`) are never written.
    unset: enum {
        /// Nothing, the specification's default.
        omit,
        /// Fields without presence: `0`, `false`, `""`, the enum's zero, `[]`
        /// and `{}` (protobuf-go's `EmitDefaultValues`, C++'s
        /// `always_print_fields_with_no_presence`).
        default_values,
        /// The same, and `null` for an unset message field (protobuf-go's
        /// `EmitUnpopulated`).
        unpopulated,
    } = .omit,
    /// Field names as in the `.proto` file instead of lowerCamelCase and
    /// `json_name`.
    use_proto_names: bool = false,
    /// Enum values as numbers.
    use_enum_numbers: bool = false,
    /// One level of indentation, e.g. `"  "`. Empty: everything on one line,
    /// without a space.
    indent: []const u8 = "",
    /// Maximum nesting of messages, `Struct`s and `ListValue`s. A value deeper
    /// than this is `DepthExceeded`.
    max_depth: u8 = 64,
    /// The types an `Any` may hold.
    any_types: []const json.AnyType = &.{},
    /// Cap on what one call allocates besides the output. Only an `Any` (its
    /// payload is decoded) and a map whose keys are not in ascending order
    /// allocate at all.
    max_arena_bytes: usize = wire_decode.default_max_arena_bytes,
};

pub const Error = error{
    /// A `string` that is not UTF-8.
    InvalidUtf8,
    /// A `Timestamp` or `Duration` outside the range its type allows.
    OutOfRange,
    /// A `FieldMask` path that is not a field path or would not come back the
    /// same from lowerCamelCase.
    InvalidFieldMask,
    /// A `Value` with no kind set.
    UnsetValue,
    /// NaN or an infinity in a `Value`, where the string forms would be read
    /// back as strings.
    NonFiniteValue,
    /// Two entries of a map have the same key.
    DuplicateKey,
    /// An `Any` whose URL has no `/`, that has a payload but no URL, or whose
    /// payload does not decode as its type.
    InvalidAny,
    /// An `Any` of a type that is not in `any_types`.
    UnresolvedAny,
    /// Nesting beyond `max_depth`.
    DepthExceeded,
    OutOfMemory,
};

pub const WriteError = Error || Writer.Error;

/// Write `value` as JSON to `w`. `gpa` is for temporary memory (see
/// `Options.max_arena_bytes`).
///
/// ⚠ The text goes out as it is made. After an error `w` holds the beginning of
/// a document that is cut somewhere in the middle, never a complete one, and
/// nothing is taken back: throw the output away. Where the reader must not see
/// a broken document (an HTTP body, a file others read), use `encodeAlloc`,
/// which gives the whole text or nothing. `w` is not flushed.
pub fn encode(w: *Writer, gpa: Allocator, value: anytype, options: Options) WriteError!void {
    var budget: wire_decode.CappedAllocator = .{ .child = gpa, .remaining = options.max_arena_bytes };
    var out: Out = .{ .w = w, .gpa = budget.allocator(), .options = options };
    try message(@TypeOf(value), &out, &value, 0);
}

/// `value` as JSON in memory the caller frees. On an error nothing is returned.
pub fn encodeAlloc(gpa: Allocator, value: anytype, options: Options) Error![]u8 {
    var aw: Writer.Allocating = .init(gpa);
    defer aw.deinit();
    encode(&aw.writer, gpa, value, options) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory, // the only way an allocating writer fails
        else => |e| return e,
    };
    return aw.toOwnedSlice();
}

/// The output with its commas and indentation. After a container is closed its
/// parent has at least that one member, so a single flag is enough.
pub const Out = struct {
    w: *Writer,
    gpa: Allocator,
    options: Options,
    level: usize = 0,
    first: bool = true,

    fn open(self: *Out, c: u8) Writer.Error!void {
        try self.w.writeByte(c);
        self.level += 1;
        self.first = true;
    }

    fn close(self: *Out, c: u8) Writer.Error!void {
        self.level -= 1;
        if (!self.first) try self.newline();
        try self.w.writeByte(c);
        self.first = false;
    }

    fn newline(self: *Out) Writer.Error!void {
        if (self.options.indent.len == 0) return;
        try self.w.writeByte('\n');
        for (0..self.level) |_| try self.w.writeAll(self.options.indent);
    }

    /// Before each member or element.
    fn item(self: *Out) Writer.Error!void {
        if (!self.first) try self.w.writeByte(',');
        self.first = false;
        try self.newline();
    }

    fn colon(self: *Out) Writer.Error!void {
        try self.w.writeAll(if (self.options.indent.len == 0) ":" else ": ");
    }

    fn key(self: *Out, comptime name: []const u8) Writer.Error!void {
        try self.item();
        if (comptime plain(name)) {
            try self.w.writeAll("\"" ++ name ++ "\"");
        } else {
            try std.json.Stringify.encodeJsonString(name, .{}, self.w);
        }
        try self.colon();
    }

    fn string(self: *Out, s: []const u8) WriteError!void {
        if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
        try std.json.Stringify.encodeJsonString(s, .{}, self.w);
    }
};

/// Nothing in `name` needs an escape.
fn plain(comptime name: []const u8) bool {
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
    return true;
}

fn message(comptime T: type, out: *Out, v: *const T, depth: u8) WriteError!void {
    const form = comptime names.formOf(T);
    // A `Value` is the JSON value itself, not a level around it.
    if (form != .value and depth >= out.options.max_depth) return error.DepthExceeded;
    switch (form) {
        .fields => {
            try out.open('{');
            try fields(T, out, v, depth);
            try out.close('}');
        },
        .any => try any(out, v, depth),
        .timestamp => {
            try out.w.writeByte('"');
            try text.writeTimestamp(out.w, v.*);
            try out.w.writeByte('"');
        },
        .duration => {
            try out.w.writeByte('"');
            try text.writeDuration(out.w, v.*);
            try out.w.writeByte('"');
        },
        .field_mask => {
            try out.w.writeByte('"');
            for (v.paths, 0..) |path, i| {
                if (i != 0) try out.w.writeByte(',');
                try text.writeMaskPath(out.w, path);
            }
            try out.w.writeByte('"');
        },
        .@"struct" => try map(wkt.Struct.FieldsEntry, out, v.fields, depth),
        .list_value => try list(.message, wkt.Value, out, v.values, depth),
        .value => switch (v.kind orelse return error.UnsetValue) {
            .null_value => try out.w.writeAll("null"),
            .number_value => |n| {
                if (!std.math.isFinite(n)) return error.NonFiniteValue;
                try text.writeFloat(out.w, f64, n);
            },
            .string_value => |s| try out.string(s),
            .bool_value => |b| try out.w.writeAll(if (b) "true" else "false"),
            .struct_value => |*s| try message(wkt.Struct, out, s, depth),
            .list_value => |*l| try message(wkt.ListValue, out, l, depth),
        },
        .wrapper => {
            const info = comptime schema.infos(T)[0];
            try scalar(info.kind, info.Elem, out, v.value);
        },
    }
}

/// The members of message `v`, without the braces.
fn fields(comptime T: type, out: *Out, v: *const T, depth: u8) WriteError!void {
    const o = &out.options;
    inline for (comptime schema.infos(T), names.Names(T).list) |info, json_name| {
        const f = &@field(v.*, if (info.card == .oneof) info.oneof_field else info.name);
        switch (info.card) {
            .singular => if (o.unset != .omit or !wire_encode.isDefault(info.kind, info.Elem, f.*)) {
                try member(out, info.name, json_name);
                try element(info.kind, info.Elem, out, f, depth);
            },
            .optional => if (f.*) |*present| {
                try member(out, info.name, json_name);
                try element(info.kind, info.Elem, out, if (info.boxed) present.* else present, depth);
            } else if (info.kind == .message and o.unset == .unpopulated) {
                try member(out, info.name, json_name);
                try out.w.writeAll("null");
            },
            .oneof => if (f.*) |*u| {
                if (std.meta.activeTag(u.*) == @field(std.meta.Tag(@TypeOf(u.*)), info.name)) {
                    try member(out, info.name, json_name);
                    try element(info.kind, info.Elem, out, &@field(u.*, info.name), depth);
                }
            },
            .repeated => if (f.len != 0 or o.unset != .omit) {
                try member(out, info.name, json_name);
                if (comptime schema.isMapEntry(info.Elem))
                    try map(info.Elem, out, f.*, depth)
                else
                    try list(info.kind, info.Elem, out, f.*, depth);
            },
        }
    }
}

fn member(out: *Out, comptime proto_name: []const u8, comptime json_name: []const u8) Writer.Error!void {
    if (out.options.use_proto_names) try out.key(proto_name) else try out.key(json_name);
}

fn list(comptime kind: Kind, comptime E: type, out: *Out, items: []const E, depth: u8) WriteError!void {
    try out.open('[');
    for (items) |*elem| {
        try out.item();
        try element(kind, E, out, elem, depth);
    }
    try out.close(']');
}

fn map(comptime E: type, out: *Out, entries: []const E, depth: u8) WriteError!void {
    const key_kind = comptime names.entryField(E, 1).kind;
    const val = comptime names.entryField(E, 2);
    try uniqueKeys(E, out.gpa, entries);
    try out.open('{');
    for (entries) |*entry| {
        try out.item();
        switch (key_kind) {
            .string => try out.string(entry.key),
            .bool => try out.w.writeAll(if (entry.key) "\"true\"" else "\"false\""),
            else => try out.w.print("\"{d}\"", .{entry.key}),
        }
        try out.colon();
        try element(val.kind, val.Elem, out, &entry.value, depth);
    }
    try out.close('}');
}

/// `DuplicateKey` when two entries have the same key. Sort-based, as the wire
/// decoder's: the keys may be a sender's. Nothing is allocated for keys in
/// ascending order, which is how `sortMap` leaves them.
pub fn uniqueKeys(comptime E: type, gpa: Allocator, entries: []const E) error{ DuplicateKey, OutOfMemory }!void {
    if (entries.len < 2) return;
    const order = wire_decode.keyOrder;
    for (entries[0 .. entries.len - 1], entries[1..]) |*a, *b| {
        switch (order(a.key, b.key)) {
            .lt => {},
            .eq => return error.DuplicateKey,
            .gt => break,
        }
    } else return;
    if (entries.len > std.math.maxInt(u32)) return error.OutOfMemory;
    const index = try gpa.alloc(u32, entries.len);
    defer gpa.free(index);
    for (index, 0..) |*x, i| x.* = @intCast(i);
    std.mem.sort(u32, index, entries, struct {
        fn lessThan(items: []const E, a: u32, b: u32) bool {
            return order(items[a].key, items[b].key) == .lt;
        }
    }.lessThan);
    for (index[0 .. index.len - 1], index[1..]) |a, b| {
        if (order(entries[a].key, entries[b].key) == .eq) return error.DuplicateKey;
    }
}

fn element(comptime kind: Kind, comptime E: type, out: *Out, v: *const E, depth: u8) WriteError!void {
    if (kind == .message) try message(E, out, v, depth + 1) else try scalar(kind, E, out, v.*);
}

fn scalar(comptime kind: Kind, comptime E: type, out: *Out, v: E) WriteError!void {
    switch (kind) {
        .int32, .uint32, .sint32, .fixed32, .sfixed32 => try out.w.print("{d}", .{v}),
        .int64, .uint64, .sint64, .fixed64, .sfixed64 => try out.w.print("\"{d}\"", .{v}),
        .float, .double => try text.writeFloat(out.w, E, v),
        .bool => try out.w.writeAll(if (v) "true" else "false"),
        .string => try out.string(v),
        .bytes => {
            try out.w.writeByte('"');
            try text.writeBase64(out.w, v);
            try out.w.writeByte('"');
        },
        .@"enum" => {
            if (E == wkt.NullValue) return out.w.writeAll("null");
            if (!out.options.use_enum_numbers) {
                inline for (@typeInfo(E).@"enum".field_names, names.EnumNames(E).written) |tag, written| {
                    if (v == @field(E, tag)) return out.string(written);
                }
            }
            try out.w.print("{d}", .{@backingInt(v)});
        },
        .message => comptime unreachable,
    }
}

fn any(out: *Out, v: *const wkt.Any, depth: u8) WriteError!void {
    if (v.type_url.len == 0) {
        if (v.value.len != 0) return error.InvalidAny;
        return out.w.writeAll("{}");
    }
    if (std.mem.findScalar(u8, v.type_url, '/') == null) return error.InvalidAny;
    const t = json.AnyType.find(out.options.any_types, v.typeName()) orelse return error.UnresolvedAny;
    try t.writeFn(out, v, depth);
}

/// `AnyType.writeFn` for message `T`.
pub fn anyWriter(comptime T: type) *const fn (*Out, *const wkt.Any, u8) WriteError!void {
    return struct {
        fn write(out: *Out, v: *const wkt.Any, depth: u8) WriteError!void {
            // `depth` < `max_depth` here; the wire has up to three levels for
            // each one of a `Struct` in JSON.
            const wire_depth: u8 = @intCast(@min(255, 3 * @as(u32, out.options.max_depth - depth)));
            var payload = wire_decode.decode(T, out.gpa, v.value, .{
                .max_depth = wire_depth,
                .copy_strings = false,
                .max_arena_bytes = std.math.maxInt(usize), // `out.gpa` has the cap
            }) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.DepthExceeded => error.DepthExceeded,
                error.InvalidUtf8 => error.InvalidUtf8,
                else => error.InvalidAny,
            };
            defer payload.deinit();
            try out.open('{');
            try out.key("@type");
            try out.string(v.type_url);
            if (comptime names.formOf(T) == .fields) {
                try fields(T, out, &payload.value, depth);
            } else {
                try out.key("value");
                try message(T, out, &payload.value, depth + 1);
            }
            try out.close('}');
        }
    }.write;
}
