// SPDX-License-Identifier: MIT

//! Writing the text format. See `text_format.zig`.

const std = @import("std");
const schema = @import("schema.zig");
const wire = @import("wire.zig");
const wkt = @import("wkt.zig");
const text_format = @import("text_format.zig");
const names = @import("json_names.zig");
const json_text = @import("json_text.zig");
const uniqueKeys = @import("json_encode.zig").uniqueKeys;
const wire_encode = @import("encode.zig");
const wire_decode = @import("decode.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Kind = schema.Kind;

pub const Options = struct {
    /// One level of indentation, one field a line, as the C++ printer writes.
    /// Empty: everything on one line, `a: 1 b { c: 2 }`.
    indent: []const u8 = "  ",
    /// Enum values as numbers.
    use_enum_numbers: bool = false,
    /// Also write the fields in the `Unknown` sink, by number (C++'s printer
    /// does, protobuf-go's `EmitUnknown`). `decode` refuses a field number
    /// unless `ignore_unknown` is set: this is output for people.
    print_unknown_fields: bool = false,
    /// Escape every byte of a string above 0x7F, so that the output is ASCII.
    /// `bytes` fields are always written this way.
    ascii: bool = false,
    /// Maximum nesting of messages (every `{` is one level). A value deeper
    /// than this is `DepthExceeded`.
    max_depth: u8 = 64,
    /// The types an `Any` is expanded for. An `Any` of another type is written
    /// as `type_url` and `value`.
    any_types: []const text_format.AnyType = &.{},
    /// Cap on what one call allocates besides the output. Only an `Any` (its
    /// payload is decoded) and a map whose keys are not in ascending order
    /// allocate at all.
    max_arena_bytes: usize = wire_decode.default_max_arena_bytes,
};

pub const Error = error{
    /// A `string` that is not UTF-8.
    InvalidUtf8,
    /// Two entries of a map have the same key.
    DuplicateKey,
    /// An `Unknown` sink that does not hold wire-format fields.
    InvalidUnknown,
    /// Nesting beyond `max_depth`.
    DepthExceeded,
    OutOfMemory,
};

pub const WriteError = Error || Writer.Error;

/// Write `value` in the text format to `w`. `gpa` is for temporary memory (see
/// `Options.max_arena_bytes`).
///
/// ⚠ The text goes out as it is made: after an error `w` holds a cut document,
/// which in this format can read as a whole one. Throw the output away, or use
/// `encodeAlloc`. `w` is not flushed.
pub fn encode(w: *Writer, gpa: Allocator, value: anytype, options: Options) WriteError!void {
    var budget: wire_decode.CappedAllocator = .{ .child = gpa, .remaining = options.max_arena_bytes };
    var out: Out = .{ .w = w, .gpa = budget.allocator(), .options = options };
    if (@TypeOf(value) == wkt.Any) {
        if (try expanded(&out, &value, 0, false)) return;
    }
    try fields(@TypeOf(value), &out, &value, 0);
}

/// An `Any` in its expanded form, standing at `depth`; `braced` when it is the
/// value of a field. `false`: nothing written, write the two fields.
fn expanded(out: *Out, v: *const wkt.Any, depth: u8, braced: bool) WriteError!bool {
    if (!isTypeUrl(v.type_url)) return false;
    const t = text_format.AnyType.find(out.options.any_types, v.typeName()) orelse return false;
    return t.writeFn(out, v, depth, braced);
}

/// `value` in the text format, in memory the caller frees. On an error nothing
/// is returned.
pub fn encodeAlloc(gpa: Allocator, value: anytype, options: Options) Error![]u8 {
    var aw: Writer.Allocating = .init(gpa);
    defer aw.deinit();
    encode(&aw.writer, gpa, value, options) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory, // the only way an allocating writer fails
        else => |e| return e,
    };
    return aw.toOwnedSlice();
}

/// The output with its lines and indentation.
pub const Out = struct {
    w: *Writer,
    gpa: Allocator,
    options: Options,
    level: usize = 0,
    /// Nothing is written yet (single-line form: no space before the next item).
    start: bool = true,

    fn multiline(self: *Out) bool {
        return self.options.indent.len != 0;
    }

    /// Before a field or the closing brace.
    fn lead(self: *Out) Writer.Error!void {
        if (self.multiline()) {
            for (0..self.level) |_| try self.w.writeAll(self.options.indent);
        } else if (!self.start) try self.w.writeByte(' ');
        self.start = false;
    }

    fn end(self: *Out) Writer.Error!void {
        if (self.multiline()) try self.w.writeByte('\n');
    }

    /// `name: `, the value follows.
    fn scalarName(self: *Out, name: []const u8) Writer.Error!void {
        try self.lead();
        try self.w.writeAll(name);
        try self.w.writeAll(": ");
    }

    fn open(self: *Out) Writer.Error!void {
        try self.w.writeAll(" {");
        try self.end();
        self.level += 1;
    }

    fn close(self: *Out) Writer.Error!void {
        self.level -= 1;
        try self.lead();
        try self.w.writeByte('}');
        try self.end();
    }
};

/// A string literal. `bytes`: every byte outside printable ASCII escaped.
fn literal(w: *Writer, s: []const u8, ascii: bool) Writer.Error!void {
    try w.writeByte('"');
    var from: usize = 0;
    for (s, 0..) |c, i| {
        const esc: ?u8 = switch (c) {
            '\n' => 'n',
            '\r' => 'r',
            '\t' => 't',
            '"', '\'', '\\' => c,
            else => null,
        };
        if (esc == null and c >= 0x20 and c != 0x7f and (c < 0x80 or !ascii)) continue;
        try w.writeAll(s[from..i]);
        from = i + 1;
        if (esc) |e| {
            try w.writeAll(&.{ '\\', e });
        } else try w.writeAll(&.{ '\\', '0' + (c >> 6), '0' + ((c >> 3) & 7), '0' + (c & 7) });
    }
    try w.writeAll(s[from..]);
    try w.writeByte('"');
}

/// The index of the fields of `T` in ascending field number.
fn byNumber(comptime T: type) [schema.infos(T).len]usize {
    comptime {
        @setEvalBranchQuota(8_000_000);
        const infos = schema.infos(T);
        var order: [infos.len]usize = undefined;
        for (0..infos.len) |i| {
            var j = i;
            while (j > 0 and infos[order[j - 1]].number > infos[i].number) : (j -= 1) order[j] = order[j - 1];
            order[j] = i;
        }
        return order;
    }
}

/// The fields of message `v`, without braces.
fn fields(comptime T: type, out: *Out, v: *const T, depth: u8) WriteError!void {
    inline for (comptime byNumber(T)) |index| {
        const info = comptime schema.infos(T)[index];
        const f = &@field(v.*, if (info.card == .oneof) info.oneof_field else info.name);
        switch (info.card) {
            .singular => if (comptime (info.kind == .message)) {
                // The value of a map entry: always there.
                try element(info.kind, info.Elem, info.name, out, f, depth);
            } else if (schema.isMapEntry(T) or !wire_encode.isDefault(info.kind, info.Elem, f.*)) {
                try element(info.kind, info.Elem, info.name, out, f, depth);
            },
            .optional => if (f.*) |*present| {
                try element(info.kind, info.Elem, info.name, out, if (info.boxed) present.* else present, depth);
            },
            .oneof => if (f.*) |*u| {
                if (std.meta.activeTag(u.*) == @field(std.meta.Tag(@TypeOf(u.*)), info.name))
                    try element(info.kind, info.Elem, info.name, out, &@field(u.*, info.name), depth);
            },
            .repeated => {
                if (comptime schema.isMapEntry(info.Elem)) try uniqueKeys(info.Elem, out.gpa, f.*);
                for (f.*) |*elem| try element(info.kind, info.Elem, info.name, out, elem, depth);
            },
        }
    }
    if (out.options.print_unknown_fields) {
        inline for (comptime schema.fieldRecs(@typeInfo(T).@"struct")) |sf| {
            if (sf.type == schema.Unknown) try unknown(out, @field(v.*, sf.name).raw, depth);
        }
    }
}

/// One field with one value.
fn element(comptime kind: Kind, comptime E: type, comptime name: []const u8, out: *Out, v: *const E, depth: u8) WriteError!void {
    if (kind == .message) {
        try out.lead();
        try out.w.writeAll(name);
        try message(E, out, v, depth);
    } else {
        try out.scalarName(name);
        try scalar(kind, E, out, v.*);
        try out.end();
    }
}

/// ` { … }` for a message that stands at `depth` + 1.
fn message(comptime T: type, out: *Out, v: *const T, depth: u8) WriteError!void {
    if (depth >= out.options.max_depth) return error.DepthExceeded;
    if (T == wkt.Any) {
        if (try expanded(out, v, depth + 1, true)) return;
    }
    try out.open();
    try fields(T, out, v, depth + 1);
    try out.close();
}

/// May `url` stand in brackets and be read back: URL characters, a full name
/// after the last `/`, no `/` first.
pub fn isTypeUrl(url: []const u8) bool {
    if (url.len == 0 or url[0] == '/') return false;
    const slash = std.mem.findScalarLast(u8, url, '/') orelse return false;
    var i: usize = 0;
    while (i < url.len) : (i += 1) {
        switch (url[i]) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '_', '.', '/', '~', '!', '$', '&', '(', ')', '*', '+', ',', ';', '=' => {},
            '%' => {
                if (i + 2 >= url.len or !std.ascii.isHex(url[i + 1]) or !std.ascii.isHex(url[i + 2])) return false;
                i += 2;
            },
            else => return false,
        }
    }
    var parts = std.mem.splitScalar(u8, url[slash + 1 ..], '.');
    while (parts.next()) |part| {
        if (part.len == 0) return false;
        for (part) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return false;
    }
    return true;
}

fn scalar(comptime kind: Kind, comptime E: type, out: *Out, v: E) WriteError!void {
    switch (kind) {
        .int32, .uint32, .sint32, .fixed32, .sfixed32, .int64, .uint64, .sint64, .fixed64, .sfixed64 => try out.w.print("{d}", .{v}),
        .float, .double => if (std.math.isNan(v))
            try out.w.writeAll("nan")
        else if (std.math.isInf(v))
            try out.w.writeAll(if (v > 0) "inf" else "-inf")
        else
            try json_text.writeFloat(out.w, E, v),
        .bool => try out.w.writeAll(if (v) "true" else "false"),
        .string => {
            if (!std.unicode.utf8ValidateSlice(v)) return error.InvalidUtf8;
            try literal(out.w, v, out.options.ascii);
        },
        .bytes => try literal(out.w, v, true),
        .@"enum" => {
            if (!out.options.use_enum_numbers) {
                inline for (@typeInfo(E).@"enum".field_names, names.EnumNames(E).written) |tag, written| {
                    if (v == @field(E, tag)) return out.w.writeAll(written);
                }
            }
            try out.w.print("{d}", .{@backingInt(v)});
        },
        .message => comptime unreachable,
    }
}

/// How deep a length-delimited unknown field is taken apart as a message (the
/// C++ printer's limit).
const max_unknown_nesting = 10;

fn unknown(out: *Out, raw: []const u8, depth: u8) WriteError!void {
    const nesting = @min(max_unknown_nesting, out.options.max_depth -| depth);
    try unknownFields(out, raw, nesting);
}

fn unknownFields(out: *Out, raw: []const u8, nesting: usize) WriteError!void {
    var cur = wire.Cursor.init(raw);
    while (!cur.atEnd()) {
        const tag = cur.tag() catch return error.InvalidUnknown;
        var num: [10]u8 = undefined;
        const name = std.mem.print(&num, "{d}", .{tag.number}) catch unreachable;
        switch (tag.wire) {
            .varint => {
                const x = cur.varint() catch return error.InvalidUnknown;
                try out.scalarName(name);
                try out.w.print("{d}", .{x});
                try out.end();
            },
            .i32 => {
                const x = cur.fixed32() catch return error.InvalidUnknown;
                try out.scalarName(name);
                try out.w.print("0x{x:0>8}", .{x});
                try out.end();
            },
            .i64 => {
                const x = cur.fixed64() catch return error.InvalidUnknown;
                try out.scalarName(name);
                try out.w.print("0x{x:0>16}", .{x});
                try out.end();
            },
            .len => {
                const len = cur.varint() catch return error.InvalidUnknown;
                const bytes = cur.take(len) catch return error.InvalidUnknown;
                if (nesting > 0 and bytes.len > 0 and isMessageBytes(bytes)) {
                    try out.lead();
                    try out.w.writeAll(name);
                    try out.open();
                    try unknownFields(out, bytes, nesting - 1);
                    try out.close();
                } else {
                    try out.scalarName(name);
                    try literal(out.w, bytes, true);
                    try out.end();
                }
            },
            else => return error.InvalidUnknown,
        }
    }
}

fn isMessageBytes(bytes: []const u8) bool {
    var cur = wire.Cursor.init(bytes);
    while (!cur.atEnd()) {
        const tag = cur.tag() catch return false;
        _ = cur.skipValue(tag.wire) catch return false;
    }
    return true;
}

/// `AnyType.writeFn` for message `T`: `[url] { … }` (see `expanded`), or `false`
/// with nothing written when the payload is not a `T`.
pub fn anyWriter(comptime T: type) *const fn (*Out, *const wkt.Any, u8, bool) WriteError!bool {
    return struct {
        fn write(out: *Out, v: *const wkt.Any, depth: u8, braced: bool) WriteError!bool {
            // `depth` <= `max_depth` here.
            if (depth >= out.options.max_depth) return error.DepthExceeded;
            var payload = wire_decode.decode(T, out.gpa, v.value, .{
                .max_depth = out.options.max_depth - depth,
                .copy_strings = false,
                .max_arena_bytes = std.math.maxInt(usize), // `out.gpa` has the cap
            }) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => false,
            };
            defer payload.deinit();
            if (braced) try out.open();
            try out.lead();
            try out.w.writeByte('[');
            try out.w.writeAll(v.type_url);
            try out.w.writeByte(']');
            try message(T, out, &payload.value, depth);
            if (braced) try out.close();
            return true;
        }
    }.write;
}
