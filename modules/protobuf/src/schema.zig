// SPDX-License-Identifier: MIT

//! Comptime schema derivation — how a plain Zig struct becomes a protobuf
//! message with **no `.proto` file and no code generation**.
//!
//! A message declares `pub const pb_fields`, a struct literal whose field
//! names match the message's own and whose values are `Field` descriptors:
//!
//! ```zig
//! const Person = struct {
//!     name: []const u8 = "",          // implicit presence
//!     id: i32 = 0,
//!     score: ?f64 = null,             // explicit presence ("optional")
//!     tags: []const []const u8 = &.{},// repeated
//!     home: ?Address = null,          // singular submessage
//!     unknown: protobuf.Unknown = .empty,
//!
//!     pub const pb_fields = .{
//!         .name  = .{ .number = 1, .kind = .string },
//!         .id    = .{ .number = 2, .kind = .int32 },
//!         .score = .{ .number = 3, .kind = .double },
//!         .tags  = .{ .number = 4, .kind = .string },
//!         .home  = .{ .number = 5, .kind = .message },
//!     };
//! };
//! ```
//!
//! **The descriptor names only the proto type; the Zig type carries the
//! cardinality.** `T` is implicit presence, `?T` is explicit presence, and
//! `[]const T` is repeated — so one `kind` never has to be spelled three
//! ways, and a mismatch between the two halves is a compile error rather
//! than a wire-format surprise. Everything the codec needs is therefore
//! derivable by walking `@typeInfo`, and every rule below fails at compile
//! time with a message naming the offending field.

const std = @import("std");

/// Zig 0.17 `@typeInfo` is struct-of-arrays (no `.fields`); this rebuilds the per-field
/// records (`name`, `type`, `default_value_ptr`) that the derivation code iterates.
pub const FieldRec = struct {
    name: [:0]const u8,
    type: type,
    default_value_ptr: ?*const anyopaque,
};

pub fn fieldRecs(comptime info: anytype) [info.field_names.len]FieldRec {
    var out: [info.field_names.len]FieldRec = undefined;
    for (info.field_names, info.field_types, 0..) |n, t, i| {
        const a = info.field_attrs[i];
        out[i] = .{
            .name = n,
            .type = t,
            .default_value_ptr = if (@hasField(@TypeOf(a), "default_value_ptr")) a.default_value_ptr else null,
        };
    }
    return out;
}

/// Protobuf scalar/composite types. Names match the `.proto` language so a
/// struct can be read against a published schema line by line.
pub const Kind = enum {
    // wire type 0 — varint
    int32,
    int64,
    uint32,
    uint64,
    sint32, // zigzag
    sint64, // zigzag
    bool,
    @"enum",
    // wire type 1 — 64-bit
    fixed64,
    sfixed64,
    double,
    // wire type 5 — 32-bit
    fixed32,
    sfixed32,
    float,
    // wire type 2 — length-delimited
    string,
    bytes,
    message,

    pub fn wireType(self: Kind) @import("wire.zig").WireType {
        return switch (self) {
            .int32, .int64, .uint32, .uint64, .sint32, .sint64, .bool, .@"enum" => .varint,
            .fixed64, .sfixed64, .double => .i64,
            .fixed32, .sfixed32, .float => .i32,
            .string, .bytes, .message => .len,
        };
    }

    /// proto3 packs repeated scalars by default; length-delimited element
    /// types are never packed.
    pub fn packable(self: Kind) bool {
        return self.wireType() != .len;
    }
};

/// A field descriptor, as written in `pb_fields`.
pub const Field = struct {
    number: u32,
    kind: Kind,
    /// Override proto3's default packing for a repeated scalar. `null` =
    /// the proto3 default (packed). Set `false` to emit the legacy
    /// one-tag-per-element form; the decoder accepts both regardless.
    packed_encoding: ?bool = null,
    /// The field's name in JSON (`protobuf.json`), the `json_name` option of a
    /// `.proto` file. `null` = lowerCamelCase of the Zig field name, as protoc
    /// derives it. The wire format does not use it.
    json_name: ?[]const u8 = null,
};

/// `oneof`: one member of a `oneof` group — the Zig field is `?U` with `U`
/// a `union(enum)`, and each member is an `Info` of its own.
pub const Cardinality = enum { singular, optional, repeated, oneof };

/// The `pb_fields` entry for a `oneof` group: the Zig field is `?U`, `U` a
/// `union(enum)` that declares its own `pb_fields` — one `Field` per variant,
/// each with its own field number:
///
/// ```zig
/// choice: ?Choice = null,           // pb_fields: .choice = protobuf.oneof
/// const Choice = union(enum) {
///     id: i32,
///     name: []const u8,
///     point: Point,                 // a message member, by value
///     pub const pb_fields = .{
///         .id = Field{ .number = 4, .kind = .int32 },
///         .name = Field{ .number = 5, .kind = .string },
///         .point = Field{ .number = 6, .kind = .message },
///     };
/// };
/// ```
pub const Oneof = struct {};
pub const oneof: Oneof = .{};

/// True for a map entry type (`MapEntry(..)`, or any message that declares
/// `pub const pb_map_entry = true`): a `[]const E` field of kind `.message`
/// is then a proto3 `map<K, V>`.
pub fn isMapEntry(comptime T: type) bool {
    return @typeInfo(T) == .@"struct" and @hasDecl(T, "pb_map_entry") and T.pb_map_entry;
}

/// The entry message of a proto3 `map<K, V>` field: `key = 1`, `value = 2`.
/// Declare the map field as `[]const MapEntry(..)` with `kind = .message`.
/// On the wire a map is exactly a repeated entry message (the encoding spec's
/// own definition); what makes it a map is two rules this type switches on:
/// both key and value are always written (the reference writes `0a 00` for
/// an empty-string key), and on decode a repeated key keeps its first
/// position and takes the last value ("the last key seen is used").
/// `key_kind` may be any integer kind, `bool` or `string` (the spec rules out
/// floats, bytes, enums and messages as keys); a message value is held by
/// value, not optional — an entry without one reads as the empty message.
pub fn MapEntry(comptime key_kind: Kind, comptime K: type, comptime value_kind: Kind, comptime V: type) type {
    switch (key_kind) {
        .double, .float, .bytes, .message, .@"enum" => @compileError("protobuf: a map key cannot be ." ++ @tagName(key_kind)),
        else => {},
    }
    return struct {
        key: K = defaultOf(key_kind, K),
        value: V = defaultOf(value_kind, V),

        pub const pb_map_entry = true;
        pub const pb_fields = .{
            .key = Field{ .number = 1, .kind = key_kind },
            .value = Field{ .number = 2, .kind = value_kind },
        };
    };
}

fn defaultOf(comptime kind: Kind, comptime T: type) T {
    return switch (kind) {
        .string, .bytes => "",
        .bool => false,
        .@"enum" => @fromBackingInt(@intCast(0)),
        .message => .{},
        .float, .double => 0.0,
        else => 0,
    };
}

/// A field descriptor after derivation: descriptor + what the Zig type said.
pub const Info = struct {
    name: []const u8,
    number: u32,
    kind: Kind,
    card: Cardinality,
    is_packed: bool,
    /// The element type: `i32` for `[]const i32`, `[]const u8` for a string.
    Elem: type,
    /// The field is `?*const T` — a boxed singular submessage, the shape a
    /// self-recursive message needs.
    boxed: bool,
    /// For a `.oneof` member: the message struct's field (`?U`) it lives in;
    /// `name` is then the union variant.
    oneof_field: []const u8 = "",
    /// `Field.json_name` as declared; `null` when the default name applies.
    json_name: ?[]const u8 = null,
};

/// Carrier for fields the decoder did not recognise.
///
/// Declare one field of this type in a message struct and every unknown
/// field is captured **verbatim** — tag bytes and payload exactly as they
/// arrived — and re-emitted on encode. Without it, unknown fields are
/// dropped. See SPEC.md for why this is opt-in and why verbatim.
pub const Unknown = struct {
    /// Raw wire bytes, each entry being a complete tag+value. Owned by the
    /// decode arena; a value built by hand may point at static bytes.
    raw: []const u8 = &.{},

    pub const empty: Unknown = .{};

    pub fn isEmpty(self: Unknown) bool {
        return self.raw.len == 0;
    }
};

/// True if `T` looks like a protobuf message (a struct with `pb_fields`).
pub fn isMessage(comptime T: type) bool {
    return @typeInfo(T) == .@"struct" and @hasDecl(T, "pb_fields");
}

fn typeName(comptime T: type) []const u8 {
    return @typeName(T);
}

/// Derive the full field table for message `T`. Comptime-only (it carries
/// `type` values), consumed exclusively by `inline for`.
pub fn infos(comptime T: type) []const Info {
    return comptime infosImpl(T);
}

fn oneofMembers(comptime Desc: type, comptime struct_fields: anytype) usize {
    var n: usize = 0;
    for (struct_fields) |sf| {
        if (@hasField(Desc, sf.name) and @FieldType(Desc, sf.name) == Oneof) {
            const U = @typeInfo(sf.type).optional.child;
            n += @typeInfo(U).@"union".field_names.len;
        }
    }
    return n;
}

fn infosImpl(comptime T: type) []const Info {
    comptime {
        // Derivation is O(fields^2) in the duplicate-number check and runs
        // once per message type. 20_000 was not enough for a message with
        // more than a handful of fields — measured: a message with 28
        // fields compiled, 29 hit "evaluation exceeded 20000 backwards
        // branches" pointing into this function's internals rather than at
        // the caller's schema (wave-3 audit finding `protobuf` F7). Real
        // protobuf schemas routinely have dozens of fields, so this budget
        // is sized for a few hundred: quadratic in `n` plus per-field
        // overhead puts a 256-field message in the low hundreds of
        // thousands of branches, not the low thousands. That estimate was too
        // low: `TestAllTypesProto3` of the official conformance suite (about 150
        // fields, a third of them maps and oneof members) needs more than
        // 2_000_000. The number costs nothing when it is not used.
        @setEvalBranchQuota(50_000_000);
        if (@typeInfo(T) != .@"struct")
            @compileError("protobuf: " ++ typeName(T) ++ " is not a struct");
        if (!@hasDecl(T, "pb_fields"))
            @compileError("protobuf: " ++ typeName(T) ++ " has no `pub const pb_fields`");

        const Desc = @TypeOf(T.pb_fields);
        const desc_fields = fieldRecs(@typeInfo(Desc).@"struct");
        const struct_fields = fieldRecs(@typeInfo(T).@"struct");

        var out: [desc_fields.len + oneofMembers(Desc, struct_fields)]Info = undefined;
        var n: usize = 0;
        var oneof_groups: usize = 0;

        for (struct_fields) |sf| {
            if (sf.type == Unknown) {
                // The unknown-field sink: not a schema field.
                if (@hasField(Desc, sf.name))
                    @compileError("protobuf: " ++ typeName(T) ++ "." ++ sf.name ++
                        " is the Unknown sink and must not appear in pb_fields");
                continue;
            }
            if (!@hasField(Desc, sf.name))
                @compileError("protobuf: " ++ typeName(T) ++ "." ++ sf.name ++
                    " has no pb_fields entry (every field must be described, or be a protobuf.Unknown sink)");
            if (sf.default_value_ptr == null)
                @compileError("protobuf: " ++ typeName(T) ++ "." ++ sf.name ++
                    " needs a default value — the decoder starts from `T{}` so an absent field keeps proto3's default");

            if (@TypeOf(@field(T.pb_fields, sf.name)) == Oneof) {
                const where = "protobuf: " ++ typeName(T) ++ "." ++ sf.name;
                const ti = @typeInfo(sf.type);
                if (ti != .optional or @typeInfo(ti.optional.child) != .@"union" or
                    @typeInfo(ti.optional.child).@"union".tag_type == null)
                    @compileError(where ++ ": a oneof is a ?U with U a union(enum), got " ++ typeName(sf.type));
                const U = ti.optional.child;
                if (!@hasDecl(U, "pb_fields"))
                    @compileError(where ++ ": the oneof union " ++ typeName(U) ++ " has no `pub const pb_fields`");
                for (fieldRecs(@typeInfo(U).@"union")) |uf| {
                    if (!@hasField(@TypeOf(U.pb_fields), uf.name))
                        @compileError(where ++ ": oneof member ." ++ uf.name ++ " has no pb_fields entry");
                    const md: Field = @field(U.pb_fields, uf.name);
                    validateNumber(U, uf.name, md.number);
                    if (md.packed_encoding != null)
                        @compileError(where ++ ": oneof member ." ++ uf.name ++ " is singular and cannot be packed");
                    checkElem(where ++ "." ++ uf.name, uf.type, md.kind);
                    out[n] = .{
                        .name = uf.name,
                        .number = md.number,
                        .kind = md.kind,
                        .card = .oneof,
                        .is_packed = false,
                        .Elem = uf.type,
                        .boxed = false,
                        .oneof_field = sf.name,
                        .json_name = md.json_name,
                    };
                    n += 1;
                }
                oneof_groups += 1;
                continue;
            }
            const desc: Field = @field(T.pb_fields, sf.name);
            validateNumber(T, sf.name, desc.number);
            const shape = classify(T, sf.name, sf.type, desc.kind);

            out[n] = .{
                .name = sf.name,
                .number = desc.number,
                .kind = desc.kind,
                .card = shape.card,
                .is_packed = shape.card == .repeated and desc.kind.packable() and
                    (desc.packed_encoding orelse true),
                .Elem = shape.Elem,
                .boxed = shape.boxed,
                .json_name = desc.json_name,
            };
            if (desc.packed_encoding != null and !desc.kind.packable())
                @compileError("protobuf: " ++ typeName(T) ++ "." ++ sf.name ++
                    " is length-delimited and can never be packed");
            n += 1;
        }

        if (isMapEntry(T)) {
            if (n != 2 or out[0].number + out[1].number != 3 or out[0].number * out[1].number != 2 or
                out[0].card != .singular or out[1].card != .singular)
                @compileError("protobuf: map entry " ++ typeName(T) ++ " must have exactly singular key = 1 and value = 2");
        }

        if (n - oneofMembersCount(out[0..n]) + oneof_groups != desc_fields.len) {
            // Some pb_fields entry names a field that does not exist.
            for (desc_fields) |df| {
                if (!@hasField(T, df.name))
                    @compileError("protobuf: pb_fields entry ." ++ df.name ++
                        " does not name a field of " ++ typeName(T));
            }
            @compileError("protobuf: pb_fields/field count mismatch on " ++ typeName(T));
        }

        // Duplicate field numbers make one of the two silently unreachable.
        for (out[0..n], 0..) |a, i| for (out[i + 1 .. n]) |b| {
            if (a.number == b.number)
                @compileError("protobuf: " ++ typeName(T) ++ " reuses field number " ++
                    numStr(a.number) ++ " for ." ++ a.name ++ " and ." ++ b.name);
        };

        const frozen = out[0..n].*;
        return &frozen;
    }
}

fn oneofMembersCount(comptime list: []const Info) usize {
    var k: usize = 0;
    for (list) |i| {
        if (i.card == .oneof) k += 1;
    }
    return k;
}

fn numStr(comptime n: u32) []const u8 {
    return std.fmt.comptimePrint("{d}", .{n});
}

fn validateNumber(comptime T: type, comptime name: []const u8, comptime number: u32) void {
    if (number == 0)
        @compileError("protobuf: " ++ typeName(T) ++ "." ++ name ++ " field number 0 is reserved");
    if (number > 536_870_911) // 2^29 - 1
        @compileError("protobuf: " ++ typeName(T) ++ "." ++ name ++ " field number exceeds 2^29-1");
    if (number >= 19_000 and number <= 19_999)
        @compileError("protobuf: " ++ typeName(T) ++ "." ++ name ++
            " field number is in the implementation-reserved range 19000-19999");
}

const Shape = struct { card: Cardinality, Elem: type, boxed: bool };

fn classify(
    comptime T: type,
    comptime name: []const u8,
    comptime FieldType: type,
    comptime kind: Kind,
) Shape {
    const where = "protobuf: " ++ typeName(T) ++ "." ++ name;

    // ?X — explicit presence, or a boxed submessage.
    if (@typeInfo(FieldType) == .optional) {
        const Child = @typeInfo(FieldType).optional.child;
        if (kind == .message) {
            const ci = @typeInfo(Child);
            if (ci == .pointer and ci.pointer.size == .one) {
                checkElem(where, ci.pointer.child, kind);
                return .{ .card = .optional, .Elem = ci.pointer.child, .boxed = true };
            }
        }
        if (isSlice(Child) and !isByteSlice(Child))
            @compileError(where ++ ": optional repeated is not a protobuf shape — use []const T alone");
        checkElem(where, Child, kind);
        return .{ .card = .optional, .Elem = Child, .boxed = false };
    }

    if (kind == .string or kind == .bytes) {
        if (isByteSlice(FieldType))
            return .{ .card = .singular, .Elem = []const u8, .boxed = false };
        if (isSlice(FieldType) and isByteSlice(@typeInfo(FieldType).pointer.child))
            return .{ .card = .repeated, .Elem = []const u8, .boxed = false };
        @compileError(where ++ ": kind ." ++ @tagName(kind) ++
            " wants []const u8 (singular) or []const []const u8 (repeated), got " ++ typeName(FieldType));
    }

    if (isSlice(FieldType)) {
        const Child = @typeInfo(FieldType).pointer.child;
        checkElem(where, Child, kind);
        return .{ .card = .repeated, .Elem = Child, .boxed = false };
    }

    // A map entry's message value is held by value: the entry always carries
    // one on the wire, and an absent one reads as the empty message.
    if (kind == .message and isMapEntry(T)) {
        checkElem(where, FieldType, kind);
        return .{ .card = .singular, .Elem = FieldType, .boxed = false };
    }

    if (kind == .message)
        @compileError(where ++ ": a singular message has explicit presence in proto3 — declare it ?" ++
            typeName(FieldType) ++ " (or ?*const " ++ typeName(FieldType) ++ " to recurse)");

    checkElem(where, FieldType, kind);
    return .{ .card = .singular, .Elem = FieldType, .boxed = false };
}

fn isSlice(comptime T: type) bool {
    const ti = @typeInfo(T);
    return ti == .pointer and ti.pointer.size == .slice;
}

fn isByteSlice(comptime T: type) bool {
    return isSlice(T) and @typeInfo(T).pointer.child == u8;
}

/// The proto type fixes the Zig element type; a mismatch is a compile error,
/// which is the whole reason the descriptor does not also restate the type.
fn checkElem(comptime where: []const u8, comptime E: type, comptime kind: Kind) void {
    const want: ?type = switch (kind) {
        .int32, .sint32, .sfixed32 => i32,
        .int64, .sint64, .sfixed64 => i64,
        .uint32, .fixed32 => u32,
        .uint64, .fixed64 => u64,
        .bool => bool,
        .float => f32,
        .double => f64,
        .string, .bytes => []const u8,
        .@"enum", .message => null,
    };
    if (want) |W| {
        if (E != W)
            @compileError(where ++ ": kind ." ++ @tagName(kind) ++ " wants " ++ typeName(W) ++
                ", got " ++ typeName(E));
        return;
    }
    switch (kind) {
        .@"enum" => {
            if (@typeInfo(E) != .@"enum")
                @compileError(where ++ ": kind .enum wants an enum type, got " ++ typeName(E));
            // A protobuf enum is exactly an int32 on the wire, including its
            // negative range, so the Zig tag type must say so rather than
            // leaving the width to Zig's default (u1 for a two-value enum).
            // Non-exhaustive `enum(i32) { …, _ }` is the recommended form:
            // proto3 enums are open, and only a non-exhaustive enum can hold
            // a value added by a newer peer.
            if (@typeInfo(E).@"enum".tag_type != i32)
                @compileError(where ++ ": a protobuf enum is an int32 — declare " ++
                    typeName(E) ++ " as `enum(i32) { …, _ }`");
        },
        .message => {
            if (!isMessage(E))
                @compileError(where ++ ": kind .message wants a struct with pb_fields, got " ++ typeName(E));
        },
        else => unreachable,
    }
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

const Sample = struct {
    a: i32 = 0,
    b: ?u64 = null,
    c: []const u8 = "",
    d: []const []const u8 = &.{},
    e: []const i32 = &.{},
    f: []const i32 = &.{},
    unknown: Unknown = .empty,

    pub const pb_fields = .{
        .a = Field{ .number = 1, .kind = .int32 },
        .b = Field{ .number = 2, .kind = .uint64 },
        .c = Field{ .number = 3, .kind = .string },
        .d = Field{ .number = 4, .kind = .string },
        .e = Field{ .number = 5, .kind = .int32 },
        .f = Field{ .number = 6, .kind = .int32, .packed_encoding = false },
    };
};

test "derivation: cardinality comes from the Zig type, not the descriptor" {
    const t = comptime infos(Sample);
    try testing.expectEqual(@as(usize, 6), t.len);

    try testing.expectEqual(Cardinality.singular, t[0].card);
    try testing.expectEqual(Cardinality.optional, t[1].card);
    try testing.expectEqual(Cardinality.singular, t[2].card); // []const u8 + .string
    try testing.expectEqual(Cardinality.repeated, t[3].card); // []const []const u8
    try testing.expectEqual(Cardinality.repeated, t[4].card);

    // The Unknown sink is not a schema field.
    inline for (t) |i| try testing.expect(!std.mem.eql(u8, i.name, "unknown"));
}

test "derivation: proto3 packs repeated scalars by default, never length-delimited" {
    const t = comptime infos(Sample);
    try testing.expect(t[4].is_packed); // repeated int32 -> packed
    try testing.expect(!t[5].is_packed); // explicit opt-out
    try testing.expect(!t[3].is_packed); // repeated string is never packed
    try testing.expect(!t[0].is_packed); // not repeated at all
}

test "kind: wire type mapping matches the encoding spec" {
    try testing.expectEqual(@import("wire.zig").WireType.varint, Kind.sint64.wireType());
    try testing.expectEqual(@import("wire.zig").WireType.varint, Kind.bool.wireType());
    try testing.expectEqual(@import("wire.zig").WireType.i64, Kind.double.wireType());
    try testing.expectEqual(@import("wire.zig").WireType.i32, Kind.float.wireType());
    try testing.expectEqual(@import("wire.zig").WireType.i32, Kind.sfixed32.wireType());
    try testing.expectEqual(@import("wire.zig").WireType.len, Kind.bytes.wireType());
    try testing.expect(Kind.@"enum".packable());
    try testing.expect(!Kind.message.packable());
}
