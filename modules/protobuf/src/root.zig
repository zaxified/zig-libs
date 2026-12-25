// SPDX-License-Identifier: MIT
//! protobuf — Protocol Buffers (proto3): the **wire format**, the canonical
//! **JSON mapping** and the **text format**, encode and decode, with the schema derived at comptime
//! from ordinary Zig structs.
//!
//! There is no `.proto` compiler and no generated code here: a message is a
//! plain struct that declares `pub const pb_fields`, and the codec is
//! specialised from `@typeInfo` at compile time. The descriptor names the
//! proto type (`.int32`, `.sint64`, `.string`, `.message`, …) and the Zig
//! type carries the cardinality — `T` implicit presence, `?T` explicit
//! presence, `[]const T` repeated.
//!
//! ```zig
//! const protobuf = @import("protobuf");
//!
//! const Point = struct {
//!     x: i32 = 0,
//!     y: i32 = 0,
//!     label: []const u8 = "",
//!     pub const pb_fields = .{
//!         .x     = protobuf.Field{ .number = 1, .kind = .sint32 },
//!         .y     = protobuf.Field{ .number = 2, .kind = .sint32 },
//!         .label = protobuf.Field{ .number = 3, .kind = .string },
//!     };
//! };
//!
//! const bytes = try protobuf.encodeAlloc(gpa, Point{ .x = -3, .y = 7 }, .{});
//! defer gpa.free(bytes);
//!
//! var decoded = try protobuf.decode(Point, gpa, bytes, .{});
//! defer decoded.deinit();
//! ```
//!
//! Untrusted input is the design centre: every length-delimited field's
//! declared length is validated against the bytes actually remaining before
//! it can size an allocation or bound a loop, and embedded-message nesting
//! is capped (`DecodeOptions.max_depth`). See SPEC.md for the threat model
//! and for what is deliberately not implemented (groups, proto2 extensions,
//! `.proto` code generation). `oneof` (a Zig tagged union),
//! `map<K, V>` (`MapEntry`) and the well-known types (`wkt`) are supported.
//! `json` reads and writes the same messages as ProtoJSON, `text` in the text
//! format.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Protocol Buffers (proto3) codec: wire format, canonical JSON mapping and text format — schema derived at comptime from Zig structs (oneof, map, well-known types incl. Any/Struct), no `.proto` compiler; untrusted-input hardened.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "protocolbuffers/protobuf (C++/Python reference implementation) + the published wire-format spec",
    .deps = .{}, // std only
};

const schema = @import("schema.zig");
const wire_mod = @import("wire.zig");
const encode_mod = @import("encode.zig");
const decode_mod = @import("decode.zig");

// ── schema ──────────────────────────────────────────────────────────────────

/// A field descriptor, written in a message's `pb_fields`.
pub const Field = schema.Field;
/// The proto type of a field (`.int32`, `.sint64`, `.string`, …).
pub const Kind = schema.Kind;
/// Sink for fields the decoder did not recognise: declare one field of this
/// type in a message struct and unknown fields survive a round trip.
pub const Unknown = schema.Unknown;
/// Derived field table — exposed for tooling/introspection, comptime-only.
pub const infos = schema.infos;
/// `pb_fields` entry for a `oneof` group (`?U`, `U` a `union(enum)` with its
/// own `pb_fields`); `Oneof` is its type.
pub const oneof = schema.oneof;
pub const Oneof = schema.Oneof;
/// The entry message of a `map<K, V>` field (`[]const MapEntry(..)`, kind
/// `.message`).
pub const MapEntry = schema.MapEntry;
pub const isMapEntry = schema.isMapEntry;
/// Sort a map's entries by key — the reference's deterministic order.
pub const sortMap = decode_mod.sortMap;

/// Well-known types: Timestamp, Duration, Empty, wrappers, FieldMask, Any,
/// Struct/Value/ListValue/NullValue.
pub const wkt = @import("wkt.zig");

// ── wire primitives ─────────────────────────────────────────────────────────

/// Varints, zigzag, tags and the bounds-checked cursor. Useful on its own
/// for hand-rolling a frame that embeds protobuf (gRPC length prefixes,
/// custom envelopes).
pub const wire = wire_mod;

// ── encode ──────────────────────────────────────────────────────────────────

pub const EncodeOptions = encode_mod.Options;
pub const EncodeError = encode_mod.Error;
/// Wire length of `value`, without encoding it.
pub const encodedSize = encode_mod.encodedSize;
/// Encode into a caller-supplied buffer. No allocation.
pub const encodeInto = encode_mod.encodeInto;
/// Encode into an exactly-sized, caller-owned buffer.
pub const encodeAlloc = encode_mod.encodeAlloc;

// ── decode ──────────────────────────────────────────────────────────────────

pub const DecodeOptions = decode_mod.Options;
pub const default_max_arena_bytes = decode_mod.default_max_arena_bytes;
pub const DecodeError = decode_mod.Error;
pub const Decoded = decode_mod.Decoded;
/// Decode `input` as message `T`; the result owns an arena, freed by
/// `deinit()`.
pub const decode = decode_mod.decode;

// ── JSON ────────────────────────────────────────────────────────────────────

/// The canonical proto3 JSON mapping of the same messages: `json.encode`,
/// `json.encodeAlloc`, `json.decode`.
pub const json = @import("json.zig");

// ── text format ─────────────────────────────────────────────────────────────

/// The text format ("textproto") of the same messages: `text.encode`,
/// `text.encodeAlloc`, `text.decode`.
pub const text = @import("text_format.zig");

// ── conformance corpus (not part of the codec API) ──────────────────────────

/// The message fixtures and case tables the interop program and the module's
/// own frozen replay share, plus the frozen record itself. Public for exactly
/// one reason: `tools/interop.zig` is a separate program and cannot `@import`
/// a path inside this module, so the one shared table has to be reachable
/// from the module root. Nothing here is part of the codec API.
pub const conformance = @import("conformance.zig");

test {
    // Every submodule's tests, explicitly — a `pub const` re-export does not
    // pull them in (CONVENTIONS.md §6.3, the dark-tests rule).
    _ = wire_mod;
    _ = schema;
    _ = encode_mod;
    _ = decode_mod;
    _ = @import("codec_test.zig");
    _ = @import("adversarial.zig");
    _ = @import("golden_test.zig");
    _ = @import("interop_replay_test.zig");
    _ = @import("wkt.zig");
    _ = @import("core_test.zig");
    _ = @import("boundary_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("json_text.zig");
    _ = @import("json.zig");
    _ = @import("json_names.zig");
    _ = @import("json_test.zig");
    _ = @import("json_fuzz_test.zig");
    _ = @import("json_replay_test.zig");
    _ = @import("text_format.zig");
    _ = @import("text_test.zig");
    _ = @import("text_fuzz_test.zig");
    _ = @import("text_replay_test.zig");
}

test "readme example round trips" {
    const Point = struct {
        x: i32 = 0,
        y: i32 = 0,
        label: []const u8 = "",
        pub const pb_fields = .{
            .x = Field{ .number = 1, .kind = .sint32 },
            .y = Field{ .number = 2, .kind = .sint32 },
            .label = Field{ .number = 3, .kind = .string },
        };
    };

    const gpa = std.testing.allocator;
    const bytes = try encodeAlloc(gpa, Point{ .x = -3, .y = 7, .label = "p" }, .{});
    defer gpa.free(bytes);

    var decoded = try decode(Point, gpa, bytes, .{});
    defer decoded.deinit();

    try std.testing.expectEqual(@as(i32, -3), decoded.value.x);
    try std.testing.expectEqual(@as(i32, 7), decoded.value.y);
    try std.testing.expectEqualStrings("p", decoded.value.label);
}
