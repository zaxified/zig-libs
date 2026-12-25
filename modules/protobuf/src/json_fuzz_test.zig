// SPDX-License-Identifier: MIT
//! Deterministic-PRNG harness for the JSON mapping. Three kinds of input:
//!
//!   - a random message of `json_test.zig` (every field kind, map, oneof and
//!     well-known type, generated from the field table), written with random
//!     options and read back: the same message, bit for bit;
//!   - the wire bytes of such a message, damaged: what the wire decoder accepts
//!     and JSON can write must come back from JSON as the same message;
//!   - the JSON of such a message, damaged with aim at its structure (a token
//!     changed, dropped, doubled, a piece copied elsewhere, a byte flipped, the
//!     end cut off): refused, or accepted and then a fixed point.
//!
//! In all three: no crash, no hang, no leak, and what `encode` writes `decode`
//! with the same limits reads.
//!
//! Driver: `PROTOBUF_JSON_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver).
//! 300 seeds also run in every ordinary test run.

const std = @import("std");
const pb = @import("root.zig");
const json = pb.json;
const wkt = pb.wkt;
const jt = @import("json_test.zig");
const names = @import("json_names.zig");
const fuzz_driver = @import("testkit").fuzz.driver;
const hit = fuzz_driver.hit;

const Allocator = std.mem.Allocator;

const strings = [_][]const u8{ "", "a", "\"\\/\n\x00", "\u{e9}\u{1f600}", "null", "@type", "1e3", "\u{2028}\x7f" };

fn genScalar(comptime kind: pb.Kind, comptime E: type, comptime S: type, src: *S, a: Allocator) !E {
    return switch (kind) {
        .bool => src.value(bool),
        .string => strings[src.index(strings.len)],
        .bytes => blk: {
            const b = try a.alloc(u8, src.valueRangeAtMost(u8, 0, 5));
            src.bytes(b);
            break :blk b;
        },
        .float, .double => blk: {
            const Bits = @Int(.unsigned, @bitSizeOf(E));
            const v: E = switch (src.valueRangeAtMost(u8, 0, 3)) {
                0 => @bitCast(src.value(Bits)),
                1 => @floatFromInt(src.value(i32)),
                2 => -0.0,
                else => std.math.inf(E),
            };
            // One NaN only: JSON does not carry the others apart.
            break :blk if (std.math.isNan(v)) std.math.nan(E) else v;
        },
        .@"enum" => if (E == wkt.NullValue)
            .null_value
        else if (@typeInfo(E).@"enum".mode == .exhaustive)
            std.enums.values(E)[src.index(std.enums.values(E).len)]
        else
            @fromBackingInt(@intCast(src.valueRangeAtMost(i32, -6, 3))),
        .message => comptime unreachable,
        else => switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => src.value(E),
            1 => std.math.maxInt(E),
            2 => std.math.minInt(E),
            else => 1,
        },
    };
}

fn genElem(comptime kind: pb.Kind, comptime E: type, comptime S: type, src: *S, a: Allocator, depth: u8) !E {
    if (kind == .message) return gen(E, S, src, a, depth + 1);
    return genScalar(kind, E, S, src, a);
}

const GenError = Allocator.Error || pb.EncodeError;

pub fn gen(comptime T: type, comptime S: type, src: *S, a: Allocator, depth: u8) GenError!T {
    var v: T = .{};
    switch (comptime names.formOf(T)) {
        .timestamp => return .{ .seconds = src.valueRangeAtMost(i64, T.min_seconds, T.max_seconds), .nanos = genNanos(S, src) },
        .duration => {
            const negative = src.value(bool);
            const s = src.valueRangeAtMost(i64, 0, if (src.value(bool)) 2 else T.max_seconds);
            const n = genNanos(S, src);
            return .{ .seconds = if (negative) -s else s, .nanos = if (negative) -n else n };
        },
        .field_mask => {
            const all = [_][]const u8{ "a", "foo_bar", "a.b_c", "_x", "z9" };
            const n = src.index(all.len + 1);
            return .{ .paths = all[all.len - n ..] };
        },
        .value => {
            v.kind = switch (src.valueRangeAtMost(u8, 0, if (depth < 4) 5 else 3)) {
                0 => .{ .null_value = .null_value },
                1 => .{ .number_value = @floatFromInt(src.value(i32)) },
                2 => .{ .string_value = strings[src.index(strings.len)] },
                3 => .{ .bool_value = src.value(bool) },
                4 => .{ .struct_value = try gen(wkt.Struct, S, src, a, depth + 1) },
                else => .{ .list_value = try gen(wkt.ListValue, S, src, a, depth + 1) },
            };
            return v;
        },
        .any => {
            switch (src.valueRangeAtMost(u8, 0, 3)) {
                0 => {},
                1 => v = .{ .type_url = "x/t.Leaf", .value = try pb.encodeAlloc(a, try gen(jt.Leaf, S, src, a, depth + 1), .{}) },
                2 => v = .{ .type_url = "type.googleapis.com/google.protobuf.Timestamp", .value = try pb.encodeAlloc(a, try gen(wkt.Timestamp, S, src, a, depth + 1), .{}) },
                else => if (depth < 3) {
                    v = .{ .type_url = "x/t.Tree", .value = try pb.encodeAlloc(a, try gen(jt.Tree, S, src, a, depth + 1), .{}) };
                },
            }
            return v;
        },
        .fields, .@"struct", .list_value, .wrapper => {},
    }
    inline for (comptime pb.infos(T)) |info| {
        const there = src.valueRangeAtMost(u8, 0, 3) == 0 and (info.kind != .message or depth < 4);
        switch (info.card) {
            .singular => if (there) {
                @field(v, info.name) = try genElem(info.kind, info.Elem, S, src, a, depth);
            },
            .optional => if (there) {
                const e = try genElem(info.kind, info.Elem, S, src, a, depth);
                if (info.boxed) {
                    const p = try a.create(info.Elem);
                    p.* = e;
                    @field(v, info.name) = p;
                } else @field(v, info.name) = e;
            },
            .oneof => if (there and @field(v, info.oneof_field) == null) {
                const U = @typeInfo(@FieldType(T, info.oneof_field)).optional.child;
                @field(v, info.oneof_field) = @unionInit(U, info.name, try genElem(info.kind, info.Elem, S, src, a, depth));
            },
            .repeated => if (there) {
                const is_map = comptime pb.isMapEntry(info.Elem);
                const items = try a.alloc(info.Elem, src.valueRangeAtMost(u8, 0, 2));
                for (items, 0..) |*item, i| {
                    if (is_map) {
                        const val = comptime names.entryField(info.Elem, 2);
                        item.* = .{ .key = key(@FieldType(info.Elem, "key"), i) };
                        item.value = try genElem(val.kind, val.Elem, S, src, a, depth);
                    } else item.* = try genElem(info.kind, info.Elem, S, src, a, depth);
                }
                @field(v, info.name) = items;
            },
        }
    }
    return v;
}

fn genNanos(comptime S: type, src: *S) i32 {
    return switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => 0,
        1 => src.valueRangeAtMost(i32, 0, 999) * 1_000_000,
        2 => src.valueRangeAtMost(i32, 0, 999_999) * 1000,
        else => src.valueRangeAtMost(i32, 0, 999_999_999),
    };
}

/// Distinct keys, not in order.
fn key(comptime K: type, i: usize) K {
    return switch (K) {
        []const u8 => ([_][]const u8{ "k\"", "" })[i],
        bool => i == 0,
        else => if (i == 0) std.math.maxInt(K) else 0,
    };
}

const Options = struct { encode: json.EncodeOptions, decode: json.DecodeOptions };

fn genOptions(comptime S: type, src: *S) Options {
    const max_depth: u8 = ([_]u8{ 2, 5, 64, 64 })[src.index(4)];
    return .{
        .encode = .{
            .unset = @fromBackingInt(@intCast(src.valueRangeAtMost(u8, 0, 2))),
            .use_proto_names = src.value(bool),
            .use_enum_numbers = src.value(bool),
            .indent = if (src.value(bool)) " " else "",
            .max_depth = max_depth,
            .any_types = &jt.any_types,
        },
        .decode = .{
            .ignore_unknown = src.value(bool),
            .copy_strings = src.value(bool),
            .max_depth = max_depth,
            .any_types = &jt.any_types,
        },
    };
}

/// `v` through JSON and back. `false`: JSON cannot hold it.
fn checkValue(comptime T: type, gpa: Allocator, v: T, o: Options, exact: bool) !bool {
    const text = json.encodeAlloc(gpa, v, o.encode) catch |err| {
        if (err == error.DepthExceeded) {
            hit("json-depth");
            return true;
        }
        return false;
    };
    defer gpa.free(text);
    var back = json.decode(T, gpa, text, o.decode) catch |err| {
        std.debug.print("{t}: {s}\n", .{ err, text });
        return error.OwnOutputRefused;
    };
    defer back.deinit();
    const again = try json.encodeAlloc(gpa, back.value, o.encode);
    defer gpa.free(again);
    if (!std.mem.eql(u8, text, again)) {
        std.debug.print("{s}\n{s}\n", .{ text, again });
        return error.NotAFixedPoint;
    }
    // `unpopulated` writes null for an unset `Value`, which reads as a null.
    if (exact and o.encode.unset != .unpopulated) {
        const want = try pb.encodeAlloc(gpa, v, .{ .max_depth = 255 });
        defer gpa.free(want);
        const got = try pb.encodeAlloc(gpa, back.value, .{ .max_depth = 255 });
        defer gpa.free(got);
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("{s}\n", .{text});
            return error.MessageChanged;
        }
        hit("json-exact");
    }
    return true;
}

/// Change `buf[0..len]`; the result may be longer, up to `buf.len`.
fn damageText(comptime S: type, src: *S, buf: []u8, start_len: usize) []const u8 {
    var len = start_len;
    const structural = "{}[]:,\"\\0-.e n";
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        if (len == 0) break;
        const at = src.index(len);
        switch (src.valueRangeAtMost(u8, 0, 6)) {
            0 => buf[at] = structural[src.index(structural.len)],
            1 => buf[at] ^= src.valueRangeAtMost(u8, 1, 255),
            2 => len = at,
            3 => { // a piece dropped
                const n = @min(src.valueRangeAtMost(u8, 1, 8), len - at);
                std.mem.copyForwards(u8, buf[at .. len - n], buf[at + n .. len]);
                len -= n;
            },
            4, 5 => { // a member copied: from a quote to the next comma
                const from = std.mem.findScalarPos(u8, buf[0..len], at, '"') orelse continue;
                const to = std.mem.findScalarPos(u8, buf[0..len], from, ',') orelse continue;
                const n = to + 1 - from;
                if (len + n > buf.len) continue;
                std.mem.copyBackwards(u8, buf[from + n .. len + n], buf[from..len]);
                len += n;
                hit("json-doubled");
            },
            else => { // one digit more
                if (len == buf.len) continue;
                std.mem.copyBackwards(u8, buf[at + 1 .. len + 1], buf[at..len]);
                buf[at] = '9';
                len += 1;
            },
        }
    }
    return buf[0..len];
}

fn one(comptime T: type, comptime S: type, src: *S, gpa: Allocator, a: Allocator) !void {
    const o = genOptions(S, src);
    const v = try gen(T, S, src, a, 0);
    switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => if (!try checkValue(T, gpa, v, o, true)) return error.ValidMessageRefused,
        1 => {
            const bytes = try pb.encodeAlloc(a, v, .{});
            for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
                if (bytes.len > 0) bytes[src.index(bytes.len)] ^= @as(u8, 1) << src.valueRangeAtMost(u3, 0, 7);
            }
            var d = pb.decode(T, gpa, bytes, .{}) catch return;
            defer d.deinit();
            // A `NullValue` other than 0 is `null` in JSON like the one that has
            // a name, and comes back as that one: 0, which is not written.
            if (T == jt.Known and d.value.nothing != .null_value) return hit("json-odd-null");
            // A NaN, or an `Any` whose payload was not canonical, is not kept
            // to the bit; the JSON of both is the same.
            if (try checkValue(T, gpa, d.value, o, false)) hit("json-from-wire") else hit("json-unwritable");
        },
        else => {
            const text = json.encodeAlloc(a, v, o.encode) catch return;
            const buf = try a.alloc(u8, text.len + 256);
            @memcpy(buf[0..text.len], text);
            const damaged = damageText(S, src, buf, text.len);
            var diag: json.Diagnostics = .{};
            var decode_options = o.decode;
            decode_options.diagnostics = &diag;
            var d = json.decode(T, gpa, damaged, decode_options) catch |err| {
                if (diag.offset > damaged.len) return error.OffsetOutside;
                switch (err) {
                    error.InvalidJson => hit("json-syntax"),
                    error.DuplicateField, error.DuplicateKey, error.OneofConflict => hit("json-duplicate"),
                    else => hit("json-refused"),
                }
                return;
            };
            defer d.deinit();
            hit("json-accepted");
            if (!try checkValue(T, gpa, d.value, o, true)) return error.AcceptedButUnwritable;
        },
    }
}

fn harness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => try one(jt.Scalars, S, src, gpa, arena.allocator()),
        1 => try one(jt.Tree, S, src, gpa, arena.allocator()),
        2 => try one(jt.Known, S, src, gpa, arena.allocator()),
        else => try one(wkt.Value, S, src, gpa, arena.allocator()),
    }
}

test "fuzz driver: PROTOBUF_JSON_FUZZ" {
    try fuzz_driver.run(harness, .{ .prefix = "PROTOBUF_JSON_FUZZ", .name = "protobuf-json" });
}

test "json fuzz harness: 300 seeds in every test run" {
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        harness(fuzz_driver.Rng, &rng, std.testing.allocator) catch |e| {
            std.debug.print("seed {d}: {t}\n", .{ seed, e });
            return e;
        };
    }
}
