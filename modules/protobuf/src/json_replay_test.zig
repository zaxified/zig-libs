// SPDX-License-Identifier: MIT

//! Replays, without a foreign program, what two outside judges said about the
//! JSON mapping: the official conformance suite (`testdata/suite_json.zig`, the
//! answers that passed it) and protobuf-go's protojson (`testdata/json_goldens.zig`,
//! what it reads and writes). `tools/README.md` says how both were taken.

const std = @import("std");
const pb = @import("root.zig");
const suite = @import("suite_proto3.zig");
const frozen = @import("testdata/suite_json.zig");
const go = @import("testdata/json_goldens.zig");

const T = suite.TestAllTypesProto3;
const gpa = std.testing.allocator;

test "conformance suite: every JSON case answers as it did when it passed" {
    var failed: usize = 0;
    for (frozen.cases) |case| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const agrees = switch (suite.answer(arena.allocator(), case.in, case.ignore_unknown, case.to)) {
            .ok => |got| equal(case.out, got),
            .parse_error, .serialize_error => |err| case.out == null and std.mem.eql(u8, case.refused, @errorName(err)),
        };
        if (!agrees) {
            std.debug.print("differs: {s}\n", .{case.name});
            failed += 1;
        }
    }
    try std.testing.expectEqual(0, failed);
}

/// Where this module refuses what protobuf-go takes, or takes what it refuses,
/// each on purpose (SPEC.md, "JSON mapping").
const differs = [_][]const u8{
    // Not JSON: an exponent needs a digit (RFC 8259 §6).
    "{\"optionalInt32\":1e}",
    "{\"optionalUint32\":1e}",
    "{\"optionalInt64\":1e}",
    "{\"optionalUint64\":1e}",
    "{\"optionalFixed64\":1e}",
    "{\"optionalSint32\":1e}",
    "{\"optionalInt32Wrapper\":1e}",
    "{\"optionalUint64Wrapper\":1e}",
    // One spelling for each integer key, so no key is there twice unseen.
    "{\"mapInt32Int32\":{\"01\":1}}",
    "{\"mapInt32Int32\":{\"+1\":1}}",
    "{\"mapInt32Int32\":{\"-0\":1}}",
    // A line break is not base64 (RFC 4648 §3.1).
    "{\"optionalBytes\":\"AA\\nAA\"}",
    "{\"optionalBytes\":\"AAAA\\n\"}",
    // Not RFC 3339: a comma, one digit of an hour, an offset of 24 hours.
    "{\"optionalTimestamp\":\"1970-01-01T00:00:00,1Z\"}",
    "{\"optionalTimestamp\":\"1970-01-01T0:00:00Z\"}",
    "{\"optionalTimestamp\":\"1970-01-01T00:00:00+24:00\"}",
    "{\"optionalTimestamp\":\"1970-01-01T00:00:00+00:60\"}",
    // No digit at all.
    "{\"optionalDuration\":\".s\"}",
    // `any.proto`: the URL has at least one slash.
    "{\"optionalAny\":{\"@type\":\"protobuf_test_messages.proto3.TestAllTypesProto3\"}}",
    // The one that Go refuses: null is "unset" for every field, a list too.
    "{\"repeatedValue\":null}",
};

fn isKnown(text: []const u8) bool {
    for (differs) |d| if (std.mem.eql(u8, d, text)) return true;
    return false;
}

/// The message in the wire form of this module, or null when it is refused.
fn read(a: std.mem.Allocator, text: []const u8, ignore: bool) !?[]const u8 {
    const m = pb.json.decode(T, a, text, .{ .ignore_unknown = ignore, .any_types = &suite.any_types }) catch |err| return switch (err) {
        error.OutOfMemory => err,
        else => null,
    };
    return try pb.encodeAlloc(a, oneNaN(m.value), .{ .max_depth = 255 });
}

/// protobuf-go's NaN has another payload than Zig's; JSON has only one NaN.
fn oneNaN(m: T) T {
    var out = m;
    if (std.math.isNan(out.optional_double)) out.optional_double = std.math.nan(f64);
    if (std.math.isNan(out.optional_float)) out.optional_float = std.math.nan(f32);
    if (out.optional_double_wrapper) |*b| {
        if (std.math.isNan(b.value)) b.value = std.math.nan(f64);
    }
    return out;
}

/// protobuf-go's wire bytes in this module's field order.
fn normal(a: std.mem.Allocator, wire: ?[]const u8) !?[]const u8 {
    const m = try pb.decode(T, a, wire orelse return null, .{});
    return try pb.encodeAlloc(a, oneNaN(m.value), .{});
}

fn equal(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

test "protojson: reads the same documents as the same messages" {
    var failed: usize = 0;
    for (go.reads) |case| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const strict = equal(try normal(a, case.wire), try read(a, case.text, false));
        const loose = equal(try normal(a, case.wire orelse case.ignored), try read(a, case.text, true));
        if ((strict and loose) == isKnown(case.text)) {
            const verdict = if (case.wire != null) "takes it" else if (case.ignored != null) "ignores it" else "refuses it";
            std.debug.print("differs (strict {}, ignoring {}; Go {s}): {s}\n", .{ !strict, !loose, verdict, case.text });
            failed += 1;
        }
    }
    try std.testing.expectEqual(0, failed);
}

test "protojson: writes the same text under every option" {
    for (go.writes) |case| {
        var m = try pb.decode(T, gpa, case.wire, .{});
        defer m.deinit();
        const text = try pb.json.encodeAlloc(gpa, m.value, .{
            .unset = switch (case.unset) {
                .omit => .omit,
                .default_values => .default_values,
                .unpopulated => .unpopulated,
            },
            .use_proto_names = case.proto_names,
            .use_enum_numbers = case.enum_numbers,
            .any_types = &suite.any_types,
        });
        defer gpa.free(text);
        try std.testing.expectEqualStrings(case.text, text);
    }
}

test "protojson: writes every float the same way" {
    var buf: [400]u8 = undefined;
    for (go.doubles) |case| {
        var w: std.Io.Writer = .fixed(&buf);
        try pb.json.encode(&w, gpa, pb.wkt.DoubleValue{ .value = @bitCast(case.bits) }, .{});
        try std.testing.expectEqualStrings(case.text, w.buffered());
    }
    for (go.floats) |case| {
        var w: std.Io.Writer = .fixed(&buf);
        try pb.json.encode(&w, gpa, pb.wkt.FloatValue{ .value = @bitCast(@as(u32, @intCast(case.bits))) }, .{});
        try std.testing.expectEqualStrings(case.text, w.buffered());
    }
}

test "json: the default depth holds for a message of 150 fields" {
    // Every level is a stack frame with room for the whole message.
    const levels = 64;
    const text = comptime blk: {
        var s: []const u8 = "{}";
        for (1..levels) |_| s = "{\"recursiveMessage\":" ++ s ++ "}";
        break :blk s;
    };
    var m = try pb.json.decode(T, gpa, text, .{});
    defer m.deinit();
    const back = try pb.json.encodeAlloc(gpa, m.value, .{});
    defer gpa.free(back);
    try std.testing.expectEqualStrings(text, back);
}
