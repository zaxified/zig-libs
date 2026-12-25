// SPDX-License-Identifier: MIT

//! Replays, without a foreign program, what two outside judges said about the
//! text format: the official conformance suite (`testdata/suite_text.zig`, the
//! answers that passed it) and protobuf-go's prototext
//! (`testdata/text_goldens.zig`, what it reads). `tools/README.md` says how both
//! were taken.

const std = @import("std");
const pb = @import("root.zig");
const suite = @import("suite_proto3.zig");
const frozen = @import("testdata/suite_text.zig");
const go = @import("testdata/text_goldens.zig");

const T = suite.TestAllTypesProto3;
const gpa = std.testing.allocator;

test "conformance suite: every text format case answers as it did when it passed" {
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
/// each on purpose (SPEC.md, "Text format").
const differs = [_][]const u8{
    // An octal integer is not a float (the page; the suite's FloatFieldNoOctal).
    "optional_float: 007",
    "optional_float: 00",
    "optional_float: 017777777777",
    "optional_float: 020000000000",
    "optional_double: 007",
    "optional_double: 00",
    "optional_double: 017777777777",
    "optional_double: 020000000000",
    // The same NaN with another payload: Go's has the low bit set.
    "optional_double: nan",
    "optional_double: NaN",
    // With `ignore_unknown` an unknown enum name is skipped, as in `json`.
    "optional_aliased_enum: baz",
    "optional_aliased_enum: true",
    "optional_nested_enum: NOPE",
    "repeated_nested_enum: [NOPE]",
    // A name in brackets without `/` is an extension's, not an Any's (the page).
    "optional_any: { [protobuf_test_messages.proto3.TestAllTypesProto3] {} }",
    "optional_any { [protobuf_test_messages.proto3.TestAllTypesProto3] {} }",
    // protobuf-go does not consume an unknown field of an Any it discards.
    "optional_any: { nope: 1 }",
    "optional_any { nope: 1 }",
    // White space by the page.
    "\x0b\x0c",
    // A skipped or reserved scalar needs its `:` like any other.
    "nope 1",
    "nope [1]",
    "reserved_field 1",
};

test "protobuf-go: the same verdict and the same message, but for the listed documents" {
    var failed: usize = 0;
    var seen: usize = 0;
    for (go.reads) |case| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var agrees = true;
        for ([_]bool{ false, true }) |ignore_unknown| {
            const want = if (ignore_unknown) case.ignored orelse case.wire else case.wire;
            const got: ?[]const u8 = if (pb.text.decode(T, a, case.text, .{ .ignore_unknown = ignore_unknown, .any_types = &suite.text_any_types })) |d|
                try pb.encodeAlloc(a, d.value, .{ .max_depth = 255 })
            else |_|
                null;
            if (!equal(want, got)) agrees = false;
        }
        const listed = for (differs) |d| {
            if (std.mem.eql(u8, d, case.text)) break true;
        } else false;
        if (listed) seen += 1;
        if (agrees == listed) {
            std.debug.print("{s}: \"{f}\"\n", .{ if (listed) "no longer differs" else "differs", std.zig.fmtString(case.text) });
            failed += 1;
        }
    }
    try std.testing.expectEqual(0, failed);
    try std.testing.expectEqual(differs.len, seen);
}

fn equal(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return (a == null) == (b == null);
    return std.mem.eql(u8, a.?, b.?);
}
