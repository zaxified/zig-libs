// SPDX-License-Identifier: MIT

//! Boundary and mismatch cases the whole-module mutation run (2026-12-16)
//! showed no other test pinned. Every expected value is derived by hand from
//! the encoding specification (protobuf.dev "Encoding") or from the module's
//! own documented option semantics, never from what the codec prints.

const std = @import("std");
const testing = std.testing;
const pb = @import("root.zig");
const ct = @import("codec_test.zig");
const core = @import("core_test.zig");

// ── enums are int32 on the wire, negatives included ─────────────────────────

test "enum: a negative value is the ten-byte sign-extended varint, both ways" {
    const gpa = testing.allocator;
    // Field 8 (`Wide.color`), wire type 0: tag (8 << 3) | 0 = 0x40. The spec
    // encodes an enum exactly like int32, so -1 is ff*9 01 and -2 is fe ff*8 01.
    const minus_one = [_]u8{ 0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    const minus_two = [_]u8{ 0x40, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };

    const a = try pb.encodeAlloc(gpa, ct.Wide{ .color = @as(ct.Color, @fromBackingInt(-1)) }, .{});
    defer gpa.free(a);
    try testing.expectEqualSlices(u8, &minus_one, a);
    const b = try pb.encodeAlloc(gpa, ct.Wide{ .color = @as(ct.Color, @fromBackingInt(-2)) }, .{});
    defer gpa.free(b);
    try testing.expectEqualSlices(u8, &minus_two, b);

    var d = try pb.decode(ct.Wide, gpa, &minus_two, .{});
    defer d.deinit();
    try testing.expectEqual(@as(i32, -2), @backingInt(d.value.color));
}

// ── decoding scalars read from over-wide or non-minimal varints ─────────────

test "bool: any non-zero varint is true, whatever its low bit" {
    const gpa = testing.allocator;
    // Field 7 (`Wide.b`), tag 0x38. 02 has a clear low bit; 2^63 (80*9 01)
    // has all of its low 63 bits clear. The reference reads both as true.
    const two = [_]u8{ 0x38, 0x02 };
    const big = [_]u8{ 0x38, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    for ([_][]const u8{ &two, &big }) |input| {
        var d = try pb.decode(ct.Wide, gpa, input, .{});
        defer d.deinit();
        try testing.expect(d.value.b);
    }
}

test "uint32: a varint wider than 32 bits is truncated to its low 32 bits" {
    const gpa = testing.allocator;
    // Field 3 (`Wide.u32_`), tag 0x18. 2^33 + 5 as a varint: low 7 bits 5
    // with the continuation bit (85), three all-zero groups (80 80 80), then
    // 2^33 >> 28 = 0x20. The reference masks to 32 bits and reads 5.
    const input = [_]u8{ 0x18, 0x85, 0x80, 0x80, 0x80, 0x20 };
    var d = try pb.decode(ct.Wide, gpa, &input, .{});
    defer d.deinit();
    try testing.expectEqual(@as(u32, 5), d.value.u32_);
}

// ── a wire type that does not belong to a repeated field is unknown ─────────

test "repeated int32: a fixed32 occurrence is skipped as unknown, the varint after it is read" {
    const gpa = testing.allocator;
    // `Repeated.nums` is field 1. 0d = (1 << 3) | 5 is wire type 5 (fixed32)
    // with four payload bytes; 08 07 is field 1 as one unpacked varint, 7.
    const input = [_]u8{ 0x0d, 0x01, 0x00, 0x00, 0x00, 0x08, 0x07 };
    var d = try pb.decode(ct.Repeated, gpa, &input, .{});
    defer d.deinit();
    try testing.expectEqualSlices(i32, &.{7}, d.value.nums);
}

// ── max_depth: the root counts as one level, in every nesting position ──────

test "max_depth: a repeated message element is one level below the root" {
    const gpa = testing.allocator;
    // `Repeated.inners` is field 8: 42 00 = one empty `Inner` element.
    const input = [_]u8{ 0x42, 0x00 };
    try testing.expectError(error.DepthExceeded, pb.decode(ct.Repeated, gpa, &input, .{ .max_depth = 1 }));
    var d = try pb.decode(ct.Repeated, gpa, &input, .{ .max_depth = 2 });
    defer d.deinit();
    try testing.expectEqual(@as(usize, 1), d.value.inners.len);
}

test "max_depth: a oneof message member is one level below the root" {
    const gpa = testing.allocator;
    // `core.C.choice` member `c` is field 7: 3a 00 = an empty `Sub`.
    const input = [_]u8{ 0x3a, 0x00 };
    try testing.expectError(error.DepthExceeded, pb.decode(core.C, gpa, &input, .{ .max_depth = 1 }));
    var d = try pb.decode(core.C, gpa, &input, .{ .max_depth = 2 });
    defer d.deinit();
    try testing.expect(d.value.choice.? == .c);
}

// ── bytes follow copy_strings like string does ──────────────────────────────

test "copy_strings applies to bytes fields too" {
    const gpa = testing.allocator;
    // `Wide.raw` is field 16: tag 82 01, length 3.
    const input = [_]u8{ 0x82, 0x01, 0x03, 'a', 'b', 'c' };
    var alias = try pb.decode(ct.Wide, gpa, &input, .{ .copy_strings = false });
    defer alias.deinit();
    try testing.expectEqualStrings("abc", alias.value.raw);
    try testing.expectEqual(@intFromPtr(&input[3]), @intFromPtr(alias.value.raw.ptr));

    var copy = try pb.decode(ct.Wide, gpa, &input, .{});
    defer copy.deinit();
    try testing.expectEqualStrings("abc", copy.value.raw);
    try testing.expect(@intFromPtr(&input[3]) != @intFromPtr(copy.value.raw.ptr));
}

// ── merging two occurrences of a submessage of very different sizes ─────────

test "merge: a short first occurrence and a long second one are joined, not truncated" {
    const gpa = testing.allocator;
    // `Wide.inner` is field 17 (tag 8a 01). First copy `Inner{ v: 1 }` = 08 01;
    // second copy `Inner{ note: 150 x 'b' }` = 12 96 01 (field 2, length 150,
    // the spec's own varint example) + 150 bytes = 153 bytes, length 99 01.
    // The spec: two occurrences of an embedded message are merged, so `v`
    // (set only by the first) survives and `note` (set only by the second)
    // arrives whole: v = 1, note = the 150 'b's. The second copy is longer than
    // the slack a growing list would hide (128 bytes), so a joined buffer sized
    // too small for the pair is caught.
    var input: [5 + 4 + 153]u8 = undefined;
    @memcpy(input[0..5], &[_]u8{ 0x8a, 0x01, 0x02, 0x08, 0x01 });
    @memcpy(input[5..9], &[_]u8{ 0x8a, 0x01, 0x99, 0x01 });
    @memcpy(input[9..12], &[_]u8{ 0x12, 0x96, 0x01 });
    @memset(input[12..], 'b');
    var d = try pb.decode(ct.Wide, gpa, &input, .{});
    defer d.deinit();
    try testing.expectEqual(@as(i32, 1), d.value.inner.?.v);
    try testing.expectEqual(@as(usize, 150), d.value.inner.?.note.len);
    for (d.value.inner.?.note) |ch| try testing.expectEqual(@as(u8, 'b'), ch);
}

// ── negative zero is not the default ────────────────────────────────────────

test "float/double: -0.0 is distinct from +0.0 and is written (proto3 language guide)" {
    const gpa = testing.allocator;
    // protobuf.dev, "Default Field Values": "If a float or double value is set
    // to +0 it will not be serialized, but -0 is considered distinct and will
    // be serialized." `Wide.d` is field 11 (double, wire type 1: tag 0x59) and
    // `Wide.f` field 14 (float, wire type 5: tag 0x75); -0.0 is the sign bit alone.
    const d_bytes = [_]u8{ 0x59, 0, 0, 0, 0, 0, 0, 0, 0x80 };
    const f_bytes = [_]u8{ 0x75, 0, 0, 0, 0x80 };

    const d = try pb.encodeAlloc(gpa, ct.Wide{ .d = -0.0 }, .{});
    defer gpa.free(d);
    try testing.expectEqualSlices(u8, &d_bytes, d);
    const f = try pb.encodeAlloc(gpa, ct.Wide{ .f = -0.0 }, .{});
    defer gpa.free(f);
    try testing.expectEqualSlices(u8, &f_bytes, f);

    // +0.0 is still the default and still absent.
    const z = try pb.encodeAlloc(gpa, ct.Wide{ .d = 0.0, .f = 0.0 }, .{});
    defer gpa.free(z);
    try testing.expectEqual(@as(usize, 0), z.len);

    // And the bytes read back with the sign bit set.
    var dd = try pb.decode(ct.Wide, gpa, &d_bytes, .{});
    defer dd.deinit();
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_0000), @as(u64, @bitCast(dd.value.d)));
    var ff = try pb.decode(ct.Wide, gpa, &f_bytes, .{});
    defer ff.deinit();
    try testing.expectEqual(@as(u32, 0x8000_0000), @as(u32, @bitCast(ff.value.f)));
}
