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
