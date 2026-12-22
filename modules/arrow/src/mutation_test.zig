// SPDX-License-Identifier: MIT

//! Tests the delta mutation audit of 2026-11-25 asked for: the checked contract
//! panics of `fb.Builder` and `ipc.writeMessage` (observed in a forked child, as a
//! panic cannot be caught in-process), the 32-bit size edges, and the saturating
//! sums of the reader over lengths no real stream could back with bytes.

const std = @import("std");
const testkit = @import("testkit");
const df = @import("dataframe");
const lz4 = @import("lz4");
const fb = @import("fb.zig");
const ipc = @import("ipc.zig");
const schema = @import("schema.zig");
const stream = @import("stream.zig");
const st = @import("stream_test.zig");

const testing = std.testing;

const Violation = enum {
    string_in_table,
    vector_in_table,
    struct_vector_in_table,
    struct_vector_ragged,
    offset_vector_in_table,
    nested_start_table,
    field_outside_table,
    end_without_start,
    finish_in_table,
    write_message_ragged_body,
};

/// Does one contract violation and returns 0 if it survived (it must not).
fn violate(v: Violation) u8 {
    const gpa = std.heap.page_allocator; // global-alloc-ok: runs in a forked child that must panic; no leak check applies
    var b = fb.Builder.init(gpa);
    switch (v) {
        .string_in_table => {
            b.startTable();
            _ = b.createString("x") catch {};
        },
        .vector_in_table => {
            b.startTable();
            _ = b.createVector(u8, "x") catch {};
        },
        .struct_vector_in_table => {
            b.startTable();
            _ = b.createStructVector("ab", 2, 1) catch {};
        },
        .struct_vector_ragged => _ = b.createStructVector("abc", 2, 1) catch {},
        .offset_vector_in_table => {
            b.startTable();
            _ = b.createOffsetVector(&.{}) catch {};
        },
        .nested_start_table => {
            b.startTable();
            b.startTable();
        },
        .field_outside_table => b.addScalarForce(0, u8, 1) catch {},
        .end_without_start => _ = b.endTable() catch {},
        .finish_in_table => {
            b.startTable();
            _ = b.finish(0) catch {};
        },
        .write_message_ragged_body => {
            var out: std.ArrayList(u8) = .empty;
            ipc.writeMessage(gpa, &out, "meta", "short") catch {};
        },
    }
    return 0;
}

test "mutation 2026-11-25: every builder and writeMessage contract violation is a panic in every mode" {
    if (!testkit.child.supported) return error.SkipZigTest;
    inline for (comptime std.enums.values(Violation)) |v| {
        const out = try testkit.child.run(violate, .{v}, .{ .limit_ms = 5000 });
        testing.expect(out == .signaled) catch |e| {
            std.debug.print("contract violation {s}: {any}\n", .{ @tagName(v), out });
            return e;
        };
    }
}

test "mutation 2026-11-25: a builder buffer at the u32 limit: the last offset that fits, and the first that does not" {
    // A buffer whose size is 2^32 - 4 bytes (front room for one offset). Only its last 4 bytes
    // are real memory; `finish` pads nothing and writes one offset there.
    var real: [16]u8 = @splat(0);
    const fake = @as([*]u8, &real)[0 .. 1 << 32];
    var ok: fb.Builder = .{ .gpa = testing.allocator, .buf = fake, .head = 4 };
    // dist = size + 4 - target = 2^32 - 1: exactly representable.
    _ = try ok.finish(1);
    var over: fb.Builder = .{ .gpa = testing.allocator, .buf = fake, .head = 4 };
    // dist = 2^32: not a wrap to 0, an error.
    try testing.expectError(error.OutOfMemory, over.finish(0));
}

test "mutation 2026-11-25: writeMessage refuses a metadata length past the 32-bit prefix before touching memory" {
    var one: [1]u8 = .{0};
    const fake: []const u8 = @as([*]const u8, &one)[0 .. 1 << 32];
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var out: std.ArrayList(u8) = .empty;
    try testing.expectError(error.OutOfMemory, ipc.writeMessage(fa.allocator(), &out, fake, ""));
    // The error is the length check's: no allocation was even tried.
    try testing.expect(!fa.has_induced_failure);
}

const huge: i64 = std.math.maxInt(i64);

test "mutation 2026-11-25: dictionary lengths no projected column reads saturate, they do not wrap" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const fields = [_]schema.Field{
        .{ .name = "x", .type = .{ .int = .{ .bits = 32, .signed = true } } },
        .{ .name = "c", .type = .utf8, .dictionary = .{ .id = 0 } },
    };
    const dict_node: ipc.FieldNode = .{ .length = huge, .null_count = 0 };
    const one: ipc.FieldNode = .{ .length = 1, .null_count = 0 };
    // Three batches of 2^63 - 1 entries of a dictionary the read never touches: 3 * (2^63 - 1) passes 2^64.
    const bytes = try st.hand(gpa, &fields, &.{
        .{ .length = huge, .dict_id = 0, .nodes = &.{dict_node}, .bufs = &.{ "", "", "" } },
        .{ .length = huge, .dict_id = 0, .delta = true, .nodes = &.{dict_node}, .bufs = &.{ "", "", "" } },
        .{ .length = huge, .dict_id = 0, .delta = true, .nodes = &.{dict_node}, .bufs = &.{ "", "", "" } },
        .{ .length = 1, .nodes = &.{ one, one }, .bufs = &.{ "", st.bytesOf(i32, &.{7}), "", st.bytesOf(i32, &.{0}) } },
    });
    defer gpa.free(bytes);
    const f = try stream.readStream(a, bytes, .{ .max_rows = 1 << 63, .max_cells = std.math.maxInt(u64), .columns = &.{.{ .name = "x" }} });
    try testing.expectEqual(@as(usize, 1), f.len);
    try testing.expectEqual(@as(i64, 7), f.cell(0, "x").?.int);
}

test "mutation 2026-11-25: the rows of many batches saturate, so a huge max_rows cannot wrap the sum" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const fields = [_]schema.Field{.{ .name = "n", .type = .null }};
    const node: ipc.FieldNode = .{ .length = huge, .null_count = huge };
    // Each batch is within max_rows = 2^63 - 1; their sum, 3 * (2^63 - 1), is not (and passes 2^64).
    const batch: st.HandBatch = .{ .length = huge, .nodes = &.{node}, .bufs = &.{} };
    const bytes = try st.hand(gpa, &fields, &.{ batch, batch, batch });
    defer gpa.free(bytes);
    try testing.expectError(error.LimitExceeded, stream.readStream(a, bytes, .{ .max_rows = huge, .max_cells = std.math.maxInt(u64) }));
}

// ── the four mutants of 2026-11-17 that "needed" more than 2 GiB of memory ───────────────
// A slice whose length is far past the memory behind it is fine as long as the code under
// test refuses it before it reads a byte: the checks below all come first.

test "mutation 2026-12-22: a builder buffer at 2^31 bytes is not grown past the u32 offsets: the allocator is not asked" {
    var real: [8]u8 = @splat(0);
    const fake = @as([*]u8, &real)[0 .. 1 << 31];
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var b: fb.Builder = .{ .gpa = fa.allocator(), .buf = fake, .head = 0 };
    // `prep` pads 3 octets to align the string: `ensure` would need (2^31 + 3) * 2 > 2^32 - 1.
    try testing.expectError(error.OutOfMemory, b.createString("x"));
    try testing.expect(!fa.has_induced_failure);
}

test "mutation 2026-12-22: a categorical dictionary of 2^31 + 1 entries is Unsupported (int32 indices), before one entry is read" {
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    var real = [_]usize{ 0, 0 };
    const fake = @as([*]const usize, &real)[0 .. (1 << 31) + 2];
    const cols = [_]df.Column{.{ .name = "c", .type = .categorical }};
    const data = [_]df.ColumnData{.{ .categorical = .{ .codes = .{ .values = &.{0} }, .dict = .{ .offsets = fake, .bytes = "" } } }};
    try testing.expectError(error.Unsupported, stream.writeStream(testing.allocator, .{ .columns = &cols, .data = &data, .len = 1 }, .{}));
}

test "mutation 2026-12-22: one Utf8 cell of 2^31 bytes is Unsupported with 32-bit offsets, before the bytes are read" {
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    var real = [_]u8{0};
    const fake = @as([*]const u8, &real)[0 .. 1 << 31];
    const cols = [_]df.Column{.{ .name = "t", .type = .text }};
    const data = [_]df.ColumnData{.{ .text = .{ .offsets = &.{ 0, 1 << 31 }, .bytes = fake } }};
    // `large_from` past the cell keeps the column Utf8 (32-bit offsets) instead of LargeUtf8.
    try testing.expectError(error.Unsupported, stream.writeStream(testing.allocator, .{ .columns = &cols, .data = &data, .len = 1 }, .{ .large_from = 1 << 40 }));
}

test "mutation 2026-12-22: an LZ4 buffer of more than 256 MiB reads: the reader's own limit, not the lz4 default, bounds it" {
    // One Binary cell of 256 MiB + 4 KiB of zeros, an LZ4 frame of about a megabyte.
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    const gpa = testing.allocator;
    const n: usize = (256 << 20) + 4096;
    const prefixed = blk: {
        const zeros = try gpa.alloc(u8, n);
        defer gpa.free(zeros);
        @memset(zeros, 0);
        const bound = lz4.compressBound(n, .{});
        const frame = try gpa.alloc(u8, 8 + bound);
        errdefer gpa.free(frame);
        const used = try lz4.compressInto(zeros, frame[8..], .{});
        std.mem.writeInt(i64, frame[0..8], @intCast(n), .little);
        break :blk try gpa.realloc(frame, 8 + used);
    };
    defer gpa.free(prefixed);
    var offs: [16]u8 = undefined;
    std.mem.writeInt(i64, offs[0..8], -1, .little); // stored raw
    std.mem.writeInt(i32, offs[8..12], 0, .little);
    std.mem.writeInt(i32, offs[12..16], @intCast(n), .little);
    const fields = [_]schema.Field{.{ .name = "b", .type = .binary }};
    const bytes = try st.hand(gpa, &fields, &.{.{
        .length = 1,
        .nodes = &.{.{ .length = 1, .null_count = 0 }},
        .bufs = &.{ "", &offs, prefixed },
        .codec = .lz4_frame,
    }});
    defer gpa.free(bytes);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const f = try stream.readStream(arena_state.allocator(), bytes, .{});
    try testing.expectEqual(@as(usize, 1), f.len);
    try testing.expectEqual(n, f.data[0].text.bytes.len);
}
