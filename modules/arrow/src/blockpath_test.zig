// SPDX-License-Identifier: MIT

//! The block paths against the cell paths. The writer copies a column's bitmap and
//! values as blocks when its storage already holds the layout's raw values, and the
//! reader copies a chunk's bitmap, fixed-width values and null-free text the same way
//! (`stream.writeRange`, `Reader.validity` / `raw` / `text`). Both must give exactly what
//! the cell-by-cell paths give: here every frame is written and read both ways
//! (`stream.test_hooks.force_cells`) and the bytes and frames compared, over random frames
//! that include hand-built columns the block paths must hand back (short storage, a
//! short bitmap, a null text cell holding bytes, offsets that run backwards).

const std = @import("std");
const df = @import("dataframe");
const stream = @import("stream.zig");
const st = @import("stream_test.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Column = df.Column;
const ColumnData = df.ColumnData;

fn bitmap(a: Allocator, r: std.Random, n: usize, p_null: f32) !?[]const u64 {
    if (r.float(f32) < 0.3) return null;
    const w = try a.alloc(u64, (n + 63) / 64);
    @memset(w, ~@as(u64, 0));
    for (0..n) |i| if (r.float(f32) < p_null) {
        w[i / 64] &= ~(@as(u64, 1) << @as(u6, @truncate(i)));
    };
    return w;
}

fn isNull(valid: ?[]const u64, i: usize) bool {
    const v = valid orelse return false;
    return (v[i / 64] >> @as(u6, @truncate(i))) & 1 == 0;
}

fn values(comptime T: type, a: Allocator, r: std.Random, n: usize) ![]T {
    const out = try a.alloc(T, n);
    for (out) |*x| x.* = switch (@typeInfo(T)) {
        .int => r.int(T),
        // Finite values: a signalling NaN is quieted by the cell path's f32 -> f64 -> f32
        // round trip and kept by the block copy (the block copy is the faithful one).
        .float => @floatCast(r.float(f64) * 2000 - 1000),
        else => unreachable,
    };
    return out;
}

const pieces = [_][]const u8{ "", "a", "row-17", "h\xc3\xa9", "\xe2\x82\xac", "zz top", "\xf0\x9f\x98\x80x" };

fn text(a: Allocator, r: std.Random, n: usize) !df.TextColumn {
    return textFrom(a, r, n, &pieces);
}

fn textFrom(a: Allocator, r: std.Random, n: usize, from: []const []const u8) !df.TextColumn {
    const valid = try bitmap(a, r, n, 0.2);
    const offs = try a.alloc(usize, n + 1);
    var bytes: std.ArrayList(u8) = .empty;
    offs[0] = 0;
    for (0..n) |i| {
        if (!isNull(valid, i)) try bytes.appendSlice(a, from[r.uintLessThan(usize, from.len)]);
        offs[i + 1] = bytes.items.len;
    }
    return .{ .offsets = offs, .bytes = bytes.items, .valid = valid };
}

/// A random frame of `n` rows; `dirty` adds the hand-built columns the block paths refuse.
fn frame(a: Allocator, r: std.Random, n: usize, dirty: bool) !df.Frame {
    var cols: std.ArrayList(Column) = .empty;
    var data: std.ArrayList(ColumnData) = .empty;
    try cols.append(a, .{ .name = "i", .type = .int });
    try data.append(a, .{ .int = .{ .values = try values(i64, a, r, n), .valid = try bitmap(a, r, n, 0.15) } });
    try cols.append(a, .{ .name = "f", .type = .float });
    try data.append(a, .{ .float = .{ .values = try values(f64, a, r, n), .valid = try bitmap(a, r, n, 0.1) } });
    try cols.append(a, .{ .name = "d", .type = .decimal });
    const dec = try a.alloc(i128, n);
    for (dec) |*x| x.* = r.intRangeAtMost(i128, -1_000_000_000_000_000_000, 1_000_000_000_000_000_000);
    try data.append(a, .{ .decimal = .{ .values = dec, .valid = try bitmap(a, r, n, 0.1) } });
    try cols.append(a, .{ .name = "i8", .type = .int8 });
    try data.append(a, .{ .int8 = .{ .values = try values(i8, a, r, n), .valid = try bitmap(a, r, n, 0.3) } });
    try cols.append(a, .{ .name = "u64", .type = .uint64 });
    try data.append(a, .{ .uint64 = .{ .values = try values(u64, a, r, n), .valid = try bitmap(a, r, n, 0.1) } });
    try cols.append(a, .{ .name = "f32", .type = .float32 });
    try data.append(a, .{ .float32 = .{ .values = try values(f32, a, r, n), .valid = try bitmap(a, r, n, 0.1) } });
    try cols.append(a, .{ .name = "b", .type = .bool });
    const bools = try a.alloc(bool, n);
    for (bools) |*x| x.* = r.boolean();
    try data.append(a, .{ .bool = .{ .values = bools, .valid = try bitmap(a, r, n, 0.2) } });
    try cols.append(a, .{ .name = "t", .type = .text });
    try data.append(a, .{ .text = try text(a, r, n) });

    // A struct of an int and a text column (the children get the parent's row run).
    const x_inner = [_]Column{ .{ .name = "x", .type = .int }, .{ .name = "y", .type = .text } };
    const kids = try a.alloc(ColumnData, 2);
    kids[0] = .{ .int = .{ .values = try values(i64, a, r, n), .valid = try bitmap(a, r, n, 0.1) } };
    kids[1] = .{ .text = try text(a, r, n) };
    const sc = try a.create(df.StructColumn);
    sc.* = .{ .names = &.{ "x", "y" }, .children = kids, .len = n, .valid = try bitmap(a, r, n, 0.1) };
    try cols.append(a, .{ .name = "s", .type = .@"struct", .inner = try a.dupe(Column, &x_inner) });
    try data.append(a, .{ .@"struct" = sc });

    // A list of ints with ordered offsets (its elements are one run per batch).
    const l_inner = [_]Column{.{ .name = "item", .type = .int }};
    const loffs = try a.alloc(u32, n + 1);
    loffs[0] = 0;
    for (1..n + 1) |i| loffs[i] = loffs[i - 1] + r.uintLessThan(u32, 4);
    const items = try a.create(ColumnData);
    items.* = .{ .int = .{ .values = try values(i64, a, r, loffs[n]), .valid = try bitmap(a, r, loffs[n], 0.1) } };
    try cols.append(a, .{ .name = "l", .type = .list, .inner = try a.dupe(Column, &l_inner) });
    try data.append(a, .{ .list = .{ .offsets = loffs, .items = items, .valid = try bitmap(a, r, n, 0.1) } });

    if (dirty and n > 0) {
        // Storage shorter than the frame: the rows past it read as null.
        try cols.append(a, .{ .name = "short", .type = .int });
        try data.append(a, .{ .int = .{ .values = try values(i64, a, r, n / 2) } });
        // A bitmap shorter than the rows (whole words missing): those rows read as null.
        try cols.append(a, .{ .name = "shortbits", .type = .float });
        const sb = try a.alloc(u64, n / 128);
        @memset(sb, ~@as(u64, 0));
        try data.append(a, .{ .float = .{ .values = try values(f64, a, r, n), .valid = sb } });
        // A null text cell holding bytes, and a cell whose offsets run backwards (ASCII, so
        // moving an offset never splits a code point).
        var t = try textFrom(a, r, n, &.{ "", "a", "bc", "row-17" });
        const offs = try a.dupe(usize, t.offsets);
        const v = try a.alloc(u64, (n + 63) / 64);
        @memset(v, ~@as(u64, 0));
        if (t.valid) |tv| @memcpy(v, tv);
        const k = r.uintLessThan(usize, n);
        v[k / 64] &= ~(@as(u64, 1) << @as(u6, @truncate(k)));
        if (offs[k + 1] == offs[k] and t.bytes.len > 0) offs[k + 1] = @min(offs[k] + 1, t.bytes.len);
        if (n > 2) {
            const j = r.uintLessThan(usize, n - 1);
            if (offs[j + 1] > 0) offs[j + 1] -= 1;
        }
        t.offsets = offs;
        t.valid = v;
        try cols.append(a, .{ .name = "tdirty", .type = .text });
        try data.append(a, .{ .text = t });
        // Short bool and text storage: the rows past it read as null.
        try cols.append(a, .{ .name = "bshort", .type = .bool });
        try data.append(a, .{ .bool = .{ .values = bools[0 .. n / 2] } });
        const ts = try text(a, r, n);
        try cols.append(a, .{ .name = "tshort", .type = .text });
        try data.append(a, .{ .text = .{ .offsets = ts.offsets[0 .. n / 2 + 1], .bytes = ts.bytes, .valid = ts.valid } });
        // Declared types over no storage (`.nulls`): every cell null.
        for ([_]df.ColumnType{ .bool, .int, .float, .text }) |ty| {
            try cols.append(a, .{ .name = @tagName(ty), .type = ty });
            try data.append(a, .nulls);
        }
    }
    return .{ .columns = cols.items, .data = data.items, .len = n };
}

/// The same storage, not just the same cells: values under nulls (zeroed), a null text
/// cell's (empty) range, the bitmaps.
fn expectSameStorage(want: ColumnData, got: ColumnData) !void {
    try testing.expectEqual(std.meta.activeTag(want), std.meta.activeTag(got));
    switch (want) {
        inline .int, .float, .decimal, .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32, .bool => |x, tag| {
            const y = @field(got, @tagName(tag));
            try testing.expectEqualSlices(@TypeOf(x.values[0]), x.values, y.values);
            try expectSameBits(x.valid, y.valid);
        },
        .text => |x| {
            try testing.expectEqualSlices(usize, x.offsets, got.text.offsets);
            try testing.expectEqualSlices(u8, x.bytes, got.text.bytes);
            try expectSameBits(x.valid, got.text.valid);
        },
        .list => |x| {
            try testing.expectEqualSlices(u32, x.offsets, got.list.offsets);
            try expectSameBits(x.valid, got.list.valid);
            try expectSameStorage(x.items.*, got.list.items.*);
        },
        .@"struct" => |x| {
            try testing.expectEqual(x.children.len, got.@"struct".children.len);
            for (x.children, got.@"struct".children) |a, b| try expectSameStorage(a, b);
            try expectSameBits(x.valid, got.@"struct".valid);
        },
        else => {},
    }
}

fn expectSameBits(want: ?[]const u64, got: ?[]const u64) !void {
    try testing.expectEqual(want == null, got == null);
    if (want) |w| try testing.expectEqualSlices(u64, w, got.?);
}

fn expectSameFrames(want: df.Frame, got: df.Frame) !void {
    try st.expectSameFrame(want, got);
    for (want.data, got.data) |x, y| try expectSameStorage(x, y);
}

fn both(comptime f: anytype, args: anytype) ![2]@typeInfo(@typeInfo(@TypeOf(f)).@"fn".return_type.?).error_union.payload {
    defer stream.test_hooks.force_cells = false;
    stream.test_hooks.force_cells = false;
    const blocks = try @call(.auto, f, args);
    stream.test_hooks.force_cells = true;
    const cells = try @call(.auto, f, args);
    return .{ blocks, cells };
}

fn wholeViaStreamWriter(gpa: Allocator, f: df.Frame) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    // `sampleFrame`'s dictionaries in plan order: "cat", "ord" (ordered), "lcat"'s items.
    const w = try stream.StreamWriter.open(gpa, &aw.writer, f.columns, .{ .ordered_dictionaries = &.{ false, true, false } });
    defer w.deinit();
    try w.writeBatch(f);
    try w.finish();
    return aw.toOwnedSlice();
}

fn viaStreamWriter(gpa: Allocator, f: df.Frame, per: usize) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const w = try stream.StreamWriter.open(gpa, &aw.writer, f.columns, .{});
    defer w.deinit();
    var start: usize = 0;
    const step = if (per == 0) @max(f.len, 1) else per;
    while (start < f.len) : (start += step) {
        const end = @min(f.len, start + step);
        const data = try gpa.alloc(ColumnData, f.data.len);
        defer gpa.free(data);
        for (data, f.data) |*d, src| d.* = try slice(gpa, src, start, end);
        defer for (data) |d| freeSlice(gpa, d);
        try w.writeBatch(.{ .columns = f.columns, .data = data, .len = end - start });
    }
    try w.finish();
    return aw.toOwnedSlice();
}

/// Rows `lo..hi` of the flat columns `viaStreamWriter` gets (int, float, text only).
fn slice(gpa: Allocator, c: ColumnData, lo: usize, hi: usize) !ColumnData {
    return switch (c) {
        .int => |x| .{ .int = .{ .values = x.values[lo..hi], .valid = try bitsFrom(gpa, x.valid, lo, hi) } },
        .float => |x| .{ .float = .{ .values = x.values[lo..hi], .valid = try bitsFrom(gpa, x.valid, lo, hi) } },
        .text => |x| .{ .text = .{ .offsets = x.offsets[lo .. hi + 1], .bytes = x.bytes, .valid = try bitsFrom(gpa, x.valid, lo, hi) } },
        else => unreachable,
    };
}

fn bitsFrom(gpa: Allocator, v: ?[]const u64, lo: usize, hi: usize) !?[]const u64 {
    const src = v orelse return null;
    const out = try gpa.alloc(u64, (hi - lo + 63) / 64);
    @memset(out, 0);
    for (lo..hi) |i| if (!isNull(src, i)) {
        out[(i - lo) / 64] |= @as(u64, 1) << @as(u6, @truncate(i - lo));
    };
    return out;
}

fn freeSlice(gpa: Allocator, c: ColumnData) void {
    const v = switch (c) {
        .int => |x| x.valid,
        .float => |x| x.valid,
        .text => |x| x.valid,
        else => null,
    };
    if (v) |b| gpa.free(b);
}

test "block paths: written bytes and read frames equal the cell paths', random frames" {
    var prng = std.Random.DefaultPrng.init(0x0a77_0b10);
    const r = prng.random();
    const gpa = testing.allocator;
    stream.test_hooks.head_moves = 0;
    defer testing.expectEqual(@as(usize, 0), stream.test_hooks.head_moves) catch @panic("a batch body was moved");
    for (0..60) |round| {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const n = switch (round % 6) {
            0 => 0,
            1 => r.uintLessThan(usize, 9),
            else => r.uintLessThan(usize, 400),
        };
        const f = try frame(a, r, n, round % 2 == 1);
        const pers = [_]usize{ 0, 1, 7, 8, 13, 64, 65, r.uintLessThan(usize, 200) + 1 };
        const per = pers[round % pers.len];
        const compression: stream.Compression = if (round % 5 == 4) .lz4 else .none;
        // Now and then a LargeUtf8 threshold near the text columns' sizes.
        const large: u64 = if (round % 3 == 0) r.uintLessThan(u64, 3 * n + 1) else 1 << 31;
        const opts: stream.WriteOptions = .{ .rows_per_batch = per, .compression = compression, .large_from = large };

        const s = try both(stream.writeStream, .{ gpa, f, opts });
        defer for (s) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, s[1], s[0]);
        const fl = try both(stream.writeFile, .{ gpa, f, opts });
        defer for (fl) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, fl[1], fl[0]);

        // Read both ways: the same frame, and the same bytes when written again.
        const got = try both(stream.readStream, .{ a, s[0], stream.ReadOptions{} });
        try expectSameFrames(got[1], got[0]);
        try expectSameFrames(got[1], try readStreamed(a, s[0]));
        stream.test_hooks.force_cells = true;
        defer stream.test_hooks.force_cells = false;
        const again0 = try stream.writeStream(gpa, got[0], .{});
        defer gpa.free(again0);
        const again1 = try stream.writeStream(gpa, got[1], .{});
        defer gpa.free(again1);
        stream.test_hooks.force_cells = false;
        try testing.expectEqualSlices(u8, again1, again0);

        // `StreamWriter` (declared types, batch by batch) over the flat columns.
        const fc = [_]Column{ f.columns[0], f.columns[1], f.columns[7] };
        const fd = [_]ColumnData{ f.data[0], f.data[1], f.data[7] };
        const sw = try both(viaStreamWriter, .{ gpa, df.Frame{ .columns = &fc, .data = &fd, .len = n }, per });
        defer for (sw) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, sw[1], sw[0]);
    }
}

test "block paths: every column kind's batch head is sized before its body, which is never moved" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const f = try st.sampleFrame(arena_state.allocator());
    stream.test_hooks.head_moves = 0;
    for ([_]usize{ 0, 1, 2, 3, 5 }) |per| {
        const opts: stream.WriteOptions = .{ .rows_per_batch = per };
        const s = try both(stream.writeStream, .{ gpa, f, opts });
        defer for (s) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, s[1], s[0]);
        const fl = try both(stream.writeFile, .{ gpa, f, opts });
        defer for (fl) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, fl[1], fl[0]);
    }
    // `StreamWriter`, the whole frame as one batch (dictionaries first).
    const sw = try both(wholeViaStreamWriter, .{ gpa, f });
    defer for (sw) |b| gpa.free(b);
    try testing.expectEqualSlices(u8, sw[1], sw[0]);

    // A list declared without its item type over all-null items: the child is planned as
    // Arrow Null, the one kind with a node and no buffer.
    const items = try arena_state.allocator().create(ColumnData);
    items.* = .nulls;
    const lcols = [_]Column{.{ .name = "l", .type = .list }};
    const ldata = [_]ColumnData{.{ .list = .{ .offsets = &.{ 0, 2, 2, 3 }, .items = items } }};
    const nl = try both(stream.writeStream, .{ gpa, df.Frame{ .columns = &lcols, .data = &ldata, .len = 3 }, stream.WriteOptions{} });
    defer for (nl) |b| gpa.free(b);
    try testing.expectEqualSlices(u8, nl[1], nl[0]);
    try testing.expectEqual(@as(usize, 0), stream.test_hooks.head_moves);
}

test "block paths: a mispredicted batch head moves the body and the bytes stay the cell paths'" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const f = try st.sampleFrame(arena_state.allocator());
    defer stream.test_hooks.guess_skew = 0;
    for ([_]isize{ -8, 8, 64 }) |skew| {
        stream.test_hooks.guess_skew = skew;
        stream.test_hooks.head_moves = 0;
        const s = try both(stream.writeStream, .{ gpa, f, stream.WriteOptions{ .rows_per_batch = 2 } });
        defer for (s) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, s[1], s[0]);
        const fl = try both(stream.writeFile, .{ gpa, f, stream.WriteOptions{ .rows_per_batch = 2 } });
        defer for (fl) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, fl[1], fl[0]);
        // Three dictionary batches and three record batches per write, both writes.
        try testing.expectEqual(@as(usize, 12), stream.test_hooks.head_moves);
    }
}

test "block paths: a refused batch leaves the StreamWriter's next message whole" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{ .{ .name = "i", .type = .int }, .{ .name = "t", .type = .text } };
    const good = [_]ColumnData{ .{ .int = .{ .values = &.{ 1, 2 } } }, .{ .text = try st.textCol(a, &.{ "ok", "fine" }) } };
    // The int column is written into the output before the text column is refused.
    const bad = [_]ColumnData{ .{ .int = .{ .values = &.{ 3, 4 } } }, .{ .text = try st.textCol(a, &.{ "x", "\xff" }) } };
    const want = try viaStreamWriter(gpa, .{ .columns = &cols, .data = &good, .len = 2 }, 0);
    defer gpa.free(want);

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const w = try stream.StreamWriter.open(gpa, &aw.writer, &cols, .{});
    defer w.deinit();
    try testing.expectError(error.InvalidUtf8, w.writeBatch(.{ .columns = &cols, .data = &bad, .len = 2 }));
    try w.writeBatch(.{ .columns = &cols, .data = &good, .len = 2 });
    try w.finish();
    try testing.expectEqualSlices(u8, want, aw.written());
}

/// The stream of one Utf8 column whose cells are "a\xc3\xa9" and "xb" (offsets 0, 3, 5),
/// with the middle offset found in the body so a test can move it.
fn twoCells(gpa: Allocator) !struct { bytes: []u8, at: usize } {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{.{ .name = "t", .type = .text }};
    const data = [_]ColumnData{.{ .text = try st.textCol(a, &.{ "a\xc3\xa9", "xb" }) }};
    const bytes = try stream.writeStream(gpa, .{ .columns = &cols, .data = &data, .len = 2 }, .{});
    const at = std.mem.indexOf(u8, bytes, &.{ 0, 0, 0, 0, 3, 0, 0, 0, 5, 0, 0, 0 }) orelse return error.TestUnexpectedResult;
    return .{ .bytes = bytes, .at = at + 4 };
}

test "block paths: a code point split between two Utf8 cells is refused both ways" {
    const gpa = testing.allocator;
    // Reading: the run "a\xc3\xa9xb" is valid UTF-8, its cells "a\xc3" and "\xa9xb" are not.
    const tc = try twoCells(gpa);
    defer gpa.free(tc.bytes);
    tc.bytes[tc.at] = 2;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    defer resetMode();
    for ([_]Mode{ .blocks, .streamed, .cells }) |m| {
        setMode(m);
        try testing.expectError(error.InvalidUtf8, stream.readStream(arena_state.allocator(), tc.bytes, .{}));
    }
    // Writing: the same two cells, hand-built.
    const cols = [_]Column{.{ .name = "t", .type = .text }};
    const data = [_]ColumnData{.{ .text = .{ .offsets = &.{ 0, 2, 5 }, .bytes = "a\xc3\xa9xb" } }};
    for ([_]bool{ false, true }) |force| {
        stream.test_hooks.force_cells = force;
        try testing.expectError(error.InvalidUtf8, stream.writeStream(gpa, .{ .columns = &cols, .data = &data, .len = 2 }, .{}));
    }
}

test "block paths: Utf8 offsets that run backwards are Malformed both ways" {
    const gpa = testing.allocator;
    const tc = try twoCells(gpa);
    defer gpa.free(tc.bytes);
    tc.bytes[tc.at] = 4; // 0, 4, 5 still reads; then make the last one smaller
    tc.bytes[tc.at + 4] = 3; // 0, 4, 3
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    defer resetMode();
    for ([_]Mode{ .blocks, .streamed, .cells }) |m| {
        setMode(m);
        try testing.expectError(error.Malformed, stream.readStream(arena_state.allocator(), tc.bytes, .{}));
    }
}

test "block paths: the LargeUtf8 threshold counts exactly the non-null cells' bytes" {
    const gpa = testing.allocator;
    defer stream.test_hooks.force_cells = false;
    const Case = struct { col: df.TextColumn, sum: u64 };
    const one_null = [_]u64{~@as(u64, 2)};
    const cases = [_]Case{
        // A null cell holding bytes ("zz"): not counted.
        .{ .col = .{ .offsets = &.{ 0, 2, 4, 7 }, .bytes = "abzzcde", .valid = &one_null }, .sum = 5 },
        // Offsets that run backwards: that cell is null.
        .{ .col = .{ .offsets = &.{ 0, 3, 1, 4 }, .bytes = "abcd" }, .sum = 6 },
        // A cell past the bytes: null.
        .{ .col = .{ .offsets = &.{ 0, 2, 9 }, .bytes = "abcd" }, .sum = 2 },
        // A bitmap with no words: every row null.
        .{ .col = .{ .offsets = &.{ 0, 2, 4, 7 }, .bytes = "abzzcde", .valid = &.{} }, .sum = 0 },
    };
    for (cases) |c| {
        const cols = [_]Column{.{ .name = "t", .type = .text }};
        const data = [_]ColumnData{.{ .text = c.col }};
        const f: df.Frame = .{ .columns = &cols, .data = &data, .len = c.col.offsets.len - 1 };
        // At the sum the column is LargeUtf8, one above it Utf8: the bytes differ.
        const at = try both(stream.writeStream, .{ gpa, f, stream.WriteOptions{ .large_from = c.sum } });
        defer for (at) |b| gpa.free(b);
        const above = try both(stream.writeStream, .{ gpa, f, stream.WriteOptions{ .large_from = c.sum + 1 } });
        defer for (above) |b| gpa.free(b);
        try testing.expectEqualSlices(u8, at[1], at[0]);
        try testing.expectEqualSlices(u8, above[1], above[0]);
        try testing.expect(!std.mem.eql(u8, at[0], above[0]));
    }
}

/// `bytes` with the first `pattern` replaced by `with` (same length).
fn patch(bytes: []u8, pattern: []const u8, with: []const u8) !void {
    const at = std.mem.indexOf(u8, bytes, pattern) orelse return error.TestUnexpectedResult;
    @memcpy(bytes[at..][0..with.len], with);
}

fn le32(comptime xs: []const i32) [xs.len * 4]u8 {
    var out: [xs.len * 4]u8 = undefined;
    for (xs, 0..) |x, i| std.mem.writeInt(i32, out[i * 4 ..][0..4], x, .little);
    return out;
}

fn le64(comptime xs: []const i64) [xs.len * 8]u8 {
    var out: [xs.len * 8]u8 = undefined;
    for (xs, 0..) |x, i| std.mem.writeInt(i64, out[i * 8 ..][0..8], x, .little);
    return out;
}

fn readBoth(a: Allocator, bytes: []const u8) ![2]df.Frame {
    return both(stream.readStream, .{ a, bytes, stream.ReadOptions{} });
}

/// The block paths with every column copy streamed (`stream.test_hooks.stream_min = 0`; on a
/// target without streaming stores the ordinary block paths again).
fn readStreamed(a: Allocator, bytes: []const u8) !df.Frame {
    stream.test_hooks.stream_min = 0;
    defer stream.test_hooks.stream_min = null;
    return stream.readStream(a, bytes, .{});
}

/// The reading modes an error case is checked in: block paths, streamed block paths, cells.
const Mode = enum { blocks, streamed, cells };

fn setMode(m: Mode) void {
    stream.test_hooks.force_cells = m == .cells;
    stream.test_hooks.stream_min = if (m == .streamed) 0 else null;
}

fn resetMode() void {
    setMode(.blocks);
}

test "block paths: read storage keeps nulls zeroed and empty whatever the stream holds under them" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{ .{ .name = "i", .type = .int }, .{ .name = "t", .type = .text } };
    const data = [_]ColumnData{
        .{ .int = .{ .values = &.{ 5, 0, 7 }, .valid = try st.validBits(a, 3, &.{1}) } },
        .{ .text = try st.textCol(a, &.{ "ab", null, "cd" }) },
    };
    const bytes = try stream.writeStream(gpa, .{ .columns = &cols, .data = &data, .len = 3 }, .{});
    defer gpa.free(bytes);
    // A value under the null Int64 cell, and the null Utf8 cell covering "c" (0, 2, 3, 4).
    try patch(bytes, &le64(&.{ 5, 0, 7 }), &le64(&.{ 5, 9, 7 }));
    try patch(bytes, &le32(&.{ 0, 2, 2, 4 }), &le32(&.{ 0, 2, 3, 4 }));
    const two = try readBoth(a, bytes);
    try expectSameFrames(two[1], two[0]);
    const got = [_]df.Frame{ two[0], two[1], try readStreamed(a, bytes) };
    for (got) |f| {
        try testing.expectEqualSlices(i64, &.{ 5, 0, 7 }, f.data[0].int.values);
        try testing.expectEqualSlices(usize, &.{ 0, 2, 2, 3 }, f.data[1].text.offsets);
        try testing.expectEqualStrings("abd", f.data[1].text.bytes);
    }
}

test "block paths: a decreasing Utf8 offset among the first eight is Malformed both ways" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var cells: [20]?[]const u8 = undefined;
    @memset(&cells, "x");
    const cols = [_]Column{.{ .name = "t", .type = .text }};
    const data = [_]ColumnData{.{ .text = try st.textCol(a, &cells) }};
    const bytes = try stream.writeStream(gpa, .{ .columns = &cols, .data = &data, .len = 20 }, .{});
    defer gpa.free(bytes);
    try patch(bytes, &le32(&.{ 0, 1, 2, 3, 4 }), &le32(&.{ 0, 1, 2, 1, 4 }));
    defer resetMode();
    for ([_]Mode{ .blocks, .streamed, .cells }) |m| {
        setMode(m);
        try testing.expectError(error.Malformed, stream.readStream(a, bytes, .{}));
    }
}

test "block paths: each record batch's body is its own (the reused body buffer is emptied)" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{ .{ .name = "i", .type = .int }, .{ .name = "t", .type = .text } };
    const ints = [_]i64{ 1, 2, 3, 1, 2, 3, 1, 2, 3 };
    const data = [_]ColumnData{
        .{ .int = .{ .values = &ints } },
        .{ .text = try st.textCol(a, &.{ "ab", "c", "", "ab", "c", "", "ab", "c", "" }) },
    };
    var lens: [3]usize = undefined;
    // 0 rows (schema + end), one batch of 3, three equal batches of 3.
    for ([_]usize{ 0, 3, 9 }, &lens) |rows, *len| {
        const b = try stream.writeStream(gpa, .{ .columns = &cols, .data = &data, .len = rows }, .{ .rows_per_batch = 3 });
        defer gpa.free(b);
        len.* = b.len;
    }
    try testing.expectEqual(lens[0] + 3 * (lens[1] - lens[0]), lens[2]);
}

test "block paths: a byte past 0x7f in a long Utf8 run is checked (writing and reading)" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{.{ .name = "t", .type = .text }};
    var bad: [70]u8 = undefined;
    @memset(&bad, 'a');
    bad[3] = 0xff;
    const wdata = [_]ColumnData{.{ .text = .{ .offsets = &.{ 0, 70 }, .bytes = &bad } }};
    defer stream.test_hooks.force_cells = false;
    for ([_]bool{ false, true }) |force| {
        stream.test_hooks.force_cells = force;
        try testing.expectError(error.InvalidUtf8, stream.writeStream(gpa, .{ .columns = &cols, .data = &wdata, .len = 1 }, .{}));
    }
    stream.test_hooks.force_cells = false;
    const good: [70]u8 = @splat('a');
    const rdata = [_]ColumnData{.{ .text = .{ .offsets = &.{ 0, 70 }, .bytes = &good } }};
    const bytes = try stream.writeStream(gpa, .{ .columns = &cols, .data = &rdata, .len = 1 }, .{});
    defer gpa.free(bytes);
    try patch(bytes, &good, &bad);
    defer resetMode();
    for ([_]Mode{ .blocks, .streamed, .cells }) |m| {
        setMode(m);
        try testing.expectError(error.InvalidUtf8, stream.readStream(a, bytes, .{}));
    }
}

test "block paths: streamed copies check every byte of a Utf8 run, at every position and alignment" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    defer resetMode();
    // A leading cell of 0..7 bytes moves the long run's start against the 8-byte stores, so
    // the bad byte lands in the unaligned head, the streamed middle and the tail.
    for (0..8) |lead| {
        const good: [70]u8 = @splat('a');
        const cols = [_]Column{.{ .name = "t", .type = .text }};
        const run = good ++ good;
        const data = [_]ColumnData{.{ .text = .{ .offsets = &.{ 0, lead, lead + 70 }, .bytes = &run } }};
        const bytes = try stream.writeStream(gpa, .{ .columns = &cols, .data = &data, .len = 2 }, .{});
        defer gpa.free(bytes);
        const at = std.mem.indexOf(u8, bytes, run[0 .. lead + 70]) orelse return error.TestUnexpectedResult;
        // Clean: every mode reads it, the same.
        setMode(.cells);
        const want = try stream.readStream(a, bytes, .{});
        setMode(.streamed);
        try expectSameFrames(want, try stream.readStream(a, bytes, .{}));
        for (0..lead + 70) |k| {
            bytes[at + k] = 0xff;
            defer bytes[at + k] = 'a';
            try testing.expectError(error.InvalidUtf8, stream.readStream(a, bytes, .{}));
        }
    }
}

test "block paths: streaming stores only into pages already mapped" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const page = std.heap.pageSize();
    // `mmap` itself: `Allocator.alloc` fills the memory with 0xaa in safe modes, which maps it.
    const linux = std.os.linux;
    const rc = linux.mmap(null, 4 * page, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const mem = @as([*]u8, @ptrFromInt(rc))[0 .. 4 * page];
    defer _ = linux.munmap(mem.ptr, mem.len);
    // Fresh anonymous pages: nothing mapped yet, so no streaming (the first touch zeroes
    // them into the cache).
    try testing.expect(!stream.test_mapped_already(mem));
    try testing.expect(!stream.test_mapped_already(&.{}));
    // Each of the three sampled pages (first, middle, last) decides on its own.
    mem[0] = 1;
    mem[3 * page] = 1;
    try testing.expect(!stream.test_mapped_already(mem)); // middle (page 2) not mapped
    try testing.expect(!stream.test_mapped_already(mem[2 * page ..])); // first (page 2) not mapped
    mem[page] = 1;
    try testing.expect(!stream.test_mapped_already(mem[0 .. 3 * page])); // last (page 2) not mapped
    mem[2 * page] = 1;
    try testing.expect(stream.test_mapped_already(mem));
    try testing.expect(stream.test_mapped_already(mem[0 .. 3 * page]));
    // A buffer within one touched page.
    try testing.expect(stream.test_mapped_already(mem[10..20]));
}
