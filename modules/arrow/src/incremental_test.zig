// SPDX-License-Identifier: MIT

//! `StreamWriter` / `StreamReader`: batches over `std.Io.Writer` / `std.Io.Reader`, declared
//! types, dictionary deltas and replacements, hostile and truncated input, allocation failure.

const std = @import("std");
const testkit = @import("testkit");
const df = @import("dataframe");
const schema = @import("schema.zig");
const ipc = @import("ipc.zig");
const stream = @import("stream.zig");
const st = @import("stream_test.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Column = df.Column;
const bytesOf = st.bytesOf;

fn writeAll(gpa: Allocator, columns: []const Column, frames: []const df.Frame, opts: stream.StreamWriteOptions) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const w = try stream.StreamWriter.open(gpa, &aw.writer, columns, opts);
    defer w.deinit();
    for (frames) |f| try w.writeBatch(f);
    try w.finish();
    return aw.toOwnedSlice();
}

/// What the dictionary batches of a stream were: `r` replacement, `d` delta.
fn dictKinds(gpa: Allocator, bytes: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var pos: usize = 0;
    while (true) {
        const m = ipc.readMessage(bytes, &pos) catch |e| switch (e) {
            error.EndOfStream => break,
            else => return e,
        };
        switch (m.msg.header_type) {
            .dictionary_batch => {
                const db = try ipc.decodeDictionaryBatch(testing.allocator, m.msg.header.?, m.enc.body.len);
                defer testing.allocator.free(db.data.nodes);
                defer testing.allocator.free(db.data.buffers);
                try out.append(gpa, if (db.is_delta) 'd' else 'r');
            },
            .record_batch => try out.append(gpa, 'b'),
            else => {},
        }
    }
    return out.toOwnedSlice(gpa);
}

fn cat(a: Allocator, dict: []const []const u8, codes: []const u32) !df.ColumnData {
    var cells: std.ArrayList(?[]const u8) = .empty;
    for (dict) |d| try cells.append(a, d);
    return .{ .categorical = .{ .codes = .{ .values = codes }, .dict = try st.textCol(a, cells.items) } };
}

test "round trip: every mapped type, several batches, read batch by batch and as a whole" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const f = try st.sampleFrame(a);
    for ([_]stream.Compression{ .none, .zstd, .lz4 }) |c| {
        const bytes = try writeAll(testing.allocator, f.columns, &.{ f, f, f }, .{ .compression = c, .ordered_dictionaries = &.{ false, true, false } });
        defer testing.allocator.free(bytes);
        var in: std.Io.Reader = .fixed(bytes);
        const r = try stream.StreamReader.open(testing.allocator, &in, .{});
        defer r.deinit();
        try testing.expectEqual(f.columns.len, r.columns().len);
        var n: usize = 0;
        while (try r.next()) |got| : (n += 1) try st.expectSameFrame(f, got);
        try testing.expectEqual(@as(usize, 3), n);
        try testing.expect((try r.next()) == null);
        // The whole-frame reader agrees: three copies of the frame.
        const whole = try stream.readStream(a, bytes, .{});
        try testing.expectEqual(3 * f.len, whole.len);
    }
}

test "reader: a stream the whole-frame writer wrote reads batch by batch" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const f = try st.sampleFrame(a);
    const bytes = try stream.writeStream(testing.allocator, f, .{ .rows_per_batch = 2 });
    defer testing.allocator.free(bytes);
    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(testing.allocator, &in, .{});
    defer r.deinit();
    var rows: usize = 0;
    var batches: usize = 0;
    while (try r.next()) |got| : (batches += 1) {
        try testing.expect(got.len <= 2);
        rows += got.len;
    }
    try testing.expectEqual(@as(usize, 3), batches);
    try testing.expectEqual(f.len, rows);
}

test "writer: a dictionary that grows is a delta, one that changes a replacement, one that stays nothing" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{.{ .name = "c", .type = .categorical }};
    const mk = struct {
        fn f(al: Allocator, dict: []const []const u8, codes: []const u32) !df.Frame {
            return .{ .columns = &cols, .data = try al.dupe(df.ColumnData, &.{try cat(al, dict, codes)}), .len = codes.len };
        }
    }.f;
    const frames = [_]df.Frame{
        try mk(a, &.{ "a", "b" }, &.{ 0, 1, 1 }),
        try mk(a, &.{ "a", "b" }, &.{ 1, 0 }), // same
        try mk(a, &.{ "a", "b", "c" }, &.{ 2, 0 }), // delta
        try mk(a, &.{ "x", "y" }, &.{ 1, 1, 0 }), // replacement
        try mk(a, &.{"x"}, &.{0}), // shrinks: replacement
    };
    const bytes = try writeAll(testing.allocator, &cols, &frames, .{});
    defer testing.allocator.free(bytes);
    const kinds = try dictKinds(testing.allocator, bytes);
    defer testing.allocator.free(kinds);
    try testing.expectEqualStrings("rbbdbrbrb", kinds);

    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(testing.allocator, &in, .{});
    defer r.deinit();
    const want = [_][]const []const u8{ &.{ "a", "b" }, &.{ "a", "b" }, &.{ "a", "b", "c" }, &.{ "x", "y" }, &.{"x"} };
    for (frames, want) |f, cats| {
        const got = (try r.next()).?;
        try st.expectSameFrame(f, got);
        const c = got.columnAt(0).categorical;
        try testing.expectEqual(cats.len + 1, c.dict.offsets.len);
        for (cats, 0..) |t, i| try testing.expectEqualStrings(t, c.dict.at(i).?);
    }
    try testing.expect((try r.next()) == null);
}

test "writer: text under a categorical declaration, an ordered dictionary, a nested dictionary" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const inner = [_]Column{.{ .name = "item", .type = .categorical }};
    const cols = [_]Column{
        .{ .name = "t", .type = .categorical },
        .{ .name = "o", .type = .categorical },
        .{ .name = "l", .type = .list, .inner = &inner },
    };
    const items = try a.create(df.ColumnData);
    items.* = try cat(a, &.{ "p", "q" }, &.{ 1, 0, 1 });
    const f: df.Frame = .{
        .columns = &cols,
        .data = try a.dupe(df.ColumnData, &.{
            .{ .text = try st.textCol(a, &.{ "m", null, "k" }) },
            blk: {
                var c = try cat(a, &.{ "lo", "hi" }, &.{ 1, 0, 1 });
                c.categorical.ordered = true;
                break :blk c;
            },
            .{ .list = .{ .offsets = &.{ 0, 1, 1, 3 }, .items = items } },
        }),
        .len = 3,
    };
    const bytes = try writeAll(testing.allocator, &cols, &.{ f, f }, .{ .ordered_dictionaries = &.{ false, true, false } });
    defer testing.allocator.free(bytes);
    const kinds = try dictKinds(testing.allocator, bytes);
    defer testing.allocator.free(kinds);
    try testing.expectEqualStrings("rrrbb", kinds); // the second batch repeats every dictionary
    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(testing.allocator, &in, .{});
    defer r.deinit();
    for (0..2) |_| {
        const got = (try r.next()).?;
        try st.expectSameFrame(f, got);
        try testing.expect(got.columnAt(1).categorical.ordered);
    }
    // Declared unordered, sent ordered: a mismatch.
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    const w = try stream.StreamWriter.open(testing.allocator, &aw.writer, &cols, .{});
    defer w.deinit();
    try testing.expectError(error.SchemaMismatch, w.writeBatch(f));
}

test "writer: batches that are not the declared columns are SchemaMismatch; values that do not fit are Unsupported" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cols = [_]Column{ .{ .name = "x", .type = .int }, .{ .name = "d", .type = .decimal } };
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    const w = try stream.StreamWriter.open(testing.allocator, &aw.writer, &cols, .{ .decimal_precision = 14 });
    defer w.deinit();
    const scale: i128 = df.decimal_scale;
    const good: df.Frame = .{ .columns = &cols, .data = &.{ .{ .int = .{ .values = &.{ 1, 2 } } }, .{ .decimal = .{ .values = &.{ 99 * scale, 1 } } } }, .len = 2 };
    try w.writeBatch(good);
    const big: df.Frame = .{ .columns = &cols, .data = &.{ .{ .int = .{ .values = &.{1} } }, .{ .decimal = .{ .values = &.{100 * scale} } } }, .len = 1 };
    try testing.expectError(error.Unsupported, w.writeBatch(big)); // 15 digits
    const other = [_]Column{ .{ .name = "x", .type = .int32 }, .{ .name = "d", .type = .decimal } };
    try testing.expectError(error.SchemaMismatch, w.writeBatch(.{ .columns = &other, .data = &.{ .{ .int32 = .{ .values = &.{1} } }, .{ .decimal = .{ .values = &.{1} } } }, .len = 1 }));
    const renamed = [_]Column{ .{ .name = "y", .type = .int }, .{ .name = "d", .type = .decimal } };
    try testing.expectError(error.SchemaMismatch, w.writeBatch(.{ .columns = &renamed, .data = good.data, .len = 2 }));
    try testing.expectError(error.SchemaMismatch, w.writeBatch(.{ .columns = cols[0..1], .data = good.data[0..1], .len = 2 }));
    try w.writeBatch(good); // the failures left the stream intact
    try w.finish();
    try w.finish();
    try testing.expectError(error.Unsupported, w.writeBatch(good));
    var in: std.Io.Reader = .fixed(aw.written());
    const r = try stream.StreamReader.open(testing.allocator, &in, .{});
    defer r.deinit();
    var n: usize = 0;
    while (try r.next()) |g| : (n += 1) try st.expectSameFrame(good, g);
    try testing.expectEqual(@as(usize, 2), n);
    _ = a;
    // Out-of-range declarations.
    try testing.expectError(error.Unsupported, stream.StreamWriter.open(testing.allocator, &aw.writer, &cols, .{ .decimal_precision = 11 }));
    try testing.expectError(error.Unsupported, stream.StreamWriter.open(testing.allocator, &aw.writer, &cols, .{ .ordered_dictionaries = &.{true} }));
    // Large offsets are declared, not inferred.
    const tc = [_]Column{.{ .name = "s", .type = .text }};
    var aw2: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw2.deinit();
    const w2 = try stream.StreamWriter.open(testing.allocator, &aw2.writer, &tc, .{ .large_offsets = true });
    defer w2.deinit();
    var pos: usize = 0;
    var arena2 = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena2.deinit();
    const m = try ipc.readMessage(aw2.written(), &pos);
    const s = try schema.decodeSchema(arena2.allocator(), m.msg.header.?);
    try testing.expect(s.fields[0].type == .large_utf8);
}

fn bytesReplacement(gpa: Allocator) ![]u8 {
    const fields = [_]schema.Field{.{ .name = "c", .type = .utf8, .dictionary = .{ .id = 0 } }};
    const one: ipc.FieldNode = .{ .length = 1, .null_count = 0 };
    const two: ipc.FieldNode = .{ .length = 2, .null_count = 0 };
    return st.hand(gpa, &fields, &.{
        .{ .length = 2, .dict_id = 0, .nodes = &.{two}, .bufs = &.{ "", bytesOf(i32, &.{ 0, 1, 2 }), "ba" } },
        .{ .length = 2, .nodes = &.{two}, .bufs = &.{ "", bytesOf(i32, &.{ 0, 1 }) } },
        .{ .length = 2, .dict_id = 0, .nodes = &.{two}, .bufs = &.{ "", bytesOf(i32, &.{ 0, 1, 2 }), "ca" } },
        .{ .length = 3, .nodes = &.{.{ .length = 3, .null_count = 1 }}, .bufs = &.{ &.{0x03}, bytesOf(i32, &.{ 0, 1, 9 }) } },
        .{ .length = 1, .dict_id = 0, .delta = true, .nodes = &.{one}, .bufs = &.{ "", bytesOf(i32, &.{ 0, 1 }), "d" } },
        .{ .length = 1, .nodes = &.{one}, .bufs = &.{ "", bytesOf(i32, &.{2}) } },
    });
}

fn expectCats(f: df.Frame, want: []const []const u8) !void {
    const c = f.columnAt(0).categorical;
    try testing.expectEqual(want.len + 1, c.dict.offsets.len);
    for (want, 0..) |w, i| try testing.expectEqualStrings(w, c.dict.at(i).?);
}

test "reader: replacement and delta dictionaries from another writer, batch by batch" {
    const bytes = try bytesReplacement(testing.allocator);
    defer testing.allocator.free(bytes);
    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(testing.allocator, &in, .{});
    defer r.deinit();
    const f1 = (try r.next()).?;
    try testing.expectEqual(@as(usize, 2), f1.len);
    try testing.expectEqualStrings("b", f1.columnAt(0).get(0).text);
    try expectCats(f1, &.{ "a", "b" });
    const f2 = (try r.next()).?;
    try testing.expectEqualStrings("c", f2.columnAt(0).get(0).text);
    try testing.expectEqualStrings("a", f2.columnAt(0).get(1).text);
    try testing.expect(f2.columnAt(0).get(2) == .null);
    try expectCats(f2, &.{ "a", "c" });
    const f3 = (try r.next()).?;
    try testing.expectEqualStrings("d", f3.columnAt(0).get(0).text);
    try expectCats(f3, &.{ "a", "c", "d" });
    try testing.expect((try r.next()) == null);
    try testing.expect((try r.next()) == null);
}

test "reader: a delta with nothing to extend and a valid index before any dictionary are errors, and stick" {
    const fields = [_]schema.Field{.{ .name = "c", .type = .utf8, .dictionary = .{ .id = 0 } }};
    const one: ipc.FieldNode = .{ .length = 1, .null_count = 0 };
    const bytes = try st.hand(testing.allocator, &fields, &.{
        .{ .length = 1, .dict_id = 0, .delta = true, .nodes = &.{one}, .bufs = &.{ "", bytesOf(i32, &.{ 0, 1 }), "x" } },
    });
    defer testing.allocator.free(bytes);
    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(testing.allocator, &in, .{});
    defer r.deinit();
    try testing.expectError(error.Malformed, r.next());
    try testing.expectError(error.Malformed, r.next());
    const bytes2 = try st.hand(testing.allocator, &fields, &.{
        .{ .length = 1, .nodes = &.{one}, .bufs = &.{ "", bytesOf(i32, &.{0}) } },
    });
    defer testing.allocator.free(bytes2);
    var in2: std.Io.Reader = .fixed(bytes2);
    const r2 = try stream.StreamReader.open(testing.allocator, &in2, .{});
    defer r2.deinit();
    try testing.expectError(error.Malformed, r2.next());
}

test "reader: projection, a message larger than max_body_bytes, no schema" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const f = try st.sampleFrame(a);
    const bytes = try stream.writeStream(testing.allocator, f, .{});
    defer testing.allocator.free(bytes);
    {
        var in: std.Io.Reader = .fixed(bytes);
        const r = try stream.StreamReader.open(testing.allocator, &in, .{ .columns = &.{ .{ .name = "s" }, .{ .index = 0 } } });
        defer r.deinit();
        try testing.expectEqual(@as(usize, 2), r.columns().len);
        const got = (try r.next()).?;
        try testing.expectEqualStrings("s", got.columns[0].name);
        try testing.expectEqual(f.len, got.len);
    }
    {
        var in: std.Io.Reader = .fixed(bytes);
        try testing.expectError(error.LimitExceeded, stream.StreamReader.open(testing.allocator, &in, .{ .max_body_bytes = 8 }));
    }
    {
        var in: std.Io.Reader = .fixed("");
        try testing.expectError(error.Malformed, stream.StreamReader.open(testing.allocator, &in, .{}));
    }
}

test "reader: every truncation and byte flip of a multi-batch stream is an error or batches, never a crash" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const f = try st.sampleFrame(a);
    const bytes = try writeAll(testing.allocator, f.columns, &.{ f, f }, .{ .ordered_dictionaries = &.{ false, true, false } });
    defer testing.allocator.free(bytes);
    const copy = try a.dupe(u8, bytes);
    for (0..bytes.len) |n| {
        var in: std.Io.Reader = .fixed(bytes[0..n]);
        const r = stream.StreamReader.open(testing.allocator, &in, .{}) catch continue;
        defer r.deinit();
        while (r.next() catch null) |_| {}
    }
    var i: usize = 0;
    // Every third octet. The long form damages it in all three ways, else
    // in one of them in turn.
    const values = [_]u8{ 0x00, 0xff, 0x80 };
    const long = testkit.longForm("ARROW_FUZZ");
    while (i < bytes.len) : (i += 3) {
        for (values, 0..) |x, v| {
            if (!long and v != (i / 3) % values.len) continue;
            const keep = copy[i];
            copy[i] = x;
            defer copy[i] = keep;
            var in: std.Io.Reader = .fixed(copy);
            const r = stream.StreamReader.open(testing.allocator, &in, .{}) catch continue;
            defer r.deinit();
            while (r.next() catch null) |_| {}
        }
    }
}

fn allocScenario(gpa: Allocator, bytes_in: []const u8, f: df.Frame) !void {
    // A fixed buffer: an allocating writer would turn its own OutOfMemory into WriteFailed.
    var buf: [1 << 18]u8 = undefined;
    var fw: std.Io.Writer = .fixed(&buf);
    {
        const w = try stream.StreamWriter.open(gpa, &fw, f.columns, .{ .compression = .zstd, .ordered_dictionaries = &.{ false, true, false } });
        defer w.deinit();
        try w.writeBatch(f);
        try w.writeBatch(f);
        try w.finish();
    }
    var in: std.Io.Reader = .fixed(bytes_in);
    const r = try stream.StreamReader.open(gpa, &in, .{});
    defer r.deinit();
    while (try r.next()) |_| {}
}

test "allocation failure: open, write, read leak nothing and fail with OutOfMemory only" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const f = try st.sampleFrame(a);
    const bytes = try bytesReplacement(testing.allocator);
    defer testing.allocator.free(bytes);
    try testing.checkAllAllocationFailures(testing.allocator, allocScenario, .{ bytes, f });
}

test "reader: a dictionary replaced many times keeps one dictionary" {
    const gpa = testing.allocator;
    const fields = [_]schema.Field{.{ .name = "c", .type = .utf8, .dictionary = .{ .id = 0 } }};
    const one: ipc.FieldNode = .{ .length = 1, .null_count = 0 };
    var batches: std.ArrayList(st.HandBatch) = .empty;
    defer batches.deinit(gpa);
    for (0..200) |_| {
        try batches.append(gpa, .{ .length = 1, .dict_id = 0, .nodes = &.{one}, .bufs = &.{ "", bytesOf(i32, &.{ 0, 1 }), "z" } });
        try batches.append(gpa, .{ .length = 1, .nodes = &.{one}, .bufs = &.{ "", bytesOf(i32, &.{0}) } });
    }
    const bytes = try st.hand(gpa, &fields, batches.items);
    defer gpa.free(bytes);
    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(gpa, &in, .{ .max_cells = 16 });
    defer r.deinit();
    var n: usize = 0;
    while (try r.next()) |g| : (n += 1) try testing.expectEqualStrings("z", g.columnAt(0).get(0).text);
    try testing.expectEqual(@as(usize, 200), n); // the cell budget is per message, not per stream
}

// ── no-panic sweep 2026-12-22: what the incremental reader keeps ────────────

fn liveBytes(f: *const std.testing.FailingAllocator) usize {
    return f.allocated_bytes - f.freed_bytes;
}

/// `bytes` with message `which` (0 is the schema) repeated `times` in place of once.
fn repeatMessage(gpa: Allocator, bytes: []const u8, which: usize, times: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var pos: usize = 0;
    var i: usize = 0;
    while (true) : (i += 1) {
        const start = pos;
        _ = ipc.readMessage(bytes, &pos) catch break;
        for (0..if (i == which) times else 1) |_| try out.appendSlice(gpa, bytes[start..pos]);
    }
    try ipc.writeEos(gpa, &out);
    return out.toOwnedSlice(gpa);
}

const cat_cols = [_]Column{.{ .name = "c", .type = .categorical }};

/// `n` batches, batch `i` with a dictionary of `i + 1` entries of `width` bytes: all but
/// the first dictionary batch is a delta.
fn growingDict(a: Allocator, gpa: Allocator, n: usize, width: usize) ![]u8 {
    const frames = try a.alloc(df.Frame, n);
    const words = try a.alloc([]const u8, n);
    for (words, 0..) |*w, i| {
        const s = try a.alloc(u8, width);
        @memset(s, 'a');
        _ = std.mem.print(s, "{d:0>6}", .{i}) catch unreachable;
        w.* = s;
    }
    for (frames, 0..) |*f, i| {
        const codes = try a.dupe(u32, &.{@intCast(i)});
        f.* = .{ .columns = &cat_cols, .data = try a.dupe(df.ColumnData, &.{try cat(a, words[0 .. i + 1], codes)}), .len = 1 };
    }
    return writeAll(gpa, &cat_cols, frames, .{});
}

test "reader: decoding a grown dictionary again frees the copy before" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const bytes = try growingDict(arena_state.allocator(), testing.allocator, 200, 1000);
    defer testing.allocator.free(bytes);
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{});
    var in: std.Io.Reader = .fixed(bytes);
    const r = try stream.StreamReader.open(counting.allocator(), &in, .{});
    defer r.deinit();
    var n: usize = 0;
    while (try r.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, 200), n);
    // 200 kB of dictionary. Keeping every re-decoded copy would be 20 MB.
    try testing.expect(liveBytes(&counting) < 4 << 20);
}

test "reader: a run of dictionary batches does not pile up before the record batch" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const bytes = try growingDict(arena_state.allocator(), testing.allocator, 1, 4000);
    defer testing.allocator.free(bytes);
    // Message 1 is the dictionary: each repeat replaces the one before.
    const many = try repeatMessage(testing.allocator, bytes, 1, 1000);
    defer testing.allocator.free(many);
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{});
    var in: std.Io.Reader = .fixed(many);
    const r = try stream.StreamReader.open(counting.allocator(), &in, .{});
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), (try r.next()).?.len);
    // 4 MB of messages went by.
    try testing.expect(liveBytes(&counting) < 1 << 20);
}

test "reader: the deltas of one dictionary stay within max_body_bytes" {
    // 100 deltas of one entry each. Their bodies count, and so does 1 kB of batch
    // metadata each: small entries pass the small cap by the latter only, large entries
    // pass the large cap by the former only.
    for ([_]struct { width: usize, cap: u64, fits: bool }{
        .{ .width = 100, .cap = 64 << 10, .fits = false },
        .{ .width = 100, .cap = 1 << 20, .fits = true },
        .{ .width = 4000, .cap = 256 << 10, .fits = false },
        .{ .width = 4000, .cap = 1 << 20, .fits = true },
    }) |case| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const bytes = try growingDict(arena_state.allocator(), testing.allocator, 2, case.width);
        defer testing.allocator.free(bytes);
        // [schema, dictionary, record, delta, record]: the delta 100 times over.
        const many = try repeatMessage(testing.allocator, bytes, 3, 100);
        defer testing.allocator.free(many);
        var in: std.Io.Reader = .fixed(many);
        const r = try stream.StreamReader.open(testing.allocator, &in, .{ .max_body_bytes = case.cap });
        defer r.deinit();
        _ = (try r.next()).?;
        if (case.fits) {
            try testing.expectEqual(@as(usize, 1), (try r.next()).?.len);
        } else try testing.expectError(error.LimitExceeded, r.next());
    }
}

test "reader: a replacement starts the dictionary's byte count again" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const bytes = try growingDict(arena_state.allocator(), testing.allocator, 2, 100);
    defer testing.allocator.free(bytes);
    // [schema, dictionary, record, delta, record], then everything after the schema again
    // and again: 100 deltas in all, never two of them on one dictionary.
    var pos: usize = 0;
    _ = try ipc.readMessage(bytes, &pos);
    var many: std.ArrayList(u8) = .empty;
    defer many.deinit(testing.allocator);
    try many.appendSlice(testing.allocator, bytes[0..pos]);
    for (0..100) |_| try many.appendSlice(testing.allocator, bytes[pos .. bytes.len - 8]);
    var in: std.Io.Reader = .fixed(many.items);
    const r = try stream.StreamReader.open(testing.allocator, &in, .{ .max_body_bytes = 64 << 10 });
    defer r.deinit();
    var n: usize = 0;
    while (try r.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, 200), n);
}

test "writer: a categorical whose offsets leave its bytes is written, not a panic" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const bad: df.ColumnData = .{ .categorical = .{
        .codes = .{ .values = &.{0} },
        .dict = .{ .offsets = &.{ 0, 5 }, .bytes = "ab" },
    } };
    const f: df.Frame = .{ .columns = &cat_cols, .data = try a.dupe(df.ColumnData, &.{bad}), .len = 1 };
    // Twice: the second batch compares with what the first one remembered.
    const bytes = try writeAll(testing.allocator, &cat_cols, &.{ f, f }, .{});
    testing.allocator.free(bytes);

    // Offsets that go backwards, and good offsets whose bytes are shorter the next time.
    const cases = [_][2]struct { offs: []const usize, bytes: []const u8 }{
        .{ .{ .offs = &.{ 2, 1 }, .bytes = "ab" }, .{ .offs = &.{ 2, 1 }, .bytes = "ab" } },
        .{ .{ .offs = &.{ 0, 2 }, .bytes = "ab" }, .{ .offs = &.{ 0, 2 }, .bytes = "a" } },
    };
    for (cases) |case| {
        var frames: [2]df.Frame = undefined;
        for (&frames, case) |*fr, d| {
            const col: df.ColumnData = .{ .categorical = .{
                .codes = .{ .values = &.{0} },
                .dict = .{ .offsets = d.offs, .bytes = d.bytes },
            } };
            fr.* = .{ .columns = &cat_cols, .data = try a.dupe(df.ColumnData, &.{col}), .len = 1 };
        }
        const out = try writeAll(testing.allocator, &cat_cols, &frames, .{});
        testing.allocator.free(out);
    }
}
