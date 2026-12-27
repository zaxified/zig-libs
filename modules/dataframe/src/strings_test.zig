// SPDX-License-Identifier: MIT
//! What the polars replay (`oracle2l_test.zig`) cannot ask: cells that are not UTF-8, `rfind`
//! (polars has none), offsets composing with `slice`, and the pattern cache of `replace_expr`.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const fm = @import("frame.zig");
const vm = @import("value.zig");
const fnx = @import("exprfn.zig");

const Value = vm.Value;
const Expr = df.Expr;

fn textColumn(a: std.mem.Allocator, names: []const []const u8, cols_in: []const []const []const u8) !df.Frame {
    const cols = try a.alloc(df.Column, names.len);
    const data = try a.alloc(fm.ColumnData, names.len);
    for (cols, data, names, cols_in) |*c, *d, n, xs| {
        c.* = .{ .name = n, .type = .text };
        const cells = try a.alloc(Value, xs.len);
        for (cells, xs) |*v, t| v.* = .{ .text = t };
        d.* = try fm.columnFromCells(a, cells);
    }
    return .{ .columns = cols, .data = data, .len = cols_in[0].len };
}

fn evalOne(a: std.mem.Allocator, f: df.Frame, e: Expr) !df.Series {
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = e }});
    return g.series("o").?;
}

test "find, rfind: character offsets compose with slice; a cell that is no UTF-8 counts bytes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{ "日本語日本", "h\xc3\xa9\xff l", "abcabc" }});
    const s: Expr = .{ .col = "s" };
    const hon: Expr = .{ .lit = .{ .text = "本" } };
    const l: Expr = .{ .lit = .{ .text = "l" } };
    const r = try evalOne(a, f, .{ .binary = .{ .op = .rfind, .l = &s, .r = &hon } });
    try testing.expectEqual(@as(i64, 4), r.get(0).int);
    const r2 = try evalOne(a, f, .{ .binary = .{ .op = .rfind, .l = &s, .r = &l } });
    // "h\xc3\xa9\xff l" is not UTF-8: the byte offset, as `slice` counts it.
    try testing.expectEqual(@as(i64, 5), r2.get(1).int);
    const at = try evalOne(a, f, .{ .binary = .{ .op = .find, .l = &s, .r = &hon } });
    try testing.expectEqual(@as(i64, 1), at.get(0).int);
    // slice from the answer starts with the needle.
    try testing.expectEqualStrings("本語日本", try fnx.slice(a, "日本語日本", at.get(0).int, null));
    try testing.expectEqual(@as(usize, 2), fnx.charOffset("é é é", 3));
    try testing.expectEqual(@as(usize, 0), fnx.charOffset("", 0));
}

test "find_many: overlapping matches ending in a later position keep their own character offsets" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{"ééabcé"}});
    const s: Expr = .{ .col = "s" };
    const r = try evalOne(a, f, .{ .find_many = .{ .x = &s, .patterns = &.{ "éabc", "a", "bcé", "é" }, .overlapping = true } });
    const want = [_]i64{ 0, 1, 2, 1, 3, 5 };
    const got = r.get(0).list;
    try testing.expectEqual(want.len, got.len());
    for (want, 0..) |w, i| try testing.expectEqual(w, got.get(i).int);
}

test "replaceLiteral: limit, empty pattern, the result bound" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("-h-é-", try fnx.replaceLiteral(a, "hé", "", "-", null));
    try testing.expectEqualStrings("-h-é", try fnx.replaceLiteral(a, "hé", "", "-", 2));
    try testing.expectEqualStrings("hé", try fnx.replaceLiteral(a, "hé", "", "-", 0));
    try testing.expectEqualStrings("xxaa", try fnx.replaceLiteral(a, "aaaaaa", "aa", "x", 2));
    const big = try a.alloc(u8, 1 << 20);
    @memset(big, 'a');
    try testing.expectError(error.TooLarge, fnx.replaceLiteral(a, big, "a", big, null));
}

test "replace_expr: more patterns than the cache holds, in a repeating order, answer as each alone" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 40 patterns over 400 rows, so slots are evicted and refilled many times.
    const n = 400;
    const ss = try a.alloc([]const u8, n);
    const ps = try a.alloc([]const u8, n);
    const vs = try a.alloc([]const u8, n);
    for (ss, ps, vs, 0..) |*s, *p, *v, i| {
        const k = (i * 7) % 40;
        s.* = try a.print("x{d}y{d}z", .{ k, k });
        p.* = try a.print("y{d}(z)", .{k});
        v.* = "$1$1";
    }
    const f = try textColumn(a, &.{ "s", "p", "v" }, &.{ ss, ps, vs });
    const x: Expr = .{ .col = "s" };
    const p: Expr = .{ .col = "p" };
    const v: Expr = .{ .col = "v" };
    const r = try evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &p, .value = &v } });
    for (0..n) |i| {
        const k = (i * 7) % 40;
        try testing.expectEqualStrings(try a.print("x{d}zz", .{k}), r.get(i).text);
    }
}

test "replace_expr: a pattern or value that is no text is BadExpr; an invalid regex after eviction still fails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{"aaa"}});
    const x: Expr = .{ .col = "s" };
    const one: Expr = .{ .lit = .{ .int = 1 } };
    const t: Expr = .{ .lit = .{ .text = "a" } };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &one, .value = &t } }));
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &t, .value = &one } }));
    const bad: Expr = .{ .lit = .{ .text = "[" } };
    try testing.expectError(error.BadPattern, evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &bad, .value = &t } }));
}

test "bin.find_many: refusals as str.find_many" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = try a.dupe(df.Column, &.{.{ .name = "b", .type = .binary }});
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = try fm.columnFromCells(a, &.{.{ .text = "\xff\x00\xffa" }});
    const f: df.Frame = .{ .columns = cols, .data = data, .len = 1 };
    const x: Expr = .{ .col = "b" };
    const r = try evalOne(a, f, .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{"\xff"} } } } });
    try testing.expectEqual(@as(i64, 0), r.get(0).list.get(0).int);
    try testing.expectEqual(@as(i64, 2), r.get(0).list.get(1).int);
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{""} } } } }));
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{"a"}, .overlapping = true, .leftmost = true } } } }));
}

test "bin.find_many: ASCII case folding, and the list is declared uint32" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = try a.dupe(df.Column, &.{.{ .name = "b", .type = .binary }});
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = try fm.columnFromCells(a, &.{.{ .text = "xAa" }});
    const f: df.Frame = .{ .columns = cols, .data = data, .len = 1 };
    const x: Expr = .{ .col = "b" };
    const find: Expr = .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{"a"}, .ascii_case_insensitive = true } } } };
    const r = try evalOne(a, f, find);
    try testing.expectEqual(@as(usize, 2), r.get(0).list.len());
    try testing.expectEqual(@as(i64, 1), r.get(0).list.get(0).int);

    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = find }});
    try testing.expectEqual(vm.ColumnType.uint32, g.columns[g.columnIndex("o").?].inner[0].type);
}

test "replace_expr: a binary operand is BadExpr, a null value leaves no text in a number's place" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = try a.dupe(df.Column, &.{ .{ .name = "b", .type = .binary }, .{ .name = "n", .type = .int } });
    const data = try a.alloc(fm.ColumnData, 2);
    data[0] = try fm.columnFromCells(a, &.{.{ .text = "a" }});
    data[1] = try fm.columnFromCells(a, &.{.{ .int = 7 }});
    const f: df.Frame = .{ .columns = cols, .data = data, .len = 1 };
    const b: Expr = .{ .col = "b" };
    const n: Expr = .{ .col = "n" };
    const t: Expr = .{ .lit = .{ .text = "a" } };
    const nothing: Expr = .{ .lit = .null };
    for ([_][3]*const Expr{ .{ &b, &t, &t }, .{ &t, &b, &t }, .{ &t, &t, &b } }) |o|
        try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace_expr = .{ .x = o[0], .pattern = o[1], .value = o[2] } }));
    const r = try evalOne(a, f, .{ .replace_expr = .{ .x = &n, .pattern = &t, .value = &nothing } });
    try testing.expect(r.get(0) == .null);
}

test "find_many in a cell that is no UTF-8 counts bytes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{"\xff\x80\x80a"}});
    const s: Expr = .{ .col = "s" };
    const r = try evalOne(a, f, .{ .find_many = .{ .x = &s, .patterns = &.{"a"} } });
    try testing.expectEqual(@as(i64, 3), r.get(0).list.get(0).int);
}

test "BoundedText takes a vectored write and a splat whole" {
    var out: fnx.BoundedText = .{ .a = testing.allocator };
    defer out.list.deinit(testing.allocator);
    var parts = [_][]const u8{ "ab", "cd", "e" };
    try out.writer.writeVecAll(&parts);
    var pat = [_][]const u8{"-="};
    try out.writer.writeSplatAll(&pat, 3);
    try testing.expectEqualStrings("abcde-=-=-=", out.list.items);
}

test "replaceLiteral: the bound holds for the text behind the last replacement" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try a.alloc(u8, fnx.max_text_result);
    @memset(t, 'a');
    try testing.expectError(error.TooLarge, fnx.replaceLiteral(a, t, "a", "bb", 1));
}

test "roundSigFigs counts the digits of an unsigned integer and of a decimal" {
    try testing.expectEqual(@as(?f64, 12300), fnx.roundSigFigs(.{ .uint = 12345 }, 3).asFloat());
    const scale = 1_000_000_000_000; // `Value.decimal`'s
    try testing.expectEqual(@as(?f64, 12300), fnx.roundSigFigs(.{ .decimal = 12345 * scale }, 3).asFloat());
}

/// An allocator that refuses past `cap` live bytes and remembers the most that were live.
const Peak = struct {
    child: std.mem.Allocator,
    cap: usize = std.math.maxInt(usize),
    live: usize = 0,
    peak: usize = 0,

    fn allocator(p: *Peak) std.mem.Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn grow(p: *Peak, old: usize, new: usize) void {
        p.live = p.live - old + new;
        p.peak = @max(p.peak, p.live);
    }

    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        if (len > p.cap - p.live) return null;
        const r = p.child.rawAlloc(len, al, ra) orelse return null;
        p.grow(0, len);
        return r;
    }

    fn resize(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, len: usize, ra: usize) bool {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        if (len > m.len and len - m.len > p.cap - p.live) return false;
        if (!p.child.rawResize(m, al, len, ra)) return false;
        p.grow(m.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        if (len > m.len and len - m.len > p.cap - p.live) return null;
        const r = p.child.rawRemap(m, al, len, ra) orelse return null;
        p.grow(m.len, len);
        return r;
    }

    fn free(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        p.child.rawFree(m, al, ra);
        p.live -= m.len;
    }
};

/// A 32 KiB text times a 64 KiB replacement is 2 GiB. The evaluation must answer `TooLarge`
/// with no more than a few times `max_text_result` live; a writer that checks only at the end
/// runs into the cap and answers `OutOfMemory`.
fn expectBounded(e: Expr) !void {
    var peak: Peak = .{ .child = testing.allocator, .cap = 8 * fnx.max_text_result };
    var arena = std.heap.ArenaAllocator.init(peak.allocator());
    defer arena.deinit();
    const a = arena.allocator();
    const text = try a.alloc(u8, 1 << 15);
    @memset(text, 'a');
    const with = try a.alloc(u8, 1 << 16);
    @memset(with, 'b');
    const f = try textColumn(a, &.{ "s", "p", "v" }, &.{ &.{text}, &.{"."}, &.{with} });
    var ex = e;
    switch (ex) {
        .replace_regex => |*r| r.with = with,
        else => {},
    }
    try testing.expectError(error.TooLarge, evalOne(a, f, ex));
    try testing.expect(peak.peak < 8 * fnx.max_text_result);
}

test "replace_regex: a result past max_text_result stops at the bound" {
    const s: Expr = .{ .col = "s" };
    try expectBounded(.{ .replace_regex = .{ .x = &s, .pattern = ".", .with = "" } });
}

test "replace_regex with a literal value: the same bound" {
    const s: Expr = .{ .col = "s" };
    try expectBounded(.{ .replace_regex = .{ .x = &s, .pattern = ".", .with = "", .literal = true } });
}

test "replace_expr: a value from the data times many matches stops at the bound" {
    const s: Expr = .{ .col = "s" };
    const p: Expr = .{ .col = "p" };
    const v: Expr = .{ .col = "v" };
    try expectBounded(.{ .replace_expr = .{ .x = &s, .pattern = &p, .value = &v, .all = true } });
}

test "replace_expr: the pattern cache holds no more for 10,000 distinct patterns than for 100" {
    const rows = 10_000;
    var peaks: [3]usize = undefined;
    for ([_]usize{ 8, 100, rows }, &peaks) |distinct, *out| {
        var input = std.heap.ArenaAllocator.init(testing.allocator);
        defer input.deinit();
        const ia = input.allocator();
        const ss = try ia.alloc([]const u8, rows);
        const ps = try ia.alloc([]const u8, rows);
        for (ss, ps, 0..) |*s, *p, i| {
            const k = 100_000 + i % distinct; // every pattern the same length
            s.* = try ia.print("x{d}(z)", .{k});
            p.* = try ia.print("x{d}\\(z", .{k});
        }
        const f = try textColumn(ia, &.{ "s", "p", "v" }, &.{ ss, ps, ss });
        var peak: Peak = .{ .child = testing.allocator };
        var arena = std.heap.ArenaAllocator.init(peak.allocator());
        defer arena.deinit();
        const x: Expr = .{ .col = "s" };
        const p: Expr = .{ .col = "p" };
        const v: Expr = .{ .col = "v" };
        _ = try evalOne(arena.allocator(), f, .{ .replace_expr = .{ .x = &x, .pattern = &p, .value = &v } });
        out.* = peak.peak;
    }
    // An evicted slot reuses its memory: 100 patterns take no more than 8 that all stay.
    try testing.expect(peaks[1] <= peaks[0] + (1 << 20));
    // 100 patterns already miss on every row, so only the number of distinct ones differs.
    try testing.expect(peaks[2] <= peaks[1] + (1 << 20));
}
