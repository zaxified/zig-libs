// SPDX-License-Identifier: MIT

//! `Kerning` against HarfBuzz: `testdata/kern_goldens.txt`, made by
//! `tools/make_kern_fixture.py`, over `fixture_kern.ttf`,
//! `fixture_kern_old.ttf` (a `kern` table, no `GPOS`) and the variable
//! `fixture_layout_var.ttf`.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");

const goldens = @embedFile("testdata/kern_goldens.txt");
const fixtures = [_]struct { name: []const u8, data: []const u8 }{
    .{ .name = "fixture_kern.ttf", .data = @embedFile("testdata/fixture_kern.ttf") },
    .{ .name = "fixture_kern_old.ttf", .data = @embedFile("testdata/fixture_kern_old.ttf") },
    .{ .name = "fixture_layout_var.ttf", .data = @embedFile("testdata/fixture_layout_var.ttf") },
};

fn dataOf(name: []const u8) []const u8 {
    for (fixtures) |f| if (std.mem.eql(u8, f.name, name)) return f.data;
    unreachable;
}

const Glyphs = struct {
    s: []const u16,

    pub fn next(g: *Glyphs) ?u16 {
        if (g.s.len == 0) return null;
        defer g.s = g.s[1..];
        return g.s[0];
    }
};

test "kerning equals HarfBuzz's on every golden run" {
    var lines = std.mem.tokenizeScalar(u8, goldens, '\n');
    var checked: usize = 0;
    var adjusted: usize = 0;
    var failed: usize = 0;
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        var fields = std.mem.splitScalar(u8, line, '|');
        const font = try root.Font.parse(dataOf(fields.next().?), 0);
        var opts: root.KerningOptions = .{ .script = fields.next().?[0..4].* };
        const lang = fields.next().?;
        if (lang.len != 0) opts.language = lang[0..4].*;
        var axes: [4]root.AxisValue = undefined;
        var n_axes: usize = 0;
        var vary = std.mem.tokenizeScalar(u8, fields.next().?, ',');
        while (vary.next()) |a| : (n_axes += 1) {
            axes[n_axes] = .{ .tag = a[0..4].*, .value = try std.fmt.parseFloat(f64, a[5..]) };
        }
        opts.axes = axes[0..n_axes];
        var glyphs: [32]u16 = undefined;
        var n: usize = 0;
        var ids = std.mem.tokenizeScalar(u8, fields.next().?, ' ');
        while (ids.next()) |g| : (n += 1) glyphs[n] = try std.fmt.parseInt(u16, g, 10);
        var want: [32]i32 = undefined;
        var m: usize = 0;
        var deltas = std.mem.tokenizeScalar(u8, fields.next().?, ' ');
        while (deltas.next()) |d| : (m += 1) want[m] = try std.fmt.parseInt(i32, d, 10);
        try testing.expectEqual(n, m);

        var kerning = try root.Kerning.init(testing.allocator, &font, opts);
        defer kerning.deinit();
        var got: [32]i32 = undefined;
        try kerning.adjust(glyphs[0..n], got[0..n]);
        var sum: i64 = 0;
        for (got[0..n]) |d| sum += d;
        try testing.expectEqual(sum, try kerning.total(Glyphs{ .s = glyphs[0..n] }));
        checked += 1;
        for (want[0..n]) |d| if (d != 0) {
            adjusted += 1;
        };
        if (!std.mem.eql(i32, want[0..n], got[0..n])) {
            failed += 1;
            if (failed <= 5) std.debug.print("{s}\n  got {any}\n", .{ line, got[0..n] });
        }
    }
    try testing.expectEqual(@as(usize, 0), failed);
    try testing.expect(checked > 150 and adjusted > 150);
}

test "a static font takes no axes; an empty run and a run of one have no pairs" {
    const font = try root.Font.parse(dataOf("fixture_kern.ttf"), 0);
    try testing.expectError(error.InvalidAxis, root.Kerning.init(testing.allocator, &font, .{ .axes = &.{.{ .tag = "wght".*, .value = 700 }} }));
    var kerning = try root.Kerning.init(testing.allocator, &font, .{});
    defer kerning.deinit();
    try testing.expect(!kerning.isEmpty());
    try kerning.adjust(&.{}, &.{});
    var one: [1]i32 = .{7};
    try kerning.adjust(&.{2}, &one);
    try testing.expectEqual(@as(i32, 0), one[0]);
    // A glyph id past the font's glyphs is in no table.
    var two: [2]i32 = undefined;
    try kerning.adjust(&.{ 0xffff, 0xffff }, &two);
    try testing.expectEqualSlices(i32, &.{ 0, 0 }, &two);
}

test "a font without any kerning is empty" {
    const font = try root.Font.parse(@embedFile("testdata/fixture.ttf"), 0);
    var kerning = try root.Kerning.init(testing.allocator, &font, .{});
    defer kerning.deinit();
    try testing.expect(kerning.isEmpty());
}

test "damaged layout tables are refused or read, never a crash" {
    var prng: std.Random.DefaultPrng = .init(0x6b65726e);
    const rand = prng.random();
    var refused: usize = 0;
    var read: usize = 0;
    for (fixtures) |f| {
        const data = try testing.allocator.dupe(u8, f.data);
        defer testing.allocator.free(data);
        const tables = [_][]const u8{ "GPOS", "GDEF", "kern" };
        const count = std.mem.readInt(u16, data[4..6], .big);
        for (0..count) |i| {
            const rec = 12 + i * 16;
            for (tables) |tag| {
                if (!std.mem.eql(u8, data[rec..][0..4], tag)) continue;
                const off = std.mem.readInt(u32, data[rec + 8 ..][0..4], .big);
                const len = std.mem.readInt(u32, data[rec + 12 ..][0..4], .big);
                for (0..1500) |_| {
                    var saved: [4]struct { at: usize, was: u8 } = undefined;
                    for (&saved) |*s| {
                        const at = off + rand.uintLessThan(usize, len);
                        s.* = .{ .at = at, .was = data[at] };
                        data[at] = if (rand.boolean()) rand.int(u8) else 0xff;
                    }
                    defer {
                        var k = saved.len;
                        while (k > 0) {
                            k -= 1;
                            data[saved[k].at] = saved[k].was;
                        }
                    }
                    const font = root.Font.parse(data, 0) catch continue;
                    var kerning = root.Kerning.init(testing.allocator, &font, .{}) catch {
                        refused += 1;
                        continue;
                    };
                    defer kerning.deinit();
                    var glyphs: [16]u16 = undefined;
                    for (&glyphs) |*g| g.* = rand.uintLessThan(u16, font.glyph_count);
                    var out: [16]i32 = undefined;
                    kerning.adjust(&glyphs, &out) catch {
                        refused += 1;
                        continue;
                    };
                    read += 1;
                }
            }
        }
    }
    // The damage reaches both outcomes.
    try testing.expect(refused > 100 and read > 100);
}

const kern = @import("kern.zig");

const Crafted = struct {
    /// Lookups of the `kern` feature, all naming one lookup table.
    lookups: u16,
    /// Subtables of that table, all naming one pair subtable, whose coverage
    /// is empty.
    subtables: u16 = 0,
    /// The lookup type: 2 is a pair adjustment.
    kind: u16 = 2,
    /// Instead: one format 2 subtable of 0xFFFF x 0xFFFF classes.
    huge_classes: bool = false,
    /// Not 0: a variable font, its GDEF store one item of this many regions.
    regions: u16 = 0,
};

fn be(out: *std.ArrayList(u8), values: []const u16) !void {
    for (values) |v| try out.appendSlice(testing.allocator, &.{ @intCast(v >> 8), @truncate(v) });
}

/// `fixture_kern.ttf` with a `GPOS` of this shape; the caller frees it.
fn crafted(c: Crafted) ![]u8 {
    const gpa = testing.allocator;
    var t: std.ArrayList(u8) = .empty;
    defer t.deinit(gpa);
    const n = c.lookups;
    const script_len = 20;
    const feature_len = 12 + 2 * n;
    try be(&t, &.{ 1, 0, 10, 10 + script_len, 10 + script_len + feature_len });
    try be(&t, &.{ 1, 0x6c61, 0x746e, 8, 4, 0, 0, 0xffff, 1, 0 }); // latn: feature 0
    try be(&t, &.{ 1, 0x6b65, 0x726e, 8, 0, n }); // kern
    for (0..n) |i| try be(&t, &.{@intCast(i)});
    try be(&t, &.{n});
    for (0..n) |_| try be(&t, &.{2 + 2 * n});
    const count = if (c.huge_classes) 1 else c.subtables;
    try be(&t, &.{ c.kind, 0, count });
    for (0..count) |_| try be(&t, &.{6 + 2 * count});
    if (c.huge_classes) {
        try be(&t, &.{ 2, 16, 4, 0, 16, 16, 0xffff, 0xffff });
        try be(&t, &.{ 2, 0 }); // coverage and both class definitions: empty
    } else {
        try be(&t, &.{ 1, 10, 4, 0, 0 }); // format 1, no pair sets
        try be(&t, &.{ 1, 0 }); // coverage: empty
    }

    const data = dataOf(if (c.regions == 0) "fixture_kern.ttf" else "fixture_layout_var.ttf");
    var gdef: std.ArrayList(u8) = .empty;
    defer gdef.deinit(gpa);
    if (c.regions != 0) {
        const font = try root.Font.parse(data, 0);
        const axes = font.variation.?.axis_count;
        try be(&gdef, &.{ 1, 3, 0, 0, 0, 0, 0, 0, 18 }); // the store at 18
        try be(&gdef, &.{ 1, 0, 12, 1, 0, 16 + axes * 6, axes, 1 });
        for (0..axes) |_| try be(&gdef, &.{ 0, 0, 0 });
        try be(&gdef, &.{ 0, 0, c.regions });
        for (0..c.regions) |_| try be(&gdef, &.{0});
    }
    const out = try std.mem.concat(gpa, u8, &.{ data, t.items, gdef.items });
    const tables = std.mem.readInt(u16, out[4..6], .big);
    for (0..tables) |i| {
        const rec = out[12 + i * 16 ..][0..16];
        const at, const len = if (std.mem.eql(u8, rec[0..4], "GPOS"))
            .{ data.len, t.items.len }
        else if (c.regions != 0 and std.mem.eql(u8, rec[0..4], "GDEF"))
            .{ data.len + t.items.len, gdef.items.len }
        else
            continue;
        std.mem.writeInt(u32, rec[8..12], @intCast(at), .big);
        std.mem.writeInt(u32, rec[12..16], @intCast(len), .big);
    }
    return out;
}

test "what a run costs is bounded however the lookups are laid out" {
    const Case = struct { font: Crafted, refused: bool = false };
    for ([_]Case{
        .{ .font = .{ .lookups = 30000 } }, // empty lookups: dropped
        .{ .font = .{ .lookups = 30000, .subtables = 1 }, .refused = true },
        // another type's long list, named by every lookup: reading it is charged
        .{ .font = .{ .lookups = 30000, .subtables = 3000, .kind = 3 }, .refused = true },
        .{ .font = .{ .lookups = 1025, .subtables = 1 }, .refused = true },
        .{ .font = .{ .lookups = 1024, .subtables = 1 } },
        .{ .font = .{ .lookups = 1, .subtables = 1024 } },
        .{ .font = .{ .lookups = 2, .subtables = 1024 }, .refused = true },
    }) |c| {
        const data = try crafted(c.font);
        defer testing.allocator.free(data);
        const font = try root.Font.parse(data, 0);
        if (c.refused) {
            try testing.expectError(error.Malformed, root.Kerning.init(testing.allocator, &font, .{}));
            continue;
        }
        var kerning = try root.Kerning.init(testing.allocator, &font, .{});
        defer kerning.deinit();
        const glyphs: [64]u16 = @splat(1);
        var out: [64]i32 = undefined;
        kern.test_steps = 0;
        try kerning.adjust(&glyphs, &out);
        try testing.expect(kern.test_steps <= glyphs.len * 2 * kern.max_subtables);
        if (c.font.subtables == 0) try testing.expectEqual(@as(usize, 0), kern.test_steps);
    }
}

test "lookups times the regions of one delta times the axes is bounded" {
    const variable = try root.Font.parse(dataOf("fixture_layout_var.ttf"), 0);
    const most: u16 = kern.max_pair_cost / 1024 / variable.variation.?.axis_count;
    const Case = struct { font: Crafted, refused: bool };
    for ([_]Case{
        .{ .font = .{ .lookups = most, .subtables = 1, .regions = 1024 }, .refused = false },
        .{ .font = .{ .lookups = most + 1, .subtables = 1, .regions = 1024 }, .refused = true },
        .{ .font = .{ .lookups = 1, .subtables = 1, .regions = 1025 }, .refused = true },
    }) |c| {
        const data = try crafted(c.font);
        defer testing.allocator.free(data);
        const font = try root.Font.parse(data, 0);
        const got = root.Kerning.init(testing.allocator, &font, .{});
        if (c.refused) {
            try testing.expectError(error.Malformed, got);
        } else {
            var kerning = try got;
            defer kerning.deinit();
        }
    }
}

test "class counts whose product passes 32 bits are refused" {
    const data = try crafted(.{ .lookups = 1, .huge_classes = true });
    defer testing.allocator.free(data);
    const font = try root.Font.parse(data, 0);
    try testing.expectError(error.Malformed, root.Kerning.init(testing.allocator, &font, .{}));
}
