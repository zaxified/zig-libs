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
