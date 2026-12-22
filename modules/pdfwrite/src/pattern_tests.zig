// SPDX-License-Identifier: MIT

//! Tests of tiling patterns (`Document.beginPattern`, ISO 32000-1 8.7.3). The
//! expected dictionaries and operators are written by hand from the standard:
//! the pattern matrix maps the pattern's space to the default space of the page
//! (8.7.3.1), which for this module's y-down coordinates is the product worked
//! out in the comments below.

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const tests = @import("tests.zig");

const red: pdf.Color = .{ .r = 255 };
const blue: pdf.Color = .{ .b = 255 };

const Made = struct {
    out: std.Io.Writer.Allocating,
    file: tests.File,

    fn deinit(m: *Made) void {
        m.file.deinit(testing.allocator);
        m.out.deinit();
    }
};

/// The object number of the first object whose text contains `needle`.
fn find(f: tests.File, needle: []const u8) ?usize {
    for (1..f.offsets.len) |i| {
        if (f.offsets[i] == 0) continue;
        if (std.mem.find(u8, f.object(i), needle) != null) return i;
    }
    return null;
}

/// A tile of 10 by 20 points with a red square in its upper left corner.
fn redTile(d: *pdf.Document, spec: pdf.PatternSpec) !pdf.PatternId {
    var t = try d.beginPattern(spec);
    defer t.deinit();
    try t.page.fillRect(.{ .x = 0, .y = 0, .w = 5, .h = 5 }, red);
    return t.finish();
}

test "a pattern: the dictionary, its stream, the resource name and the fill operators" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    const id = try redTile(&d, .{ .width = 10, .height = 20 });
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.fillPattern(.{ .x = 10, .y = 20, .w = 50, .h = 30 }, id);
    try p.path(&.{
        .{ .move = .{ .x = 0, .y = 0 } },
        .{ .line = .{ .x = 10, .y = 0 } },
        .{ .line = .{ .x = 10, .y = 10 } },
    }, .{ .pattern = id, .even_odd = true, .stroke = .{ .width = 1 } });
    try p.end();
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);

    // the pattern is the first object after the page's (1-4 are fixed, page 5, content 6)
    const pat = find(f, "/PatternType 1").?;
    // The identity matrix: a point (x, y) of the cell, y down, is on the page, y down, at the
    // same (x, y); in the PDF's y-up spaces that is (x, 100 - 20 + y_up) = F = 80 above.
    try testing.expectEqualStrings(
        "<< /Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 20] /XStep 10 /YStep 20 " ++
            "/Matrix [1 0 0 1 0 80] /Resources << >> /Length 23 >>",
        std.mem.trimEnd(u8, f.object(pat), "\n"),
    );
    const cell = try f.stream(testing.allocator, pat);
    defer testing.allocator.free(cell);
    try testing.expectEqualStrings("1 0 0 rg 0 15 5 5 re f\n", cell);

    const page = try f.page(testing.allocator, 0);
    defer testing.allocator.free(page);
    try testing.expectEqualStrings(
        "/Pattern cs /P0 scn 10 80 m 60 80 l 60 50 l 10 50 l h f\n" ++
            "/Pattern cs /P0 scn 0 G 1 w 0 100 m 10 100 l 10 90 l B*\n",
        page,
    );
    try testing.expectEqualStrings("<< /Font << >> /XObject << >> /Pattern << /P0 6 0 R >> >>", f.object(3));
    try testing.expectEqual(pat, @as(usize, 6));
}

test "the pattern matrix: scale and shift, then a quarter turn, worked out by hand" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    // cell 10 x 20, page 100 high; the caller's matrix scales by 2 and 3 and moves by (5, 7)
    const a = try redTile(&d, .{ .width = 10, .height = 20, .matrix = .{ .a = 2, .d = 3, .e = 5, .f = 7 } });
    // a quarter turn (a=0 b=1 c=-1 d=0) and a shift of (10, 20); steps of 12 and 25 leave gaps
    const b = try redTile(&d, .{ .width = 10, .height = 20, .x_step = 12, .y_step = 25, .matrix = .{ .a = 0, .b = 1, .c = -1, .d = 0, .e = 10, .f = 20 } });
    var p = try d.addPage(.{ .w = 50, .h = 100 });
    defer p.deinit();
    try p.fillPattern(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, a);
    try p.fillPattern(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, b);
    try p.end();
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // Scale: x' = 2x + 5, y' = 3y + 7 (y down); the cell is 20 high, so the tile's y_up = 20 - y:
    // X = 2 x_up + 5; Y = 100 - (3 (20 - y_up) + 7) = 3 y_up + 33, hence [2 0 0 3 5 33].
    try testing.expect(find(f, "/XStep 10 /YStep 20 /Matrix [2 0 0 3 5 33]") != null);
    // The turn: the point (x_up 3, y_up 16) is the cell's (3, 4), which goes to
    // (-4 + 10, 3 + 20) = (6, 23), so on the page, y up, to (6, 77): [0 -1 1 0 -10 80] gives
    // X = 16 - 10 = 6, Y = -3 + 80 = 77.
    try testing.expect(find(f, "/XStep 12 /YStep 25 /Matrix [0 -1 1 0 -10 80]") != null);
}

test "one pattern object for each page height, a name for each; equal tiles are one pattern" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    const a = try redTile(&d, .{ .width = 10, .height = 20 });
    const a2 = try redTile(&d, .{ .width = 10, .height = 20 });
    try testing.expectEqual(a, a2);
    try testing.expectEqual(@as(usize, 1), d.patterns.items.len);
    // each thing that differs makes another pattern
    const b = try redTile(&d, .{ .width = 10, .height = 20, .x_step = 11 });
    const c = try redTile(&d, .{ .width = 10, .height = 20, .matrix = .{ .e = 1 } });
    const e = try redTile(&d, .{ .width = 11, .height = 20 });
    var other = try d.beginPattern(.{ .width = 10, .height = 20 });
    try other.page.fillRect(.{ .x = 0, .y = 0, .w = 5, .h = 6 }, red);
    const g = try other.finish();
    other.deinit();
    var other2 = try d.beginPattern(.{ .width = 10, .height = 20 });
    try other2.page.fillRect(.{ .x = 0, .y = 0, .w = 5, .h = 5 }, blue);
    const g2 = try other2.finish();
    other2.deinit();
    const all = [_]pdf.PatternId{ b, c, e, g, g2 };
    for (all, 0..) |x, i| {
        try testing.expect(x != a);
        for (all[i + 1 ..]) |y| try testing.expect(x != y);
    }
    var p1 = try d.addPage(.{ .w = 100, .h = 100 });
    defer p1.deinit();
    try p1.fillPattern(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, a);
    try p1.fillPattern(.{ .x = 20, .y = 0, .w = 10, .h = 10 }, a);
    try p1.fillPattern(.{ .x = 40, .y = 0, .w = 10, .h = 10 }, b);
    try p1.end();
    var p2 = try d.addPage(.{ .w = 100, .h = 100 }); // same height: the same objects
    defer p2.deinit();
    try p2.fillPattern(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, a);
    try p2.end();
    var p3 = try d.addPage(.{ .w = 100, .h = 150 }); // another height: another object
    defer p3.deinit();
    try p3.fillPattern(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, a);
    try p3.end();
    try d.finish();
    try testing.expectEqual(@as(usize, 3), d.pattern_uses.items.len);
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    var n: usize = 0;
    for (1..f.offsets.len) |i| {
        if (f.offsets[i] != 0 and std.mem.find(u8, f.object(i), "/PatternType 1") != null) n += 1;
    }
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expect(find(f, "/Matrix [1 0 0 1 0 80]") != null); // 100 - 20
    try testing.expect(find(f, "/Matrix [1 0 0 1 0 130]") != null); // 150 - 20
    const names = f.object(3);
    try testing.expect(std.mem.find(u8, names, "/Pattern << /P0 ") != null);
    try testing.expect(std.mem.find(u8, names, " /P2 ") != null);
    try testing.expect(std.mem.find(u8, names, " /P3 ") == null);
}

test "the same calls make the same bytes" {
    var first: ?[]u8 = null;
    defer if (first) |x| testing.allocator.free(x);
    for (0..2) |_| {
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
        defer d.deinit();
        const id = try redTile(&d, .{ .width = 10, .height = 20, .matrix = .{ .a = 0.5, .e = 3.25 } });
        var p = try d.addPage(.a4);
        defer p.deinit();
        try p.fillPattern(.{ .x = 10, .y = 20, .w = 50, .h = 30 }, id);
        try p.end();
        try d.finish();
        if (first) |x| try testing.expectEqualSlices(u8, x, out.written()) else first = try testing.allocator.dupe(u8, out.written());
    }
}

test "a tile keeps the resources it names: an image, a gradient, an opacity" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    _ = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .gray = &.{7} } }); // /I0, not used by the tile
    const img = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .gray = &.{9} } }); // /I1
    const sh = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 10, .y1 = 0, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } } });
    var t = try d.beginPattern(.{ .width = 10, .height = 10 });
    defer t.deinit();
    try t.page.image(img, .{ .x = 0, .y = 0, .w = 5, .h = 5 });
    try t.page.image(img, .{ .x = 5, .y = 5, .w = 5, .h = 5 });
    try t.page.pushGraphicsState(.{ .fill = 0.5 });
    try t.page.fillShading(.{ .x = 0, .y = 5, .w = 5, .h = 5 }, sh);
    // the clip and the state are still open: `finish` closes them
    const id = try t.finish();
    var p = try d.addPage(.{ .w = 100, .h = 100 });
    defer p.deinit();
    try p.fillPattern(.{ .x = 0, .y = 0, .w = 50, .h = 50 }, id);
    try p.end();
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const pat = find(f, "/PatternType 1").?;
    const o = f.object(pat);
    const res = o[std.mem.find(u8, o, "/Resources").?..];
    try testing.expect(std.mem.startsWith(u8, res, "/Resources << /XObject << /I1 6 0 R >> /Shading << /Sh0 7 0 R >> /ExtGState << /GS0 << /Type /ExtGState /ca 0.5 >> >> >>"));
    const cell = try f.stream(testing.allocator, pat);
    defer testing.allocator.free(cell);
    try testing.expectEqualStrings(
        "q 5 0 0 5 0 5 cm /I1 Do Q\n" ++
            "q 5 0 0 5 5 0 cm /I1 Do Q\n" ++
            "q /GS0 gs\n" ++
            "q 0 0 5 5 re W n q 1 0 0 -1 0 10 cm /Sh0 sh Q\n" ++
            "Q\n" ++
            "Q\n",
        cell,
    );
}

test "what a tile cannot hold, and what the geometry must be" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .language = "en" });
    defer d.deinit();
    const font = try d.addFont(tests.fixture, 0);
    const id = try redTile(&d, .{ .width = 10, .height = 10 });
    const objects = d.offsets.items.len;

    const nan = std.math.nan(f64);
    try testing.expectError(error.BadPattern, d.beginPattern(.{ .width = 0, .height = 10 }));
    try testing.expectError(error.BadPattern, d.beginPattern(.{ .width = 10, .height = -1 }));
    try testing.expectError(error.BadPattern, d.beginPattern(.{ .width = 10, .height = 10, .x_step = 0 }));
    try testing.expectError(error.BadPattern, d.beginPattern(.{ .width = 10, .height = 10, .y_step = -5 }));
    try testing.expectError(error.BadPattern, d.beginPattern(.{ .width = 10, .height = 10, .matrix = .{ .a = 0 } }));
    try testing.expectError(error.BadPattern, d.beginPattern(.{ .width = 10, .height = 10, .matrix = .{ .a = 1, .b = 2, .c = 0.5, .d = 1 } })); // a d - b c = 0
    try testing.expectError(error.BadNumber, d.beginPattern(.{ .width = nan, .height = 10 }));
    try testing.expectError(error.BadNumber, d.beginPattern(.{ .width = 10, .height = 10, .x_step = 1.5e9 }));
    try testing.expectError(error.BadNumber, d.beginPattern(.{ .width = 10, .height = 10, .matrix = .{ .e = std.math.inf(f64) } }));
    // a small step (overlap) and a huge one are fine
    _ = try redTile(&d, .{ .width = 10, .height = 10, .x_step = 0.001, .y_step = 1e9 });

    var t = try d.beginPattern(.{ .width = 10, .height = 10 });
    defer t.deinit();
    const pg = &t.page;
    try testing.expectError(error.BadPattern, pg.text(.{ .font = font, .size = 10 }, 0, 5, "A"));
    try testing.expectError(error.BadPattern, pg.textRotated(.{ .font = font, .size = 10 }, 0, 5, 30, "A"));
    try testing.expectError(error.BadPattern, pg.link(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, "https://example.org/"));
    try testing.expectError(error.BadPattern, pg.linkToName(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, "n"));
    try testing.expectError(error.BadPattern, pg.linkToPage(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, 0, 0));
    try testing.expectError(error.BadPattern, pg.destination("n", 0));
    try testing.expectError(error.BadPattern, pg.bookmark(0, "b", 0));
    try testing.expectError(error.BadPattern, pg.tagOpen(.p, .{}));
    try testing.expectError(error.BadPattern, pg.tagClose());
    try testing.expectError(error.BadPattern, pg.artifactOpen(.plain));
    try testing.expectError(error.BadPattern, pg.artifactClose());
    try testing.expectError(error.BadPattern, pg.end());
    // a pattern inside a pattern
    try testing.expectError(error.BadPattern, pg.fillPattern(.{ .x = 0, .y = 0, .w = 5, .h = 5 }, id));
    // a refused text names no font
    try testing.expect(!d.fonts.items[0].named);
    try testing.expectEqual(@as(usize, 0), pg.content.written().len);

    // on a page: a colour and a pattern together; a pattern of another document
    var p = try d.addPage(.a4);
    defer p.deinit();
    const seg = [_]pdf.Segment{ .{ .move = .{ .x = 0, .y = 0 } }, .{ .line = .{ .x = 5, .y = 5 } }, .{ .line = .{ .x = 0, .y = 5 } } };
    try testing.expectError(error.BadPattern, p.path(&seg, .{ .fill = red, .pattern = id }));
    const not_made: pdf.PatternId = @fromBackingInt(7);
    try testing.expectError(error.BadPattern, p.path(&seg, .{ .pattern = not_made }));
    try testing.expectError(error.BadPattern, p.fillPattern(.{ .x = 0, .y = 0, .w = 5, .h = 5 }, not_made));
    try testing.expectError(error.BadNumber, p.fillPattern(.{ .x = nan, .y = 0, .w = 5, .h = 5 }, id));
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
    try testing.expectEqual(@as(usize, 0), d.pattern_uses.items.len);
    try testing.expectEqual(objects + 1, d.offsets.items.len); // the page's number and nothing else
}

test "a pattern in a tagged document: the page's painting is marked, the cell's content is not" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false, .tagged = true, .language = "en" });
    defer d.deinit();
    const id = try redTile(&d, .{ .width = 10, .height = 10 }); // drawn with no element open: fine, it is not content
    var p = try d.addPage(.{ .w = 100, .h = 100 });
    defer p.deinit();
    try testing.expectError(error.Untagged, p.fillPattern(.{ .x = 0, .y = 0, .w = 50, .h = 50 }, id));
    try testing.expectEqual(@as(usize, 0), d.pattern_uses.items.len); // refused before anything was written
    try p.tagOpen(.figure, .{ .alt = "A hatched square" });
    try p.fillPattern(.{ .x = 0, .y = 0, .w = 50, .h = 50 }, id);
    try p.tagClose();
    try p.artifactOpen(.background);
    try p.fillPattern(.{ .x = 50, .y = 50, .w = 50, .h = 50 }, id);
    try p.artifactClose();
    try p.end();
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const pat = find(f, "/PatternType 1").?;
    const cell = try f.stream(testing.allocator, pat);
    defer testing.allocator.free(cell);
    try testing.expectEqualStrings("1 0 0 rg 0 5 5 5 re f\n", cell);
    const page = try f.page(testing.allocator, 0);
    defer testing.allocator.free(page);
    try testing.expectEqualStrings(
        "/Figure << /MCID 0 >> BDC /Pattern cs /P0 scn 0 100 m 50 100 l 50 50 l 0 50 l h f\nEMC\n" ++
            "/Artifact << /Type /Background >> BDC /Pattern cs /P0 scn 50 50 m 100 50 l 100 0 l 50 0 l h f\nEMC\n",
        page,
    );
}

test "patterns in every allocation failure" {
    const Run = struct {
        fn tile(d: *pdf.Document, img: pdf.ImageId) !pdf.PatternId {
            var t = try d.beginPattern(.{ .width = 10, .height = 10 });
            defer t.deinit();
            try t.page.image(img, .{ .x = 0, .y = 0, .w = 5, .h = 5 });
            try t.page.pushGraphicsState(.{ .fill = 0.5 });
            try t.page.fillRect(.{ .x = 0, .y = 0, .w = 5, .h = 5 }, red);
            return t.finish();
        }
        fn draw(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{});
            defer d.deinit();
            const img = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .gray = &.{9} } });
            const id = try tile(&d, img);
            try testing.expectEqual(id, try tile(&d, img)); // the same cell: the same pattern
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.fillPattern(.{ .x = 0, .y = 0, .w = 50, .h = 50 }, id);
            try p.end();
            try d.finish();
        }
        fn run(gpa: std.mem.Allocator) !void {
            var out: std.Io.Writer.Discarding = .init(&.{});
            draw(gpa, &out.writer) catch |err| return if (err == error.WriteFailed) error.OutOfMemory else err;
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
}
