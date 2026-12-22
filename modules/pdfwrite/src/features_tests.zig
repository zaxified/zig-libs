// SPDX-License-Identifier: MIT

//! Tests of stroke caps, joins and the miter limit, page labels, opacity and
//! blend modes, and internal links with named destinations. The operators and
//! dictionaries are written by hand from ISO 32000-1 (8.4.3.3-8.4.3.5, 8.4.5,
//! 12.4.2, 12.3.2, 12.5.6.5) and the same calls must give the same bytes.

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const t = @import("tests.zig");
const File = t.File;

const Out = std.Io.Writer.Allocating;
const plain: pdf.Options = .{ .compress = false };

fn expectPage(file: File, index: usize, want: []const u8) !void {
    const got = try file.page(testing.allocator, index);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

// ── strokes ─────────────────────────────────────────────────────────────────

test "stroke: cap, join and miter limit are written only when they differ, and undone" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.line(10, 20, 30, 20, .{ .cap = .round });
    try p.line(10, 20, 30, 20, .{ .cap = .projecting_square });
    try p.line(10, 20, 30, 20, .{ .cap = .butt, .join = .miter, .miter_limit = 10 }); // the defaults
    try p.line(10, 20, 30, 20, .{ .join = .round });
    try p.line(10, 20, 30, 20, .{ .join = .bevel });
    try p.line(10, 20, 30, 20, .{ .miter_limit = 1 });
    try p.line(10, 20, 30, 20, .{ .miter_limit = 2.5 });
    try p.line(10, 20, 30, 20, .{ .dash = .{ 3, 1 }, .cap = .round, .join = .bevel, .miter_limit = 4 });
    try p.strokeRect(.{ .x = 10, .y = 10, .w = 30, .h = 20 }, .{ .join = .round, .cap = .round });
    const segs = [_]pdf.Segment{ .{ .move = .{ .x = 10, .y = 20 } }, .{ .line = .{ .x = 30, .y = 20 } } };
    try p.path(&segs, .{ .stroke = .{ .join = .bevel, .miter_limit = 3 } });
    try p.path(&segs, .{ .fill = .black, .stroke = .{ .cap = .round }, .even_odd = true });
    try p.path(&segs, .{ .fill = .black }); // no stroke: nothing to undo
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try expectPage(f, 0,
        \\0 G 0.5 w 1 J 10 80 m 30 80 l S
        \\0 J
        \\0 G 0.5 w 2 J 10 80 m 30 80 l S
        \\0 J
        \\0 G 0.5 w 10 80 m 30 80 l S
        \\0 G 0.5 w 1 j 10 80 m 30 80 l S
        \\0 j
        \\0 G 0.5 w 2 j 10 80 m 30 80 l S
        \\0 j
        \\0 G 0.5 w 1 M 10 80 m 30 80 l S
        \\10 M
        \\0 G 0.5 w 2.5 M 10 80 m 30 80 l S
        \\10 M
        \\0 G 0.5 w [3 1 ] 0 d 1 J 2 j 4 M 10 80 m 30 80 l S
        \\[] 0 d
        \\0 J
        \\0 j
        \\10 M
        \\0 G 0.5 w 1 J 1 j 10 70 30 20 re S
        \\0 J
        \\0 j
        \\0 G 0.5 w 2 j 3 M 10 80 m 30 80 l S
        \\0 j
        \\10 M
        \\0 g 0 G 0.5 w 1 J 10 80 m 30 80 l B*
        \\0 J
        \\0 g 10 80 m 30 80 l f
        \\
    );
}

test "stroke: a miter limit below 1 or not a number is refused, 1 is not" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    const nan = std.math.nan(f64);
    const segs = [_]pdf.Segment{ .{ .move = .{ .x = 1, .y = 1 } }, .{ .line = .{ .x = 3, .y = 3 } } };
    for ([_]f64{ -1, 0, 0.999, nan, std.math.inf(f64), 1.0000001e9 }) |m| {
        const s: pdf.Stroke = .{ .miter_limit = m };
        try testing.expectError(error.BadNumber, p.line(0, 0, 1, 1, s));
        try testing.expectError(error.BadNumber, p.strokeRect(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, s));
        try testing.expectError(error.BadNumber, p.path(&segs, .{ .stroke = s }));
        try testing.expectError(error.BadNumber, p.ellipse(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, .{ .stroke = s }));
    }
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
    try p.line(0, 0, 1, 1, .{ .miter_limit = 1 });
    try p.line(0, 0, 1, 1, .{ .miter_limit = 1e9 });
    try testing.expect(p.content.written().len > 0);
}

// ── page labels ─────────────────────────────────────────────────────────────

fn pages(d: *pdf.Document, n: usize) !void {
    for (0..n) |_| {
        var p = try d.addPage(.{ .w = 100, .h = 100 });
        defer p.deinit();
        try p.end();
    }
}

test "page labels: every style, a prefix, a start, per range" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    try d.setPageLabel(0, .{ .style = .roman_lower });
    try pages(&d, 2);
    try d.setPageLabel(2, .{});
    try pages(&d, 1);
    try d.setPageLabel(3, .{ .style = .letters_upper, .prefix = "A-", .start = 3 });
    try pages(&d, 1);
    try d.setPageLabel(4, .{ .style = .roman_upper, .start = 7 });
    try pages(&d, 1);
    try d.setPageLabel(5, .{ .style = .letters_lower });
    try pages(&d, 1);
    try d.setPageLabel(6, .{ .style = null, .prefix = "Cover (1)" });
    try pages(&d, 1);
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings(
        "<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /r >> 2 << /S /D >> " ++
            "3 << /S /A /P (A-) /St 3 >> 4 << /S /R /St 7 >> 5 << /S /a >> 6 << /P (Cover \\(1\\)) >>] >> >>",
        f.object(1),
    );
}

test "page labels: page 0 gets the default when the first label is later; a repeat replaces; order does not matter" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    try pages(&d, 3);
    try d.setPageLabel(2, .{ .style = .letters_lower });
    try d.setPageLabel(1, .{ .style = .roman_upper, .prefix = "x" });
    try d.setPageLabel(2, .{ .style = .roman_lower, .prefix = "long prefix replaced" });
    try d.setPageLabel(2, .{ .style = .decimal, .start = 5 });
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings(
        "<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /D >> 1 << /S /R /P (x) >> 2 << /S /D /St 5 >>] >> >>",
        f.object(1),
    );
}

test "page labels: bad numbers and text are refused; one for a page given up is left out" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    try testing.expectError(error.BadNumber, d.setPageLabel(0, .{ .start = 0 }));
    try testing.expectError(error.BadNumber, d.setPageLabel(0, .{ .start = 1_000_000_001 }));
    try testing.expectError(error.BadNumber, d.setPageLabel(1_000_000_001, .{}));
    try testing.expectError(error.InvalidUtf8, d.setPageLabel(0, .{ .prefix = "\xff" }));
    try d.setPageLabel(0, .{ .start = 1_000_000_000 });
    try d.setPageLabel(1_000_000_000, .{}); // the largest index; no such page, so it is left out
    try pages(&d, 1);
    try d.setPageLabel(1, .{ .style = .roman_lower }); // the page about to be drawn
    try d.setPageLabel(7, .{ .style = .roman_lower }); // a page that will not be there
    {
        var p = try d.addPage(.a4);
        p.deinit(); // given up
    }
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings("<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /D /St 1000000000 >>] >> >>", f.object(1));
}

test "page labels: the empty page an empty document gets takes the label of page 0" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    {
        var p = try d.addPage(.a4);
        p.deinit();
    }
    try d.setPageLabel(0, .{});
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings("<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /D >>] >> >>", f.object(1));
}

// ── opacity and blend modes ─────────────────────────────────────────────────

test "graphics state: opacity and blend mode, shared and written once" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    const img = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .gray = &.{7} } });
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.pushGraphicsState(.{ .fill = 0.25, .stroke = 0.5, .blend = .multiply });
        try p.fillRect(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, .{ .r = 255 });
        try p.text(.{ .font = font, .size = 10 }, 1, 2, "A");
        try p.image(img, .{ .x = 0, .y = 0, .w = 1, .h = 1 });
        try p.line(0, 0, 5, 5, .{});
        try p.popGraphicsState();
        try p.pushGraphicsState(.{ .fill = 0.5 });
        try p.pushGraphicsState(.{ .blend = .screen });
        try p.pushGraphicsState(.{ .stroke = 0, .fill = 1 });
        try p.pushGraphicsState(.{ .fill = 0.25, .stroke = 0.50001, .blend = .multiply }); // 0.50001 is written 0.5
        try p.pushGraphicsState(.{}); // saves only
        try p.end(); // closes the five
    }
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.pushGraphicsState(.{ .fill = 0.5 }); // the same as on page 0
        try p.popGraphicsState();
        try p.pushGraphicsState(.{ .stroke = 0.75 }); // a stroke alone is a state, too
        try p.popGraphicsState();
        try p.end();
    }
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings(
        "<< /Font << /F0 14 0 R >> /XObject << /I0 5 0 R >> /ExtGState <<" ++
            " /GS0 << /Type /ExtGState /CA 0.5 /ca 0.25 /BM /Multiply >>" ++
            " /GS1 << /Type /ExtGState /ca 0.5 >>" ++
            " /GS2 << /Type /ExtGState /BM /Screen >>" ++
            " /GS3 << /Type /ExtGState /CA 0 /ca 1 >>" ++
            " /GS4 << /Type /ExtGState /CA 0.75 >> >> >>",
        f.object(3),
    );
    try expectPage(f, 0,
        \\q /GS0 gs
        \\1 0 0 rg 0 90 10 10 re f
        \\0 g BT /F0 10 Tf 1 98 Td <0001> Tj ET
        \\q 1 0 0 1 0 99 cm /I0 Do Q
        \\0 G 0.5 w 0 100 m 5 95 l S
        \\Q
        \\q /GS1 gs
        \\q /GS2 gs
        \\q /GS3 gs
        \\q /GS0 gs
        \\q
        \\Q
        \\Q
        \\Q
        \\Q
        \\Q
        \\
    );
    try expectPage(f, 1, "q /GS1 gs\nQ\nq /GS4 gs\nQ\n");
}

test "graphics state: every blend mode has its name" {
    const names = [_][]const u8{
        "Normal",    "Multiply",   "Screen",    "Overlay",    "Darken",    "Lighten", "ColorDodge",
        "ColorBurn", "HardLight",  "SoftLight", "Difference", "Exclusion", "Hue",     "Saturation",
        "Color",     "Luminosity",
    };
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    inline for (@typeInfo(pdf.BlendMode).@"enum".field_names) |n| try p.pushGraphicsState(.{ .blend = @field(pdf.BlendMode, n) });
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(testing.allocator);
    try want.appendSlice(testing.allocator, "<< /Font << >> /XObject << >> /ExtGState <<");
    for (names, 0..) |n, i| try want.print(testing.allocator, " /GS{d} << /Type /ExtGState /BM /{s} >>", .{ i, n });
    try want.appendSlice(testing.allocator, " >> >>");
    try testing.expectEqualStrings(want.items, f.object(3));
}

test "graphics state: opacity outside 0..1 or not a number is refused, the ends are not" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    const nan = std.math.nan(f64);
    for ([_]f64{ -0.0001, 1.0001, -1, 2, nan, std.math.inf(f64), -std.math.inf(f64) }) |v| {
        try testing.expectError(error.BadNumber, p.pushGraphicsState(.{ .fill = v }));
        try testing.expectError(error.BadNumber, p.pushGraphicsState(.{ .stroke = v }));
        try testing.expectError(error.BadNumber, p.pushGraphicsState(.{ .fill = 0.5, .stroke = v, .blend = .hue }));
        try testing.expectError(error.BadNumber, p.pushGraphicsState(.{ .fill = v, .stroke = 0.5 }));
    }
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
    try testing.expectEqual(@as(usize, 0), d.gstates.items.len);
    try testing.expectError(error.NoClip, p.popGraphicsState());
    try p.pushGraphicsState(.{ .fill = 0, .stroke = 1 });
    try p.popGraphicsState();
    try testing.expectError(error.NoClip, p.popGraphicsState());
    try testing.expectEqualStrings("q /GS0 gs\nQ\n", p.content.written());
}

test "graphics state: in a tagged document it is not marked, the painting inside it is" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .tagged = true, .language = "en", .compress = false });
    defer d.deinit();
    var p = try d.addPage(.{ .w = 100, .h = 100 });
    defer p.deinit();
    try testing.expectError(error.Untagged, p.fillRect(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, .black));
    try p.tagOpen(.figure, .{ .alt = "a box" });
    try p.pushGraphicsState(.{ .fill = 0.5 });
    try p.fillRect(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, .black);
    try p.popGraphicsState();
    try p.tagClose();
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try expectPage(f, 0, "q /GS0 gs\n/Figure << /MCID 0 >> BDC 0 g 0 90 10 10 re f\nEMC\nQ\n");
}

// ── internal links and named destinations ───────────────────────────────────

/// Two pages (200 x 100, 300 x 400) whose links `draw` makes; the document read back.
fn twoPages(opts: pdf.Options, out: *Out, comptime draw: fn (*pdf.Document, *pdf.Page, usize) anyerror!void) !File {
    var d: pdf.Document = try .init(testing.allocator, &out.writer, opts);
    defer d.deinit();
    inline for (.{ pdf.Size{ .w = 200, .h = 100 }, pdf.Size{ .w = 300, .h = 400 } }, 0..) |size, i| {
        var p = try d.addPage(size);
        defer p.deinit();
        try draw(&d, &p, i);
        try p.end();
    }
    try d.finish();
    return .read(testing.allocator, out.written());
}

test "a link to a page: the page's object and a height counted in that page's own height" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    const f = try twoPages(plain, &out, struct {
        fn draw(_: *pdf.Document, p: *pdf.Page, i: usize) !void {
            const r: pdf.Rect = .{ .x = 10, .y = 20, .w = 30, .h = 5 };
            if (i == 0) {
                try p.linkToPage(r, 0, 10); // itself
                try testing.expectError(error.BadDestination, p.linkToPage(r, 2, 0)); // two on
                try testing.expectError(error.BadNumber, p.linkToPage(r, 0, std.math.nan(f64)));
            } else {
                try p.linkToPage(r, 0, 30); // back to the 100 high page
                try p.linkToPage(r, 1, 30); // itself, 400 high
                try p.link(r, "u");
            }
        }
    }.draw);
    defer f.deinit(testing.allocator);
    const ids = try f.pageIds(testing.allocator);
    defer testing.allocator.free(ids);
    var buf: [200]u8 = undefined;
    // page 0: one annotation, to itself, 10 below its top of 100
    const a0 = try f.ref(ids[0], "/Annots ");
    try testing.expectEqualStrings(
        try std.mem.print(&buf, "<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [10 75 40 80 ] /Dest [{d} 0 R /XYZ null 90 null] >>", .{ids[0]}),
        f.object(a0),
    );
    const list = std.mem.sliceTo(try f.after(ids[1], "/Annots ["), ']');
    var it = std.mem.tokenizeScalar(u8, list, ' ');
    var n: usize = 0;
    while (it.next()) |tok| : (n += 1) {
        _ = it.next(); // "0"
        _ = it.next(); // "R"
        const id = try std.fmt.parseInt(usize, tok, 10);
        const o = f.object(id);
        switch (n) {
            0 => try testing.expectEqualStrings(
                try std.mem.print(&buf, "<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [10 375 40 380 ] /Dest [{d} 0 R /XYZ null 70 null] >>", .{ids[0]}),
                o,
            ),
            1 => try testing.expectEqualStrings(
                try std.mem.print(&buf, "<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [10 375 40 380 ] /Dest [{d} 0 R /XYZ null 370 null] >>", .{ids[1]}),
                o,
            ),
            else => try testing.expect(std.mem.endsWith(u8, o, "/A << /S /URI /URI (u) >> >>")),
        }
    }
    try testing.expectEqual(@as(usize, 3), n);
}

test "named destinations: a sorted name tree, a link to a name before or after it, with attachments too" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    try d.attach(.{ .name = "a.xml", .data = "<a/>" });
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.destination("chapter 2", 40);
        try p.linkToName(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, "Appendix (A)"); // defined on the page after
        try p.linkToName(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, "chapter 2");
        try p.destination("a", 0);
        try p.end();
    }
    {
        var p = try d.addPage(.{ .w = 300, .h = 400 });
        defer p.deinit();
        try p.destination("Appendix (A)", 1.5);
        try p.end();
    }
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const ids = try f.pageIds(testing.allocator);
    defer testing.allocator.free(ids);
    var buf: [400]u8 = undefined;
    const cat = f.object(1);
    const at = std.mem.find(u8, cat, "/Names <<").?;
    try testing.expectEqualStrings(
        try std.mem.print(&buf, "/Names << /Dests << /Names [(Appendix \\(A\\)) [{d} 0 R /XYZ null 398.5 null] (a) [{d} 0 R /XYZ null 100 null] " ++
            "(chapter 2) [{d} 0 R /XYZ null 60 null]] >> /EmbeddedFiles << /Names [(a.xml) 6 0 R] >> >> >>", .{ ids[1], ids[0], ids[0] }),
        cat[at..],
    );
    const l1 = try f.ref(ids[0], "/Annots ");
    try testing.expect(std.mem.endsWith(u8, f.object(l1), "/Rect [0 90 10 100 ] /Dest (Appendix \\(A\\)) >>"));
    try testing.expect(std.mem.endsWith(u8, f.object(l1 + 1), "/Dest (chapter 2) >>"));
}

test "named destinations: bad names, a repeated name and a link to nothing are refused" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 0, .y = 0, .w = 1, .h = 1 };
    for ([_][]const u8{ "", "tab\t", "\x1f", "\x7f", "caf\xc3\xa9" }) |bad| {
        try testing.expectError(error.BadDestination, p.destination(bad, 0));
        try testing.expectError(error.BadDestination, p.linkToName(r, bad));
    }
    try testing.expectError(error.BadNumber, p.destination("x", std.math.nan(f64)));
    try testing.expectError(error.BadNumber, p.linkToName(.{ .x = std.math.nan(f64), .y = 0, .w = 1, .h = 1 }, "x"));
    try p.destination(" ~", 0); // the ends of printable ASCII
    try testing.expectError(error.BadDestination, p.destination(" ~", 5));
    try testing.expectEqual(@as(usize, 1), d.dests.items.len);
    try testing.expectEqual(@as(usize, 0), p.annots.items.len);
    try p.linkToName(r, "typo");
    try p.end();
    try testing.expectError(error.BadDestination, d.finish());
}

test "internal links in a tagged document take the Link element's path, outside it they are Untagged" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .tagged = true, .language = "en", .compress = false });
    defer d.deinit();
    var p = try d.addPage(.{ .w = 100, .h = 100 });
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 10, .y = 20, .w = 30, .h = 5 };
    try p.destination("here", 10);
    try testing.expectError(error.Untagged, p.linkToPage(r, 0, 0));
    try testing.expectError(error.Untagged, p.linkToName(r, "here"));
    try testing.expectEqual(@as(usize, 0), d.next_key - 1); // the page's key only
    try p.tagOpen(.link, .{ .alt = "to here" });
    try p.linkToPage(r, 0, 5);
    try p.linkToName(r, "here");
    try p.tagClose();
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const ids = try f.pageIds(testing.allocator);
    defer testing.allocator.free(ids);
    const a = try f.ref(ids[0], "/Annots ");
    var buf: [300]u8 = undefined;
    try testing.expectEqualStrings(
        try std.mem.print(&buf, "<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [10 75 40 80 ] /StructParent 1 /Contents (to here) /Dest [{d} 0 R /XYZ null 95 null] >>", .{ids[0]}),
        f.object(a),
    );
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [10 75 40 80 ] /StructParent 2 /Contents (to here) /Dest (here) >>",
        f.object(a + 1),
    );
    // both annotations are kids of the one Link element and in the parent tree
    try testing.expect(std.mem.find(u8, out.written(), "/OBJR") != null);
    var count: usize = 0;
    var from: usize = 0;
    while (std.mem.findPos(u8, out.written(), from, "/Type /OBJR")) |i| : (from = i + 1) count += 1;
    try testing.expectEqual(@as(usize, 2), count);
}

test "features: out of memory frees everything" {
    const Run = struct {
        fn draw(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{});
            defer d.deinit();
            try d.setPageLabel(0, .{ .prefix = "a" });
            try d.setPageLabel(0, .{ .prefix = "b" });
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.pushGraphicsState(.{ .fill = 0.5 });
            try p.pushGraphicsState(.{ .fill = 0.5 });
            try p.destination("x", 1);
            try p.linkToName(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, "x");
            try p.linkToPage(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, 0, 1);
            try p.line(0, 0, 1, 1, .{ .cap = .round });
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

test "features: the same calls give the same bytes" {
    var a: Out = .init(testing.allocator);
    defer a.deinit();
    var b: Out = .init(testing.allocator);
    defer b.deinit();
    const Run = struct {
        fn make(out: *Out) !void {
            var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
            defer d.deinit();
            try d.setPageLabel(0, .{ .style = .roman_upper });
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.pushGraphicsState(.{ .fill = 0.3, .blend = .overlay });
            try p.destination("z", 3);
            try p.destination("y", 2);
            try p.linkToName(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, "z");
            try p.line(0, 0, 1, 1, .{ .join = .bevel, .miter_limit = 2 });
            try p.end();
            try d.finish();
        }
    };
    try Run.make(&a);
    try Run.make(&b);
    try testing.expectEqualSlices(u8, a.written(), b.written());
}
