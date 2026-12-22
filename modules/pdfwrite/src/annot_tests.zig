// SPDX-License-Identifier: MIT

//! Tests of the annotations beyond links (text notes, highlight, underline,
//! strike-out; ISO 32000-1 12.5.6.4 and 12.5.6.10) and of PDF/A part 2. The
//! dictionaries are written by hand from the standard; that a whole document
//! conforms is veraPDF's word (`tools/verapdf_check.py`).

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const t = @import("tests.zig");
const File = t.File;

const srgb = @embedFile("testdata/srgb.icc");
const Out = std.Io.Writer.Allocating;

const plain: pdf.Options = .{ .compress = false };

fn expectFmt(file: File, id: usize, comptime fmt: []const u8, args: anytype) !void {
    const want = try std.fmt.allocPrint(testing.allocator, fmt, args);
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, file.object(id));
}

test "a text note: print flag, icon name, rectangle from the top left, appearance stream" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.note(.{ .x = 10, .y = 20 }, .comment, .{ .contents = "Check this", .author = "Ann", .modified = .{ .year = 2026, .month = 12, .day = 22 } });
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // the appearance is numbered first (6), the annotation after it (7), the page is 5
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Text /F 28 /Rect [10 60 30 80 ] /C [1 0.8392 0 ] /Contents (Check this) /T (Ann) /M (D:20261222000000) /Name /Comment /Open false /AP << /N 6 0 R >> >>",
        f.object(7),
    );
    try testing.expect(std.mem.find(u8, f.object(5), "/Annots [7 0 R ]") != null);
    try testing.expectEqualStrings("/Type /XObject /Subtype /Form /BBox [10 60 30 80 ] /Length", f.object(6)[3..][0..58]);
    const ap = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(ap);
    try testing.expect(std.mem.startsWith(u8, ap, "1 0.8392 0 rg 0 G 1 w "));
}

test "the text of an annotation is UTF-16BE where it holds more than ASCII" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.note(.{ .x = 0, .y = 0 }, .note, .{ .contents = "\u{17d}lu\u{165} \u{1f600}", .author = "\u{c1}" });
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const o = f.object(7);
    try testing.expect(std.mem.find(u8, o, "/Contents <feff017d006c007501650020d83dde00>") != null);
    try testing.expect(std.mem.find(u8, o, "/T <feff00c1>") != null);
}

test "a markup: QuadPoints are top left, top right, bottom left, bottom right; Rect is their union" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const lines = [_]pdf.Rect{ .{ .x = 10, .y = 10, .w = 50, .h = 10 }, .{ .x = 5, .y = 22, .w = 80, .h = 10 } };
    try p.markup(.highlight, &lines, .{ .contents = "why?" });
    try p.markup(.underline, lines[0..1], .{});
    try p.markup(.strike_out, lines[1..], .{ .color = .{ .r = 1, .g = 2, .b = 3 } });
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // 6/7 highlight, 8/9 underline, 10/11 strike-out
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Highlight /F 4 /Rect [5 68 85 90 ] /C [1 0.9216 0 ] /Contents (why?) " ++
            "/QuadPoints [10 90 60 90 10 80 60 80 5 78 85 78 5 68 85 68 ] /AP << /N 6 0 R >> >>",
        f.object(7),
    );
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Underline /F 4 /Rect [10 80 60 90 ] /C [0 0.6275 0 ] /QuadPoints [10 90 60 90 10 80 60 80 ] /AP << /N 8 0 R >> >>",
        f.object(9),
    );
    try testing.expect(std.mem.find(u8, f.object(11), "/Subtype /StrikeOut /F 4 /Rect [5 68 85 78 ] /C [0.0039 0.0078 0.0118 ]") != null);
    try testing.expect(std.mem.find(u8, f.object(5), "/Annots [7 0 R 9 0 R 11 0 R ]") != null);

    const hl = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(hl);
    try testing.expectEqualStrings("/G0 gs 1 0.9216 0 rg\n10 80 50 10 re f\n5 68 80 10 re f\n", hl);
    try testing.expect(std.mem.find(u8, f.object(6), "/BBox [5 68 85 90 ] /Resources << /ExtGState << /G0 << /Type /ExtGState /BM /Multiply >> >> >>") != null);
    const ul = try f.stream(testing.allocator, 8);
    defer testing.allocator.free(ul);
    try testing.expectEqualStrings("0 0.6275 0 RG 1 w\n10 81 m 60 81 l S\n", ul);
    const so = try f.stream(testing.allocator, 10);
    defer testing.allocator.free(so);
    try testing.expectEqualStrings("0.0039 0.0078 0.0118 RG 1 w\n5 73 m 85 73 l S\n", so);
}

test "an annotation that cannot be made is refused and leaves the page as it was" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const ok: pdf.Rect = .{ .x = 1, .y = 1, .w = 5, .h = 5 };
    try testing.expectError(error.BadAnnotation, p.markup(.highlight, &.{}, .{}));
    try testing.expectError(error.BadAnnotation, p.markup(.underline, &.{.{ .x = 1, .y = 1, .w = 0, .h = 5 }}, .{}));
    try testing.expectError(error.BadAnnotation, p.markup(.underline, &.{ ok, .{ .x = 1, .y = 1, .w = 5, .h = -1 } }, .{}));
    try testing.expectError(error.BadNumber, p.markup(.underline, &.{.{ .x = std.math.nan(f64), .y = 1, .w = 5, .h = 5 }}, .{}));
    try testing.expectError(error.BadNumber, p.note(.{ .x = 2e9, .y = 0 }, .note, .{}));
    try testing.expectError(error.InvalidUtf8, p.note(.{ .x = 0, .y = 0 }, .note, .{ .contents = "\xff" }));
    try testing.expectError(error.InvalidUtf8, p.markup(.highlight, &.{ok}, .{ .author = "\xc3" }));
    try testing.expectError(error.BadNumber, p.note(.{ .x = 0, .y = 0 }, .note, .{ .modified = .{ .year = 2026, .month = 13, .day = 1 } }));
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(std.mem.find(u8, f.object(5), "/Annots") == null);
}

test "a tile holds no annotation" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var tile = try d.beginPattern(.{ .width = 10, .height = 10 });
    defer tile.deinit();
    try testing.expectError(error.BadPattern, tile.page.note(.{ .x = 0, .y = 0 }, .note, .{}));
    try testing.expectError(error.BadPattern, tile.page.markup(.highlight, &.{.{ .x = 0, .y = 0, .w = 1, .h = 1 }}, .{}));
}

const tagged: pdf.Options = .{ .tagged = true, .language = "en", .compress = false };

test "tagged: a note is a kid of its Annot element, with the annotation in the parent tree" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try testing.expectError(error.Untagged, p.note(.{ .x = 0, .y = 0 }, .note, .{ .contents = "x" })); // no element
    try p.tagOpen(.link, .{ .alt = "l" });
    try testing.expectError(error.Untagged, p.markup(.highlight, &.{.{ .x = 0, .y = 0, .w = 1, .h = 1 }}, .{})); // not an Annot
    try p.tagClose();
    try p.tagOpen(.annot, .{ .alt = "A remark" });
    try p.note(.{ .x = 0, .y = 0 }, .note, .{}); // Contents from the element
    try p.markup(.strike_out, &.{.{ .x = 0, .y = 30, .w = 9, .h = 9 }}, .{ .contents = "own" });
    try p.tagClose();
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(std.mem.find(u8, f.object(7), "/Contents (A remark) /StructParent 1 /Name /Note") != null);
    try testing.expect(std.mem.find(u8, f.object(9), "/Contents (own) /StructParent 2 /QuadPoints") != null);
    const root = try f.ref(1, "/StructTreeRoot ");
    const e = root + 2 + 2; // Document, Link, Annot
    try expectFmt(f, root + 1, "<< /Nums [1 {d} 0 R 2 {d} 0 R] >>", .{ e, e });
    try expectFmt(f, e, "<< /Type /StructElem /S /Annot /P {d} 0 R /Alt (A remark) /K [<< /Type /OBJR /Pg 5 0 R /Obj 7 0 R >> << /Type /OBJR /Pg 5 0 R /Obj 9 0 R >>] >>", .{root + 2});
}

test "an annotation without any text is refused under a PDF/UA claim" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{
        .tagged = true,
        .language = "en",
        .title = "T",
        .compress = false,
        .pdfa = .{ .profile = srgb, .pdfua = true, .conformance = .a },
    });
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.tagOpen(.annot, .{});
    try testing.expectError(error.MissingAlt, p.note(.{ .x = 0, .y = 0 }, .note, .{}));
    try p.note(.{ .x = 0, .y = 0 }, .note, .{ .contents = "ok" });
    try p.tagClose();
    try p.end();
    try d.finish();
}

fn xmpPart(bytes: []const u8) []const u8 {
    const at = std.mem.find(u8, bytes, "<pdfaid:part>").? + 13;
    return bytes[at..][0..1];
}

test "PDF/A part 2: pdfaid part 2, every level; part 3 stays the default" {
    for ([_]pdf.Conformance{ .b, .u, .a }) |level| {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, .{
            .compress = false,
            .tagged = level == .a,
            .language = if (level == .a) "en" else "",
            .pdfa = .{ .profile = srgb, .part = .two, .conformance = level },
        });
        defer d.deinit();
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        if (level == .a) try p.tagOpen(.annot, .{ .alt = "n" });
        try p.note(.{ .x = 0, .y = 0 }, .note, .{ .contents = "n" });
        try p.end();
        try d.finish();
        try testing.expectEqualStrings("2", xmpPart(out.written()));
        try testing.expect(std.mem.find(u8, out.written(), "/AF") == null);
        try testing.expect(std.mem.find(u8, out.written(), "/EmbeddedFiles") == null);
    }
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false, .pdfa = .{ .profile = srgb } });
    defer d.deinit();
    try d.finish();
    try testing.expectEqualStrings("3", xmpPart(out.written()));
}

test "PDF/A part 2 refuses an attachment and stays as it was; part 3 and no PDF/A take it" {
    {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .pdfa = .{ .profile = srgb, .part = .two } });
        defer d.deinit();
        try testing.expectError(error.BadAttachment, d.attach(.{ .name = "a.xml", .data = "<a/>" }));
        try d.finish();
        try testing.expect(std.mem.find(u8, out.written(), "/Filespec") == null);
    }
    for ([_]?pdf.PdfA{ null, .{ .profile = srgb, .part = .three } }) |pa| {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .pdfa = pa });
        defer d.deinit();
        try d.attach(.{ .name = "a.xml", .data = "<a/>" });
        try d.finish();
        try testing.expect(std.mem.find(u8, out.written(), "/Filespec") != null);
    }
}

/// A page with the refused calls first, or without them, then one note and one markup.
fn withRefused(refuse: bool, out: *Out) !void {
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    if (refuse) {
        const ok: pdf.Rect = .{ .x = 1, .y = 1, .w = 5, .h = 5 };
        // a place that is in range itself but whose rectangle is not, or the other way round
        try testing.expectError(error.BadNumber, p.note(.{ .x = 0, .y = 1e9 + 5 }, .note, .{}));
        try testing.expectError(error.BadNumber, p.note(.{ .x = 1e9, .y = 0 }, .note, .{}));
        try testing.expectError(error.BadNumber, p.markup(.highlight, &.{ ok, .{ .x = std.math.nan(f64), .y = 1, .w = 5, .h = 5 } }, .{}));
        try testing.expectError(error.BadNumber, p.markup(.highlight, &.{.{ .x = 1, .y = -1e9, .w = 5, .h = 5 }}, .{}));
        try testing.expectError(error.BadAnnotation, p.markup(.highlight, &.{.{ .x = 1, .y = 1, .w = 5, .h = 0 }}, .{}));
        try testing.expectError(error.BadAnnotation, p.markup(.highlight, &.{.{ .x = 1, .y = 1, .w = 0, .h = 5 }}, .{}));
        try testing.expectError(error.InvalidUtf8, p.note(.{ .x = 0, .y = 0 }, .note, .{ .contents = "\xff" }));
        try testing.expectError(error.InvalidUtf8, p.note(.{ .x = 0, .y = 0 }, .note, .{ .author = "\xc3" }));
        try testing.expectError(error.BadNumber, p.note(.{ .x = 0, .y = 0 }, .note, .{ .modified = .{ .year = 2026, .month = 0, .day = 1 } }));
    }
    try p.note(.{ .x = 5, .y = 5 }, .note, .{ .contents = "n" });
    try p.markup(.underline, &.{.{ .x = 1, .y = 40, .w = 30, .h = 10 }}, .{});
    try p.end();
    try d.finish();
}

test "a refused annotation writes nothing: the file is the one made without the call" {
    var a: Out = .init(testing.allocator);
    defer a.deinit();
    var b: Out = .init(testing.allocator);
    defer b.deinit();
    try withRefused(false, &a);
    try withRefused(true, &b);
    try testing.expectEqualStrings(a.written(), b.written());
    try testing.expect(std.mem.count(u8, b.written(), "/Subtype /Text") == 1 and std.mem.count(u8, b.written(), "/Subtype /Underline") == 1);
}

test "the default colours, and every icon's name" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 5, .h = 5 };
    try p.markup(.highlight, &.{r}, .{});
    try p.markup(.underline, &.{r}, .{});
    try p.markup(.strike_out, &.{r}, .{});
    try p.note(.{ .x = 0, .y = 0 }, .note, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(std.mem.find(u8, f.object(7), "/C [1 0.9216 0 ]") != null);
    try testing.expect(std.mem.find(u8, f.object(9), "/C [0 0.6275 0 ]") != null);
    try testing.expect(std.mem.find(u8, f.object(11), "/C [0.8627 0 0 ]") != null);
    try testing.expect(std.mem.find(u8, f.object(13), "/C [1 0.8392 0 ]") != null);

    inline for (.{ .{ pdf.NoteIcon.note, "Note" }, .{ pdf.NoteIcon.comment, "Comment" }, .{ pdf.NoteIcon.key, "Key" }, .{ pdf.NoteIcon.help, "Help" }, .{ pdf.NoteIcon.insert, "Insert" }, .{ pdf.NoteIcon.paragraph, "Paragraph" } }) |pair| {
        var o: Out = .init(testing.allocator);
        defer o.deinit();
        var d2: pdf.Document = try .init(testing.allocator, &o.writer, plain);
        defer d2.deinit();
        var p2 = try d2.addPage(.{ .w = 200, .h = 100 });
        defer p2.deinit();
        try p2.note(.{ .x = 0, .y = 0 }, pair[0], .{});
        try p2.end();
        try d2.finish();
        try testing.expect(std.mem.find(u8, o.written(), " /Name /" ++ pair[1] ++ " /Open false") != null);
    }
}

test "PDF/A without a PDF/UA claim takes an annotation with no text" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false, .pdfa = .{ .profile = srgb, .part = .two } });
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.note(.{ .x = 0, .y = 0 }, .note, .{});
    try p.end();
    try d.finish();
}
