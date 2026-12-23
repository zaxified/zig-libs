// SPDX-License-Identifier: MIT

//! Tests of the free-text box (`/FreeText`, ISO 32000-1 12.5.6.6) and of the
//! line, square and circle annotations. The dictionaries are written by hand
//! from the standard; that a whole document conforms is veraPDF's word
//! (`tools/verapdf_check.py`).

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const t = @import("tests.zig");
const File = t.File;

const srgb = @embedFile("testdata/srgb.icc");
const Out = std.Io.Writer.Allocating;

const plain: pdf.Options = .{ .compress = false };
const tagged: pdf.Options = .{ .tagged = true, .language = "en", .compress = false };

fn has(hay: []const u8, needle: []const u8) bool {
    return std.mem.find(u8, hay, needle) != null;
}

/// A character the fixture font lacks (it has A, B, x and a few more).
fn lacking(d: *const pdf.Document, font: pdf.FontId, buf: []u8) ![]const u8 {
    var cp: u21 = 0x4e00;
    while ((try d.fontInfo(font)).glyph(cp) != null) cp += 1;
    return buf[0 .. std.unicode.utf8Encode(cp, buf) catch unreachable];
}

test "a free text: dictionary, DA with the font's resource name, appearance that draws the text" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.freeText(.{ .x = 10, .y = 10, .w = 100, .h = 40 }, "AB\r\n\nxA", .{
        .font = font,
        .size = 12,
        .color = .{ .r = 255 },
        .border = .{ .b = 255 },
        .border_width = 2,
        .fill = .white,
    }, .{ .author = "Ann", .contents = "ignored", .color = .{ .g = 9 } });
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // 6 the appearance, 7 the annotation, 8 the page's contents
    const o = f.object(7);
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /FreeText /F 4 /Rect [10 50 110 90 ] /Contents (AB\\015\\012\\012xA) /T (Ann) " ++
            "/DA (/F0 12 Tf 1 0 0 rg) /Q 0 /BS << /Type /Border /W 2 /S /S >> /AP << /N 6 0 R >> >>",
        o,
    );
    try testing.expect(!has(o, "/C ["));
    try testing.expect(has(f.object(5), "/Annots [7 0 R ]"));
    try testing.expect(has(f.object(6), "/BBox [10 50 110 90 ] /Resources 3 0 R"));
    const ap = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(ap);
    // background, frame inside the box, clip inside the frame, then the text
    try testing.expect(std.mem.startsWith(u8, ap, "q\n1 g 10 50 100 40 re f\n0 0 1 RG 2 w 11 51 98 38 re S\n12 52 96 36 re W n\n1 0 0 rg BT /F0 12 Tf "));
    // the origin: the box's left plus the frame plus 2, its top minus the same minus the ascent
    const info = try d.fontInfo(font);
    const asc = @as(f64, @floatFromInt(info.ascent)) * 12 / @as(f64, @floatFromInt(info.units_per_em));
    var org = std.mem.tokenizeScalar(u8, ap[std.mem.find(u8, ap, "Tf ").? + 3 ..], ' ');
    try testing.expectApproxEqAbs(@as(f64, 14), try std.fmt.parseFloat(f64, org.next().?), 1e-3);
    try testing.expectApproxEqAbs(90 - 4 - asc, try std.fmt.parseFloat(f64, org.next().?), 1e-3);
    try testing.expect(has(ap, "Td\n<00010002> Tj\n0 -"));
    try testing.expect(has(ap, " Td <00030001> Tj\nET\nQ\n"));
    // the blank line only moves down: three lines, two moves of one lead
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, ap, "Tj"));
    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, ap, "Td"));
    // the font is the one of the shared resources, and the form's DR names it
    const font_id = try f.ref(3, "/F0 ");
    const cat = f.object(1);
    var want: [96]u8 = undefined;
    try testing.expect(has(cat, try std.mem.print(&want, "/AcroForm << /Fields [] /DR << /Font << /F0 {d} 0 R >> >> >>", .{font_id})));
    try testing.expect(has(f.object(font_id), "/Subtype /Type0"));
}

test "line spacing is the font's ascent, descent and gap" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    const info = try d.fontInfo(font);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.freeText(.{ .x = 0, .y = 0, .w = 100, .h = 90 }, "A\nA", .{ .font = font, .size = 20 }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const ap = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(ap);
    const upem: f64 = @floatFromInt(info.units_per_em);
    const lead = @as(f64, @floatFromInt(@as(i32, info.ascent) - info.descent + info.line_gap)) * 20 / upem;
    const asc = @as(f64, @floatFromInt(info.ascent)) * 20 / upem;
    const at = std.mem.find(u8, ap, "Tf ").? + 3;
    var nums = std.mem.tokenizeScalar(u8, ap[at..], ' ');
    const x = try std.fmt.parseFloat(f64, nums.next().?);
    const y = try std.fmt.parseFloat(f64, nums.next().?);
    try testing.expectApproxEqAbs(@as(f64, 2), x, 1e-3);
    try testing.expectApproxEqAbs(10 + 88 - asc, y, 1e-3);
    const mv = std.mem.find(u8, ap, "Tj\n0 -").? + 6;
    const down = try std.fmt.parseFloat(f64, std.mem.sliceTo(ap[mv..], ' '));
    try testing.expectApproxEqAbs(lead, down, 1e-3);
    // no frame, no background: the clip is the box
    try testing.expect(std.mem.startsWith(u8, ap, "q\n0 10 100 90 re W n\n"));
    try testing.expect(has(f.object(7), "/BS << /Type /Border /W 0 /S /S >>"));
}

test "the text of a free text is UTF-16BE where it holds more than ASCII; a CFF font works too" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(t.fixture_cff, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.freeText(.{ .x = 1, .y = 1, .w = 50, .h = 20 }, "A\u{17d}\u{1f600}", .{ .font = font, .size = 9.5 }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(has(f.object(7), "/Contents <feff0041017dd83dde00> /DA (/F0 9.5 Tf 0 g)"));
    const ap = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(ap);
    try testing.expect(has(ap, "BT /F0 9.5 Tf "));
}

test "a free text that cannot be made is refused; the file is the one made without the call" {
    var a: Out = .init(testing.allocator);
    defer a.deinit();
    var b: Out = .init(testing.allocator);
    defer b.deinit();
    for ([_]bool{ false, true }, [_]*Out{ &a, &b }) |refuse, out| {
        var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
        defer d.deinit();
        const font = try d.addFont(t.fixture, 0);
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        if (refuse) {
            const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 50, .h = 20 };
            const s: pdf.FreeTextStyle = .{ .font = font, .size = 10 };
            try testing.expectError(error.BadAnnotation, p.freeText(r, "", s, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(r, "x", .{ .font = font, .size = 0 }, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(r, "x", .{ .font = font, .size = -1 }, .{}));
            try testing.expectError(error.BadNumber, p.freeText(r, "x", .{ .font = font, .size = std.math.nan(f64) }, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(r, "x", .{ .font = @fromBackingInt(1), .size = 10 }, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(.{ .x = 1, .y = 1, .w = 0, .h = 5 }, "x", s, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(.{ .x = 1, .y = 1, .w = 5, .h = -1 }, "x", s, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(.{ .x = 1, .y = 1, .w = 5, .h = 0 }, "x", s, .{}));
            try testing.expectError(error.BadNumber, p.freeText(.{ .x = 2e9, .y = 1, .w = 5, .h = 5 }, "x", s, .{}));
            // each number in range, an edge of the rectangle not; refused with
            // no glyph recorded (the documents below are compared)
            try testing.expectError(error.BadNumber, p.freeText(.{ .x = 1e9, .y = 1, .w = 5, .h = 5 }, "xA", s, .{}));
            try testing.expectError(error.BadNumber, p.freeText(.{ .x = 1, .y = 1e9, .w = 5, .h = 200 }, "xA", s, .{}));
            try testing.expectError(error.BadNumber, p.freeText(.{ .x = 1, .y = -1e9, .w = 5, .h = 5 }, "xA", s, .{}));
            // the lower corner is within bounds, the upper one is not
            try testing.expectError(error.BadNumber, p.freeText(.{ .x = 1, .y = -1e9, .w = 5, .h = 1000 }, "xA", s, .{}));
            // the frame: above 0, under half the shorter side
            try testing.expectError(error.BadAnnotation, p.freeText(r, "x", .{ .font = font, .size = 10, .border = .black, .border_width = 0 }, .{}));
            try testing.expectError(error.BadAnnotation, p.freeText(r, "x", .{ .font = font, .size = 10, .border = .black, .border_width = 10 }, .{}));
            try testing.expectError(error.BadNumber, p.freeText(r, "x", .{ .font = font, .size = 10, .border = .black, .border_width = std.math.inf(f64) }, .{}));
            try testing.expectError(error.InvalidUtf8, p.freeText(r, "x\nB\xff", s, .{}));
            try testing.expectError(error.InvalidUtf8, p.freeText(r, "x", s, .{ .author = "\xc3" }));
            try testing.expectError(error.BadNumber, p.freeText(r, "x", s, .{ .modified = .{ .year = 2026, .month = 13, .day = 1 } }));
        }
        try p.freeText(.{ .x = 5, .y = 5, .w = 80, .h = 30 }, "AB", .{ .font = font, .size = 12 }, .{});
        try p.end();
        try d.finish();
    }
    try testing.expectEqualStrings(a.written(), b.written());
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, b.written(), "/Subtype /FreeText"));
}

test "a border of exactly half the shorter side is refused, a little less is not" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 50, .h = 20 };
    try testing.expectError(error.BadAnnotation, p.freeText(r, "A", .{ .font = font, .size = 10, .border = .black, .border_width = 10 }, .{}));
    try p.freeText(r, "A", .{ .font = font, .size = 10, .border = .black, .border_width = 9.5 }, .{});
}

test "a document without a free text has no AcroForm; the fonts of the form are only the named ones" {
    {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
        defer d.deinit();
        const font = try d.addFont(t.fixture, 0);
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.text(.{ .font = font, .size = 10 }, 1, 20, "A");
        try p.note(.{ .x = 0, .y = 30 }, .note, .{});
        try p.end();
        try d.finish();
        try testing.expect(!has(out.written(), "/AcroForm"));
    }
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    _ = try d.addFont(t.fixture, 0); // never named by any text
    const second = try d.addFont(t.fixture, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.freeText(.{ .x = 1, .y = 1, .w = 50, .h = 20 }, "A", .{ .font = second, .size = 10 }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(has(f.object(7), "/DA (/F1 10 Tf 0 g)"));
    try testing.expect(has(f.object(1), "/AcroForm << /Fields [] /DR << /Font << /F1 "));
    try testing.expect(!has(f.object(1), "/F0 "));
}

test "a tile holds no free text" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    var tile = try d.beginPattern(.{ .width = 10, .height = 10 });
    defer tile.deinit();
    const r: pdf.Rect = .{ .x = 0, .y = 0, .w = 5, .h = 5 };
    try testing.expectError(error.BadPattern, tile.page.freeText(r, "A", .{ .font = font, .size = 4 }, .{}));
    try testing.expectError(error.BadPattern, tile.page.annotSquare(r, .{}, .{}));
    try testing.expectError(error.BadPattern, tile.page.annotCircle(r, .{}, .{}));
    try testing.expectError(error.BadPattern, tile.page.annotLine(.{ .x = 0, .y = 0 }, .{ .x = 4, .y = 4 }, .{}, .{}));
    // nothing of the refused free text was kept: no font is written, no form in the catalog
    try d.finish();
    try testing.expect(!has(out.written(), "/Type0"));
    try testing.expect(!has(out.written(), "/AcroForm"));
}

test "tagged: a free text is a kid of its Annot element and needs no alt of its own" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 50, .h = 20 };
    try testing.expectError(error.Untagged, p.freeText(r, "A", .{ .font = font, .size = 10 }, .{}));
    try p.tagOpen(.annot, .{});
    try p.freeText(r, "AB", .{ .font = font, .size = 10 }, .{});
    try p.annotSquare(r, .{}, .{ .contents = "frame" });
    try p.tagClose();
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(has(f.object(7), "/Contents (AB) /StructParent 1 /DA"));
    try testing.expect(has(f.object(9), "/Contents (frame) /StructParent 2 /BS"));
    const root = try f.ref(1, "/StructTreeRoot ");
    const e = root + 2 + 1; // Document, Annot
    var want: [160]u8 = undefined;
    try testing.expectEqualStrings(
        try std.mem.print(&want, "<< /Type /StructElem /S /Annot /P {d} 0 R /K [<< /Type /OBJR /Pg 5 0 R /Obj 7 0 R >> << /Type /OBJR /Pg 5 0 R /Obj 9 0 R >>] >>", .{root + 2}),
        f.object(e),
    );
}

test "PDF/A level U and A: a character without a Unicode value is refused, newlines are not" {
    for ([_]pdf.Conformance{ .u, .a }) |level| {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, .{
            .compress = false,
            .tagged = level == .a,
            .language = if (level == .a) "en" else "",
            .pdfa = .{ .profile = srgb, .conformance = level },
        });
        defer d.deinit();
        const font = try d.addFont(t.fixture, 0);
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        if (level == .a) try p.tagOpen(.annot, .{ .alt = "n" });
        var buf: [4]u8 = undefined;
        const bad = try lacking(&d, font, &buf);
        const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 50, .h = 20 };
        var text: [16]u8 = undefined;
        const s = try std.mem.print(&text, "A{s}", .{bad});
        try testing.expectError(error.UnmappedText, p.freeText(r, s, .{ .font = font, .size = 10 }, .{}));
        try p.freeText(r, "A\r\nB", .{ .font = font, .size = 10 }, .{});
        try p.end();
        try d.finish();
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.written(), "/Subtype /FreeText"));
    }
}

test "line, square, circle: dictionary, outline, appearance" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.annotSquare(.{ .x = 10, .y = 10, .w = 40, .h = 20 }, .{ .width = 2, .fill = .{ .g = 255 } }, .{ .contents = "sq" });
    try p.annotCircle(.{ .x = 60, .y = 10, .w = 40, .h = 20 }, .{ .color = .{ .b = 255 }, .dash = .{ 3, 2 } }, .{});
    try p.annotLine(.{ .x = 10, .y = 90 }, .{ .x = 110, .y = 50 }, .{ .width = 2 }, .{ .contents = "ln", .author = "Ann" });
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // 6/7 square, 8/9 circle, 10/11 line
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Square /F 4 /Rect [10 70 50 90 ] /C [0.8627 0 0 ] /Contents (sq) /BS << /Type /Border /W 2 /S /S >> /IC [0 1 0 ] /AP << /N 6 0 R >> >>",
        f.object(7),
    );
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Circle /F 4 /Rect [60 70 100 90 ] /C [0 0 1 ] /BS << /Type /Border /W 1 /S /D /D [3 2 ] >> /AP << /N 8 0 R >> >>",
        f.object(9),
    );
    try testing.expectEqualStrings(
        "<< /Type /Annot /Subtype /Line /F 4 /Rect [8 8 112 52 ] /C [0.8627 0 0 ] /Contents (ln) /T (Ann) /L [10 10 110 50 ] /LE [/None /None] /BS << /Type /Border /W 2 /S /S >> /AP << /N 10 0 R >> >>",
        f.object(11),
    );
    try testing.expect(has(f.object(5), "/Annots [7 0 R 9 0 R 11 0 R ]"));
    const sq = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(sq);
    try testing.expectEqualStrings("0 1 0 rg 0.8627 0 0 RG 2 w 11 71 38 18 re B\n", sq);
    const ci = try f.stream(testing.allocator, 8);
    defer testing.allocator.free(ci);
    try testing.expect(std.mem.startsWith(u8, ci, "0 0 1 RG 1 w [3 2 ] 0 d 99.5 80 m "));
    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, ci, " c "));
    try testing.expect(std.mem.endsWith(u8, ci, "h S\n"));
    const ln = try f.stream(testing.allocator, 10);
    defer testing.allocator.free(ln);
    try testing.expectEqualStrings("0.8627 0 0 RG 2 w 10 10 m 110 50 l S\n", ln);
    try testing.expect(has(f.object(10), "/BBox [8 8 112 52 ]"));
    try testing.expect(!has(out.written(), "/AcroForm"));
}

test "the circle's curve passes through the four points of its box" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.annotCircle(.{ .x = 0, .y = 0, .w = 40, .h = 20 }, .{ .width = 2, .color = .black }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const ci = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(ci);
    // centre (20, 90), radii 19 and 9, control distance 0.5523 of them: right, top, left, bottom
    try testing.expectEqualStrings(
        "0 G 2 w 39 90 m 39 94.9706 30.4934 99 20 99 c 9.5066 99 1 94.9706 1 90 c 1 85.0294 9.5066 81 20 81 c 30.4934 81 39 85.0294 39 90 c h S\n",
        ci,
    );
}

test "a shape that cannot be made is refused; the file is the one made without the call" {
    var a: Out = .init(testing.allocator);
    defer a.deinit();
    var b: Out = .init(testing.allocator);
    defer b.deinit();
    for ([_]bool{ false, true }, [_]*Out{ &a, &b }) |refuse, out| {
        var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
        defer d.deinit();
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        if (refuse) {
            const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 50, .h = 20 };
            const o: pdf.Point = .{ .x = 0, .y = 0 };
            const q: pdf.Point = .{ .x = 5, .y = 5 };
            try testing.expectError(error.BadAnnotation, p.annotSquare(.{ .x = 1, .y = 1, .w = 0, .h = 5 }, .{}, .{}));
            try testing.expectError(error.BadAnnotation, p.annotCircle(.{ .x = 1, .y = 1, .w = 5, .h = -1 }, .{}, .{}));
            try testing.expectError(error.BadAnnotation, p.annotSquare(r, .{ .width = 0 }, .{}));
            try testing.expectError(error.BadAnnotation, p.annotSquare(r, .{ .width = 10 }, .{})); // half the shorter side
            try testing.expectError(error.BadAnnotation, p.annotLine(o, q, .{ .width = -1 }, .{}));
            try testing.expectError(error.BadAnnotation, p.annotLine(q, q, .{}, .{}));
            try testing.expectError(error.BadAnnotation, p.annotLine(o, q, .{ .dash = .{ 0, 0 } }, .{}));
            try testing.expectError(error.BadAnnotation, p.annotLine(o, q, .{ .dash = .{ -1, 2 } }, .{}));
            try testing.expectError(error.BadNumber, p.annotLine(o, q, .{ .width = std.math.nan(f64) }, .{}));
            try testing.expectError(error.BadNumber, p.annotLine(o, q, .{ .dash = .{ 1, std.math.inf(f64) } }, .{}));
            try testing.expectError(error.BadNumber, p.annotLine(o, .{ .x = 2e9, .y = 1 }, .{}, .{}));
            try testing.expectError(error.BadNumber, p.annotCircle(.{ .x = std.math.nan(f64), .y = 1, .w = 5, .h = 5 }, .{}, .{}));
            try testing.expectError(error.InvalidUtf8, p.annotCircle(r, .{}, .{ .contents = "\xff" }));
        }
        try p.annotLine(.{ .x = 1, .y = 1 }, .{ .x = 20, .y = 30 }, .{}, .{});
        try p.end();
        try d.finish();
    }
    try testing.expectEqualStrings(a.written(), b.written());
}

test "a line may be horizontal or vertical: its rectangle still has an area" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.annotLine(.{ .x = 10, .y = 20 }, .{ .x = 60, .y = 20 }, .{ .width = 0.5 }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(has(f.object(7), "/Rect [9.5 79.5 60.5 80.5 ]"));
}

test "a dash may have a zero part but not both, nor a sum under a thousandth" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const a: pdf.Point = .{ .x = 0, .y = 0 };
    const b: pdf.Point = .{ .x = 9, .y = 9 };
    try p.annotLine(a, b, .{ .dash = .{ 0, 3 } }, .{});
    try p.annotLine(a, b, .{ .dash = .{ 3, 0 } }, .{});
    try p.annotLine(a, b, .{ .dash = .{ 0.001, 0 } }, .{});
    try testing.expectError(error.BadAnnotation, p.annotLine(a, b, .{ .dash = .{ 0.0004, 0.0004 } }, .{}));
    try testing.expectError(error.BadAnnotation, p.annotLine(a, b, .{ .dash = .{ 0, 0 } }, .{}));
    try testing.expectError(error.BadAnnotation, p.annotLine(a, b, .{ .dash = .{ -0.5, 3 } }, .{}));
    try testing.expectError(error.BadAnnotation, p.annotLine(a, b, .{ .dash = .{ 3, -0.5 } }, .{}));
    try p.end();
    try d.finish();
}

test "with a title the AcroForm is closed before what follows it in the catalog" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false, .title = "T" });
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.freeText(.{ .x = 1, .y = 1, .w = 50, .h = 20 }, "A", .{ .font = font, .size = 10 }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const font_id = try f.ref(3, "/F0 ");
    var want: [160]u8 = undefined;
    try testing.expectEqualStrings(
        try std.mem.print(&want, "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [] /DR << /Font << /F0 {d} 0 R >> >> >> /ViewerPreferences << /DisplayDocTitle true >> >>", .{font_id}),
        f.object(1),
    );
}

/// The fixture with the line metrics of its `hhea` table set to nothing.
fn withoutLineMetrics(gpa: std.mem.Allocator) ![]u8 {
    const bytes = try gpa.dupe(u8, t.fixture);
    const tables = std.mem.readInt(u16, bytes[4..6], .big);
    for (0..tables) |i| {
        const rec = bytes[12 + 16 * i ..][0..16];
        if (!std.mem.eql(u8, rec[0..4], "hhea")) continue;
        const at = std.mem.readInt(u32, rec[8..12], .big);
        @memset(bytes[at + 4 .. at + 10], 0); // ascender, descender, line gap
        return bytes;
    }
    return error.NoHhea;
}

test "a font without line metrics gets lines 1.2 times its size apart" {
    const bytes = try withoutLineMetrics(testing.allocator);
    defer testing.allocator.free(bytes);
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    const font = try d.addFont(bytes, 0);
    try testing.expectEqual(@as(i16, 0), (try d.fontInfo(font)).ascent);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.freeText(.{ .x = 0, .y = 0, .w = 100, .h = 90 }, "A\nA", .{ .font = font, .size = 20 }, .{});
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const ap = try f.stream(testing.allocator, 6);
    defer testing.allocator.free(ap);
    try testing.expect(has(ap, "Tj\n0 -24 Td "));
}

fn taggedFile(refuse: bool, out: *Out) !void {
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 1, .y = 1, .w = 50, .h = 20 };
    if (refuse) try testing.expectError(error.Untagged, p.freeText(r, "x", .{ .font = font, .size = 10 }, .{})); // no Annot element open
    try p.tagOpen(.annot, .{});
    try p.freeText(r, "AB", .{ .font = font, .size = 10 }, .{});
    try p.tagClose();
    try p.end();
    try d.finish();
}

test "tagged: a free text refused for want of its element records no glyph" {
    var a: Out = .init(testing.allocator);
    defer a.deinit();
    var b: Out = .init(testing.allocator);
    defer b.deinit();
    try taggedFile(false, &a);
    try taggedFile(true, &b);
    try testing.expectEqualStrings(a.written(), b.written());
}

test "a rectangle with a side beyond the limit is refused though its corners are in range" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, plain);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    // x + w = 1e9 - 4 is in range, w is not
    const wide: pdf.Rect = .{ .x = -5, .y = 1, .w = 1e9 + 1, .h = 10 };
    try testing.expectError(error.BadNumber, p.annotSquare(wide, .{}, .{}));
    try testing.expectError(error.BadNumber, p.annotCircle(wide, .{}, .{}));
    try p.end();
    try d.finish();
    try testing.expect(!has(out.written(), "/Subtype /Square"));
}
