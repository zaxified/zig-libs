// SPDX-License-Identifier: MIT

//! An invoice-like page written with `pdfwrite`: a heading, a table with
//! right-aligned numbers, a picture, a clipped cell, a link and bookmarks.
//!
//!     example [font out.pdf [srgb.icc [b|u|a [raw [features | patterns | sweep | png file.png...]]]]]
//!
//! The font is TrueType or CFF (OpenType `.otf`, or the first face of a collection).
//! Without arguments it draws the parts that need no font and checks them.
//! `tools/check.py` runs it and asks qpdf and poppler what they see. With a
//! profile as third argument the file is PDF/A-3 with an invoice's XML
//! attached (Factur-X's shape); the fourth argument is its level, `b` by
//! default, `u` (every text maps to Unicode) or `a` (also tagged, and claiming
//! PDF/UA-1: headings, a table, figures with alternative texts, a link,
//! artifacts for the decoration; a fifth argument `raw` leaves the contents
//! uncompressed; a sixth, `features`, adds a third page with page labels, opacity and blend modes, round
//! caps and joins, and links to a page and to names; `png` adds a page with the PNG files that follow,
//! each in a 100 point square of a grid, for the pixel claims of `tools/png_check.py`; `patterns` adds a page of
//! tiling patterns: a checker, cells with gaps, a turned one, one holding an image, one a gradient, one an opacity,
//! for the pixel claims of `tools/verapdf_check.py`; `annots` adds a page of text notes, a free-text box, line, square, circle, highlight, underline and
//! strike-out, each with its appearance; `sweep` adds a page of three sweep gradients, for the pixel claims of
//! `tools/check.py`). A profile of `-` means none; a level with a 2 after it (`b2`, `u2`, `a2`)
//! makes PDF/A-2 and leaves out the attachment, which part 2 refuses. `tools/verapdf_check.py` asks veraPDF.

const std = @import("std");
const pdfwrite = @import("pdfwrite");

/// A check that survives every optimize mode (an `assert` does not).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.skip();
    const font_path = args.next() orelse return shapes(gpa);
    const out_path = args.next() orelse return error.Usage;

    const font = try std.Io.Dir.cwd().readFileAlloc(init.io, font_path, gpa, .limited(64 << 20));
    defer gpa.free(font);
    const file = try std.Io.Dir.cwd().createFile(init.io, out_path, .{});
    defer file.close(init.io);
    var buf: [16 << 10]u8 = undefined;
    var w = file.writer(init.io, &buf);
    const icc_path = if (args.next()) |a| (if (std.mem.eql(u8, a, "-")) null else a) else null;
    const icc = if (icc_path) |path| try std.Io.Dir.cwd().readFileAlloc(init.io, path, gpa, .limited(1 << 20)) else null;
    defer if (icc) |b| gpa.free(b);
    const level_arg = args.next() orelse "b";
    const part: pdfwrite.Part = if (std.mem.endsWith(u8, level_arg, "2")) .two else .three;
    const level: pdfwrite.Conformance = std.meta.stringToEnum(pdfwrite.Conformance, std.mem.trimEnd(u8, level_arg, "2")) orelse return error.Usage;
    // a fifth argument, `raw`, leaves the contents uncompressed (for the tools' negative controls)
    const raw = if (args.next()) |a| std.mem.eql(u8, a, "raw") else false;
    const mode = args.next();
    const features = if (mode) |a| std.mem.eql(u8, a, "features") else false;
    const patterns = if (mode) |a| std.mem.eql(u8, a, "patterns") else false;
    const annots = if (mode) |a| std.mem.eql(u8, a, "annots") else false;
    const sweep = if (mode) |a| std.mem.eql(u8, a, "sweep") else false;
    var pngs: std.ArrayList([]u8) = .empty;
    defer {
        for (pngs.items) |b| gpa.free(b);
        pngs.deinit(gpa);
    }
    if (mode) |a| if (std.mem.eql(u8, a, "png")) while (args.next()) |path| {
        try pngs.append(gpa, try std.Io.Dir.cwd().readFileAlloc(init.io, path, gpa, .limited(64 << 20)));
    };
    try invoice(gpa, &w.interface, font, icc, level, part, raw, features, patterns, annots, sweep, pngs.items);
}

/// What the invoice says, as data for a machine (the caller's business; this is
/// only the shape of a Factur-X file).
const invoice_xml =
    \\<?xml version="1.0" encoding="UTF-8"?>
    \\<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100">
    \\ <rsm:ExchangedDocument><ram:ID xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100">2026/0001</ram:ID></rsm:ExchangedDocument>
    \\</rsm:CrossIndustryInvoice>
    \\
;

/// The Factur-X extension schema of ISO 19005-3: the properties it adds to
/// XMP, as the PDF/A extension mechanism declares them.
const facturx_schema =
    \\<rdf:li rdf:parseType="Resource">
    \\ <pdfaSchema:schema>Factur-X PDFA Extension Schema</pdfaSchema:schema>
    \\ <pdfaSchema:namespaceURI>urn:factur-x:pdfa:CrossIndustryDocument:invoice:1p0#</pdfaSchema:namespaceURI>
    \\ <pdfaSchema:prefix>fx</pdfaSchema:prefix>
    \\ <pdfaSchema:property><rdf:Seq>
    \\  <rdf:li rdf:parseType="Resource"><pdfaProperty:name>DocumentFileName</pdfaProperty:name><pdfaProperty:valueType>Text</pdfaProperty:valueType><pdfaProperty:category>external</pdfaProperty:category><pdfaProperty:description>The name of the embedded XML document</pdfaProperty:description></rdf:li>
    \\  <rdf:li rdf:parseType="Resource"><pdfaProperty:name>DocumentType</pdfaProperty:name><pdfaProperty:valueType>Text</pdfaProperty:valueType><pdfaProperty:category>external</pdfaProperty:category><pdfaProperty:description>The type of the hybrid document</pdfaProperty:description></rdf:li>
    \\  <rdf:li rdf:parseType="Resource"><pdfaProperty:name>Version</pdfaProperty:name><pdfaProperty:valueType>Text</pdfaProperty:valueType><pdfaProperty:category>external</pdfaProperty:category><pdfaProperty:description>The version of the embedded XML</pdfaProperty:description></rdf:li>
    \\  <rdf:li rdf:parseType="Resource"><pdfaProperty:name>ConformanceLevel</pdfaProperty:name><pdfaProperty:valueType>Text</pdfaProperty:valueType><pdfaProperty:category>external</pdfaProperty:category><pdfaProperty:description>The conformance level of the embedded XML</pdfaProperty:description></rdf:li>
    \\ </rdf:Seq></pdfaSchema:property>
    \\</rdf:li>
;

const facturx_properties =
    \\<rdf:Description rdf:about="" xmlns:fx="urn:factur-x:pdfa:CrossIndustryDocument:invoice:1p0#">
    \\ <fx:DocumentFileName>factur-x.xml</fx:DocumentFileName>
    \\ <fx:DocumentType>INVOICE</fx:DocumentType>
    \\ <fx:Version>1.0</fx:Version>
    \\ <fx:ConformanceLevel>MINIMUM</fx:ConformanceLevel>
    \\</rdf:Description>
;

fn shapes(gpa: std.mem.Allocator) !void {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var doc: pdfwrite.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer doc.deinit();
    var page = try doc.addPage(.a4);
    defer page.deinit();
    try page.fillRect(.{ .x = 0, .y = 0, .w = 100, .h = 10 }, .gray(51));
    try page.end();
    try doc.finish();
    std.debug.print("{d} bytes\n", .{out.written().len});
    // y counts from the top here and from the bottom in the file
    must(std.mem.find(u8, out.written(), "0.2 g 0 831.8898 100 10 re f\n") != null, @src());
}

/// The chart's data: a point each 50 points, y down.
const chart_points = [_]pdfwrite.Point{
    .{ .x = 50, .y = 380 },  .{ .x = 100, .y = 300 }, .{ .x = 150, .y = 360 },
    .{ .x = 200, .y = 260 }, .{ .x = 250, .y = 340 }, .{ .x = 300, .y = 280 },
};

/// Curves, rotated labels and gradients: a chart's line through its points as
/// Catmull-Rom splines (each piece the cubic with control points a sixth of
/// the neighbours' span out), two gradients, a ring, a rounded rectangle.
/// `tools/check.py` looks at where the pixels land.
fn graphics(page: *pdfwrite.Page, label: pdfwrite.TextStyle, on: bool) !void {
    const doc = page.doc;
    // a bar from red through yellow to blue, along x from 50 to 300
    const bar = try doc.addAxialShading(.{ .x0 = 50, .y0 = 0, .x1 = 300, .y1 = 0, .stops = &.{
        .{ .offset = 0, .color = .{ .r = 255 } },
        .{ .offset = 0.5, .color = .{ .r = 255, .g = 255 } },
        .{ .offset = 1, .color = .{ .b = 255 } },
    } });
    try open(page, on, .figure, .{ .alt = "A bar fading from red through yellow to blue, and a ball from white to black" });
    try page.fillShading(.{ .x = 50, .y = 200, .w = 250, .h = 30 }, bar);
    // a round one: white in the middle, black from 50 points out
    const ball = try doc.addRadialShading(.{ .x0 = 370, .y0 = 250, .r0 = 0, .x1 = 370, .y1 = 250, .r1 = 50, .stops = &.{
        .{ .offset = 0, .color = .white },
        .{ .offset = 1, .color = .black },
    } });
    try page.fillShading(.{ .x = 320, .y = 200, .w = 100, .h = 100 }, ball);
    try close(page, on);

    try open(page, on, .figure, .{ .alt = "Line chart of the revenue by quarter: it rises and falls" });
    try page.line(50, 400, 300, 400, .{ .width = 1 });
    var segs: [chart_points.len]pdfwrite.Segment = undefined;
    segs[0] = .{ .move = chart_points[0] };
    for (0..chart_points.len - 1) |i| {
        const p0 = chart_points[if (i == 0) 0 else i - 1];
        const p1 = chart_points[i];
        const p2 = chart_points[i + 1];
        const p3 = chart_points[@min(i + 2, chart_points.len - 1)];
        segs[i + 1] = .{ .curve = .{
            .c1 = .{ .x = p1.x + (p2.x - p0.x) / 6, .y = p1.y + (p2.y - p0.y) / 6 },
            .c2 = .{ .x = p2.x - (p3.x - p1.x) / 6, .y = p2.y - (p3.y - p1.y) / 6 },
            .to = p2,
        } };
    }
    try page.path(&segs, .{ .stroke = .{ .width = 2, .color = .{ .b = 200 } } });
    try close(page, on);

    try open(page, on, .figure, .{ .alt = "A red ring and a grey rounded box" });
    try page.ellipse(.{ .x = 430, .y = 290, .w = 80, .h = 80 }, .{ .stroke = .{ .width = 3, .color = .{ .r = 200 } } });
    try page.roundedRect(.{ .x = 440, .y = 390, .w = 100, .h = 40 }, 10, .{ .fill = .gray(200) });
    try close(page, on);

    try open(page, on, .p, .{});
    try page.textRotated(label, 40, 400, 90, "Revenue");
    try page.textRotated(label, 320, 470, 30, "Revenue by quarter");
    try close(page, on);
}

/// Opens a structure element when the document is tagged.
fn open(page: *pdfwrite.Page, on: bool, role: pdfwrite.Role, tag: pdfwrite.Tag) !void {
    if (on) try page.tagOpen(role, tag);
}

fn close(page: *pdfwrite.Page, on: bool) !void {
    if (on) try page.tagClose();
}

/// Decoration that a screen reader skips, when the document is tagged.
fn decoration(page: *pdfwrite.Page, on: bool, kind: pdfwrite.ArtifactKind) !void {
    if (on) try page.artifactOpen(kind);
}

fn decorationEnd(page: *pdfwrite.Page, on: bool) !void {
    if (on) try page.artifactClose();
}

/// The third page of `features`: opacity and blend modes, round caps and joins, and links
/// back to the first page, by number and by name.
fn featuresPage(doc: *pdfwrite.Document, font: pdfwrite.FontId, on: bool) !void {
    var page = try doc.addPage(.a4);
    defer page.deinit();
    const body: pdfwrite.TextStyle = .{ .font = font, .size = 10 };
    try open(&page, on, .sect, .{});
    try page.destination("end", 40);
    try page.bookmark(0, "Features", 40);
    try open(&page, on, .p, .{});
    try page.text(body, 50, 60, "Opacity, blend modes, caps and joins");
    try close(&page, on);
    try open(&page, on, .figure, .{ .alt = "Two overlapping boxes, the upper one see-through" });
    try page.fillRect(.{ .x = 50, .y = 80, .w = 100, .h = 60 }, .{ .r = 220, .g = 30, .b = 30 });
    try page.pushGraphicsState(.{ .fill = 0.5, .stroke = 0.25, .blend = .multiply });
    try page.fillRect(.{ .x = 100, .y = 100, .w = 100, .h = 60 }, .{ .b = 220 });
    try page.strokeRect(.{ .x = 100, .y = 100, .w = 100, .h = 60 }, .{ .width = 6, .join = .round, .miter_limit = 2 });
    try page.popGraphicsState();
    try close(&page, on);
    try decoration(&page, on, .layout);
    try page.line(50, 200, 200, 200, .{ .width = 10, .cap = .round });
    try page.line(50, 230, 200, 230, .{ .width = 10, .cap = .projecting_square, .dash = .{ 20, 10 } });
    try page.pushGraphicsState(.{ .stroke = 0.5 });
    try page.path(&.{ .{ .move = .{ .x = 50, .y = 280 } }, .{ .line = .{ .x = 100, .y = 250 } }, .{ .line = .{ .x = 150, .y = 280 } } }, .{ .stroke = .{ .width = 8, .join = .bevel } });
    try page.popGraphicsState();
    try decorationEnd(&page, on);
    try open(&page, on, .link, .{ .alt = "Back to the first page" });
    try page.text(body, 50, 320, "Back to page 1");
    try page.linkToPage(.{ .x = 50, .y = 308, .w = 80, .h = 16 }, 0, 50);
    try close(&page, on);
    try open(&page, on, .link, .{ .alt = "The start name" });
    try page.text(body, 50, 350, "To the name start");
    try page.linkToName(.{ .x = 50, .y = 338, .w = 100, .h = 16 }, "start");
    try close(&page, on);
    try close(&page, on); // the Sect
    try page.end();
}

/// A page of tiling patterns. The numbers are the ones `tools/verapdf_check.py` samples with poppler:
/// a 20 point checker (red upper left, blue lower right of each cell) at (40, 100); a 10 point green
/// square every 30 points, shifted by 5, at (200, 100); the checker turned a quarter at (370, 490); a
/// cell holding a 2 by 2 picture at (40, 300), one holding a gradient at (200, 300), one holding
/// a half see-through red at (370, 300).
fn patternsPage(doc: *pdfwrite.Document, font: pdfwrite.FontId, on: bool) !void {
    var page = try doc.addPage(.a4);
    defer page.deinit();
    try open(&page, on, .sect, .{});
    try open(&page, on, .p, .{});
    try page.text(.{ .font = font, .size = 10 }, 50, 60, "Tiling patterns");
    try close(&page, on);

    const red: pdfwrite.Color = .{ .r = 255 };
    const blue: pdfwrite.Color = .{ .b = 255 };
    // the checker's cell: 20 by 20, a red square in the upper left corner, a blue one in the lower right
    var checker = try doc.beginPattern(.{ .width = 20, .height = 20 });
    defer checker.deinit();
    try checker.page.fillRects(&.{.{ .x = 0, .y = 0, .w = 10, .h = 10 }}, red);
    try checker.page.fillRects(&.{.{ .x = 10, .y = 10, .w = 10, .h = 10 }}, blue);
    const check_id = try checker.finish();

    var dots = try doc.beginPattern(.{ .width = 10, .height = 10, .x_step = 30, .y_step = 30, .matrix = .{ .e = 5, .f = 5 } });
    defer dots.deinit();
    try dots.page.fillRect(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, .{ .g = 150 });
    const dots_id = try dots.finish();

    // the same cell, turned a quarter: (x, y) goes to (-y, x)
    var turned = try doc.beginPattern(.{ .width = 20, .height = 20, .matrix = .{ .a = 0, .b = 1, .c = -1, .d = 0 } });
    defer turned.deinit();
    try turned.page.fillRect(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, red);
    try turned.page.fillRect(.{ .x = 10, .y = 10, .w = 10, .h = 10 }, blue);
    const turned_id = try turned.finish();

    const picture = try doc.addImage(.{ .width = 2, .height = 2, .pixels = .{ .rgb = &.{ 255, 0, 0, 0, 255, 0, 0, 0, 255, 128, 128, 128 } } });
    var with_image = try doc.beginPattern(.{ .width = 20, .height = 20 });
    defer with_image.deinit();
    try with_image.page.image(picture, .{ .x = 0, .y = 0, .w = 20, .h = 20 });
    const image_id = try with_image.finish();

    const fade = try doc.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 20, .y1 = 0, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } } });
    var with_gradient = try doc.beginPattern(.{ .width = 20, .height = 20 });
    defer with_gradient.deinit();
    try with_gradient.page.fillShading(.{ .x = 0, .y = 0, .w = 20, .h = 20 }, fade);
    const gradient_id = try with_gradient.finish();

    var see_through = try doc.beginPattern(.{ .width = 20, .height = 20 });
    defer see_through.deinit();
    try see_through.page.pushGraphicsState(.{ .fill = 0.5 });
    try see_through.page.fillRect(.{ .x = 0, .y = 0, .w = 20, .h = 20 }, red);
    const see_id = try see_through.finish();

    try open(&page, on, .figure, .{ .alt = "Six rectangles filled with repeating patterns" });
    try page.fillPattern(.{ .x = 40, .y = 100, .w = 100, .h = 60 }, check_id);
    try page.fillPattern(.{ .x = 200, .y = 100, .w = 150, .h = 150 }, dots_id);
    try page.fillPattern(.{ .x = 370, .y = 490, .w = 100, .h = 100 }, turned_id);
    try page.fillPattern(.{ .x = 40, .y = 300, .w = 100, .h = 100 }, image_id);
    try page.fillPattern(.{ .x = 200, .y = 300, .w = 100, .h = 100 }, gradient_id);
    try page.pushClip(.{ .x = 370, .y = 300, .w = 100, .h = 100 });
    try page.path(&.{
        .{ .move = .{ .x = 370, .y = 300 } },
        .{ .line = .{ .x = 470, .y = 300 } },
        .{ .line = .{ .x = 470, .y = 400 } },
        .{ .line = .{ .x = 370, .y = 400 } },
        .close,
    }, .{ .pattern = see_id, .stroke = .{ .width = 2, .color = .gray(100) } });
    try page.popClip();
    try close(&page, on);
    try close(&page, on); // the Sect
    try page.end();
}

/// A page of annotations: a text note, a highlight over two lines, an underline and a strike-out,
/// each over text of its own, in a tagged document each in an `Annot` element. `tools/check.py`
/// and `tools/verapdf_check.py` count them.
fn annotsPage(doc: *pdfwrite.Document, font: pdfwrite.FontId, on: bool) !void {
    var page = try doc.addPage(.a4);
    defer page.deinit();
    const body: pdfwrite.TextStyle = .{ .font = font, .size = 12 };
    try open(&page, on, .sect, .{});
    try open(&page, on, .p, .{});
    const lines = [_][]const u8{ "Highlighted over two lines,", "the second line of it", "An underlined phrase", "A struck-out phrase" };
    for (lines, 0..) |line, i| try page.text(body, 50, 100 + 30 * @as(f64, @floatFromInt(i)), line);
    try close(&page, on);
    const rects = [_]pdfwrite.Rect{
        .{ .x = 50, .y = 100 - 10, .w = try doc.textWidth(body, lines[0]), .h = 14 },
        .{ .x = 50, .y = 130 - 10, .w = try doc.textWidth(body, lines[1]), .h = 14 },
    };
    try open(&page, on, .annot, .{ .alt = "Highlighted text" });
    try page.markup(.highlight, &rects, .{ .contents = "Příliš žluťoučký kůň", .author = "Ann", .modified = .{ .year = 2026, .month = 12, .day = 22, .hour = 10 } });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "Underlined text" });
    try page.markup(.underline, &.{.{ .x = 50, .y = 160 - 10, .w = try doc.textWidth(body, lines[2]), .h = 14 }}, .{ .contents = "Check the wording" });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "Struck-out text" });
    try page.markup(.strike_out, &.{.{ .x = 50, .y = 190 - 10, .w = try doc.textWidth(body, lines[3]), .h = 14 }}, .{ .contents = "Delete this" });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "A remark" });
    try page.note(.{ .x = 300, .y = 90 }, .comment, .{ .contents = "A text note with 😀 and Žluť", .author = "Ann" });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "A free-text box" });
    try page.freeText(.{ .x = 300, .y = 130, .w = 230, .h = 70 }, "Free text: Příliš žluťoučký kůň\nthe second line of the box", .{
        .font = font,
        .size = 12,
        .color = .{ .b = 160 },
        .border = .{ .b = 200 },
        .border_width = 1.5,
        .fill = .{ .r = 255, .g = 250, .b = 205 },
    }, .{ .author = "Ann" });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "A square" });
    try page.annotSquare(.{ .x = 300, .y = 230, .w = 100, .h = 50 }, .{ .width = 2, .color = .{ .g = 130 }, .fill = .{ .r = 210, .g = 240, .b = 210 } }, .{ .contents = "A square" });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "A circle" });
    try page.annotCircle(.{ .x = 420, .y = 230, .w = 110, .h = 50 }, .{ .width = 1.5, .color = .{ .b = 200 }, .dash = .{ 4, 2 } }, .{ .contents = "A circle" });
    try close(&page, on);
    try open(&page, on, .annot, .{ .alt = "A line" });
    try page.annotLine(.{ .x = 300, .y = 320 }, .{ .x = 530, .y = 300 }, .{ .width = 2 }, .{ .contents = "A line" });
    try close(&page, on);
    try close(&page, on); // the Sect
    try page.end();
}

/// A page of sweep gradients, sampled by `tools/check.py`: red, green and blue turning once about
/// (120, 200); the same two colours from 90 to 270 degrees about (350, 200), blue beyond; white to black inside
/// a triangle clip about (150, 560).
fn sweepPage(doc: *pdfwrite.Document, font: pdfwrite.FontId, on: bool) !void {
    var page = try doc.addPage(.a4);
    defer page.deinit();
    try open(&page, on, .sect, .{});
    try open(&page, on, .p, .{});
    try page.text(.{ .font = font, .size = 10 }, 50, 60, "Sweep gradients");
    try close(&page, on);
    const rgb = [_]pdfwrite.Stop{
        .{ .offset = 0, .color = .{ .r = 255 } },
        .{ .offset = 0.5, .color = .{ .g = 255 } },
        .{ .offset = 1, .color = .{ .b = 255 } },
    };
    const turn = try doc.addSweepShading(.{ .cx = 120, .cy = 200, .area = .{ .x = 20, .y = 100, .w = 200, .h = 200 }, .stops = &rgb });
    const half = try doc.addSweepShading(.{ .cx = 350, .cy = 200, .start_angle = 90, .end_angle = 270, .area = .{ .x = 260, .y = 100, .w = 180, .h = 200 }, .stops = &.{
        .{ .offset = 0, .color = .{ .r = 255 } },
        .{ .offset = 1, .color = .{ .b = 255 } },
    } });
    const grey = try doc.addSweepShading(.{ .cx = 150, .cy = 560, .start_angle = 90, .end_angle = 450, .area = .{ .x = 30, .y = 430, .w = 240, .h = 270 }, .stops = &.{
        .{ .offset = 0, .color = .white },
        .{ .offset = 1, .color = .black },
    } });
    try open(&page, on, .figure, .{ .alt = "Three angular gradients: a full turn, half a turn and a turn inside a triangle" });
    try page.shade(turn);
    try page.shade(half);
    try page.pushClipPath(&.{
        .{ .move = .{ .x = 30, .y = 690 } },
        .{ .line = .{ .x = 270, .y = 690 } },
        .{ .line = .{ .x = 150, .y = 440 } },
        .close,
    }, false);
    try page.shade(grey);
    try page.popClip();
    try close(&page, on);
    try close(&page, on); // the Sect
    try page.end();
}

/// A page with PNG files, each at the grid cell of its number (5 a row, 100 points a cell, a
/// 10 point margin), drawn 100 points wide.
fn pngPage(doc: *pdfwrite.Document, font: pdfwrite.FontId, on: bool, pngs: []const []u8) !void {
    var page = try doc.addPage(.a4);
    defer page.deinit();
    try open(&page, on, .sect, .{});
    try open(&page, on, .p, .{});
    try page.text(.{ .font = font, .size = 10 }, 50, 30, "PNG pictures");
    try close(&page, on);
    for (pngs, 0..) |bytes, k| {
        const id = try doc.addPng(bytes);
        const x: f64 = @floatFromInt(10 + (k % 5) * 110);
        const y: f64 = @floatFromInt(50 + (k / 5) * 110);
        try open(&page, on, .figure, .{ .alt = "A test picture" });
        try page.image(id, .{ .x = x, .y = y, .w = 100, .h = 100 });
        try close(&page, on);
    }
    try close(&page, on);
    try page.end();
}

fn invoice(gpa: std.mem.Allocator, w: *std.Io.Writer, font_bytes: []const u8, icc: ?[]const u8, level: pdfwrite.Conformance, part: pdfwrite.Part, raw: bool, features: bool, patterns: bool, annots: bool, sweep: bool, pngs: []const []u8) !void {
    const on = icc != null and level == .a;
    var doc: pdfwrite.Document = try .init(gpa, w, .{
        .tagged = on,
        .compress = !raw,
        .pdfa = if (icc) |profile| .{
            .conformance = level,
            .part = part,
            .pdfua = on,
            .profile = profile,
            .extension_schemas = facturx_schema,
            .properties = facturx_properties,
        } else null,
        .title = "Faktura 2026/0001 – Žluťoučký kůň",
        .author = "Example (s. r. o.)",
        .creator = "pdfwrite example",
        .language = "cs-CZ",
        .created = .{ .year = 2026, .month = 12, .day = 19, .hour = 9, .minute = 30, .offset = 60 },
    });
    defer doc.deinit();
    const font = try doc.addFont(font_bytes, 0);
    const body: pdfwrite.TextStyle = .{ .font = font, .size = 10 };
    const heading: pdfwrite.TextStyle = .{ .font = font, .size = 18, .color = .{ .r = 20, .g = 60, .b = 120 } };

    // a picture fading from left to right
    var pixels: [64 * 8 * 4]u8 = undefined;
    for (0..64 * 8) |i| pixels[i * 4 ..][0..4].* = .{ 200, 30, 30, @intCast((i % 64) * 4) };
    const picture = try doc.addImage(.{ .width = 64, .height = 8, .pixels = .{ .rgba = &pixels } });

    const left = 50;
    const right = pdfwrite.Size.a4.w - 50;
    if (features) {
        try doc.setPageLabel(0, .{ .style = .roman_lower });
        try doc.setPageLabel(2, .{ .style = .decimal, .prefix = "A-", .start = 3 });
    }
    for (0..2) |n| {
        var page = try doc.addPage(.a4);
        defer page.deinit();
        var title_buf: [64]u8 = undefined;
        const title = try std.mem.print(&title_buf, "Příloha č. {d}", .{n + 1});
        try open(&page, on, .sect, .{});
        try page.bookmark(0, title, 50);
        try open(&page, on, .h1, .{});
        try page.text(heading, left, 70, title);
        try close(&page, on);
        try open(&page, on, .figure, .{ .alt = "A red bar that fades in from the left" });
        try page.image(picture, .{ .x = right - 160, .y = 50, .w = 160, .h = 20 });
        try close(&page, on);

        const items = [_][2][]const u8{
            .{ "Příliš žluťoučký kůň úpěl ďábelské ódy", "1\u{a0}234,50" },
            .{ "ŠČŘŽÝÁÍÉ – „uvozovky“ € № ½", "99,00" },
            .{ "A description far too long for the column it stands in, so it is cut at the column's edge", "0,10" },
        };
        var y: f64 = 110;
        try open(&page, on, .table, .{});
        try open(&page, on, .tr, .{});
        try open(&page, on, .th, .{ .scope = .column });
        try page.text(body, left + 4, 92, "Popis");
        try close(&page, on);
        try open(&page, on, .th, .{ .scope = .column });
        const amount = "Částka";
        try page.text(body, right - 4 - try doc.textWidth(body, amount), 92, amount);
        try close(&page, on);
        try close(&page, on);
        for (items, 0..) |item, i| {
            if (i % 2 == 0) {
                try decoration(&page, on, .background);
                try page.fillRect(.{ .x = left, .y = y - 13, .w = right - left, .h = 18 }, .gray(240));
                try decorationEnd(&page, on);
            }
            try page.bookmark(1, item[0], y);
            try open(&page, on, .tr, .{});
            try open(&page, on, .td, .{});
            try page.pushClip(.{ .x = left, .y = y - 13, .w = 300, .h = 18 });
            try page.text(body, left + 4, y, item[0]);
            try page.popClip();
            try close(&page, on);
            try open(&page, on, .td, .{});
            try page.text(body, right - 4 - try doc.textWidth(body, item[1]), y, item[1]);
            try close(&page, on);
            try close(&page, on);
            y += 18;
        }
        try close(&page, on);
        try decoration(&page, on, .layout);
        try page.line(left, y, right, y, .{ .width = 1 });
        try page.line(left, y + 4, right, y + 4, .{ .dash = .{ 3, 2 } });
        try decorationEnd(&page, on);
        try graphics(&page, body, on);
        const address = "https://example.org/";
        try open(&page, on, .p, .{});
        try open(&page, on, .link, .{ .alt = "The example website" });
        try page.text(.{ .font = font, .size = 8, .color = .{ .b = 200 } }, left, 800, address);
        try page.link(.{ .x = left, .y = 790, .w = 80, .h = 12 }, address);
        try close(&page, on);
        if (features and n == 0) try page.destination("start", 50);
        if (features and n == 1) { // a link forward, to a name that is defined further on
            try open(&page, on, .link, .{ .alt = "The last page" });
            try page.text(.{ .font = font, .size = 8, .color = .{ .b = 200 } }, left, 770, "To the last page");
            try page.linkToName(.{ .x = left, .y = 760, .w = 80, .h = 12 }, "end");
            try close(&page, on);
        }
        try close(&page, on);
        try close(&page, on); // the Sect
        try decoration(&page, on, .pagination);
        var foot_buf: [32]u8 = undefined;
        try page.text(.{ .font = font, .size = 8 }, right - 40, 825, try std.mem.print(&foot_buf, "Strana {d}", .{n + 1}));
        try decorationEnd(&page, on);
        try page.end();
    }
    if (features) try featuresPage(&doc, font, on);
    if (patterns) try patternsPage(&doc, font, on);
    if (annots) try annotsPage(&doc, font, on);
    if (sweep) try sweepPage(&doc, font, on);
    if (pngs.len > 0) try pngPage(&doc, font, on, pngs);
    if (icc != null and part == .three) try doc.attach(.{
        .name = "factur-x.xml",
        .data = invoice_xml,
        .media_type = "text/xml",
        .description = "Factur-X invoice",
        .relationship = .data,
        .modified = .{ .year = 2026, .month = 12, .day = 19, .hour = 9, .minute = 30, .offset = 60 },
    });
    try doc.finish();
}
