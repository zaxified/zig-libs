// SPDX-License-Identifier: MIT

//! An invoice-like page written with `pdfwrite`: a heading, a table with
//! right-aligned numbers, a picture, a clipped cell, a link and bookmarks.
//!
//!     example [font.ttf out.pdf [srgb.icc]]
//!
//! Without arguments it draws the parts that need no font and checks them.
//! `tools/check.py` runs it and asks qpdf and poppler what they see. With a
//! profile as third argument the file is PDF/A-3b with an invoice's XML
//! attached (Factur-X's shape); `tools/verapdf_check.py` asks veraPDF.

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
    const icc_path = args.next();
    const icc = if (icc_path) |path| try std.Io.Dir.cwd().readFileAlloc(init.io, path, gpa, .limited(1 << 20)) else null;
    defer if (icc) |b| gpa.free(b);
    try invoice(gpa, &w.interface, font, icc);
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

fn invoice(gpa: std.mem.Allocator, w: *std.Io.Writer, font_bytes: []const u8, icc: ?[]const u8) !void {
    var doc: pdfwrite.Document = try .init(gpa, w, .{
        .pdfa = if (icc) |profile| .{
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
    for (0..2) |n| {
        var page = try doc.addPage(.a4);
        defer page.deinit();
        var title_buf: [64]u8 = undefined;
        const title = try std.mem.print(&title_buf, "Příloha č. {d}", .{n + 1});
        try page.bookmark(0, title, 50);
        try page.text(heading, left, 70, title);
        try page.image(picture, .{ .x = right - 160, .y = 50, .w = 160, .h = 20 });

        const items = [_][2][]const u8{
            .{ "Příliš žluťoučký kůň úpěl ďábelské ódy", "1\u{a0}234,50" },
            .{ "ŠČŘŽÝÁÍÉ – „uvozovky“ € № ½", "99,00" },
            .{ "A description far too long for the column it stands in, so it is cut at the column's edge", "0,10" },
        };
        var y: f64 = 110;
        for (items, 0..) |item, i| {
            if (i % 2 == 0) try page.fillRect(.{ .x = left, .y = y - 13, .w = right - left, .h = 18 }, .gray(240));
            try page.bookmark(1, item[0], y);
            try page.pushClip(.{ .x = left, .y = y - 13, .w = 300, .h = 18 });
            try page.text(body, left + 4, y, item[0]);
            try page.popClip();
            try page.text(body, right - 4 - try doc.textWidth(body, item[1]), y, item[1]);
            y += 18;
        }
        try page.line(left, y, right, y, .{ .width = 1 });
        try page.line(left, y + 4, right, y + 4, .{ .dash = .{ 3, 2 } });
        const address = "https://example.org/";
        try page.text(.{ .font = font, .size = 8, .color = .{ .b = 200 } }, left, 800, address);
        try page.link(.{ .x = left, .y = 790, .w = 80, .h = 12 }, address);
        try page.end();
    }
    if (icc != null) try doc.attach(.{
        .name = "factur-x.xml",
        .data = invoice_xml,
        .media_type = "text/xml",
        .description = "Factur-X invoice",
        .relationship = .data,
        .modified = .{ .year = 2026, .month = 12, .day = 19, .hour = 9, .minute = 30, .offset = 60 },
    });
    try doc.finish();
}
