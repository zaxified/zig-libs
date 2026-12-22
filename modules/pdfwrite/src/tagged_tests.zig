// SPDX-License-Identifier: MIT

//! Tests of tagged PDF and PDF/A levels U and A. The dictionaries and content
//! are written by hand from ISO 32000-1 14.7-14.8 (structure tree, marked
//! content, parent tree, artifacts) and ISO 19005-3 6.6; that a whole document
//! conforms is veraPDF's word (`tools/verapdf_check.py`).

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const t = @import("tests.zig");
const File = t.File;

const srgb = @embedFile("testdata/srgb.icc");
const Out = std.Io.Writer.Allocating;

/// A character the fixture font lacks (it has A, B, x and a few more).
fn lacking(d: *const pdf.Document, font: pdf.FontId, buf: []u8) ![]const u8 {
    var cp: u21 = 0x4e00;
    while ((try d.fontInfo(font)).glyph(cp) != null) cp += 1;
    return buf[0 .. std.unicode.utf8Encode(cp, buf) catch unreachable];
}

const tagged: pdf.Options = .{ .tagged = true, .language = "en", .compress = false };

fn expectFmt(file: File, id: usize, comptime fmt: []const u8, args: anytype) !void {
    const want = try std.fmt.allocPrint(testing.allocator, fmt, args);
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, file.object(id));
}

/// What the page's content stream says.
fn expectPage(file: File, index: usize, want: []const u8) !void {
    const got = try file.page(testing.allocator, index);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "a small tagged document: marked content, structure tree, parent tree" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const font = try d.addFont(t.fixture, 0);
    const style: pdf.TextStyle = .{ .font = font, .size = 12 };
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.tagOpen(.h1, .{});
    try p.text(style, 10, 20, "AB");
    try p.tagClose();
    try p.tagOpen(.p, .{ .lang = "cs" });
    try p.text(style, 10, 20, "A");
    try p.text(style, 10, 20, "B");
    try p.tagClose();
    try p.artifactOpen(.pagination);
    try p.text(style, 10, 20, "x");
    try p.artifactClose();
    try p.artifactOpen(.plain);
    try p.line(1, 2, 3, 4, .{});
    try p.artifactClose();
    try p.tagOpen(.figure, .{ .alt = "A dot" });
    try p.fillRect(.{ .x = 5, .y = 5, .w = 4, .h = 4 }, .black);
    try p.tagClose();
    try p.end();
    try d.finish();

    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try expectPage(f, 0,
        \\/H1 << /MCID 0 >> BDC 0 g BT /F0 12 Tf 10 80 Td <00010002> Tj ET
        \\EMC
        \\/P << /MCID 1 >> BDC 0 g BT /F0 12 Tf 10 80 Td <0001> Tj ET
        \\EMC
        \\/P << /MCID 2 >> BDC 0 g BT /F0 12 Tf 10 80 Td <0002> Tj ET
        \\EMC
        \\/Artifact << /Type /Pagination >> BDC 0 g BT /F0 12 Tf 10 80 Td <0003> Tj ET
        \\EMC
        \\/Artifact BMC 0 G 0.5 w 1 98 m 3 96 l S
        \\EMC
        \\/Figure << /MCID 3 >> BDC 0 g 5 91 4 4 re f
        \\EMC
        \\
    );
    try testing.expectEqualStrings("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100 ] /Resources 3 0 R /Contents 6 0 R /StructParents 0 /Tabs /S >>", f.object(5));

    const root = try f.ref(1, "/StructTreeRoot ");
    try expectFmt(f, 1, "<< /Type /Catalog /Pages 2 0 R /MarkInfo << /Marked true >> /StructTreeRoot {d} 0 R /Lang (en) >>", .{root});
    const tree = root + 1;
    const b = root + 2; // the Document, then H1, P, Figure
    try expectFmt(f, root, "<< /Type /StructTreeRoot /K {d} 0 R /ParentTree {d} 0 R /ParentTreeNextKey 1 >>", .{ b, tree });
    try expectFmt(f, b, "<< /Type /StructElem /S /Document /P {d} 0 R /K [{d} 0 R {d} 0 R {d} 0 R] >>", .{ root, b + 1, b + 2, b + 3 });
    try expectFmt(f, b + 1, "<< /Type /StructElem /S /H1 /P {d} 0 R /K [<< /Type /MCR /Pg 5 0 R /MCID 0 >>] >>", .{b});
    try expectFmt(f, b + 2, "<< /Type /StructElem /S /P /P {d} 0 R /Lang (cs) /K [<< /Type /MCR /Pg 5 0 R /MCID 1 >> << /Type /MCR /Pg 5 0 R /MCID 2 >>] >>", .{b});
    try expectFmt(f, b + 3, "<< /Type /StructElem /S /Figure /P {d} 0 R /Alt (A dot) /K [<< /Type /MCR /Pg 5 0 R /MCID 3 >>] >>", .{b});
    try expectFmt(f, tree, "<< /Nums [0 [{d} 0 R {d} 0 R {d} 0 R {d} 0 R]] >>", .{ b + 1, b + 2, b + 2, b + 3 });
    // no number of the table is left free: the structure took exactly the ones it wrote
    for (f.offsets[1..]) |o| try testing.expect(o != 0);
    // every glyph maps to Unicode: the font carries its ToUnicode map
    try testing.expect(std.mem.find(u8, out.written(), "/ToUnicode ") != null);
}

test "elements stay open across pages; the parent tree has a key for each page" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.tagOpen(.sect, .{});
        try p.tagOpen(.p, .{});
        try p.text(style, 1, 20, "A");
        try p.end();
    }
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.text(style, 1, 20, "B"); // still in the open P, MCID 0 of this page
        try p.tagClose();
        try p.tagClose();
        try p.tagOpen(.p, .{});
        try p.text(style, 1, 20, "x");
        try p.end(); // the P is left open: closed by finish
    }
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const root = try f.ref(1, "/StructTreeRoot ");
    const b = root + 2; // Document, Sect, P, P
    try expectFmt(f, b + 2, "<< /Type /StructElem /S /P /P {d} 0 R /K [<< /Type /MCR /Pg 5 0 R /MCID 0 >> << /Type /MCR /Pg 7 0 R /MCID 0 >>] >>", .{b + 1});
    try expectFmt(f, b + 3, "<< /Type /StructElem /S /P /P {d} 0 R /K [<< /Type /MCR /Pg 7 0 R /MCID 1 >>] >>", .{b});
    try expectFmt(f, root + 1, "<< /Nums [0 [{d} 0 R] 1 [{d} 0 R {d} 0 R]] >>", .{ b + 2, b + 2, b + 3 });
    try testing.expect(std.mem.find(u8, f.object(7), "/StructParents 1 /Tabs /S") != null);
}

test "a tagged document refuses what is drawn outside an element or an artifact" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
    const img = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .gray = &.{0} } });
    const sh = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 1, .y1 = 0, .stops = &.{ .{ .offset = 0, .color = .black }, .{ .offset = 1, .color = .white } } });
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    const r: pdf.Rect = .{ .x = 0, .y = 0, .w = 5, .h = 5 };
    const segs = [_]pdf.Segment{ .{ .move = .{ .x = 0, .y = 0 } }, .{ .line = .{ .x = 5, .y = 5 } } };
    // outside every element, then inside the Document itself
    for (0..2) |_| {
        try testing.expectError(error.Untagged, p.text(style, 1, 1, "A"));
        try testing.expectError(error.Untagged, p.textRotated(style, 1, 1, 45, "A"));
        try testing.expectError(error.Untagged, p.line(0, 0, 1, 1, .{}));
        try testing.expectError(error.Untagged, p.strokeRect(r, .{}));
        try testing.expectError(error.Untagged, p.fillRect(r, .black));
        try testing.expectError(error.Untagged, p.fillRects(&.{ r, r }, .black));
        try testing.expectError(error.Untagged, p.image(img, r));
        try testing.expectError(error.Untagged, p.path(&segs, .{ .stroke = .{} }));
        try testing.expectError(error.Untagged, p.ellipse(r, .{ .fill = .black }));
        try testing.expectError(error.Untagged, p.arc(1, 1, 2, 2, 0, 90, .{ .stroke = .{} }));
        try testing.expectError(error.Untagged, p.roundedRect(r, 1, .{ .fill = .black }));
        try testing.expectError(error.Untagged, p.shade(sh));
        try testing.expectError(error.Untagged, p.fillShading(r, sh));
        try testing.expectError(error.Untagged, p.link(r, "https://example.org/"));
    }
    // lists and tables hold only their own parts
    for ([_]pdf.Role{ .l, .table }) |role| {
        try p.tagOpen(role, .{});
        try testing.expectError(error.Untagged, p.fillRect(r, .black));
        try p.tagClose();
    }
    try p.tagOpen(.table, .{});
    try p.tagOpen(.tr, .{});
    try testing.expectError(error.Untagged, p.fillRect(r, .black));
    try p.tagClose();
    try p.tagClose();
    try p.tagOpen(.l, .{});
    try p.tagOpen(.li, .{});
    try testing.expectError(error.Untagged, p.fillRect(r, .black));
    try p.tagOpen(.lbl, .{});
    try p.fillRect(r, .black); // a label holds content
    try p.tagClose();
    try p.tagOpen(.lbody, .{});
    try p.fillRect(r, .black);
    try p.tagClose();
    try p.tagClose();
    try p.tagClose();
    // nothing the refused calls did is left: the content holds just the two
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try expectPage(f, 0,
        \\/Lbl << /MCID 0 >> BDC 0 g 0 95 5 5 re f
        \\EMC
        \\/LBody << /MCID 1 >> BDC 0 g 0 95 5 5 re f
        \\EMC
        \\
    );
    try testing.expect(std.mem.find(u8, out.written(), "/F0 ") == null); // the font was never named
}

test "tagOpen: where each element may stand, and what it needs" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    // at the top: only what is not a part of a list or a table
    for ([_]pdf.Role{ .li, .lbl, .lbody, .tr, .th, .td }) |role| try testing.expectError(error.BadTag, p.tagOpen(role, .{}));
    try testing.expectError(error.MissingAlt, p.tagOpen(.figure, .{}));
    try testing.expectError(error.BadTag, p.tagOpen(.th, .{ .scope = .column }));
    try testing.expectError(error.BadTag, p.tagOpen(.p, .{ .scope = .column })); // a scope is for cells
    try testing.expectError(error.InvalidUtf8, p.tagOpen(.p, .{ .alt = "\xff" }));
    try testing.expectError(error.InvalidUtf8, p.tagOpen(.p, .{ .lang = "\xff" }));
    try testing.expectError(error.BadTag, p.tagClose());
    for ([_]pdf.Role{ .sect, .h1, .h2, .h3, .h4, .h5, .h6, .p, .l, .table, .link, .span }) |role| {
        try p.tagOpen(role, .{});
        try p.tagClose();
    }
    try p.tagOpen(.figure, .{ .alt = "x" });
    try p.tagClose();
    // a list: L holds LI only, LI holds Lbl and LBody only
    try p.tagOpen(.l, .{});
    for ([_]pdf.Role{ .p, .sect, .figure, .lbl, .lbody, .l, .table, .tr, .td, .span, .link }) |role| try testing.expectError(error.BadTag, p.tagOpen(role, .{ .alt = "x" }));
    try p.tagOpen(.li, .{});
    for ([_]pdf.Role{ .p, .li, .l, .tr, .span, .figure }) |role| try testing.expectError(error.BadTag, p.tagOpen(role, .{ .alt = "x" }));
    try p.tagOpen(.lbl, .{});
    try p.tagOpen(.span, .{});
    try p.tagClose();
    try p.tagClose();
    try p.tagOpen(.lbody, .{});
    try p.tagOpen(.p, .{}); // a body holds anything
    try p.tagClose();
    try p.tagClose();
    try p.tagClose();
    try p.tagClose();
    // a table: Table holds TR, TR holds TH and TD
    try p.tagOpen(.table, .{});
    for ([_]pdf.Role{ .p, .td, .th, .li, .table }) |role| try testing.expectError(error.BadTag, p.tagOpen(role, .{}));
    try p.tagOpen(.tr, .{});
    for ([_]pdf.Role{ .p, .tr, .li, .span }) |role| try testing.expectError(error.BadTag, p.tagOpen(role, .{}));
    try p.tagOpen(.th, .{ .scope = .both });
    try p.tagClose();
    try p.tagOpen(.td, .{ .scope = .row });
    try p.tagClose();
    try p.tagClose();
    try p.tagOpen(.tr, .{});
    try p.tagOpen(.th, .{ .scope = .column });
    try p.tagClose();
    try p.tagClose();
    try p.tagClose();
    // artifacts: not inside one, and no element opens in them
    try testing.expectError(error.BadTag, p.artifactClose());
    try p.artifactOpen(.layout);
    try testing.expectError(error.BadTag, p.artifactOpen(.page));
    try testing.expectError(error.BadTag, p.tagOpen(.p, .{}));
    try p.artifactClose();
    try testing.expectError(error.BadTag, p.artifactClose());
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // the refused calls left nothing: 12 + figure + l/li/lbl/span/lbody/p + table/tr/th/td, and the Document
    const root = try f.ref(1, "/StructTreeRoot ");
    var n: usize = 0;
    var id = root + 2;
    while (id < f.offsets.len and std.mem.startsWith(u8, f.object(id), "<< /Type /StructElem")) : (id += 1) n += 1;
    try testing.expectEqual(@as(usize, 1 + 12 + 1 + 6 + 4 + 2), n);
    try expectFmt(f, root + 3, "<< /Type /StructElem /S /Sect /P {d} 0 R >>", .{root + 2}); // no kids: no /K
    try testing.expect(std.mem.find(u8, f.object(root + 2 + 22), "/S /TH /P ") != null);
    try testing.expect(std.mem.find(u8, f.object(root + 2 + 22), "/A << /O /Table /Scope /Both >>") != null);
    try testing.expect(std.mem.find(u8, f.object(root + 2 + 23), "/A << /O /Table /Scope /Row >>") != null);
    try testing.expect(std.mem.find(u8, f.object(root + 2 + 25), "/S /TH /P ") != null);
    try testing.expect(std.mem.find(u8, f.object(root + 2 + 25), "/A << /O /Table /Scope /Column >>") != null);
}

test "a font that maps U+0000 and the noncharacters is still refused them" {
    const gpa = testing.allocator;
    const bytes = try gpa.dupe(u8, t.fixture);
    defer gpa.free(bytes);
    // the fixture's format 12 subtable: groups of (start, end, first glyph) from byte 708;
    // the first group is the space, the last U+1F600 and U+1F601
    const groups = 708;
    const put = struct {
        fn at(b: []u8, g: usize, start: u32, end: u32) void {
            const e = b[groups + 12 * g ..][0..8];
            std.mem.writeInt(u32, e[0..4], start, .big);
            std.mem.writeInt(u32, e[4..8], end, .big);
        }
    }.at;
    try testing.expectEqual(@as(u32, 32), std.mem.readInt(u32, bytes[groups..][0..4], .big));
    try testing.expectEqual(@as(u32, 128512), std.mem.readInt(u32, bytes[groups + 12 * 21 ..][0..4], .big));
    put(bytes, 0, 0, 0);
    put(bytes, 21, 0xfffe, 0xffff);
    var out: Out = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, tagged);
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(bytes, 0), .size = 12 };
    for ([_]u21{ 0, 0xfffe, 0xffff }) |cp| try testing.expect((try d.fontInfo(style.font)).glyph(cp) != null);
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.tagOpen(.p, .{});
    for ([_][]const u8{ "\x00", "A\x00", "\u{fffe}", "\u{ffff}", "B\u{ffff}" }) |s| try testing.expectError(error.UnmappedText, p.text(style, 1, 1, s));
    try p.text(style, 1, 20, "AB");
}

test "what a ToUnicode map may name" {
    const ok = pdf.test_hooks.unicodeOk;
    for ([_]u21{ 0, 0xfffe, 0xffff }) |cp| try testing.expect(!ok(cp));
    for ([_]u21{ 1, 'A', 0xfffd, 0x1_0000, 0x10_ffff }) |cp| try testing.expect(ok(cp));
}

test "an untagged document has no tagging calls" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    try testing.expectError(error.BadTag, p.tagOpen(.p, .{}));
    try testing.expectError(error.BadTag, p.tagClose());
    try testing.expectError(error.BadTag, p.artifactOpen(.plain));
    try testing.expectError(error.BadTag, p.artifactClose());
}

test "a link is a kid of its Link element, with the annotation in the parent tree" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.tagOpen(.p, .{});
    try testing.expectError(error.Untagged, p.link(.{ .x = 0, .y = 0, .w = 5, .h = 5 }, "x")); // not inside a Link
    try p.tagOpen(.link, .{ .alt = "The site" });
    try p.text(style, 1, 20, "A");
    try p.link(.{ .x = 1, .y = 10, .w = 20, .h = 12 }, "https://example.org/");
    try p.tagClose();
    try p.tagOpen(.link, .{});
    try p.link(.{ .x = 1, .y = 10, .w = 20, .h = 12 }, "https://example.org/2"); // no text of its own, no alt
    try p.tagClose();
    try p.tagClose();
    try p.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    // annotations are numbered as they are made: 6 and 7; the content is 8, the page 5
    try testing.expectEqualStrings("<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [1 78 21 90 ] /StructParent 1 /Contents (The site) /A << /S /URI /URI (https://example.org/) >> >>", f.object(6));
    try testing.expectEqualStrings("<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [1 78 21 90 ] /StructParent 2 /A << /S /URI /URI (https://example.org/2) >> >>", f.object(7));
    try testing.expect(std.mem.find(u8, f.object(5), "/Annots [6 0 R 7 0 R ]") != null);
    const root = try f.ref(1, "/StructTreeRoot ");
    const b = root + 2; // Document, P, Link, Link
    try expectFmt(f, b + 2, "<< /Type /StructElem /S /Link /P {d} 0 R /Alt (The site) /K [<< /Type /MCR /Pg 5 0 R /MCID 0 >> << /Type /OBJR /Pg 5 0 R /Obj 6 0 R >>] >>", .{b + 1});
    try expectFmt(f, b + 3, "<< /Type /StructElem /S /Link /P {d} 0 R /K [<< /Type /OBJR /Pg 5 0 R /Obj 7 0 R >>] >>", .{b + 1});
    try expectFmt(f, root + 1, "<< /Nums [0 [{d} 0 R] 1 {d} 0 R 2 {d} 0 R] >>", .{ b + 2, b + 2, b + 3 });
}

test "a tagged page with only artifacts has no marked content to key" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try p.artifactOpen(.plain);
    try p.line(1, 2, 3, 4, .{});
    try p.end(); // the artifact is closed by the page
    try testing.expectError(error.BadTag, p.artifactClose());
    var q = try d.addPage(.{ .w = 200, .h = 100 });
    defer q.deinit();
    try q.end();
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100 ] /Resources 3 0 R /Contents 6 0 R /Tabs /S >>", f.object(5));
    const root = try f.ref(1, "/StructTreeRoot ");
    try expectFmt(f, root + 1, "<< /Nums [] >>", .{});
    try expectFmt(f, root, "<< /Type /StructTreeRoot /K {d} 0 R /ParentTree {d} 0 R /ParentTreeNextKey 2 >>", .{ root + 2, root + 1 });
}

test "a page given up takes its marked content and links out of the structure" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, tagged);
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.tagOpen(.link, .{});
        try p.text(style, 1, 20, "A");
        try p.link(.{ .x = 1, .y = 10, .w = 20, .h = 12 }, "x");
        // no `end`: the page is not in the file, and neither is anything of it
    }
    {
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        try p.text(style, 1, 20, "B"); // the Link is still open
        try p.end();
    }
    try d.finish();
    const f: File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const root = try f.ref(1, "/StructTreeRoot ");
    const b = root + 2;
    const page = try f.ref(2, "/Kids ");
    try expectFmt(f, b, "<< /Type /StructElem /S /Document /P {d} 0 R /K [{d} 0 R] >>", .{ root, b + 1 }); // the Link stays
    try expectFmt(f, b + 1, "<< /Type /StructElem /S /Link /P {d} 0 R /K [<< /Type /MCR /Pg {d} 0 R /MCID 0 >>] >>", .{ b, page });
    // keys 0 and 1 (the page and its annotation) went with the page; the next page has 2
    try expectFmt(f, root + 1, "<< /Nums [2 [{d} 0 R]] >>", .{b + 1});
    try expectFmt(f, root, "<< /Type /StructTreeRoot /K {d} 0 R /ParentTree {d} 0 R /ParentTreeNextKey 3 >>", .{ b, root + 1 });
    try testing.expect(std.mem.find(u8, f.object(page), "/StructParents 2 ") != null);
    try testing.expect(std.mem.find(u8, out.written(), "/OBJR") == null);
}

test "tagged text maps to Unicode: a character the font lacks is refused" {
    const Case = struct { pdf.Options, []const u8 };
    const cases = [_]Case{
        .{ tagged, "p" },
        .{ .{ .pdfa = .{ .profile = srgb, .conformance = .u } }, "p" },
        .{ .{ .tagged = true, .language = "en", .pdfa = .{ .profile = srgb, .conformance = .a } }, "p" },
    };
    for (cases) |c| {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        var d: pdf.Document = try .init(testing.allocator, &out.writer, c[0]);
        defer d.deinit();
        const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
        var cbuf: [4]u8 = undefined;
        const no_glyph = try lacking(&d, style.font, &cbuf);
        var abuf: [8]u8 = undefined;
        const a_no_glyph = try std.mem.print(&abuf, "A{s}", .{no_glyph});
        var p = try d.addPage(.{ .w = 200, .h = 100 });
        defer p.deinit();
        if (c[0].tagged) try p.tagOpen(.p, .{});
        for ([_][]const u8{ a_no_glyph, no_glyph, "A\x00", "\u{fffe}", "\u{ffff}" }) |s| {
            try testing.expectError(error.UnmappedText, p.text(style, 1, 1, s));
            try testing.expectError(error.UnmappedText, p.textRotated(style, 1, 1, 1, s));
        }
        try testing.expectError(error.InvalidUtf8, p.text(style, 1, 1, "\xff"));
        try p.text(style, 1, 20, "AB"); // the refused calls named no glyph
        try p.end();
        try d.finish();
        const f: File = try .read(testing.allocator, out.written());
        defer f.deinit(testing.allocator);
        const got = try f.page(testing.allocator, 0);
        defer testing.allocator.free(got);
        try testing.expect(std.mem.find(u8, got, "<00010002> Tj") != null);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, " Tj"));
    }
    // levels B, and no tagging: the box is drawn, as before
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .pdfa = .{ .profile = srgb } });
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    var cbuf: [4]u8 = undefined;
    try p.text(style, 1, 20, try lacking(&d, style.font, &cbuf));
}

test "what a tagged or PDF/A document is asked for" {
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    const a: pdf.PdfA = .{ .profile = srgb, .conformance = .a };
    // a tagged document without a language
    try testing.expectError(error.BadTag, pdf.Document.init(testing.allocator, &out.writer, .{ .tagged = true }));
    // level A is tagged
    try testing.expectError(error.BadTag, pdf.Document.init(testing.allocator, &out.writer, .{ .pdfa = a, .language = "en" }));
    // PDF/UA: tagged, a title, a language
    const ua: pdf.PdfA = .{ .profile = srgb, .conformance = .a, .pdfua = true };
    try testing.expectError(error.BadTag, pdf.Document.init(testing.allocator, &out.writer, .{ .pdfa = ua, .language = "en", .title = "T" }));
    try testing.expectError(error.BadTag, pdf.Document.init(testing.allocator, &out.writer, .{ .pdfa = ua, .tagged = true, .language = "en" }));
    try testing.expectError(error.BadTag, pdf.Document.init(testing.allocator, &out.writer, .{ .pdfa = ua, .tagged = true, .title = "T" }));
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .pdfa = ua, .tagged = true, .language = "en", .title = "T" });
    d.deinit();
    // the claim of PDF/UA is of a tagged document at any level
    const ub: pdf.PdfA = .{ .profile = srgb, .conformance = .u, .pdfua = true };
    try testing.expectError(error.BadTag, pdf.Document.init(testing.allocator, &out.writer, .{ .pdfa = ub, .language = "en", .title = "T" }));
    // level U needs no tagging
    var u: pdf.Document = try .init(testing.allocator, &out.writer, .{ .pdfa = .{ .profile = srgb, .conformance = .u } });
    u.deinit();
}

/// The XMP packet of `opts`' empty document.
fn packetOf(opts: pdf.Options, out: *Out) !File {
    var d: pdf.Document = try .init(testing.allocator, &out.writer, opts);
    defer d.deinit();
    try d.finish();
    return .read(testing.allocator, out.written());
}

test "the XMP packet says the level, and PDF/UA with its extension schema" {
    const Case = struct { pdf.Conformance, []const u8 };
    inline for ([_]Case{ .{ .b, "B" }, .{ .u, "U" }, .{ .a, "A" } }) |c| {
        var out: Out = .init(testing.allocator);
        defer out.deinit();
        const f = try packetOf(.{ .tagged = c[0] == .a, .language = "en", .pdfa = .{ .profile = srgb, .conformance = c[0] } }, &out);
        defer f.deinit(testing.allocator);
        try testing.expect(std.mem.find(u8, out.written(), "<pdfaid:part>3</pdfaid:part>\n   <pdfaid:conformance>" ++ c[1] ++ "</pdfaid:conformance>\n  </rdf:Description>\n  <rdf:Description rdf:about=\"\" xmlns:dc=") != null);
        try testing.expect(std.mem.find(u8, out.written(), "pdfuaid") == null);
    }
    var out: Out = .init(testing.allocator);
    defer out.deinit();
    const f = try packetOf(.{ .tagged = true, .language = "en", .title = "T", .pdfa = .{
        .profile = srgb,
        .conformance = .a,
        .pdfua = true,
        .extension_schemas = "<rdf:li>mine</rdf:li>",
    } }, &out);
    defer f.deinit(testing.allocator);
    const x = out.written();
    try testing.expect(std.mem.find(u8, x, "<pdfaid:conformance>A</pdfaid:conformance>\n  </rdf:Description>\n" ++
        "  <rdf:Description rdf:about=\"\" xmlns:pdfuaid=\"http://www.aiim.org/pdfua/ns/id/\">\n   <pdfuaid:part>1</pdfuaid:part>\n  </rdf:Description>\n" ++
        "  <rdf:Description rdf:about=\"\" xmlns:dc=") != null);
    const schemas = std.mem.find(u8, x, "<pdfaExtension:schemas><rdf:Bag><rdf:li rdf:parseType=\"Resource\">\n <pdfaSchema:schema>PDF/UA identification schema</pdfaSchema:schema>\n").?;
    try testing.expect(std.mem.find(u8, x[schemas..], "<pdfaSchema:namespaceURI>http://www.aiim.org/pdfua/ns/id/</pdfaSchema:namespaceURI>\n <pdfaSchema:prefix>pdfuaid</pdfaSchema:prefix>\n") != null);
    try testing.expect(std.mem.find(u8, x[schemas..], "<pdfaProperty:name>part</pdfaProperty:name><pdfaProperty:valueType>Integer</pdfaProperty:valueType><pdfaProperty:category>internal</pdfaProperty:category>") != null);
    try testing.expect(std.mem.find(u8, x[schemas..], "</rdf:li>\n<rdf:li>mine</rdf:li></rdf:Bag></pdfaExtension:schemas>") != null);
    // the PDF/UA schema stands in the Bag also when the caller has none of its own
    var o3: Out = .init(testing.allocator);
    defer o3.deinit();
    const h = try packetOf(.{ .tagged = true, .language = "en", .title = "T", .pdfa = .{ .profile = srgb, .conformance = .a, .pdfua = true } }, &o3);
    defer h.deinit(testing.allocator);
    try testing.expect(std.mem.find(u8, o3.written(), "<pdfaExtension:schemas><rdf:Bag><rdf:li rdf:parseType=\"Resource\">\n <pdfaSchema:schema>PDF/UA identification schema</pdfaSchema:schema>") != null);
    try testing.expect(std.mem.find(u8, o3.written(), "</rdf:li>\n</rdf:Bag></pdfaExtension:schemas>") != null);
    // PDF/UA also names the title for the window bar
    try testing.expect(std.mem.find(u8, f.object(1), "/ViewerPreferences << /DisplayDocTitle true >>") != null);
    // and without it nothing of PDF/UA is written
    var o2: Out = .init(testing.allocator);
    defer o2.deinit();
    const g = try packetOf(.{ .pdfa = .{ .profile = srgb, .extension_schemas = "<rdf:li>mine</rdf:li>" } }, &o2);
    defer g.deinit(testing.allocator);
    try testing.expect(std.mem.find(u8, o2.written(), "pdfua") == null);
}

test "everything tagged: allocation failures and a writer out of room" {
    const Run = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var out: std.Io.Writer.Discarding = .init(&.{});
            make(gpa, &out.writer) catch |err| return if (err == error.WriteFailed) error.OutOfMemory else err;
        }
        fn make(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{ .tagged = true, .language = "en", .title = "T", .pdfa = .{ .profile = srgb, .conformance = .a, .pdfua = true } });
            defer d.deinit();
            const style: pdf.TextStyle = .{ .font = try d.addFont(t.fixture, 0), .size = 12 };
            for (0..2) |_| {
                var p = try d.addPage(.{ .w = 200, .h = 100 });
                defer p.deinit();
                try p.tagOpen(.p, .{ .lang = "cs" });
                try p.tagOpen(.link, .{ .alt = "x" });
                try p.text(style, 1, 20, "AB");
                try p.link(.{ .x = 1, .y = 1, .w = 5, .h = 5 }, "u");
                try p.tagClose();
                try p.artifactOpen(.page);
                try p.line(0, 0, 1, 1, .{});
                try p.artifactClose();
                try p.tagOpen(.figure, .{ .alt = "f" });
                try p.fillRect(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, .black);
                try p.end();
            }
            try d.finish();
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
    var buf: [200]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expectError(error.WriteFailed, Run.make(testing.allocator, &w));
}
