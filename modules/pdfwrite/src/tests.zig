// SPDX-License-Identifier: MIT

//! Tests of `pdfwrite`. The file is read back by a small reader here: the
//! table of objects must point at them, streams are inflated. Whether other
//! programs read it the same is `tools/check.py`'s question (qpdf, poppler).

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");

pub const fixture = @embedFile("testdata/fixture.ttf");
pub const fixture_cff = @embedFile("testdata/fixture_cff.otf");
/// `fontsubset`'s kerning fixture: 1000 units to the em, glyph `i` of its
/// order `500 + 7 * i` wide; A V -80, V A -70, A o -40, A A -10 and -20.
pub const fixture_kern = @embedFile("testdata/fixture_kern.ttf");

/// A finished document, read through its own table of objects.
pub const File = struct {
    bytes: []const u8,
    /// Where each object starts; index 0 is unused.
    offsets: []const usize,

    pub fn read(gpa: std.mem.Allocator, bytes: []const u8) !File {
        if (!std.mem.startsWith(u8, bytes, "%PDF-1.7\n%")) return error.NoHeader;
        for (bytes[10..14]) |c| if (c < 0x80) return error.NoBinaryMark;
        if (!std.mem.endsWith(u8, bytes, "\n%%EOF\n")) return error.NoEnd;
        const at = std.mem.findLast(u8, bytes, "startxref\n").? + 10;
        const table = try std.fmt.parseInt(usize, std.mem.sliceTo(bytes[at..], '\n'), 10);
        if (!std.mem.startsWith(u8, bytes[table..], "xref\n0 ")) return error.NoTable;
        var rest = bytes[table + 7 ..];
        const size = std.mem.sliceTo(rest, '\n');
        const count = try std.fmt.parseInt(usize, size, 10);
        rest = rest[size.len + 1 ..];
        const offsets = try gpa.alloc(usize, count);
        errdefer gpa.free(offsets);
        for (offsets, 0..) |*o, i| {
            const entry = rest[i * 20 ..][0..20];
            if (i == 0) {
                if (!std.mem.eql(u8, entry, "0000000000 65535 f \n")) return error.BadEntry;
                o.* = 0;
                continue;
            }
            if (std.mem.eql(u8, entry, "0000000000 65535 f \n")) { // a number not used
                o.* = 0;
                continue;
            }
            if (!std.mem.eql(u8, entry[10..], " 00000 n \n")) return error.BadEntry;
            o.* = try std.fmt.parseInt(usize, entry[0..10], 10);
            var buf: [32]u8 = undefined;
            const start = try std.mem.print(&buf, "{d} 0 obj\n", .{i});
            if (!std.mem.startsWith(u8, bytes[o.*..], start)) return error.TablePointsElsewhere;
            if (i > 0 and bytes[o.* - 1] != '\n') return error.ObjectInsideALine;
        }
        var size_buf: [48]u8 = undefined;
        const trailer = try std.mem.print(&size_buf, "trailer\n<< /Size {d} ", .{count});
        if (!std.mem.startsWith(u8, rest[count * 20 ..], trailer)) return error.NoTrailer;
        return .{ .bytes = bytes, .offsets = offsets };
    }

    pub fn deinit(f: File, gpa: std.mem.Allocator) void {
        gpa.free(f.offsets);
    }

    /// The object's text up to its stream or end.
    pub fn object(f: File, id: usize) []const u8 {
        const from = std.mem.findScalarPos(u8, f.bytes, f.offsets[id], '\n').? + 1;
        const end = std.mem.findPos(u8, f.bytes, from, "\nendobj\n").?;
        const data = std.mem.findPos(u8, f.bytes, from, "\nstream\n") orelse end;
        return f.bytes[from..@min(end, data)];
    }

    /// What follows `key` in the object's dictionary.
    pub fn after(f: File, id: usize, key: []const u8) ![]const u8 {
        const o = f.object(id);
        const at = std.mem.find(u8, o, key) orelse return error.NoKey;
        return o[at + key.len ..];
    }

    /// The object number `key` refers to.
    pub fn ref(f: File, id: usize, key: []const u8) !usize {
        const s = std.mem.trimStart(u8, try f.after(id, key), " [");
        return std.fmt.parseInt(usize, std.mem.sliceTo(s, ' '), 10);
    }

    /// The stream's bytes, inflated when they are deflated. The caller frees.
    pub fn stream(f: File, gpa: std.mem.Allocator, id: usize) ![]u8 {
        const o = f.object(id);
        const len = try f.ref(id, "/Length ");
        const data = f.bytes[f.offsets[id]..];
        const at = std.mem.find(u8, data, "\nstream\n").? + 8;
        if (!std.mem.startsWith(u8, data[at + len ..], "\nendstream\nendobj\n")) return error.LengthWrong;
        const body = data[at..][0..len];
        if (std.mem.find(u8, o, "/FlateDecode") == null) return gpa.dupe(u8, body);
        var in: std.Io.Reader = .fixed(body);
        var window: [std.compress.flate.max_window_len]u8 = undefined;
        var dec: std.compress.flate.Decompress = .init(&in, .zlib, &window);
        return dec.reader.allocRemaining(gpa, .limited(64 << 20));
    }

    pub fn pageIds(f: File, gpa: std.mem.Allocator) ![]usize {
        var list: std.ArrayList(usize) = .empty;
        errdefer list.deinit(gpa);
        const kids = std.mem.sliceTo(try f.after(2, "/Kids ["), ']');
        var it = std.mem.tokenizeScalar(u8, kids, ' ');
        while (it.next()) |n| {
            try list.append(gpa, try std.fmt.parseInt(usize, n, 10));
            _ = it.next();
            _ = it.next();
        }
        return list.toOwnedSlice(gpa);
    }

    /// The content of a page, by its place in the document.
    pub fn page(f: File, gpa: std.mem.Allocator, index: usize) ![]u8 {
        const ids = try f.pageIds(gpa);
        defer gpa.free(ids);
        return f.stream(gpa, try f.ref(ids[index], "/Contents "));
    }
};

const Made = struct {
    out: std.Io.Writer.Allocating,
    file: File,

    fn deinit(m: *Made) void {
        m.file.deinit(testing.allocator);
        m.out.deinit();
    }

    fn content(m: *const Made, index: usize) ![]u8 {
        return m.file.page(testing.allocator, index);
    }
};

/// Runs `draw` on a document and reads the result.
fn make(opts: pdf.Options, comptime draw: fn (*pdf.Document) anyerror!void) !Made {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, opts);
    defer d.deinit();
    try draw(&d);
    try d.finish();
    return .{ .file = try .read(testing.allocator, out.written()), .out = out };
}

fn expectContent(m: *const Made, page: usize, want: []const u8) !void {
    const got = try m.content(page);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "an empty document has one empty page" {
    var m = try make(.{}, struct {
        fn draw(_: *pdf.Document) !void {}
    }.draw);
    defer m.deinit();
    try testing.expectEqualStrings("<< /Type /Catalog /Pages 2 0 R >>", m.file.object(1));
    try testing.expectEqualStrings("<< /Type /Pages /Kids [5 0 R] /Count 1 >>", m.file.object(2));
    try testing.expectEqualStrings("<< /Font << >> /XObject << >> >>", m.file.object(3));
    try testing.expectEqualStrings("<< >>", m.file.object(4));
    try testing.expectEqualStrings("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.2756 841.8898 ] /Resources 3 0 R /Contents 6 0 R >>", m.file.object(5));
    try expectContent(&m, 0, "");
}

test "what is drawn, with y turned up" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            const font = try d.addFont(fixture, 0);
            var p = try d.addPage(.{ .w = 200, .h = 100 });
            defer p.deinit();
            try p.text(.{ .font = font, .size = 12 }, 10, 20, "AB A");
            try p.text(.{ .font = font, .size = 9.5, .color = .{ .r = 255, .g = 51 } }, 0, 0, "x");
            try p.text(.{ .font = font, .size = 9.5 }, 0, 0, "");
            try p.line(1, 2, 3, 4, .{});
            try p.line(0, 0, 0, 100, .{ .width = 1.25, .color = .gray(128), .dash = .{ 3, 1.5 } });
            try p.strokeRect(.{ .x = 10, .y = 10, .w = 30, .h = 20 }, .{ .color = .{ .b = 255 } });
            try p.strokeRect(.{ .x = 10, .y = 10, .w = 30, .h = 20 }, .{ .dash = .{ 1, 1 } });
            try p.fillRects(&.{ .{ .x = 0, .y = 0, .w = 1, .h = 1 }, .{ .x = 5, .y = 99, .w = 1, .h = 1 } }, .white);
            try p.fillRects(&.{}, .white);
            try p.pushClip(.{ .x = 0, .y = 50, .w = 200, .h = 50 });
            try p.fillRect(.{ .x = 0, .y = 0, .w = 200, .h = 100 }, .{ .g = 255 });
            try p.popClip();
            try p.end();
        }
    }.draw);
    defer m.deinit();
    try expectContent(&m, 0,
        \\0 g BT /F0 12 Tf 10 80 Td <0001000200030001> Tj ET
        \\1 0.2 0 rg BT /F0 9.5 Tf 0 100 Td <0004> Tj ET
        \\0 G 0.5 w 1 98 m 3 96 l S
        \\0.502 G 1.25 w [3 1.5 ] 0 d 0 100 m 0 0 l S
        \\[] 0 d
        \\0 0 1 RG 0.5 w 10 70 30 20 re S
        \\0 G 0.5 w [1 1 ] 0 d 10 70 30 20 re S
        \\[] 0 d
        \\1 g 0 99 1 1 re 5 0 1 1 re f
        \\q 0 0 200 50 re W n
        \\0 1 0 rg 0 0 200 100 re f
        \\Q
        \\
    );
}

test "clips left open are closed with the page" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            var p = try d.addPage(.a5);
            defer p.deinit();
            for (0..2) |_| try p.pushClip(.{ .x = 0, .y = 0, .w = 1, .h = 1 });
            try p.end();
        }
    }.draw);
    defer m.deinit();
    const c = try m.content(0);
    defer testing.allocator.free(c);
    try testing.expect(std.mem.endsWith(u8, c, "W n\nQ\nQ\n"));
}

test "a font: widths, characters and the glyphs used" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            const font = try d.addFont(fixture, 0);
            _ = try d.addFont(fixture, 0); // never used: not in the file
            var p = try d.addPage(.a4);
            defer p.deinit();
            // a composite, a letter, two kinds of space with one glyph, one
            // beyond the basic plane, one the font lacks
            try p.text(.{ .font = font, .size = 10 }, 0, 10, "\u{1fa}x \u{a0}\u{1f600}\u{416}Q");
            try p.end();
        }
    }.draw);
    defer m.deinit();
    const f = m.file;
    const gpa = testing.allocator;
    try expectContent(&m, 0, "0 g BT /F0 10 Tf 0 831.8898 Td <00010002000300030004" ++ "00050000> Tj ET\n");

    const res = f.object(3);
    try testing.expect(std.mem.find(u8, res, "/F1") == null);
    const type0 = try f.ref(3, "/F0 ");
    const cid = try f.ref(type0, "/DescendantFonts [");
    const descriptor = try f.ref(cid, "/FontDescriptor ");
    const program_id = try f.ref(descriptor, "/FontFile2 ");
    const name = std.mem.sliceTo(try f.after(type0, "/BaseFont /"), ' ');
    try testing.expectEqualStrings("+Fixture-SemiBold", name[6..]);
    for (name[0..6]) |c| try testing.expect(std.ascii.isUpper(c));
    var want_buf: [512]u8 = undefined;
    // .notdef 500, the composite 600, x 480, space 250, the smile 800, Cyrillic 600
    try testing.expectEqualStrings(try std.mem.print(&want_buf, "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{s} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {d} 0 R /CIDToGIDMap /Identity /DW 1000 /W [0 [500 600 480 250 800 600]] >>", .{ name, descriptor }), f.object(cid));
    try testing.expectEqualStrings(try std.mem.print(&want_buf, "<< /Type /FontDescriptor /FontName /{s} /Flags 68 /FontBBox [-200 0 800 1100] /ItalicAngle -9.5 /Ascent 950 /Descent -250 /CapHeight 700 /StemV 120 /FontFile2 {d} 0 R >>", .{ name, program_id }), f.object(descriptor));

    const program = try f.stream(gpa, program_id);
    defer gpa.free(program);
    try testing.expectEqual(program.len, try f.ref(program_id, "/Length1 "));
    const sub: @import("fontsubset").Font = try .parse(program, 0);
    // six glyphs shown and the parts of the composite: Å, acute, A, ring
    try testing.expectEqual(10, sub.glyph_count);

    const map = try f.stream(gpa, try f.ref(type0, "/ToUnicode "));
    defer gpa.free(map);
    const block = map[std.mem.find(u8, map, "5 beginbfchar\n").?..][0 .. std.mem.find(u8, map, "endbfchar").? - std.mem.find(u8, map, "5 beginbfchar\n").?];
    try testing.expectEqualStrings(
        \\5 beginbfchar
        \\<0001> <01fa>
        \\<0002> <0078>
        \\<0003> <0020>
        \\<0004> <d83dde00>
        \\<0005> <0416>
        \\
    , block);
}

test "characters go in blocks of at most a hundred" {
    var chars: [252]u21 = undefined;
    for (&chars, 0..) |*c, i| c.* = @intCast(0x100 + i);
    // through a document it would need a font of 251 glyphs; the block rule is here
    var d_out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer d_out.deinit();
    try pdf.test_hooks.toUnicode(&d_out.writer, chars[0..251]);
    const s = d_out.written();
    var counts: [3][]const u8 = undefined;
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, s, '\n');
    while (it.next()) |l| if (std.mem.endsWith(u8, l, " beginbfchar")) {
        counts[n] = std.mem.sliceTo(l, ' ');
        n += 1;
    };
    try testing.expectEqual(3, n);
    for (counts, [_][]const u8{ "100", "100", "50" }) |got, want| try testing.expectEqualStrings(want, got);
    try testing.expect(std.mem.find(u8, s, "<0000> <0100>") == null);
    try testing.expect(std.mem.find(u8, s, "<00fa> <01fa>\nendbfchar\nendcmap\n") != null);
}

test "the width of text" {
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const font = try d.addFont(fixture, 0);
    try testing.expectEqual(0, try d.textWidth(.{ .font = font, .size = 10 }, ""));
    // A 600, space 250, x 480, a character the font lacks 500
    try testing.expectApproxEqAbs(21.96, try d.textWidth(.{ .font = font, .size = 12 }, "A xQ"), 1e-9);
    try testing.expectError(error.InvalidUtf8, d.textWidth(.{ .font = font, .size = 12 }, "\xff"));
}

test "information, language and strings" {
    var m = try make(.{
        .title = "Faktura č. 1",
        .author = "a (b) \\ c\n",
        .creator = "x",
        .language = "cs-CZ",
        .created = .{ .year = 2026, .month = 12, .day = 9, .hour = 1, .minute = 2, .second = 3, .offset = -90 },
    }, struct {
        fn draw(_: *pdf.Document) !void {}
    }.draw);
    defer m.deinit();
    try testing.expectEqualStrings("<< /Title <feff00460061006b00740075007200610020010d002e00200031>" ++
        " /Author (a \\(b\\) \\\\ c\\012) /Creator (x) /CreationDate (D:20261209010203-01'30') >>", m.file.object(4));
    try testing.expectEqualStrings("<< /Type /Catalog /Pages 2 0 R /Lang (cs-CZ) /ViewerPreferences << /DisplayDocTitle true >> >>", m.file.object(1));
}

test "dates east, at and without a zone" {
    const Case = struct { ?i16, []const u8 };
    inline for ([_]Case{ .{ 60, "00+01'00')" }, .{ 0, "00Z)" }, .{ null, "00)" } }) |c| {
        var m = try make(.{ .created = .{ .year = 2026, .month = 1, .day = 1, .offset = c[0] } }, struct {
            fn draw(_: *pdf.Document) !void {}
        }.draw);
        defer m.deinit();
        try testing.expect(std.mem.find(u8, m.file.object(4), "(D:202601010000" ++ c[1]) != null);
    }
}

test "bookmarks make a tree" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            for (0..2) |i| {
                var p = try d.addPage(.{ .w = 100, .h = 100 });
                defer p.deinit();
                if (i == 0) {
                    try p.bookmark(0, "a", 10);
                    try p.bookmark(1, "a1", 20);
                    try p.bookmark(200, "a11", 30); // one down, not two hundred
                    try p.bookmark(1, "a2", 40);
                } else try p.bookmark(0, "č", 0);
                try p.end();
            }
        }
    }.draw);
    defer m.deinit();
    const f = m.file;
    const root = try f.ref(1, "/Outlines ");
    try testing.expect(std.mem.find(u8, f.object(1), "/PageMode /UseOutlines") != null);
    const p1 = 5;
    const p2 = 7;
    const want = [_][]const u8{
        try line("<< /Type /Outlines /First {d} 0 R /Last {d} 0 R /Count 5 >>", .{ root + 1, root + 5 }),
        try line("<< /Title (a) /Parent {d} 0 R /Next {d} 0 R /First {d} 0 R /Last {d} 0 R /Count 3 /Dest [{d} 0 R /XYZ null 90 null] >>", .{ root, root + 5, root + 2, root + 4, p1 }),
        try line("<< /Title (a1) /Parent {d} 0 R /Next {d} 0 R /First {d} 0 R /Last {d} 0 R /Count 1 /Dest [{d} 0 R /XYZ null 80 null] >>", .{ root + 1, root + 4, root + 3, root + 3, p1 }),
        try line("<< /Title (a11) /Parent {d} 0 R /Dest [{d} 0 R /XYZ null 70 null] >>", .{ root + 2, p1 }),
        try line("<< /Title (a2) /Parent {d} 0 R /Prev {d} 0 R /Dest [{d} 0 R /XYZ null 60 null] >>", .{ root + 1, root + 2, p1 }),
        try line("<< /Title <feff010d> /Parent {d} 0 R /Prev {d} 0 R /Dest [{d} 0 R /XYZ null 100 null] >>", .{ root, root + 1, p2 }),
    };
    defer for (want) |w| testing.allocator.free(w);
    for (want, 0..) |w, i| try testing.expectEqualStrings(w, f.object(root + i));
}

fn line(comptime fmt: []const u8, args: anytype) ![]const u8 {
    return testing.allocator.print(fmt, args);
}

test "a link" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            var p = try d.addPage(.{ .w = 100, .h = 100 });
            defer p.deinit();
            try p.link(.{ .x = 10, .y = 20, .w = 30, .h = 5 }, "https://example.org/a(b)");
            try p.end();
        }
    }.draw);
    defer m.deinit();
    const id = try m.file.ref(5, "/Annots ");
    var buf: [32]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, try m.file.after(5, "/Annots "), try std.mem.print(&buf, "[{d} 0 R ] >>", .{id})));
    try testing.expectEqualStrings("<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [10 75 40 80 ] /A << /S /URI /URI (https://example.org/a\\(b\\)) >> >>", m.file.object(id));
}

test "images: grey, colours, alpha, JPEG" {
    const gpa = testing.allocator;
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            const gray = try d.addImage(.{ .width = 2, .height = 1, .pixels = .{ .gray = &.{ 0, 255 } } });
            const rgba = try d.addImage(.{ .width = 1, .height = 2, .pixels = .{ .rgba = &.{ 1, 2, 3, 255, 4, 5, 6, 0 } } });
            const solid = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .rgba = &.{ 7, 8, 9, 255 } } });
            const jpeg = try d.addJpeg(&jpeg_head);
            var p = try d.addPage(.{ .w = 100, .h = 100 });
            defer p.deinit();
            for ([_]pdf.ImageId{ gray, rgba, solid, jpeg }) |id| try p.image(id, .{ .x = 10, .y = 20, .w = 30, .h = 40 });
            try p.end();
        }
    }.draw);
    defer m.deinit();
    const f = m.file;
    try expectContent(&m, 0,
        \\q 30 0 0 40 10 40 cm /I0 Do Q
        \\q 30 0 0 40 10 40 cm /I1 Do Q
        \\q 30 0 0 40 10 40 cm /I2 Do Q
        \\q 30 0 0 40 10 40 cm /I3 Do Q
        \\
    );
    const cases = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "/I0 ", "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length", &.{ 0, 255 } },
        .{ "/I1 ", "/Width 1 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /SMask ", &.{ 1, 2, 3, 4, 5, 6 } },
        .{ "/I2 ", "/Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length", &.{ 7, 8, 9 } },
        .{ "/I3 ", "/Width 517 /Height 258 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length", &jpeg_head },
    };
    for (cases) |c| {
        const id = try f.ref(3, c[0]);
        _ = try f.after(id, c[1]);
        const data = try f.stream(gpa, id);
        defer gpa.free(data);
        try testing.expectEqualSlices(u8, c[2], data);
    }
    _ = try f.after(try f.ref(3, "/I3 "), "/Filter /DCTDecode");
    const mask = try f.stream(gpa, try f.ref(try f.ref(3, "/I1 "), "/SMask "));
    defer gpa.free(mask);
    try testing.expectEqualSlices(u8, &.{ 255, 0 }, mask);
    try testing.expect(std.mem.find(u8, f.object(3), "/I4") == null); // the mask is no image of its own
}

/// The start of a JPEG: an APP0 segment, filling, the frame header.
const jpeg_head = [_]u8{ 0xff, 0xd8, 0xff, 0xe0, 0, 4, 1, 2, 0xff, 0xff, 0xc2, 0, 17, 8, 1, 2, 2, 5, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xff, 0xda };

test "the header of a JPEG" {
    try testing.expectEqual(pdf.JpegInfo{ .width = 517, .height = 258, .channels = 3 }, try pdf.jpegInfo(&jpeg_head));
    var b = jpeg_head;
    b[18] = 1;
    try testing.expectError(error.BadImage, pdf.jpegInfo(&b)); // the length is three channels'
    b[12] = 11;
    try testing.expectEqual(1, (try pdf.jpegInfo(&b)).channels);
    _ = try pdf.jpegInfo(jpeg_head[0..28]); // nothing behind the header
    const bad = [_]struct { usize, u8 }{
        .{ 18, 4 }, // CMYK
        .{ 18, 0 },
        .{ 13, 12 }, // 12 bits
        .{ 1, 0xd9 }, // not a JPEG
        .{ 2, 0 }, // no marker where one must be
        .{ 10, 0xda }, // the pixels come before the header
        .{ 10, 0xd9 }, // the end
        .{ 12, 7 }, // a frame header too short to hold the size
        .{ 5, 1 }, // a length shorter than itself
        .{ 4, 1 }, // a segment past the end
    };
    for (bad) |c| {
        b = jpeg_head;
        b[c[0]] = c[1];
        try testing.expectError(error.BadImage, pdf.jpegInfo(&b));
    }
    b = jpeg_head; // no pixels
    b[14] = 0;
    b[15] = 0;
    try testing.expectError(error.BadImage, pdf.jpegInfo(&b));
    for (0..28) |n| try testing.expectError(error.BadImage, pdf.jpegInfo(jpeg_head[0..n]));
    // an empty comment, a Huffman table and markers without a length before the header
    const more = [_]u8{ 0xff, 0xd8, 0xff, 0xfe, 0, 2, 0xff, 0xc4, 0, 3, 0, 0xff, 0x01, 0xff, 0xd0 } ++ jpeg_head[10 - 1 ..].*;
    try testing.expectEqual(517, (try pdf.jpegInfo(&more)).width);
}

test "pixels that do not fit their size" {
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    try testing.expectError(error.BadImage, d.addImage(.{ .width = 2, .height = 2, .pixels = .{ .rgb = &@as([11]u8, @splat(0)) } }));
    try testing.expectError(error.BadImage, d.addImage(.{ .width = 0, .height = 2, .pixels = .{ .gray = "" } }));
    try testing.expectError(error.BadImage, d.addImage(.{ .width = 0xffffffff, .height = 0xffffffff, .pixels = .{ .rgba = "" } }));
}

test "what is not a number, text that is not UTF-8" {
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const font = try d.addFont(fixture, 0);
    for ([_]f64{ std.math.nan(f64), std.math.inf(f64), 2e9, 0, -1 }) |v|
        for ([_]pdf.Size{ .{ .w = v, .h = 10 }, .{ .w = 10, .h = v } }) |s| try testing.expectError(error.BadNumber, d.addPage(s));
    var p = try d.addPage(.a4);
    defer p.deinit();
    const nan = std.math.nan(f64);
    const style: pdf.TextStyle = .{ .font = font, .size = 10 };
    try testing.expectError(error.BadNumber, p.text(style, nan, 0, "A"));
    try testing.expectError(error.BadNumber, p.text(.{ .font = font, .size = nan }, 0, 0, "A"));
    try testing.expectError(error.BadNumber, p.line(0, 0, nan, 0, .{}));
    try testing.expectError(error.BadNumber, p.fillRect(.{ .x = 0, .y = 0, .w = nan, .h = 0 }, .black));
    try testing.expectError(error.BadNumber, p.strokeRect(.{ .x = 0, .y = 0, .w = 1, .h = 0 }, .{ .width = nan }));
    try testing.expectError(error.BadNumber, p.bookmark(0, "a", nan));
    try testing.expectError(error.InvalidUtf8, p.text(style, 0, 0, "\xff"));
    try testing.expectError(error.InvalidUtf8, p.bookmark(0, "\xff", 0));
    try testing.expectError(error.InvalidUtf8, pdf.Document.init(testing.allocator, &out.writer, .{ .title = "\xc3" }));
}

test "numbers as PDF writes them" {
    const cases = [_]struct { f64, []const u8 }{
        .{ 0, "0" },           .{ -0.0, "0" },             .{ 1, "1" },            .{ -1.5, "-1.5" },
        .{ 0.05, "0.05" },     .{ 0.0001, "0.0001" },      .{ 0.00004, "0" },      .{ -0.00004, "0" },
        .{ 100.25, "100.25" }, .{ 595.27559, "595.2756" }, .{ 1e9, "1000000000" }, .{ 0.99999, "1" },
        .{ 12.3, "12.3" },     .{ -0.75, "-0.75" },
    };
    for (cases) |c| {
        var buf: [32]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try pdf.test_hooks.number(&w, c[0]);
        try testing.expectEqualStrings(c[1], w.buffered());
    }
}

test "page sizes" {
    try testing.expectApproxEqAbs(595.2756, pdf.Size.a4.w, 1e-4);
    try testing.expectApproxEqAbs(841.8898, pdf.Size.a4.h, 1e-4);
    var mm: f64 = 254; // not known at compile time
    _ = &mm;
    try testing.expectEqual(pdf.Size{ .w = 720, .h = 1440 }, pdf.Size.mm(mm, 2 * mm));
    const l = pdf.Size.a4.landscape();
    try testing.expectEqual(pdf.Size.a4.w, l.h);
    try testing.expectEqual(pdf.Size.a4.h, l.w);
}

test "the same calls give the same bytes, compressed or not" {
    const draw = struct {
        fn draw(d: *pdf.Document) !void {
            const font = try d.addFont(fixture, 0);
            var p = try d.addPage(.a4);
            defer p.deinit();
            for (0..50) |i| try p.text(.{ .font = font, .size = 10 }, 10, @floatFromInt(i * 12), "AB AB x");
            try p.end();
        }
    }.draw;
    var a = try make(.{}, draw);
    defer a.deinit();
    var b = try make(.{}, draw);
    defer b.deinit();
    try testing.expectEqualSlices(u8, a.out.written(), b.out.written());
    var plain = try make(.{ .compress = false }, draw);
    defer plain.deinit();
    try testing.expect(std.mem.find(u8, plain.out.written(), "/FlateDecode") == null);
    try testing.expect(std.mem.find(u8, plain.out.written(), "/F0 10 Tf") != null);
    const x = try a.content(0);
    defer testing.allocator.free(x);
    const y = try plain.content(0);
    defer testing.allocator.free(y);
    try testing.expectEqualStrings(x, y);
    const id = try a.file.ref(5, "/Contents ");
    try testing.expect(try a.file.ref(id, "/Length ") < x.len / 4);
}

test "a font that forbids embedding is refused" {
    const gpa = testing.allocator;
    const bytes = try gpa.dupe(u8, fixture);
    defer gpa.free(bytes);
    const rec = std.mem.find(u8, bytes, "OS/2").?;
    const off = std.mem.readInt(u32, bytes[rec + 8 ..][0..4], .big);
    bytes[off + 9] = 2;
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(gpa, &out.writer, .{});
    defer d.deinit();
    try testing.expectError(error.EmbeddingForbidden, d.addFont(bytes, 0));
    try testing.expectError(error.NotAFont, d.addFont("no font", 0));
}

test "out of memory or of room frees everything" {
    const Run = struct {
        fn draw(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{ .title = "t" });
            defer d.deinit();
            const font = try d.addFont(fixture, 0);
            const img = try d.addImage(.{ .width = 1, .height = 1, .pixels = .{ .rgba = &.{ 1, 2, 3, 4 } } });
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.text(.{ .font = font, .size = 10 }, 0, 0, "A\u{1fa}");
            try p.image(img, .{ .x = 0, .y = 0, .w = 1, .h = 1 });
            try p.link(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, "x");
            try p.bookmark(0, "a", 0);
            try p.end();
            try d.finish();
        }
        fn run(gpa: std.mem.Allocator) !void {
            var out: std.Io.Writer.Discarding = .init(&.{});
            // a Writer.Allocating says WriteFailed when it is out of memory
            draw(gpa, &out.writer) catch |err| return if (err == error.WriteFailed) error.OutOfMemory else err;
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try Run.draw(testing.allocator, &out.writer);
    const small = try testing.allocator.alloc(u8, out.written().len);
    defer testing.allocator.free(small);
    var n: usize = 0;
    while (n < small.len) : (n += 97) {
        var w: std.Io.Writer = .fixed(small[0..n]);
        try testing.expectError(error.WriteFailed, Run.draw(testing.allocator, &w));
    }
    var w: std.Io.Writer = .fixed(small);
    try Run.draw(testing.allocator, &w);
    try testing.expectEqualSlices(u8, out.written(), w.buffered());
}

test "a refused call leaves the document as it was" {
    const gpa = testing.allocator;
    var outs: [2][]u8 = undefined;
    for (&outs, 0..) |*o, with_errors| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
        defer d.deinit();
        const font = try d.addFont(fixture, 0);
        var p = try d.addPage(.{ .w = 100, .h = 1e9 });
        defer p.deinit();
        const style: pdf.TextStyle = .{ .font = font, .size = 12 };
        const nan = std.math.nan(f64);
        const bad: pdf.Rect = .{ .x = 0, .y = nan, .w = 1, .h = 1 };
        const good: pdf.Rect = .{ .x = 0, .y = 0, .w = 1, .h = 1 };
        if (with_errors == 1) {
            const e = error.BadNumber;
            try testing.expectError(e, p.link(bad, "u"));
            try testing.expectError(e, p.pushClip(bad));
            try testing.expectError(e, p.image(@fromBackingInt(0), bad));
            try testing.expectError(e, p.fillRects(&.{ good, bad }, .black));
            try testing.expectError(e, p.strokeRect(bad, .{}));
            try testing.expectError(e, p.text(style, 0, nan, "A"));
            try testing.expectError(error.InvalidUtf8, p.text(style, 0, 0, "A\xff"));
            try testing.expectError(error.InvalidUtf8, p.bookmark(0, "\xff", 0));
            try testing.expectError(error.NoClip, p.popClip());
            for ([_]pdf.Stroke{
                .{ .width = nan },       .{ .width = -1 },        .{ .dash = .{ nan, 1 } }, .{ .dash = .{ 1, nan } },
                .{ .dash = .{ -1, 2 } }, .{ .dash = .{ 2, -1 } }, .{ .dash = .{ 0, 0 } },   .{ .dash = .{ 0.00001, 0 } },
            }) |s| {
                try testing.expectError(e, p.line(0, 0, 1, 1, s));
                try testing.expectError(e, p.strokeRect(good, s));
            }
        }
        // sums of numbers at their limit are written, not refused halfway
        try p.text(style, 0, -1e9, "A");
        try p.link(.{ .x = 1e9, .y = -1e9, .w = 1e9, .h = -1e9 }, "u");
        try p.line(0, 0, 1, 1, .{ .width = 0, .dash = .{ 0, 1 } });
        try p.bookmark(0, "b", -1e9);
        try p.end();
        try d.finish();
        o.* = try out.toOwnedSlice();
    }
    defer for (outs) |o| gpa.free(o);
    try testing.expectEqualStrings(outs[0], outs[1]);
    const f: File = try .read(gpa, outs[0]);
    defer f.deinit(gpa);
    const c = try f.page(gpa, 0);
    defer gpa.free(c);
    try testing.expect(std.mem.find(u8, c, "0 2000000000 Td") != null);
    try testing.expect(std.mem.find(u8, outs[0], "/Rect [1000000000 3000000000 2000000000 2000000000 ]") != null);
}

test "a page that is not ended is not in the document" {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer d.deinit();
    for (0..3) |i| {
        var p = try d.addPage(.a4);
        defer p.deinit();
        try p.bookmark(0, if (i == 1) "gone" else "kept", 0);
        try p.bookmark(1, if (i == 1) "gone" else "kept", 0);
        if (i != 1) try p.end();
    }
    try d.finish();
    const f: File = try .read(gpa, out.written());
    defer f.deinit(gpa);
    const ids = try f.pageIds(gpa);
    defer gpa.free(ids);
    try testing.expectEqual(2, ids.len);
    try testing.expectEqual(1, std.mem.countScalar(usize, f.offsets[1..], 0));
    try testing.expect(std.mem.find(u8, out.written(), "gone") == null);
    try testing.expectEqual(4, std.mem.count(u8, out.written(), "(kept)"));
}

test "a font only asked for what it lacks is in the document" {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer d.deinit();
    _ = try d.addFont(fixture, 0); // no text names it
    const font = try d.addFont(fixture, 0);
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.text(.{ .font = font, .size = 12 }, 10, 10, "\u{2603}");
    try p.end();
    try d.finish();
    const f: File = try .read(gpa, out.written());
    defer f.deinit(gpa);
    const c = try f.page(gpa, 0);
    defer gpa.free(c);
    try testing.expect(std.mem.find(u8, c, "/F1 12 Tf") != null);
    try testing.expect(std.mem.find(u8, c, "<0000> Tj") != null);
    try testing.expect(std.mem.find(u8, f.object(3), "/F1 ") != null);
    try testing.expect(std.mem.find(u8, f.object(3), "/F0 ") == null);
}

test "an address is ASCII, percent-coded where it has to be" {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.link(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, "http://a.cz/\u{10d} (1)\\\n%20~\x7f");
    try p.end();
    try d.finish();
    try testing.expect(std.mem.find(u8, out.written(), "/URI (http://a.cz/%C4%8D%20\\(1\\)\\\\%0A%20~%7F)") != null);
}

test "the writer is flushed and the document named after its bytes" {
    const Sink = struct {
        w: std.Io.Writer,
        got: std.ArrayList(u8) = .empty,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const s: *@This() = @fieldParentPtr("w", w);
            s.got.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
            w.end = 0;
            var n: usize = 0;
            for (data, 1..) |d, i| for (0..if (i == data.len) splat else 1) |_| {
                s.got.appendSlice(testing.allocator, d) catch return error.WriteFailed;
                n += d.len;
            };
            return n;
        }
    };
    var ids: [2][32]u8 = undefined;
    for (&ids, 0..) |*id, i| {
        var buf: [16384]u8 = undefined; // the whole document: only a flush lets it out
        var sink: Sink = .{ .w = .{ .buffer = &buf, .vtable = &.{ .drain = Sink.drain } } };
        defer sink.got.deinit(testing.allocator);
        var d: pdf.Document = try .init(testing.allocator, &sink.w, .{ .title = if (i == 0) "a" else "b" });
        defer d.deinit();
        try d.finish();
        try testing.expect(std.mem.endsWith(u8, sink.got.items, "%%EOF\n"));
        id.* = sink.got.items[std.mem.find(u8, sink.got.items, "/ID [<").? + 6 ..][0..32].*;
    }
    try testing.expect(!std.mem.eql(u8, &ids[0], &ids[1]));
}

test "room for a character each time, the letters before a font's name" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const font = try d.addFont(fixture, 0);
    d.fonts.items[0].chars.shrinkAndFree(testing.allocator, 1);
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.text(.{ .font = font, .size = 10 }, 0, 10, "ABx");
    try p.end();
    try d.finish();
    const tag = out.written()[std.mem.find(u8, out.written(), "/BaseFont /").? + 11 ..][0..7];
    try testing.expectEqual('+', tag[6]);
    try testing.expect(!std.mem.allEqual(u8, tag[0..6], tag[0]));
}

test "the first character past the basic plane" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try pdf.test_hooks.toUnicode(&w, &.{ 0, 0xffff, 0x10000 });
    try testing.expect(std.mem.find(u8, w.buffered(), "<0001> <ffff>\n<0002> <d800dc00>\n") != null);
}

test "a dash without a gap, the shortest one" {
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    for ([_][2]f64{ .{ 3, 0 }, .{ 0, 3 }, .{ 0.001, 0 } }) |dash| try p.line(0, 0, 9, 9, .{ .dash = dash });
    for ([_][2]f64{ .{ 0.0009, 0 }, .{ 3, -1 }, .{ -1, 3 } }) |dash|
        try testing.expectError(error.BadNumber, p.line(0, 0, 9, 9, .{ .dash = dash }));
}

test "dates that are none, JPEG kinds PDF has not" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const ok: pdf.Date = .{ .year = 9999, .month = 12, .day = 31, .hour = 23, .minute = 59, .second = 59, .offset = -1439 };
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .created = ok });
    d.deinit();
    inline for (.{
        .{ "year", 10000 }, .{ "month", 0 },   .{ "month", 13 },    .{ "day", 0 },        .{ "day", 32 }, .{ "hour", 24 },
        .{ "minute", 60 },  .{ "second", 60 }, .{ "offset", 1440 }, .{ "offset", -1440 },
    }) |c| {
        var bad = ok;
        @field(bad, c[0]) = c[1];
        try testing.expectError(error.BadNumber, pdf.Document.init(testing.allocator, &out.writer, .{ .created = bad }));
    }
    for (0xc0..0xd0) |marker| {
        var j = jpeg_head;
        j[10] = @intCast(marker);
        const read = pdf.jpegInfo(&j);
        // T.81 table B.1: baseline, extended and progressive, Huffman coded
        if (marker <= 0xc2) _ = try read else try testing.expectError(error.BadImage, read);
    }
}

/// A document that calls everything an untagged document can, for the tests
/// of byte identity below.
fn everything(opts: pdf.Options, out: *std.Io.Writer) !void {
    var d: pdf.Document = try .init(testing.allocator, out, opts);
    defer d.deinit();
    const font = try d.addFont(fixture, 0);
    const style: pdf.TextStyle = .{ .font = font, .size = 11, .color = .{ .r = 200, .g = 10 } };
    const img = try d.addImage(.{ .width = 2, .height = 1, .pixels = .{ .rgba = &.{ 255, 0, 0, 128, 0, 255, 0, 255 } } });
    const sh = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 100, .y1 = 0, .stops = &.{ .{ .offset = 0, .color = .black }, .{ .offset = 1, .color = .white } } });
    const rad = try d.addRadialShading(.{ .x0 = 50, .y0 = 50, .r0 = 0, .x1 = 50, .y1 = 50, .r1 = 40, .stops = &.{ .{ .offset = 0, .color = .white }, .{ .offset = 1, .color = .black } } });
    for (0..2) |n| {
        var p = try d.addPage(.{ .w = 300, .h = 200 });
        defer p.deinit();
        try p.bookmark(@intCast(n), "Page", 20);
        try p.text(style, 10, 20, "AB A x");
        try p.textRotated(style, 100, 100, 30, "AB");
        try p.line(0, 0, 100, 100, .{ .dash = .{ 3, 1 } });
        try p.strokeRect(.{ .x = 5, .y = 5, .w = 50, .h = 20 }, .{});
        try p.fillRects(&.{ .{ .x = 0, .y = 0, .w = 4, .h = 4 }, .{ .x = 8, .y = 0, .w = 4, .h = 4 } }, .gray(90));
        try p.pushClip(.{ .x = 0, .y = 0, .w = 150, .h = 100 });
        try p.image(img, .{ .x = 10, .y = 30, .w = 60, .h = 30 });
        try p.popClip();
        try p.path(&.{ .{ .move = .{ .x = 1, .y = 1 } }, .{ .line = .{ .x = 40, .y = 9 } }, .close }, .{ .fill = .{ .b = 200 }, .stroke = .{} });
        try p.ellipse(.{ .x = 120, .y = 20, .w = 60, .h = 40 }, .{ .stroke = .{} });
        try p.roundedRect(.{ .x = 120, .y = 70, .w = 60, .h = 40 }, 8, .{ .fill = .gray(200) });
        try p.fillShading(.{ .x = 10, .y = 120, .w = 100, .h = 20 }, sh);
        try p.pushClipPath(&.{ .{ .move = .{ .x = 0, .y = 0 } }, .{ .line = .{ .x = 50, .y = 0 } }, .{ .line = .{ .x = 0, .y = 50 } } }, false);
        try p.shade(rad);
        try p.popClip();
        try p.link(.{ .x = 10, .y = 10, .w = 40, .h = 12 }, "https://example.org/a b");
        try p.end();
    }
    if (opts.pdfa != null) try d.attach(.{ .name = "a.xml", .data = "<a/>", .media_type = "text/xml", .relationship = .data });
    try d.finish();
}

test "an untagged document is byte for byte what the module wrote before tagging existed" {
    // the digests were made with the module as it was before `Options.tagged`
    // (the commit this feature is based on), by this very function
    const srgb = @embedFile("testdata/srgb.icc");
    const Case = struct { opts: pdf.Options, digest: []const u8 };
    const cases = [_]Case{
        .{ .opts = .{ .title = "T", .language = "cs" }, .digest = "989a0b08fd7d0123f50175fbd44e0906304f32e5ff00b60b632652c5167f9a28" },
        .{ .opts = .{ .compress = false, .hinting = true }, .digest = "21d772bb3b974743e0b347710eff898645d3f0613b7109aa1dc9a66396d9618e" },
        .{ .opts = .{ .title = "T", .pdfa = .{ .profile = srgb }, .created = .{ .year = 2026, .month = 12, .day = 22 } }, .digest = "3e74b434b832861ef92e9c78197a3bd23dc1d83ae59bfcc5f896b3add89c6b92" },
    };
    var bad = false;
    for (cases) |c| {
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try everything(c.opts, &out.writer);
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(out.written(), &h, .{});
        var hex: [64]u8 = undefined;
        _ = std.mem.print(&hex, "{x}", .{h[0..]}) catch unreachable;
        if (!std.mem.eql(u8, c.digest, &hex)) {
            std.debug.print("digest {s}\n", .{hex});
            bad = true;
        }
    }
    if (bad) return error.DigestDiffers;
}

test "a font with CFF outlines is embedded as a CIDFontType0C" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            const font = try d.addFont(fixture_cff, 0);
            try testing.expect(try d.textWidth(.{ .font = font, .size = 10 }, "A") > 0);
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.text(.{ .font = font, .size = 10 }, 0, 10, "AB");
            try p.end();
        }
    }.draw);
    defer m.deinit();
    const f = m.file;
    const gpa = testing.allocator;
    const type0 = try f.ref(3, "/F0 ");
    try testing.expect(std.mem.find(u8, f.object(type0), "/Encoding /Identity-H") != null);
    const cid = try f.ref(type0, "/DescendantFonts [");
    const cid_dict = f.object(cid);
    try testing.expect(std.mem.find(u8, cid_dict, "/Subtype /CIDFontType0 ") != null);
    try testing.expect(std.mem.find(u8, cid_dict, "/CIDToGIDMap") == null);
    try testing.expect(std.mem.find(u8, cid_dict, "/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >>") != null);
    const descriptor = try f.ref(cid, "/FontDescriptor ");
    try testing.expect(std.mem.find(u8, f.object(descriptor), "/FontFile2") == null);
    const program_id = try f.ref(descriptor, "/FontFile3 ");
    try testing.expect(std.mem.find(u8, f.object(program_id), "/Subtype /CIDFontType0C") != null);
    try testing.expect(std.mem.find(u8, f.object(program_id), "/Length1") == null);
    // the stream is the bare CFF table: version 1, not an sfnt wrapper
    const program = try f.stream(gpa, program_id);
    defer gpa.free(program);
    try testing.expectEqual(@as(u8, 1), program[0]);
    try testing.expect(!std.mem.startsWith(u8, program, "OTTO"));
}

test "a CFF and a TrueType font in one document" {
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const a = try d.addFont(fixture_cff, 0);
    const b = try d.addFont(fixture, 0);
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.text(.{ .font = a, .size = 10 }, 0, 10, "A");
    try p.text(.{ .font = b, .size = 10 }, 0, 20, "A");
    try p.end();
    try d.finish();
}

test "kerned text is TJ with what the pairs move, and Tj where none does" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            const font = try d.addFont(fixture_kern, 0);
            var p = try d.addPage(.{ .w = 200, .h = 100 });
            defer p.deinit();
            const kerned: pdf.TextStyle = .{ .font = font, .size = 10, .kerning = true };
            try p.text(kerned, 10, 20, "AVAo");
            try p.text(.{ .font = font, .size = 10 }, 10, 30, "AVAo");
            try p.text(kerned, 10, 40, "oo"); // no pair
            try p.text(kerned, 10, 50, "A");
            try p.text(kerned, 10, 60, "");
            try p.text(kerned, 10, 70, "AA"); // the last glyph's own adjustment moves nothing
            try p.textRotated(kerned, 10, 20, 90, "AV");
            try p.end();
        }
    }.draw);
    defer m.deinit();
    const got = try m.content(0);
    defer testing.allocator.free(got);
    var lines = std.mem.splitScalar(u8, got, '\n');
    // A = 0001, V = 0002, o = 0003, in thousandths of the em to the left
    try testing.expectEqualStrings("0 g BT /F0 10 Tf 10 80 Td [<0001> 80 <0002> 70 <0001> 40 <0003>] TJ ET", lines.next().?);
    try testing.expectEqualStrings("0 g BT /F0 10 Tf 10 70 Td <0001000200010003> Tj ET", lines.next().?);
    try testing.expectEqualStrings("0 g BT /F0 10 Tf 10 60 Td <00030003> Tj ET", lines.next().?);
    try testing.expectEqualStrings("0 g BT /F0 10 Tf 10 50 Td <0001> Tj ET", lines.next().?);
    try testing.expectEqualStrings("0 g BT /F0 10 Tf 10 30 Td [<0001> 10 <0001>] TJ ET", lines.next().?);
    try testing.expect(std.mem.endsWith(u8, lines.next().?, " Tm [<0001> 80 <0002>] TJ ET"));
    try testing.expectEqualStrings("", lines.rest());
}

test "the width of a kerned text is the sum of the advances and the pairs" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const font = try d.addFont(fixture_kern, 0);
    const plain: pdf.TextStyle = .{ .font = font, .size = 1000 }; // one point, one unit
    const kerned: pdf.TextStyle = .{ .font = font, .size = 1000, .kerning = true };
    // A 514, V 521, o 542
    try testing.expectEqual(2091, try d.textWidth(plain, "AVAo"));
    try testing.expectEqual(2091 - 80 - 70 - 40, try d.textWidth(kerned, "AVAo"));
    // the second A's own -20 is part of the width, as in HarfBuzz's advances
    try testing.expectEqual(1028 - 30, try d.textWidth(kerned, "AA"));
    try testing.expectEqual(514, try d.textWidth(kerned, "A"));
    try testing.expectEqual(0, try d.textWidth(kerned, ""));
    try testing.expectError(error.InvalidUtf8, d.textWidth(kerned, "A\xff"));

    // a font without kerning measures the same either way
    const other = try d.addFont(fixture, 0);
    try testing.expectEqual(
        try d.textWidth(.{ .font = other, .size = 12 }, "AB A"),
        try d.textWidth(.{ .font = other, .size = 12, .kerning = true }, "AB A"),
    );
}

test "a font with damaged kerning refuses only the kerned text" {
    const gpa = testing.allocator;
    const bad = try gpa.dupe(u8, fixture_kern);
    defer gpa.free(bad);
    const count = std.mem.readInt(u16, bad[4..6], .big);
    for (0..count) |i| {
        const record = bad[12 + 16 * i ..][0..16];
        if (!std.mem.eql(u8, record[0..4], "GPOS")) continue;
        const at = std.mem.readInt(u32, record[8..12], .big);
        std.mem.writeInt(u16, bad[at + 8 ..][0..2], 0xffff, .big); // the lookup list
        break;
    } else return error.NoGpos;

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer d.deinit();
    const font = try d.addFont(bad, 0);
    const kerned: pdf.TextStyle = .{ .font = font, .size = 10, .kerning = true };
    var p = try d.addPage(.{ .w = 100, .h = 100 });
    defer p.deinit();
    try testing.expectError(error.BadFont, d.textWidth(kerned, "AV"));
    try testing.expectError(error.BadFont, p.text(kerned, 1, 2, "AV"));
    try p.text(.{ .font = font, .size = 10 }, 1, 2, "AV");
    try p.end();
    try d.finish();
    try testing.expect(std.mem.find(u8, out.written(), "<00010002> Tj") != null);
    try testing.expect(std.mem.find(u8, out.written(), "TJ") == null);
}

test "kerned text under allocation failure" {
    const Run = struct {
        fn draw(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{ .compress = false });
            defer d.deinit();
            const font = try d.addFont(fixture_kern, 0);
            var p = try d.addPage(.{ .w = 100, .h = 100 });
            defer p.deinit();
            try p.text(.{ .font = font, .size = 10, .kerning = true }, 1, 2, "AVAo");
        }
        fn run(gpa: std.mem.Allocator) !void {
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            // the only writer here allocates: a failed write is a failed allocation
            draw(gpa, &out.writer) catch |e| switch (e) {
                error.WriteFailed => return error.OutOfMemory,
                else => return e,
            };
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
}
