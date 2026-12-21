// SPDX-License-Identifier: MIT

//! Tests of the PDF/A-3b parts: the XMP packet, the output intent, attached
//! files, and what is refused. The clauses cited are ISO 19005-3:2012; that a
//! whole document conforms is veraPDF's word (`tools/verapdf_check.py`).

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const t = @import("tests.zig");
const File = t.File;

const srgb = @embedFile("testdata/srgb.icc");
const hooks = pdf.test_hooks;

/// `s` n times, at compile time (arrays have no `**` in 0.17).
fn Rep(comptime s: []const u8, comptime n: usize) type {
    return struct {
        const value: [s.len * n]u8 = blk: {
            var b: [s.len * n]u8 = undefined;
            for (0..n) |i| @memcpy(b[i * s.len ..][0..s.len], s);
            break :blk b;
        };
    };
}

const Made = struct {
    out: std.Io.Writer.Allocating,
    file: File,

    fn deinit(m: *Made) void {
        m.file.deinit(testing.allocator);
        m.out.deinit();
    }
};

fn make(opts: pdf.Options, comptime draw: fn (*pdf.Document) anyerror!void) !Made {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, opts);
    defer d.deinit();
    try draw(&d);
    try d.finish();
    return .{ .file = try .read(testing.allocator, out.written()), .out = out };
}

fn nothing(_: *pdf.Document) !void {}

/// The XMP packet of a finished document, through the catalog's /Metadata.
fn packet(f: File) ![]const u8 {
    const id = try f.ref(1, "/Metadata ");
    const o = f.object(id);
    try testing.expectEqualStrings("<< /Type /Metadata /Subtype /XML /Length ", o[0..41]);
    const len = try f.ref(id, "/Length ");
    const data = f.bytes[f.offsets[id]..];
    const at = std.mem.find(u8, data, "\nstream\n").? + 8;
    return data[at..][0..len];
}

test "the XMP packet: pdfaid part 3 and level B, the information, escaped" {
    // 6.6.4: pdfaid:part is 3 and pdfaid:conformance is B; the packet is
    // the XMP specification's (a BOM in `begin`, `end="w"`), as is the date form
    var m = try make(.{
        .pdfa = .{ .profile = srgb },
        .title = "T & <x> \"q\" 'a'",
        .author = "A",
        .creator = "tool",
        .created = .{ .year = 2026, .month = 12, .day = 19, .hour = 9, .minute = 30, .offset = 60 },
    }, nothing);
    defer m.deinit();
    try testing.expectEqualStrings(
        "<?xpacket begin=\"\xef\xbb\xbf\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n" ++
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n" ++
            " <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n" ++
            "  <rdf:Description rdf:about=\"\" xmlns:pdfaid=\"http://www.aiim.org/pdfa/ns/id/\">\n" ++
            "   <pdfaid:part>3</pdfaid:part>\n" ++
            "   <pdfaid:conformance>B</pdfaid:conformance>\n" ++
            "  </rdf:Description>\n" ++
            "  <rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\n" ++
            "   <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">T &amp; &lt;x&gt; &quot;q&quot; &apos;a&apos;</rdf:li></rdf:Alt></dc:title>\n" ++
            "   <dc:creator><rdf:Seq><rdf:li>A</rdf:li></rdf:Seq></dc:creator>\n" ++
            "  </rdf:Description>\n" ++
            "  <rdf:Description rdf:about=\"\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\n" ++
            "   <xmp:CreatorTool>tool</xmp:CreatorTool>\n" ++
            "   <xmp:CreateDate>2026-12-19T09:30:00+01:00</xmp:CreateDate>\n" ++
            "   <xmp:ModifyDate>2026-12-19T09:30:00+01:00</xmp:ModifyDate>\n" ++
            "   <xmp:MetadataDate>2026-12-19T09:30:00+01:00</xmp:MetadataDate>\n" ++
            "  </rdf:Description>\n" ++
            " </rdf:RDF>\n" ++
            "</x:xmpmeta>\n" ++
            "<?xpacket end=\"w\"?>",
        try packet(m.file),
    );
}

test "an empty document's packet has no empty properties and no dates" {
    var m = try make(.{ .pdfa = .{ .profile = srgb } }, nothing);
    defer m.deinit();
    const x = try packet(m.file);
    try testing.expect(std.mem.find(u8, x, "<dc:") == null);
    try testing.expect(std.mem.find(u8, x, "xmlns:xmp=") != null); // the namespace is still declared
    try testing.expect(std.mem.find(u8, x, "<xmp:") == null);
    try testing.expect(std.mem.find(u8, x, "<pdfaid:part>3</pdfaid:part>") != null);
}

test "the caller's schema: declared in pdfaExtension, its properties after" {
    const schema = "<rdf:li rdf:parseType=\"Resource\"><pdfaSchema:prefix>fx</pdfaSchema:prefix></rdf:li>";
    const props = "<rdf:Description rdf:about=\"\" xmlns:fx=\"urn:x#\"><fx:A>1</fx:A></rdf:Description>";
    var m = try make(.{ .pdfa = .{ .profile = srgb, .extension_schemas = schema, .properties = props } }, nothing);
    defer m.deinit();
    const x = try packet(m.file);
    // the extension schemas are a Bag of pdfaSchema:schema under pdfaExtension:schemas
    const ext = std.mem.find(u8, x, "<pdfaExtension:schemas><rdf:Bag>" ++ schema ++ "</rdf:Bag></pdfaExtension:schemas>").?;
    const own = std.mem.find(u8, x, props ++ "\n </rdf:RDF>").?;
    try testing.expect(ext < own);
    try testing.expect(std.mem.find(u8, x, "xmlns:pdfaExtension=\"http://www.aiim.org/pdfa/ns/extension/\"") != null);
    try testing.expect(std.mem.find(u8, x, "xmlns:pdfaSchema=\"http://www.aiim.org/pdfa/ns/schema#\"") != null);
    try testing.expect(std.mem.find(u8, x, "xmlns:pdfaProperty=\"http://www.aiim.org/pdfa/ns/property#\"") != null);
    // properties without a schema of ours: no extension block of our own
    var n = try make(.{ .pdfa = .{ .profile = srgb, .properties = props } }, nothing);
    defer n.deinit();
    try testing.expect(std.mem.find(u8, try packet(n.file), "pdfaExtension") == null);
}

test "XMP dates: a zone east, west, at zero, none" {
    const Case = struct { ?i16, []const u8 };
    inline for ([_]Case{ .{ 60, "T01:02:03+01:00" }, .{ -330, "T01:02:03-05:30" }, .{ 0, "T01:02:03Z" }, .{ null, "T01:02:03" } }) |c| {
        var buf: [40]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try hooks.xmpDate(&w, .{ .year = 2026, .month = 1, .day = 2, .hour = 1, .minute = 2, .second = 3, .offset = c[0] });
        try testing.expectEqualStrings("2026-01-02" ++ c[1], w.buffered());
    }
    var buf: [40]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try hooks.xmpDate(&w, .{ .year = 7, .month = 1, .day = 2 });
    try testing.expectEqualStrings("0007-01-02T00:00:00", w.buffered());
}

test "the output intent: GTS_PDFA1 with the profile as given, three channels" {
    var m = try make(.{ .pdfa = .{ .profile = srgb, .condition = "My (sRGB)" } }, nothing);
    defer m.deinit();
    const f = m.file;
    // 6.2.2: /OutputIntents holds a dictionary of /S /GTS_PDFA1 and a
    // /DestOutputProfile; the profile stream has /N, here 3 for RGB
    const intent = try f.ref(1, "/OutputIntents ");
    const dest = try f.ref(intent, "/DestOutputProfile ");
    const want = try testing.allocator.print("<< /Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier (My \\(sRGB\\)) /Info (My \\(sRGB\\)) /DestOutputProfile {d} 0 R >>", .{dest});
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, f.object(intent));
    try testing.expect(std.mem.startsWith(u8, f.object(dest), "<< /N 3 /Alternate /DeviceRGB /Length "));
    const got = try f.stream(testing.allocator, dest);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, srgb, got);
    // the packet is not filtered: readers that scan the file for it see it as it is
    try testing.expect(std.mem.find(u8, f.object(try f.ref(1, "/Metadata ")), "Filter") == null);
}

test "a plain document has none of it" {
    var m = try make(.{}, nothing);
    defer m.deinit();
    try testing.expectEqualStrings("<< /Type /Catalog /Pages 2 0 R >>", m.file.object(1));
}

test "an attached file: stream, file specification, the AF array and the names" {
    const xml = "<a>\xc5\xbe</a>";
    const R = pdf.Relationship;
    const want = [_]struct { R, []const u8 }{ .{ .source, "Source" }, .{ .data, "Data" }, .{ .alternative, "Alternative" }, .{ .supplement, "Supplement" }, .{ .unspecified, "Unspecified" } };
    inline for (want) |c| {
        var m = try make(.{ .compress = false, .pdfa = .{ .profile = srgb } }, struct {
            fn draw(d: *pdf.Document) !void {
                try d.attach(.{ .name = "b.xml", .data = xml, .media_type = "text/xml", .description = "an (x)", .relationship = c[0], .modified = .{ .year = 2026, .month = 12, .day = 19, .hour = 9, .minute = 30, .offset = 60 } });
            }
        }.draw);
        defer m.deinit();
        const f = m.file;
        // 6.8: the catalog lists the file spec in /AF and in the names tree
        const spec = try f.ref(1, "/AF ");
        try testing.expect(std.mem.find(u8, f.object(1), "/AF [" ++ "") != null);
        try testing.expect(std.mem.find(u8, f.object(1), "/Names << /EmbeddedFiles << /Names [(b.xml) ") != null);
        const so = f.object(spec);
        const file = try f.ref(spec, "/EF << /F ");
        const exp = try testing.allocator.print("<< /Type /Filespec /F (b.xml) /UF (b.xml) /Desc (an \\(x\\)) /AFRelationship /{s} /EF << /F {d} 0 R /UF {d} 0 R >> >>", .{ c[1], file, file });
        defer testing.allocator.free(exp);
        try testing.expectEqualStrings(exp, so);
        // 6.8: the stream has a /Subtype, a media type as a name (the slash as #2F), and /Params /Size
        const fo = f.object(file);
        try testing.expectEqualStrings("<< /Type /EmbeddedFile /Subtype /text#2Fxml /Params << /Size 9 /ModDate (D:20261219093000+01'00') >> /Length 9 >>", fo);
        const body = try f.stream(testing.allocator, file);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(xml, body);
    }
}

test "attachments are sorted in the names, listed in AF in the same order, deflated when asked" {
    var m = try make(.{ .pdfa = .{ .profile = srgb } }, struct {
        fn draw(d: *pdf.Document) !void {
            try d.attach(.{ .name = "b.xml", .data = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" });
            try d.attach(.{ .name = "a.xml", .data = "a", .media_type = "application/pdf" });
            try d.attach(.{ .name = "B.xml", .data = "" });
        }
    }.draw);
    defer m.deinit();
    const f = m.file;
    const cat = f.object(1);
    const names = std.mem.find(u8, cat, "/Names [").?;
    const first = std.mem.find(u8, cat[names..], "(B.xml)").?;
    const second = std.mem.find(u8, cat[names..], "(a.xml)").?;
    const third = std.mem.find(u8, cat[names..], "(b.xml)").?;
    try testing.expect(first < second and second < third); // bytes: upper case before lower
    // the AF array follows the same order as the names
    var specs: [3]usize = undefined;
    var it = std.mem.tokenizeAny(u8, std.mem.sliceTo(cat[std.mem.find(u8, cat, "/AF [").? + 5 ..], ']'), " ");
    var n: usize = 0;
    while (it.next()) |tok| : (n += 1) {
        specs[n] = try std.fmt.parseInt(usize, tok, 10);
        _ = it.next();
        _ = it.next();
    }
    try testing.expectEqual(@as(usize, 3), n);
    // and the names tree is one list of key and reference pairs, a space between
    const tree = try testing.allocator.print("/Names [(B.xml) {d} 0 R (a.xml) {d} 0 R (b.xml) {d} 0 R] >> >>", .{ specs[0], specs[1], specs[2] });
    defer testing.allocator.free(tree);
    try testing.expect(std.mem.find(u8, cat, tree) != null);
    try testing.expect(std.mem.startsWith(u8, f.object(specs[0]), "<< /Type /Filespec /F (B.xml)"));
    try testing.expect(std.mem.startsWith(u8, f.object(specs[1]), "<< /Type /Filespec /F (a.xml)"));
    try testing.expect(std.mem.startsWith(u8, f.object(specs[2]), "<< /Type /Filespec /F (b.xml)"));
    // the 46 equal bytes deflate; /Size is the size before
    const file = try f.ref(specs[2], "/EF << /F ");
    try testing.expect(std.mem.find(u8, f.object(file), "/Params << /Size 46 >> /Length ") != null);
    try testing.expect(std.mem.find(u8, f.object(file), " /Filter /FlateDecode >>") != null);
    const body = try f.stream(testing.allocator, file);
    defer testing.allocator.free(body);
    try testing.expectEqual(@as(usize, 46), body.len);
    // no date was given: no /ModDate, and an empty description is left out
    try testing.expect(std.mem.find(u8, f.object(specs[0]), "/Desc") == null);
    try testing.expect(std.mem.find(u8, f.object(file), "ModDate") == null);
    try testing.expect(std.mem.find(u8, f.object(try f.ref(specs[1], "/EF << /F ")), "/Subtype /application#2Fpdf ") != null);
    try testing.expect(std.mem.find(u8, f.object(try f.ref(specs[0], "/EF << /F ")), "/Subtype /application#2Foctet-stream ") != null);
}

test "a file can be attached to a plain PDF too" {
    var m = try make(.{}, struct {
        fn draw(d: *pdf.Document) !void {
            try d.attach(.{ .name = "x", .data = "1" });
        }
    }.draw);
    defer m.deinit();
    try testing.expect(std.mem.find(u8, m.file.object(1), "/AF [") != null);
    try testing.expect(std.mem.find(u8, m.file.object(1), "/Metadata") == null);
}

fn withHeader(comptime edit: fn (*[256]u8) void) [256]u8 {
    var b: [256]u8 = @splat(0);
    b[0..4].* = .{ 0, 0, 1, 0 };
    b[8] = 2;
    b[12..16].* = "mntr".*;
    b[16..20].* = "RGB ".*;
    b[36..40].* = "acsp".*;
    edit(&b);
    return b;
}

test "a profile: size, acsp, RGB, a device class, version 2 or 4" {
    // 6.2.2 and ICC.1: the header says its size and has 'acsp' at 36; the
    // profile of an output intent describes a device (input, display, output,
    // colour space); N = 3 asks for an RGB profile
    const ok = withHeader(struct {
        fn f(_: *[256]u8) void {}
    }.f);
    try hooks.profile(&ok);
    for ([_][]const u8{ "mntr", "prtr", "scnr", "spac" }) |class| {
        var b = ok;
        b[12..16].* = class[0..4].*;
        try hooks.profile(&b);
    }
    var v4 = ok;
    v4[8] = 4;
    try hooks.profile(&v4);
    const bad = [_][256]u8{
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[8] = 3;
            }
        }.f),
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[8] = 1;
            }
        }.f),
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[12..16].* = "link".*;
            }
        }.f),
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[16..20].* = "CMYK".*;
            }
        }.f),
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[16..20].* = "GRAY".*;
            }
        }.f),
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[36..40].* = "acsq".*;
            }
        }.f),
        withHeader(struct {
            fn f(b: *[256]u8) void {
                b[3] = 1; // a size that is not the length
            }
        }.f),
    };
    for (&bad) |*b| try testing.expectError(error.BadProfile, hooks.profile(b));
    try testing.expectError(error.BadProfile, hooks.profile(ok[0..255]));
    try testing.expectError(error.BadProfile, hooks.profile(&.{}));
    var short: [127]u8 = ok[0..127].*;
    short[3] = 127;
    try testing.expectError(error.BadProfile, hooks.profile(&short)); // below the 128 bytes of a header
    try hooks.profile(srgb);
}

test "markup that is put into the packet: elements in order, XML characters" {
    for ([_][]const u8{ "", "<a/>", "<a b=\"1\">x<c>y</c></a>", "<a  ></a >", "text only", "<a>\u{10000}\t\r\n\u{d7ff}\u{e000}\u{fffd}</a>" }) |s| try hooks.fragment(s);
    for ([_][]const u8{
        "<a>", // not closed
        "</a>", // not opened
        "<a></b>", // another one
        "<a><b></a></b>", // crossed
        "<a", // no end of tag
        "<>", // no name
        "< a/>", // a space does not make a name
        "<!-- c -->", // comments
        "<!-- x /><a/>", // a comment that ends in a slash is no empty element
        "<?x/>",
        "<!x/>",
        "<a/",
        "<b></b><a/",
        "<?pi?>",
        "<![CDATA[x]]>",
        "<a>\x01</a>", // 0x01 is no XML character
        "<a>\u{fffe}</a>",
        "<a>\u{ffff}</a>",
        "<a>\u{0}</a>",
        "<a>\xff</a>",
    }) |s| try testing.expectError(error.BadMetadata, hooks.fragment(s));
    // 32 deep is the most; the 33rd is refused
    const deep = Rep("<a>", 32).value ++ Rep("</a>", 32).value;
    try hooks.fragment(&deep);
    try testing.expectError(error.BadMetadata, hooks.fragment("<a>" ++ deep ++ "</a>"));
}

test "what cannot be made PDF/A is refused by init, with the allocation undone" {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const pa: pdf.PdfA = .{ .profile = srgb };
    // a profile that is none
    try testing.expectError(error.BadProfile, pdf.Document.init(gpa, &out.writer, .{ .pdfa = .{ .profile = "" } }));
    try testing.expectError(error.BadProfile, pdf.Document.init(gpa, &out.writer, .{ .pdfa = .{ .profile = srgb[0 .. srgb.len - 1] } }));
    // XML 1.0 has no U+0001: the packet could not be read
    for ([_]pdf.Options{
        .{ .pdfa = pa, .title = "a\x01" },
        .{ .pdfa = pa, .author = "\x0b" },
        .{ .pdfa = pa, .subject = "\x1f" },
        .{ .pdfa = pa, .creator = "\x00" },
        .{ .pdfa = pa, .language = "\x02" },
        .{ .pdfa = .{ .profile = srgb, .condition = "\x03" } },
        .{ .pdfa = .{ .profile = srgb, .extension_schemas = "<a>" } },
        .{ .pdfa = .{ .profile = srgb, .properties = "</a>" } },
    }) |opts| try testing.expectError(error.BadMetadata, pdf.Document.init(gpa, &out.writer, opts));
    try testing.expectError(error.InvalidUtf8, pdf.Document.init(gpa, &out.writer, .{ .pdfa = .{ .profile = srgb, .condition = "\xff" } }));
    // the same characters are fine in a plain PDF
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .title = "a\x01" });
    d.deinit();
    // tab, line feed and carriage return are XML characters
    var e: pdf.Document = try .init(gpa, &out.writer, .{ .pdfa = pa, .title = "a\t\n\r" });
    e.deinit();
}

test "attachments that cannot be written are refused and change nothing" {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .pdfa = .{ .profile = srgb } });
    defer d.deinit();
    try d.attach(.{ .name = "ok.xml", .data = "x", .media_type = "text/xml" });
    const ids = d.offsets.items.len;
    const long_name = Rep("n", 201).value;
    const bad = [_]pdf.Attachment{
        .{ .name = "ok.xml", .data = "" }, // taken
        .{ .name = "", .data = "" },
        .{ .name = &long_name, .data = "" },
        .{ .name = "a/b", .data = "" },
        .{ .name = "a\\b", .data = "" },
        .{ .name = "a\x1fb", .data = "" },
        .{ .name = "a\x7fb", .data = "" },
        .{ .name = "\xc5\xbe", .data = "" }, // ASCII only: the names tree is sorted by bytes
        .{ .name = "x", .data = "", .description = "\xff" },
        .{ .name = "x", .data = "", .modified = .{ .year = 2026, .month = 13, .day = 1 } },
        .{ .name = "x", .data = "", .media_type = "" },
        .{ .name = "x", .data = "", .media_type = "a/" },
        .{ .name = "x", .data = "", .media_type = "/a" },
        .{ .name = "x", .data = "", .media_type = "ab" },
        .{ .name = "x", .data = "", .media_type = "a/b/c" },
        .{ .name = "x", .data = "", .media_type = "a/b c" },
        .{ .name = "x", .data = "", .media_type = "a/b;c" },
        .{ .name = "x", .data = "", .media_type = "a/b#c" },
        .{ .name = "x", .data = "", .media_type = "a/" ++ Rep("b", 126).value },
    };
    for (bad) |a| try testing.expectError(error.BadAttachment, d.attach(a));
    try testing.expectEqual(ids, d.offsets.items.len);
    try testing.expectEqual(@as(usize, 1), d.attachments.items.len);
    // the longest name and media type, and every character class allowed
    try d.attach(.{ .name = &Rep("n", 200).value, .data = "", .media_type = "a/" ++ Rep("b", 125).value });
    try d.attach(.{ .name = " ~!", .data = "", .media_type = "Aa/z0.9+-_" });
    try d.finish();
    var f = try File.read(gpa, out.written());
    defer f.deinit(gpa);
    try testing.expect(std.mem.find(u8, f.object(1), "/AF [") != null);
}

test "everything PDF/A with attachments: allocation failures and a writer out of room" {
    const Run = struct {
        fn draw(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{ .title = "t", .pdfa = .{ .profile = srgb, .properties = "<a/>", .extension_schemas = "<b/>" }, .created = .{ .year = 2026, .month = 1, .day = 1 } });
            defer d.deinit();
            const font = try d.addFont(t.fixture, 0);
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.text(.{ .font = font, .size = 10 }, 0, 0, "A");
            try p.end();
            try d.attach(.{ .name = "a", .data = "abc", .description = "d" });
            try d.attach(.{ .name = "b", .data = "abc" });
            try d.finish();
        }
        fn run(gpa: std.mem.Allocator) !void {
            var out: std.Io.Writer.Discarding = .init(&.{});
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
    while (n < small.len) : (n += 131) {
        var w: std.Io.Writer = .fixed(small[0..n]);
        try testing.expectError(error.WriteFailed, Run.draw(testing.allocator, &w));
    }
}

test "the same calls give the same PDF/A bytes; the identifier covers the packet" {
    const draw = struct {
        fn f(d: *pdf.Document) !void {
            try d.attach(.{ .name = "x.xml", .data = "<x/>", .media_type = "text/xml" });
        }
    }.f;
    var a = try make(.{ .pdfa = .{ .profile = srgb }, .title = "A" }, draw);
    defer a.deinit();
    var b = try make(.{ .pdfa = .{ .profile = srgb }, .title = "A" }, draw);
    defer b.deinit();
    var c = try make(.{ .pdfa = .{ .profile = srgb }, .title = "B" }, draw);
    defer c.deinit();
    try testing.expectEqualSlices(u8, a.out.written(), b.out.written());
    // /ID is required by 6.1.3 (the file identifier), and a different packet
    // gives a different one
    const id_a = std.mem.find(u8, a.out.written(), "/ID [<").?;
    const id_c = std.mem.find(u8, c.out.written(), "/ID [<").?;
    try testing.expect(!std.mem.eql(u8, a.out.written()[id_a..][0..40], c.out.written()[id_c..][0..40]));
}
