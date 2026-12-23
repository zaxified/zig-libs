// SPDX-License-Identifier: MIT
//! Boundary tests found by the 2026-12 whole-module mutation run: limits over
//! attacker input, entity bookkeeping, declaration/encoding edges, the
//! character-class tables and the writer's refusals. Every expected value is
//! derived by hand from XML 1.0 (5th ed.) §2.2 [2], §2.3 [4] [4a] [5], §2.8
//! [23]-[26], §4.1, §4.4, §4.5, Appendix F, from ISO-8859-1 = the first 256
//! code points, or from the documented option semantics.

const std = @import("std");
const testing = std.testing;
const xml = @import("root.zig");

const ent_opts: xml.Options = .{ .doctype = .internal_entities };

fn entDoc(a: std.mem.Allocator, decls: []const u8, body: []const u8) ![]u8 {
    return a.print("<!DOCTYPE r [{s}]><r>{s}</r>", .{ decls, body });
}

fn expectEntErr(err: anyerror, decls: []const u8, body: []const u8, opts: xml.Options) !void {
    const src = try entDoc(testing.allocator, decls, body);
    defer testing.allocator.free(src);
    try testing.expectError(err, xml.parse(testing.allocator, src, opts));
}

fn expectEntText(want: []const u8, decls: []const u8, body: []const u8, opts: xml.Options) !void {
    const src = try entDoc(testing.allocator, decls, body);
    defer testing.allocator.free(src);
    var doc = try xml.parse(testing.allocator, src, opts);
    defer doc.deinit();
    const t = try doc.root.textContent(testing.allocator);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings(want, t);
}

test "entities: nesting deeper than the 16-slot loop chain is EntityLimit even when max_entity_depth allows more" {
    // e0 = "x", e(k) = "&e(k-1);": a reference to e19 nests 20 levels.
    var decls: std.ArrayList(u8) = .empty;
    defer decls.deinit(testing.allocator);
    try decls.appendSlice(testing.allocator, "<!ENTITY e0 \"x\">");
    for (1..20) |k| try decls.print(testing.allocator, "<!ENTITY e{d} \"&e{d};\">", .{ k, k - 1 });
    try expectEntErr(error.EntityLimit, decls.items, "&e19;", .{ .doctype = .internal_entities, .max_entity_depth = 255 });
    // and 16 levels (e15) are still fine: depth 0..15.
    try expectEntText("x", decls.items, "&e15;", .{ .doctype = .internal_entities, .max_entity_depth = 255 });
}

test "entities: a self-reference is a loop at its first re-entry, not one level later (XML 4.1 WFC: No Recursion)" {
    try expectEntErr(error.EntityLoop, "<!ENTITY a \"&a;\">", "&a;", .{ .doctype = .internal_entities, .max_entity_depth = 2 });
}

test "entities: expansion budget is one per reference plus the bytes produced (a character reference is charged its 4 UTF-8 bytes)" {
    // Declared as `&#38;#x10FFFF;` the replacement text is the 11 bytes
    // `&#x10FFFF;` (4.5: the first pass turns `&#38;` into `&`), re-read at use
    // into U+10FFFF = F4 8F BF BF. Cost: 1 (the reference) + 4 = 5.
    const d = "<!ENTITY e \"&#38;#x10FFFF;\">";
    try expectEntText("\xF4\x8F\xBF\xBF", d, "&e;", .{ .doctype = .internal_entities, .max_entity_expansion = 5 });
    try expectEntErr(error.EntityLimit, d, "&e;", .{ .doctype = .internal_entities, .max_entity_expansion = 4 });
    // A predefined reference inside replacement text: 1 + 1 = 2.
    const p = "<!ENTITY e \"&amp;\">";
    try expectEntText("&", p, "&e;", .{ .doctype = .internal_entities, .max_entity_expansion = 2 });
    try expectEntErr(error.EntityLimit, p, "&e;", .{ .doctype = .internal_entities, .max_entity_expansion = 1 });
    // Plain bytes: "a" costs 1 + 1.
    const q = "<!ENTITY e \"a\">";
    try expectEntText("a", q, "&e;", .{ .doctype = .internal_entities, .max_entity_expansion = 2 });
    try expectEntErr(error.EntityLimit, q, "&e;", .{ .doctype = .internal_entities, .max_entity_expansion = 1 });
}

test "entity values: character references at the top of the range, malformed references, % and colons" {
    // [2] Char: #x10000-#x10FFFF, so U+10FFFF is a character; U+110000 is not.
    try expectEntText("\xF4\x8F\xBF\xBF", "<!ENTITY e \"&#x10FFFF;\">", "&e;", ent_opts);
    try expectEntText("\xF4\x8F\xBF\xBF", "<!ENTITY e \"&#1114111;\">", "&e;", ent_opts);
    try expectEntErr(error.InvalidCharRef, "<!ENTITY e \"&#x110000;\">", "&e;", ent_opts);
    try expectEntErr(error.InvalidCharRef, "<!ENTITY e \"&#1114112;\">", "&e;", ent_opts);
    // [66] CharRef: the hex marker is a lowercase x.
    try expectEntErr(error.InvalidCharRef, "<!ENTITY e \"&#X41;\">", "&e;", ent_opts);
    // [68] EntityRef ::= '&' Name ';': `&;` and `&1b;` are not references.
    try expectEntErr(error.UndefinedEntity, "<!ENTITY e \"a&;b\">", "&e;", ent_opts);
    try expectEntErr(error.InvalidName, "<!ENTITY e \"a&1b;\">", "&e;", ent_opts);
    // 4.5 / PEs in the internal subset: a `%name;` inside a value is refused.
    try expectEntErr(error.UnsupportedEntity, "<!ENTITY e \"a%b;\">", "&e;", ent_opts);
    // 4.1 WFC "PEs in Internal Subset": also inside a PARAMETER entity's value.
    try expectEntErr(error.UnsupportedEntity, "<!ENTITY % p \"%q;\">", "x", ent_opts);
    try expectEntErr(error.UnsupportedEntity, "<!ENTITY % p \"a%b;\">", "x", ent_opts);
    // A parameter entity declared with a plain value is fine, and is never expanded.
    try expectEntText("x", "<!ENTITY % p \"a\">", "x", ent_opts);
    // Namespaces 1.0 §7: entity names hold no colon.
    try expectEntErr(error.NamespaceError, "<!ENTITY a:b \"x\">", "&a;", ent_opts);
}

test "entity declarations: end with '>', and a quoted '>' inside an external literal does not end them" {
    try testing.expectError(error.UnexpectedChar, xml.parse(testing.allocator, "<!DOCTYPE r [<!ENTITY a \"x\"!]><r/>", ent_opts));
    // [11] SystemLiteral may contain '>': the declaration is read whole, the entity is external.
    var doc = try xml.parse(testing.allocator, "<!DOCTYPE r [<!ENTITY a SYSTEM \"x>y\">]><r/>", ent_opts);
    doc.deinit();
    try testing.expectError(error.UnsupportedEntity, xml.parse(testing.allocator, "<!DOCTYPE r [<!ENTITY a SYSTEM \"x>y\">]><r>&a;</r>", ent_opts));
}

test "doctype: a DOCTYPE inside an element is refused under every accepting policy ([22]: prolog only)" {
    try testing.expectError(error.UnexpectedChar, xml.parse(testing.allocator, "<a><!DOCTYPE x></a>", .{ .doctype = .ignore }));
    try testing.expectError(error.UnexpectedChar, xml.parse(testing.allocator, "<a><!DOCTYPE x></a>", ent_opts));
}

test "doctype=.ignore: the skipped declaration is still UTF-8 checked (every byte of a document is a Char)" {
    try testing.expectError(error.InvalidCharacter, xml.parse(testing.allocator, "<!DOCTYPE a [ \xff ]><a/>", .{ .doctype = .ignore }));
}

test "markup edges: attribute value must be quoted, '=' required, 0x1F refused, comment at EOF" {
    try testing.expectError(error.UnexpectedChar, xml.parse(testing.allocator, "<a b=xvx/>", .{}));
    try testing.expectError(error.UnexpectedChar, xml.parse(testing.allocator, "<a b!\"x\"/>", .{}));
    // 0x1F is not a Char: refused in an attribute value like it is in text.
    try testing.expectError(error.InvalidCharacter, xml.parse(testing.allocator, "<a b=\"\x1f\"/>", .{}));
    // "--" is the last thing in the input: unterminated, and no read past the end.
    try testing.expectError(error.MalformedComment, xml.parse(testing.allocator, "<!--a--", .{}));
    try testing.expectError(error.MalformedComment, xml.parse(testing.allocator, "<a><!--a--", .{}));
    // A CDATA section that ends exactly at the end of input is complete; the element is not.
    try testing.expectError(error.UnclosedElement, xml.parse(testing.allocator, "<a><![CDATA[x]]>", .{}));
    try testing.expectError(error.NamespaceError, xml.parse(testing.allocator, "<xmlns:a/>", .{}));
}

test "XML declaration: VersionNum, pseudo-attribute syntax, closing '?>'" {
    try testing.expectError(error.UnsupportedVersion, xml.parse(testing.allocator, "<?xml version=\"1.\"?><a/>", .{}));
    try testing.expectError(error.UnsupportedVersion, xml.parse(testing.allocator, "<?xml version=\"1x0\"?><a/>", .{}));
    // [26] VersionNum ::= '1.' [0-9]+ : 1.9 is syntactically fine.
    var doc = try xml.parse(testing.allocator, "<?xml version=\"1.9\"?><a/>", .{});
    try testing.expectEqualStrings("1.9", doc.version);
    doc.deinit();
    try testing.expectError(error.MalformedPI, xml.parse(testing.allocator, "<?xml version=\"1.0\"xx<a/>", .{}));
    try testing.expectError(error.MalformedPI, xml.parse(testing.allocator, "<?xml version!\"1.0\"?><a/>", .{}));
    try testing.expectError(error.MalformedPI, xml.parse(testing.allocator, "<?xml version=x1.0x?><a/>", .{}));
    try testing.expectError(error.UnexpectedEof, xml.parse(testing.allocator, "<?xml version=\"1.0", .{}));
    try testing.expectError(error.MalformedPI, xml.parse(testing.allocator, "<?xml", .{}));
}

test "encodings: BOM conflicts, the 512-byte declaration window, a PI that merely starts with 'xml'" {
    // A UTF-8 BOM contradicts an ISO-8859-1 / US-ASCII declaration.
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>", .{}));
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"us-ascii\"?><a/>", .{}));
    // `<?xmlfoo ...?>` is an ordinary PI, so the document is UTF-8 (no XMLDecl):
    // the two bytes C3 A9 are one character, not two Latin-1 ones.
    {
        var doc = try xml.parse(testing.allocator, "<?xmlfoo encoding=\"latin1\"?><a>\xC3\xA9</a>", .{});
        defer doc.deinit();
        try testing.expectEqual(xml.SourceEncoding.utf8, doc.source_encoding);
        const t = try doc.root.textContent(testing.allocator);
        defer testing.allocator.free(t);
        try testing.expectEqualStrings("\xC3\xA9", t);
    }
    // A declaration whose `?>` ends at byte 512 is found: Latin-1 is read.
    {
        const head = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"";
        var src: std.ArrayList(u8) = .empty;
        defer src.deinit(testing.allocator);
        try src.appendSlice(testing.allocator, head);
        try src.appendNTimes(testing.allocator, ' ', 512 - 2 - head.len);
        try src.appendSlice(testing.allocator, "?><a>\xE9</a>");
        try testing.expectEqual(@as(usize, 512), std.mem.find(u8, src.items, "?>").? + 2);
        var doc = try xml.parse(testing.allocator, src.items, .{});
        defer doc.deinit();
        try testing.expectEqual(xml.SourceEncoding.latin1, doc.source_encoding);
        const t = try doc.root.textContent(testing.allocator);
        defer testing.allocator.free(t);
        try testing.expectEqualStrings("\xC3\xA9", t);
    }
    // One byte further (`?>` ends at byte 513) is outside the window: the
    // declaration is not seen by the detection, UTF-8 is assumed, and the
    // Latin-1 declaration is refused (documented limit, SPEC Hardening posture).
    {
        const head = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"";
        var src: std.ArrayList(u8) = .empty;
        defer src.deinit(testing.allocator);
        try src.appendSlice(testing.allocator, head);
        try src.appendNTimes(testing.allocator, ' ', 513 - 2 - head.len);
        try src.appendSlice(testing.allocator, "?><a/>");
        try testing.expectEqual(@as(usize, 513), std.mem.find(u8, src.items, "?>").? + 2);
        try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, src.items, .{}));
    }
}

test "encodings: UTF-16 BOM is dropped from the source; utf8_only refuses every other encoding" {
    const le = "\xFF\xFE<\x00a\x00/\x00>\x00";
    var doc = try xml.parse(testing.allocator, le, .{});
    defer doc.deinit();
    try testing.expectEqual(xml.SourceEncoding.utf16le, doc.source_encoding);
    try testing.expectEqualStrings("<a/>", doc.source);
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, le, .{ .utf8_only = true }));
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>", .{ .utf8_only = true }));
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, "<?xml version=\"1.0\" encoding=\"US-ASCII\"?><a/>", .{ .utf8_only = true }));
    var ok = try xml.parse(testing.allocator, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>", .{ .utf8_only = true });
    ok.deinit();
}

test "ISO-8859-1: every byte >= 0x80 is the code point of the same value, as two UTF-8 bytes" {
    var doc = try xml.parse(testing.allocator, "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\x80\xA9\xE9\xFF</a>", .{});
    defer doc.deinit();
    const t = try doc.root.textContent(testing.allocator);
    defer testing.allocator.free(t);
    // U+0080 = C2 80, U+00A9 = C2 A9, U+00E9 = C3 A9, U+00FF = C3 BF.
    try testing.expectEqualStrings("\xC2\x80\xC2\xA9\xC3\xA9\xC3\xBF", t);
}

test "findByAttr: the root element itself can be the match" {
    var doc = try xml.parse(testing.allocator, "<a k=\"x\"><b k=\"y\"/></a>", .{});
    defer doc.deinit();
    const r = (try doc.findByAttr(testing.allocator, "", "k", "x")).?;
    try testing.expectEqual(doc.root, r);
    const b = (try doc.findByAttr(testing.allocator, "", "k", "y")).?;
    try testing.expectEqualStrings("b", b.local);
    try testing.expect((try doc.findByAttr(testing.allocator, "", "k", "z")) == null);
}

fn expectClass(f: *const fn (u32) bool, in: []const u32, out: []const u32) !void {
    for (in) |cp| try testing.expect(f(cp));
    for (out) |cp| try testing.expect(!f(cp));
}

test "isNameStartChar: [4], range ends and their neighbours" {
    try expectClass(&xml.isNameStartChar, &.{
        ':',     'A',     'Z',    '_',    'a',    'z',    0xC0,   0xD6,   0xD8,   0xF6,   0xF8,   0x2FF,  0x370,  0x37D,
        0x37F,   0x1FFF,  0x200C, 0x200D, 0x2070, 0x218F, 0x2C00, 0x2FEF, 0x3001, 0xD7FF, 0xF900, 0xFDCF, 0xFDF0, 0xFFFD,
        0x10000, 0xEFFFF,
    }, &.{
        0,      '9',    ';',    '@',    '[',    '^',    '`',    '{',    '-',    '.',    0xB7,   0xBF,   0xD7,   0xF7,   0x300,   0x36F,    0x37E, 0x2000, 0x200B, 0x200E,
        0x203F, 0x206F, 0x2190, 0x2BFF, 0x2FF0, 0x3000, 0xD800, 0xDFFF, 0xE000, 0xF8FF, 0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0xF0000, 0x10FFFF,
    });
}

test "isNameChar: [4a] adds - . 0-9 #xB7 #x300-#x36F #x203F-#x2040" {
    try expectClass(&xml.isNameChar, &.{
        ':',    'A',    'z',    '_',    '-',    '.',    '0',    '9',    0xB7,   0xC0,   0xD6,   0xD8,   0xF6,   0xF8,   0x2FF,  0x300,   0x36F,   0x370, 0x37D, 0x37F,
        0x1FFF, 0x200C, 0x200D, 0x203F, 0x2040, 0x2070, 0x218F, 0x2C00, 0x2FEF, 0x3001, 0xD7FF, 0xF900, 0xFDCF, 0xFDF0, 0xFFFD, 0x10000, 0xEFFFF,
    }, &.{
        0,      ' ',    '/',    ';',    '@',    '[',    '^',    '`',    '{',    0xB6,   0xB8,   0xBF,   0xD7,    0xF7,     0x37E, 0x2000, 0x200B, 0x200E, 0x203E, 0x2041,
        0x206F, 0x2190, 0x2BFF, 0x2FF0, 0x3000, 0xD800, 0xE000, 0xF8FF, 0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0xF0000, 0x10FFFF,
    });
}

test "isXmlChar: [2] #x9 #xA #xD [#x20-#xD7FF] [#xE000-#xFFFD] [#x10000-#x10FFFF]" {
    try expectClass(&xml.isXmlChar, &.{ 0x9, 0xA, 0xD, 0x20, 0x7F, 0xD7FF, 0xE000, 0xFFFD, 0x10000, 0x10FFFF }, &.{
        0, 0x8, 0xB, 0xC, 0xE, 0x1F, 0xD800, 0xDFFF, 0xFFFE, 0xFFFF, 0x110000,
    });
}

const Out = std.Io.Writer.Allocating;

test "writer: refusals (names, characters, state) leave no output the reader would misread" {
    const a = testing.allocator;
    var aw: Out = .init(a);
    defer aw.deinit();
    var w = xml.Writer.init(a, &aw.writer);
    defer w.deinit();
    // [5] Name: later characters must be NameChars, bytes must be UTF-8.
    try testing.expectError(error.InvalidName, w.startElement("a b"));
    try testing.expectError(error.InvalidName, w.startElement("a\xff"));
    try testing.expectError(error.InvalidName, w.startElement("a<b"));
    try w.startElement("e");
    try testing.expectError(error.InvalidName, w.attribute("a b", "v"));
    try testing.expectError(error.InvalidName, w.namespace("a b", "u"));
    try testing.expectError(error.InvalidCharacter, w.cdata("a\x01b"));
    try testing.expectError(error.InvalidCharacter, w.comment("a\x01"));
    try testing.expectError(error.InvalidCharacter, w.pi("t", "d\x01"));
    try w.text("x");
    // the start tag is closed: attributes and declarations are out of place now
    try testing.expectError(error.NotInStartTag, w.namespace("p", "u"));
    try testing.expectError(error.NotInStartTag, w.attribute("a", "v"));
    try w.endElement();
    // nothing is open any more
    try testing.expectError(error.NotInStartTag, w.cdata("x"));
    try testing.expectError(error.NotInStartTag, w.text("x"));
}

test "writeElement / writeDocument: an empty root is <a/>; prolog and epilog comments and PIs are written" {
    const a = testing.allocator;
    {
        var doc = try xml.parse(a, "<a/>", .{});
        defer doc.deinit();
        var aw: Out = .init(a);
        defer aw.deinit();
        try xml.writeElement(a, &aw.writer, doc.root);
        try testing.expectEqualStrings("<a/>", aw.written());
    }
    {
        var doc = try xml.parse(a, "<!--p--><?t d?><a/><!--e--><?u?>", .{});
        defer doc.deinit();
        var aw: Out = .init(a);
        defer aw.deinit();
        try xml.writeDocument(a, &aw.writer, &doc);
        try testing.expectEqualStrings("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!--p--><?t d?><a/><!--e--><?u?>", aw.written());
    }
}

test "writer: a hand-built tree cannot put markup into a name" {
    const a = testing.allocator;
    const good: xml.Element = .{
        .prefix = "p",
        .local = "e",
        .uri = "u",
        .ns_decls = &.{ .{ .prefix = "", .uri = "d" }, .{ .prefix = "p", .uri = "u" } },
        .attributes = &.{.{ .prefix = "p", .local = "x", .uri = "u", .value = "1", .span = .{ .start = 0, .end = 0 } }},
        .children = &.{},
        .parent = null,
        .span = .{ .start = 0, .end = 0 },
    };
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    try xml.writeElement(a, &aw.writer, &good);
    try testing.expectEqualStrings("<p:e xmlns=\"d\" xmlns:p=\"u\" p:x=\"1\"/>", aw.written());

    for ([_][]const u8{ "e><script", "a:b", "x y", "1", "\xff" }) |bad| {
        for (0..5) |place| {
            var el = good;
            var decls = [1]xml.NsDecl{good.ns_decls[1]};
            var attrs = [1]xml.Attribute{good.attributes[0]};
            switch (place) {
                0 => el.prefix = bad,
                1 => el.local = bad,
                2 => decls[0].prefix = bad,
                3 => attrs[0].prefix = bad,
                else => attrs[0].local = bad,
            }
            el.ns_decls = &decls;
            el.attributes = &attrs;
            // As the root and as a child.
            try testing.expectError(error.InvalidName, xml.writeElement(a, &aw.writer, &el));
            var outer = good;
            outer.children = &.{.{ .content = .{ .element = &el }, .span = good.span }};
            try testing.expectError(error.InvalidName, xml.writeElement(a, &aw.writer, &outer));
        }
    }
    var nameless = good;
    nameless.local = "";
    try testing.expectError(error.InvalidName, xml.writeElement(a, &aw.writer, &nameless));
}

test "doctype=.ignore: what a comment in a DOCTYPE hides, and where it ends" {
    const a = testing.allocator;
    // The quote after each comment (or what looks like one) opens a literal if
    // the comment ended too early, and hides the rest of the document.
    for ([_][]const u8{
        "<!DOCTYPE a [<!-- ]> ' -->]><a/>",
        "<!DOCTYPE a [<!-- ' --->]><a/>",
        "<!DOCTYPE a [<!-- -- ' -->]><a/>",
        "<!DOCTYPE a [<!-- -> ' -->]><a/>",
        "<!DOCTYPE a [<!-- - - > ' -->]><a/>",
        "<!DOCTYPE a [<!---> ' -->]><a/>",
        "<!DOCTYPE a [<<!-- ' -->]><a/>",
        "<!DOCTYPE a [<!-]><a/>",
        "<!DOCTYPE a [<!ENTITY e '<!--'>]><a/>",
    }) |s| {
        var doc = xml.parse(a, s, .{ .doctype = .ignore }) catch |e| {
            std.debug.print("{s}\n", .{s});
            return e;
        };
        doc.deinit();
    }
    // A '[' in a literal or a comment starts no internal subset.
    for ([_][]const u8{ "<!DOCTYPE a SYSTEM 'x[y'><a/>", "<!DOCTYPE a <!-- [ --> ><a/>" }) |s| {
        var doc = try xml.parse(a, s, .{ .doctype = .internal_entities });
        doc.deinit();
    }
}

test "character references: one 'x', and only before the digits" {
    const a = testing.allocator;
    for ([_][]const u8{ "<a>&#xx41;</a>", "<a>&#65x1;</a>", "<a>&#;</a>", "<a>&#x;</a>" }) |s|
        try testing.expectError(error.InvalidCharRef, xml.parse(a, s, .{}));
}

test "attributes: the span is the attribute, the value is no slice of the input" {
    const a = testing.allocator;
    const s = "<a \n b = 'x'\tp:c=\"y\" xmlns:p='u'/>";
    var doc = try xml.parse(a, s, .{});
    defer doc.deinit();
    try testing.expectEqualStrings("b = 'x'", doc.root.attributes[0].span.slice(doc.source));
    try testing.expectEqualStrings("p:c=\"y\"", doc.root.attributes[1].span.slice(doc.source));
    for (doc.root.attributes) |at| {
        const p = @intFromPtr(at.value.ptr);
        try testing.expect(p < @intFromPtr(s.ptr) or p >= @intFromPtr(s.ptr) + s.len);
    }
}
