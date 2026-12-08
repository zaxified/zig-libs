// SPDX-License-Identifier: MIT

//! Tests the 2026-12-08 whole-module mutation run asked for: each one pins a
//! documented edge of scan, value, write or editor that no other test touched.
//! Expected values come from the SPEC and the doc comments, not from a run.

const std = @import("std");
const ini = @import("root.zig");
const testing = std.testing;
const gpa = testing.allocator;

fn expectEdited(ed: *const ini.Editor, want: []const u8) !void {
    const got = try ed.toOwnedSlice(gpa);
    defer gpa.free(got);
    try testing.expectEqualStrings(want, got);
}

fn written(doc: *const ini.Document, o: ini.WriteOptions) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try doc.write(gpa, &out.writer, o);
    return out.toOwnedSlice();
}

fn expectNotRepresentable(doc: *const ini.Document, o: ini.WriteOptions) !void {
    var sink: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sink);
    try testing.expectError(error.NotRepresentable, doc.write(gpa, &w, o));
}

// ── scan ─────────────────────────────────────────────────────────────────────

test "a refused continuation of a bare key ends the continuation: the next line is read afresh" {
    var sc = ini.Scanner.init("k\n  a\n  b=1\n", .{ .no_value_keys = true, .continuation_lines = true });
    try testing.expect(!sc.next().?.entry.has_value);
    try testing.expect(sc.next().?.invalid.continues_bare_key);
    const e = sc.next().?.entry;
    try testing.expectEqualStrings("b", e.key);
    try testing.expectEqualStrings("1", e.value);
}

test "StreamScanner skips a byte-order mark on the first line only" {
    var r: std.Io.Reader = .fixed("[s]\n\xEF\xBB\xBFk=v\n");
    var st = ini.StreamScanner.init(&r, .{});
    _ = (try st.next()).?.section;
    try testing.expectEqualStrings("\xEF\xBB\xBFk", (try st.next()).?.entry.key);
}

// ── document ─────────────────────────────────────────────────────────────────

test "merged: a key repeated in another case is listed under its first spelling with the last value" {
    var doc = try ini.parse(gpa, "[s]\nA=1\na=2\n", .{ .case_insensitive_keys = true });
    defer doc.deinit();
    var it = doc.merged("s");
    const e = it.next().?;
    try testing.expectEqualStrings("A", e.key);
    try testing.expectEqualStrings("2", e.value);
    try testing.expect(it.next() == null);
}

// ── value ────────────────────────────────────────────────────────────────────

test "quote escapes exactly backslash, double quote, newline, tab and carriage return" {
    const q = try ini.quote(gpa, "a\\b\"c\nd\te\rf");
    defer gpa.free(q);
    try testing.expectEqualStrings("\"a\\\\b\\\"c\\nd\\te\\rf\"", q);
}

test "parseList trims tabs as well as spaces around each element" {
    var l = try ini.parseList(gpa, "a,\tb\t,\t c ", .{});
    defer l.deinit(gpa);
    try testing.expectEqual(@as(usize, 3), l.items.len);
    try testing.expectEqualStrings("a", l.items[0]);
    try testing.expectEqualStrings("b", l.items[1]);
    try testing.expectEqualStrings("c", l.items[2]);
}

test "getLocale: the longest key and locale together are still looked up (500 bytes), one more is not" {
    const key: [100]u8 = @splat('k');
    const loc500: [400]u8 = @splat('l');
    const loc501: [401]u8 = @splat('l');
    {
        const text = try gpa.print("[g]\n{s}=plain\n{s}[{s}]=spec\n", .{ key, key, loc500 });
        defer gpa.free(text);
        var doc = try ini.parse(gpa, text, .desktop);
        defer doc.deinit();
        try testing.expectEqualStrings("spec", doc.getLocale("g", &key, &loc500).?);
    }
    {
        const text = try gpa.print("[g]\n{s}=plain\n{s}[{s}]=spec\n", .{ key, key, loc501 });
        defer gpa.free(text);
        var doc = try ini.parse(gpa, text, .desktop);
        defer doc.deinit();
        try testing.expectEqualStrings("plain", doc.getLocale("g", &key, &loc501).?);
    }
}

test "getLocale: the full lang_COUNTRY.ENCODING@MODIFIER key is tried first" {
    var doc = try ini.parse(gpa, "[g]\nN=plain\nN[sr_RS]=terr\nN[sr_RS.UTF-8@latin]=full\n", .desktop);
    defer doc.deinit();
    try testing.expectEqualStrings("full", doc.getLocale("g", "N", "sr_RS.UTF-8@latin").?);
}

test "interpolation: limits are inclusive, a name may not hold the closing character, depth stops at 64" {
    var doc = try ini.parse(gpa, "[a]\nk=hello\nr=%(h)s\nh=1\ntwo=%(h)s%(h)s\nbad=%(h)b)s\n", .{});
    defer doc.deinit();
    // max_bytes: a result of exactly max_bytes fits.
    const fits = (try doc.interpolated(gpa, "a", "k", .{ .max_bytes = 5 })).?;
    defer gpa.free(fits);
    try testing.expectEqualStrings("hello", fits);
    try testing.expectError(error.InterpolationTooLarge, doc.interpolated(gpa, "a", "k", .{ .max_bytes = 4 }));
    // max_steps: one reference with a budget of one is fine, two are not.
    const one = (try doc.interpolated(gpa, "a", "r", .{ .max_steps = 1 })).?;
    defer gpa.free(one);
    try testing.expectEqualStrings("1", one);
    try testing.expectError(error.InterpolationTooLarge, doc.interpolated(gpa, "a", "two", .{ .max_steps = 1 }));
    // A name containing the first byte of the closing marker is a syntax error.
    try testing.expectError(error.InterpolationSyntax, doc.interpolated(gpa, "a", "bad", .{}));

    // max_depth above 64 is honoured only up to 64 (the doc comment).
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    try text.appendSlice(gpa, "[a]\n");
    for (0..70) |i| try text.print(gpa, "k{d}=%(k{d})s\n", .{ i, i + 1 });
    try text.appendSlice(gpa, "k70=x\n");
    var chain = try ini.parse(gpa, text.items, .{});
    defer chain.deinit();
    try testing.expectError(error.InterpolationDepth, chain.interpolated(gpa, "a", "k0", .{ .max_depth = 200 }));
}

// ── write ────────────────────────────────────────────────────────────────────

test "Document.write puts a blank line after every section by default" {
    var doc = try ini.parse(gpa, "[a]\nk=v\n[b]\nj=w\n", .{});
    defer doc.deinit();
    const out = try written(&doc, .{});
    defer gpa.free(out);
    try testing.expectEqualStrings("[a]\nk = v\n\n[b]\nj = w\n\n", out);
    const tight = try written(&doc, .{ .blank_after_section = false });
    defer gpa.free(tight);
    try testing.expectEqualStrings("[a]\nk = v\n[b]\nj = w\n", tight);
}

test "Document.write refuses a separator the dialect would not read back as one" {
    var doc = try ini.parse(gpa, "[a]\nk=v\n", .{});
    defer doc.deinit();
    // `==` reads back as `=` plus a value starting with `=`.
    try expectNotRepresentable(&doc, .{ .separator = "==" });
    // `:` is not one of this dialect's separators; blanks alone are not a separator.
    try expectNotRepresentable(&doc, .{ .separator = ":" });
    try expectNotRepresentable(&doc, .{ .separator = " " });
    // A separator that brings text of its own: `k=xv` reads back as value `xv`.
    try expectNotRepresentable(&doc, .{ .separator = "=x" });
}

test "Document.write refuses a value whose first line the reader would take differently" {
    // The value keeps its trailing blank (trim_values = false) but is written under
    // trim_values: `k=xab ` reads back as `xab`, the same length as `ab `.
    var doc = try ini.parse(gpa, "[a]\nk=ab \n", .{ .trim_values = false });
    defer doc.deinit();
    try expectNotRepresentable(&doc, .{ .separator = "=x" });
}

test "Document.write refuses an empty separator that turns a valued key into a bare one" {
    var doc = try ini.parse(gpa, "[a]\nk=\n", .{ .no_value_keys = true });
    defer doc.deinit();
    var it = doc.entries("a");
    try testing.expect(it.next().?.has_value);
    try expectNotRepresentable(&doc, .{ .options = .{ .no_value_keys = true }, .separator = "" });
}

test "Document.write refuses a separator that carries a continuation line the value does not have" {
    var doc = try ini.parse(gpa, "[a]\nk=\n", .python);
    defer doc.deinit();
    try expectNotRepresentable(&doc, .{ .options = .python, .separator = "=\n a" });
}

test "Document.write refuses a section name the target dialect reads as a header with trailing text" {
    var doc = try ini.parse(gpa, "[a]b]\nk=v\n", .{ .header_trailing_text = true });
    defer doc.deinit();
    var names = doc.sectionNames();
    try testing.expectEqualStrings("a]b", names.next().?);
    try expectNotRepresentable(&doc, .{});
}

// ── editor ───────────────────────────────────────────────────────────────────

test "Editor reads a file with a byte-order mark as the file it is" {
    var ed = try ini.Editor.init(gpa, "\xEF\xBB\xBF[a]\nk=v\n", .{});
    defer ed.deinit();
    try testing.expectEqualStrings("v", ed.get("a", "k").?);
    try expectEdited(&ed, "\xEF\xBB\xBF[a]\nk=v\n");
}

test "Editor: a line a lenient parse skipped for continuing a bare key stays with that key" {
    const opts: ini.Options = .{ .no_value_keys = true, .continuation_lines = true, .empty_lines_in_values = true, .strict = false };
    const texts = [_][]const u8{ "[a]\nk\n\n  tail\nz=1\n", "[a]\nk\n\n  tail", "[a]\nk\n  tail\nz=1\n" };
    for (texts) |text| {
        var ed = try ini.Editor.init(gpa, text, opts);
        defer ed.deinit();
        try expectEdited(&ed, text);
        try testing.expectEqual(@as(usize, 1), ed.skipped.len);
        // Giving the key a value would absorb the skipped line: refused.
        try testing.expectError(error.NotRepresentable, ed.set("a", "k", "v"));
        try expectEdited(&ed, text);
    }
    var ed = try ini.Editor.init(gpa, texts[0], opts);
    defer ed.deinit();
    try testing.expectEqual(@as(usize, 1), try ed.remove("a", "k"));
    try expectEdited(&ed, "[a]\nz=1\n");
    try ed.set("a", "n", "2");
    try expectEdited(&ed, "[a]\nz=1\nn=2\n");
}

test "Editor.compact keeps the layout settings" {
    var ed = try ini.Editor.init(gpa, "[s]\nk=1\n", .python);
    defer ed.deinit();
    ed.continuation_indent = "  ";
    ed.blank_before_new_section = false;
    try ed.compact();
    try ed.set("s", "k", "a\nb");
    try ed.addSection("t");
    try expectEdited(&ed, "[s]\nk=a\n  b\n[t]\n");
}

test "Editor.getComment drops the carriage return of a CRLF file" {
    var ed = try ini.Editor.init(gpa, "# note\r\n[a]\r\nk=1\r\n", .{});
    defer ed.deinit();
    const c = (try ed.getComment(gpa, "a", null)).?;
    defer gpa.free(c);
    try testing.expectEqualStrings("# note", c);
}

test "Editor: a last line ending in a bare carriage return gets a plain line feed when another line follows" {
    var ed = try ini.Editor.init(gpa, "[a]\r\nk=1\r", .{});
    defer ed.deinit();
    try ed.set("a", "new", "2");
    try expectEdited(&ed, "[a]\r\nk=1\r\nnew=2\r\n");
}

test "Editor: new comment lines in a CRLF file end in CRLF" {
    var ed = try ini.Editor.init(gpa, "[a]\r\nk=1\r\n", .{});
    defer ed.deinit();
    try ed.setComment("a", "k", "hello");
    try expectEdited(&ed, "[a]\r\n# hello\r\nk=1\r\n");
}

test "Editor.setNoValue is refused where the dialect has no bare keys" {
    var ed = try ini.Editor.init(gpa, "[a]\nk=1\n", .{});
    defer ed.deinit();
    try testing.expectError(error.NotRepresentable, ed.setNoValue("a", "k"));
    try testing.expectError(error.NotRepresentable, ed.setNoValue("a", "new"));
    try expectEdited(&ed, "[a]\nk=1\n");
}

test "Editor.remove: section \"\" is gone with its last key, a headed section stays" {
    var ed = try ini.Editor.init(gpa, "k=1\n[a]\nj=2\n", .{});
    defer ed.deinit();
    try testing.expect(ed.hasSection(""));
    try testing.expectEqual(@as(usize, 1), try ed.remove("", "k"));
    try testing.expect(!ed.hasSection(""));
    try testing.expectEqual(@as(usize, 1), try ed.remove("a", "j"));
    try testing.expect(ed.hasSection("a"));
    try expectEdited(&ed, "[a]\n");
}

test "Editor.addSection: an existing section is not added again; section \"\" needs global entries" {
    var ed = try ini.Editor.init(gpa, "[a]\nk=1\n", .{});
    defer ed.deinit();
    try ed.addSection("a");
    try ed.addSection("");
    try testing.expect(!ed.hasSection(""));
    try expectEdited(&ed, "[a]\nk=1\n");
    var none = try ini.Editor.init(gpa, "[a]\nk=1\n", .{ .global_entries = false });
    defer none.deinit();
    try testing.expectError(error.NotRepresentable, none.addSection(""));
}

test "Editor: a section name that reads back as another name is refused" {
    // Under inline comments `[x] ;y]` is the header `[x]`.
    var ed = try ini.Editor.init(gpa, "[a]\nk=1\n", .{ .inline_comments = true });
    defer ed.deinit();
    try testing.expectError(error.NotRepresentable, ed.addSection("x] ;y"));
    try expectEdited(&ed, "[a]\nk=1\n");
}

test "Editor.set on python dialect: a two-line value fits exactly; a stray CR inside it does not" {
    var ed = try ini.Editor.init(gpa, "[s]\nk=1\n", .python);
    defer ed.deinit();
    try ed.set("s", "k", "a\nb");
    try expectEdited(&ed, "[s]\nk=a\n\tb\n");
    try testing.expectError(error.NotRepresentable, ed.set("s", "k", "a\r\nb"));
    try expectEdited(&ed, "[s]\nk=a\n\tb\n");
}

test "Editor.setComment: removing comment lines never turns the next key into a continuation" {
    // continuation_lines: `  b=2` under `a=1` with nothing between would continue `a`.
    var ed = try ini.Editor.init(gpa, "[s]\na=1\n# c\n  b=2\n", .{ .continuation_lines = true });
    defer ed.deinit();
    try ed.setComment("s", "b", "");
    try expectEdited(&ed, "[s]\na=1\nb=2\n");
    try testing.expectEqualStrings("2", ed.get("s", "b").?);
    try testing.expectEqualStrings("1", ed.get("s", "a").?);
    // No continuation lines in this dialect: the indentation is left alone.
    var plain = try ini.Editor.init(gpa, "[s]\nk=1\n# c\n    z=2\n", .{});
    defer plain.deinit();
    try plain.setComment("s", "z", "");
    try expectEdited(&plain, "[s]\nk=1\n    z=2\n");
}

test "Editor.set on a bare key keeps the inline comment and can be repeated" {
    var ed = try ini.Editor.init(gpa, "[a]\nk  # c\n", .{ .no_value_keys = true, .inline_comments = true });
    defer ed.deinit();
    try ed.set("a", "k", "v");
    try expectEdited(&ed, "[a]\nk = v  # c\n");
    try ed.set("a", "k", "v2");
    try expectEdited(&ed, "[a]\nk = v2  # c\n");
}

test "Editor.setNoValue then set: the key takes a value again" {
    var ed = try ini.Editor.init(gpa, "[a]\nk=v\n", .{ .no_value_keys = true });
    defer ed.deinit();
    try ed.setNoValue("a", "k");
    try expectEdited(&ed, "[a]\nk\n");
    try ed.set("a", "k", "w");
    try expectEdited(&ed, "[a]\nk = w\n");
}

test "Editor: a new key can be replaced again, and copies the indentation of its neighbour" {
    var ed = try ini.Editor.init(gpa, "[a]\n  k=1\n", .python);
    defer ed.deinit();
    try ed.set("a", "j", "x");
    try expectEdited(&ed, "[a]\n  k=1\n  j=x\n");
    try ed.set("a", "j", "y");
    try expectEdited(&ed, "[a]\n  k=1\n  j=y\n");
    try ed.set("a", "j", "p\nq");
    try expectEdited(&ed, "[a]\n  k=1\n  j=p\n  \tq\n");
}

test "Editor: entries before any header go after comments, and a section after them" {
    var ed = try ini.Editor.init(gpa, "# c\n", .{});
    defer ed.deinit();
    try ed.set("", "k", "v");
    try expectEdited(&ed, "# c\nk = v\n");
    var empty = try ini.Editor.init(gpa, "", .{});
    defer empty.deinit();
    try empty.set("", "k", "v");
    try empty.addSection("a");
    try expectEdited(&empty, "k = v\n\n[a]\n");
}

test "Editor: a new entry never turns an indented header into its continuation" {
    const heads = [_][]const u8{ "  [a]\nj=1\n", "\t[a]\nj=1\n" };
    for (heads) |text| {
        var ed = try ini.Editor.init(gpa, text, .{ .continuation_lines = true });
        defer ed.deinit();
        try ed.set("", "k", "v");
        try expectEdited(&ed, "k = v\n[a]\nj=1\n");
        try testing.expectEqualStrings("1", ed.get("a", "j").?);
    }
}

test "Editor guard: a line that loses its indentation keeps every offset of its node in step" {
    const text = "[s]\n  a=1\n# c\n    b=2\n";
    var set_ed = try ini.Editor.init(gpa, text, .{ .continuation_lines = true, .no_value_keys = true });
    defer set_ed.deinit();
    try set_ed.setComment("s", "b", "");
    try expectEdited(&set_ed, "[s]\n  a=1\n  b=2\n");
    try set_ed.set("s", "b", "9");
    try expectEdited(&set_ed, "[s]\n  a=1\n  b=9\n");
    try set_ed.set("s", "b", "p\nq");
    try expectEdited(&set_ed, "[s]\n  a=1\n  b=p\n  \tq\n");

    var bare = try ini.Editor.init(gpa, text, .{ .continuation_lines = true, .no_value_keys = true });
    defer bare.deinit();
    try bare.setComment("s", "b", "");
    try bare.setNoValue("s", "b");
    try expectEdited(&bare, "[s]\n  a=1\n  b\n");
}

test "Editor guard: only an entry before a line can make it a continuation, never a comment" {
    var ed = try ini.Editor.init(gpa, "[s]\nk=1\n# c\n  r=2\n  z=3\n", .{ .continuation_lines = true });
    defer ed.deinit();
    try testing.expectEqual(@as(usize, 1), try ed.remove("s", "r"));
    try expectEdited(&ed, "[s]\nk=1\n# c\n  z=3\n");
}

test "Editor.remove: a new key goes after the last remaining key, skipping comments, then after the header" {
    var ed = try ini.Editor.init(gpa, "[a]\nk=1\n# c\nj=2\n[b]\nx=1\n", .{});
    defer ed.deinit();
    _ = try ed.remove("a", "j");
    try ed.set("a", "n", "3");
    try expectEdited(&ed, "[a]\nk=1\nn=3\n# c\n[b]\nx=1\n");
    _ = try ed.remove("a", "k");
    _ = try ed.remove("a", "n");
    try ed.set("a", "m", "4");
    try expectEdited(&ed, "[a]\nm = 4\n# c\n[b]\nx=1\n");
    var glob = try ini.Editor.init(gpa, "k=1\nj=2\n[b]\n", .{});
    defer glob.deinit();
    _ = try glob.remove("", "j");
    _ = try glob.remove("", "k");
    try glob.set("", "n", "3");
    try expectEdited(&glob, "n = 3\n[b]\n");
}

test "Editor guard: a line that loses its indentation can uncover the next one" {
    var ed = try ini.Editor.init(gpa, "[s]\na=1\n# c\n    b=2\n  [t]\nk=1\n", .{ .continuation_lines = true });
    defer ed.deinit();
    try ed.setComment("s", "b", "");
    try expectEdited(&ed, "[s]\na=1\nb=2\n[t]\nk=1\n");
    try testing.expectEqualStrings("1", ed.get("t", "k").?);
}
