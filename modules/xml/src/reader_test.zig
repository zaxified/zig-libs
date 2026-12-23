// SPDX-License-Identifier: MIT
//! Tests of the pull reader (`reader.zig`).
//!
//! The oracle for most of them is `parse`: `compare` rebuilds the tree
//! parser's view of a document from the reader's events, byte offsets
//! included, and demands the same one or a refusal by both. The anchor
//! outside this module is libexpat (`reader_vectors.zig`).

const std = @import("std");
const testing = std.testing;
const xml = @import("root.zig");
const wf = @import("wf_vectors.zig");
const cv = @import("core_vectors.zig");
const rv = @import("reader_vectors.zig");
const Reader = xml.Reader;

/// Input that arrives in chunks: `size` bytes each, or 1 to `size` at random.
pub const Chunks = struct {
    data: []const u8,
    size: usize,
    random: ?std.Random = null,
    interface: std.Io.Reader = .{
        .vtable = &.{ .stream = stream },
        .buffer = &.{},
        .seek = 0,
        .end = 0,
    },

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Chunks = @fieldParentPtr("interface", r);
        if (self.data.len == 0) return error.EndOfStream;
        const chunk = if (self.random) |rand| rand.intRangeAtMost(usize, 1, self.size) else self.size;
        const n = try w.write(limit.sliceConst(self.data[0..@min(chunk, self.data.len)]));
        self.data = self.data[n..];
        return n;
    }
};

/// What the reader made of a document.
pub const Seen = struct {
    gpa: std.mem.Allocator,
    /// The document in the format of `treeView`.
    view: std.ArrayList(u8) = .empty,
    /// Every event as it came, cuts between pieces included.
    events: std.ArrayList(u8) = .empty,
    err: ?xml.reader.Error = null,

    pub fn deinit(self: *Seen) void {
        self.view.deinit(self.gpa);
        self.events.deinit(self.gpa);
    }
};

const Kind = enum { T, D, C, P };

pub fn see(gpa: std.mem.Allocator, input: *std.Io.Reader, options: xml.reader.Options) !Seen {
    var seen: Seen = .{ .gpa = gpa };
    errdefer seen.deinit();
    var r: Reader = .init(gpa, input, options);
    defer r.deinit();
    seen.err = while (true) {
        const event = r.next() catch |e| {
            if (e == error.OutOfMemory) return e;
            // The error stays, and so does the place.
            const at = r.offset();
            try testing.expectError(e, r.next());
            try testing.expectEqual(at, r.offset());
            break e;
        };
        if (event == .end_of_document) {
            try testing.expect(try r.next() == .end_of_document);
            try testing.expectEqual(@as(usize, 0), r.depth());
            break null;
        }
        try seeEvent(&seen, &r, event, options);
    };
    try seen.events.print(gpa, "{?t} at {d}", .{ seen.err, r.offset() });
    return seen;
}

fn seeEvent(seen: *Seen, r: *Reader, event: xml.reader.Event, options: xml.reader.Options) !void {
    const gpa = seen.gpa;
    const v = &seen.view;
    try seen.events.print(gpa, "{t}:", .{event});
    switch (event) {
        .declaration => |d| {
            try testing.expectEqual(@as(usize, 0), v.items.len);
            try v.print(gpa, "?{s}|{s}|{?}\n", .{ d.version, d.encoding, d.standalone });
        },
        .element_start => |e| {
            try viewStart(gpa, v, e.name.prefix, e.name.local, e.name.uri, e.attributes, e.ns_decls);
            for (e.attributes) |a| try testing.expectEqualStrings(e.attr(a.uri, a.local).?, a.value);
            for (e.ns_decls) |d| try testing.expectEqualStrings(r.resolveNs(d.prefix).?, d.uri);
            // Lookup stays short: never more bindings than buckets.
            try testing.expect(r.buckets.len >= r.bindings.items.len);
        },
        .element_end => |n| try v.print(gpa, "</{s}:{s}{{{s}}} {d}>\n", .{ n.prefix, n.local, n.uri, r.offset() }),
        .text => |p| try seePiece(seen, r, .T, "", p.bytes, p.last, options),
        .cdata => |p| try seePiece(seen, r, .D, "", p.bytes, p.last, options),
        .comment => |p| try seePiece(seen, r, .C, "", p.bytes, p.last, options),
        .pi => |p| try seePiece(seen, r, .P, p.target, p.data, p.last, options),
        .end_of_document => unreachable,
    }
    try seen.events.print(gpa, "@{d};", .{r.offset()});
}

fn seePiece(seen: *Seen, r: *Reader, kind: Kind, target: []const u8, bytes: []const u8, last: bool, options: xml.reader.Options) !void {
    const gpa = seen.gpa;
    const max = @max(options.max_piece, 4);
    try testing.expect(bytes.len <= max);
    // A cut piece is full: the next character did not fit.
    if (!last) try testing.expect(bytes.len > max - 4);
    // No cut inside a character.
    try testing.expect(std.unicode.utf8ValidateSlice(bytes));
    try seen.events.print(gpa, "{x}", .{bytes});
    const v = &seen.view;
    const continued = v.items.len != 0 and v.items[v.items.len - 1] != '\n';
    if (!continued) try v.print(gpa, "{t}{s} ", .{ kind, target });
    try v.print(gpa, "{x}", .{bytes});
    if (last) try v.print(gpa, " {d}\n", .{r.offset()});
}

fn viewStart(gpa: std.mem.Allocator, v: *std.ArrayList(u8), prefix: []const u8, local: []const u8, uri: []const u8, attributes: []const xml.Attribute, ns_decls: []const xml.NsDecl) !void {
    try v.print(gpa, "<{s}:{s}{{{s}}}", .{ prefix, local, uri });
    for (ns_decls) |d| try v.print(gpa, " {s}->{x}", .{ d.prefix, d.uri });
    for (attributes) |a| try v.print(gpa, " {s}:{s}{{{s}}}={x}@{d}-{d}", .{ a.prefix, a.local, a.uri, a.value, a.span.start, a.span.end });
    try v.appendSlice(gpa, ">\n");
}

/// Everything a `Document` holds except the start offsets of nodes.
fn treeView(gpa: std.mem.Allocator, doc: *const xml.Document) ![]u8 {
    var v: std.ArrayList(u8) = .empty;
    errdefer v.deinit(gpa);
    const s = if (std.mem.startsWith(u8, doc.source, "\xEF\xBB\xBF")) doc.source[3..] else doc.source;
    if (std.mem.startsWith(u8, s, "<?xml") and std.ascii.isWhitespace(s[5]))
        try v.print(gpa, "?{s}|{s}|{?}\n", .{ doc.version, doc.encoding, doc.standalone });
    for (doc.prolog) |c| try viewChild(gpa, &v, c);
    try viewElement(gpa, &v, doc.root);
    for (doc.epilog) |c| try viewChild(gpa, &v, c);
    return v.toOwnedSlice(gpa);
}

fn viewElement(gpa: std.mem.Allocator, v: *std.ArrayList(u8), el: *const xml.Element) std.mem.Allocator.Error!void {
    try viewStart(gpa, v, el.prefix, el.local, el.uri, el.attributes, el.ns_decls);
    for (el.children) |c| try viewChild(gpa, v, c);
    try v.print(gpa, "</{s}:{s}{{{s}}} {d}>\n", .{ el.prefix, el.local, el.uri, el.span.end });
}

fn viewChild(gpa: std.mem.Allocator, v: *std.ArrayList(u8), c: xml.Child) std.mem.Allocator.Error!void {
    switch (c.content) {
        .element => |e| return viewElement(gpa, v, e),
        .text => |t| try v.print(gpa, "T {x}", .{t}),
        .cdata => |t| try v.print(gpa, "D {x}", .{t}),
        .comment => |t| try v.print(gpa, "C {x}", .{t}),
        .pi => |p| try v.print(gpa, "P{s} {x}", .{ p.target, p.data }),
    }
    try v.print(gpa, " {d}\n", .{c.span.end});
}

pub const Verdict = struct {
    tree: ?xml.ParseError,
    reader: ?xml.reader.Error,
};

/// Read `source` through `input` and hold the result against `parse`.
/// `error.ReaderDiffers` when they disagree.
pub fn compare(gpa: std.mem.Allocator, source: []const u8, input: *std.Io.Reader, options: xml.reader.Options) !Verdict {
    var seen = try see(gpa, input, options);
    defer seen.deinit();
    var doc = xml.parse(gpa, source, .{
        .utf8_only = true,
        .doctype = switch (options.doctype) {
            .reject => .reject,
            .ignore => .ignore,
        },
        .max_depth = options.max_depth,
    }) catch |e| {
        if (e == error.OutOfMemory) return e;
        // The one well-formedness-like rule the reader does not check.
        if (seen.err == null and e != error.DuplicateId) {
            std.debug.print("parse: {t}, the reader accepts: {x}\n", .{ e, source });
            return error.ReaderDiffers;
        }
        return .{ .tree = e, .reader = seen.err };
    };
    defer doc.deinit();
    const want = try treeView(gpa, &doc);
    defer gpa.free(want);
    if (seen.err != null or !std.mem.eql(u8, want, seen.view.items)) {
        std.debug.print("{x}\nparse:\n{s}\nreader ({?t}):\n{s}\n", .{ source, want, seen.err, seen.view.items });
        return error.ReaderDiffers;
    }
    return .{ .tree = null, .reader = null };
}

const Tally = struct {
    accepted: usize = 0,
    refused: usize = 0,
    /// Refused by both, but with different error names.
    other_error: usize = 0,
};

/// `source` under both DOCTYPE policies, whole and in chunks.
fn compareAll(source: []const u8, tally: *Tally) !void {
    const gpa = testing.allocator;
    for ([_]xml.reader.Doctype{ .reject, .ignore }) |doctype| {
        var whole: std.Io.Reader = .fixed(source);
        const v = try compare(gpa, source, &whole, .{ .doctype = doctype });
        if (v.tree) |e| {
            tally.refused += 1;
            if (v.reader == null or e != @as(anyerror, v.reader.?)) tally.other_error += 1;
        } else tally.accepted += 1;

        // One event sequence per piece size, whatever the chunks and the window.
        for ([_]usize{ 4, 5, 1 << 18 }) |max_piece| {
            var again: std.Io.Reader = .fixed(source);
            var want = try see(gpa, &again, .{ .doctype = doctype, .max_piece = max_piece });
            defer want.deinit();
            for ([_]struct { usize, usize }{ .{ 1, 1 << 16 }, .{ 1, 16 }, .{ 7, 16 }, .{ 1 << 20, 16 }, .{ 3, 33 } }) |c| {
                var chunks: Chunks = .{ .data = source, .size = c[0] };
                var got = try see(gpa, &chunks.interface, .{ .doctype = doctype, .max_piece = max_piece, .buffer_size = c[1] });
                defer got.deinit();
                try testing.expectEqualStrings(want.events.items, got.events.items);
                try testing.expectEqualStrings(want.view.items, got.view.items);
            }
        }
    }
}

test "reader = parse: the own well-formedness vectors, in chunks of any size" {
    var tally: Tally = .{};
    for (wf.cases) |c| {
        const before = tally.other_error;
        compareAll(c.input, &tally) catch |e| {
            std.debug.print("'{s}'\n", .{c.id});
            return e;
        };
        // The tree parser names the UTF-8 of the whole input first, and looks
        // for the ';' of a reference before what is in it.
        const other = for ([_][]const u8{ "r-doc-bom-garbage", "r-ref-char-noterm" }) |id| {
            if (std.mem.eql(u8, id, c.id)) break true;
        } else false;
        testing.expectEqual(other, tally.other_error != before) catch |e| {
            std.debug.print("'{s}'\n", .{c.id});
            return e;
        };
    }
    try testing.expectEqual(wf.cases.len * 2, tally.accepted + tally.refused);
    try testing.expect(tally.accepted > 400);
}

test "reader = parse: the encoding and entity vectors" {
    const gpa = testing.allocator;
    var tally: Tally = .{};
    for (cv.cases) |c| {
        const input = try gpa.alloc(u8, c.input.len / 2);
        defer gpa.free(input);
        _ = try std.fmt.hexToBytes(input, c.input);
        compareAll(input, &tally) catch |e| {
            std.debug.print("'{s}'\n", .{c.name});
            return e;
        };
    }
    // Anything but UTF-8 is a clear error.
    for ([_][]const u8{
        "\xFF\xFE<\x00a\x00/\x00>\x00",
        "\xFE\xFF\x00<\x00a\x00/\x00>",
        "<\x00?\x00x\x00m\x00l\x00",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>",
        "<?xml version=\"1.0\" encoding=\"US-ASCII\"?><a/>",
        "<?xml version=\"1.0\" encoding=\"windows-1250\"?><a/>",
        "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"latin1\"?><a/>",
    }) |s| {
        try expectErr(error.UnsupportedEncoding, try errorOf(s, .{}));
        try compareAll(s, &tally);
    }
}

test "reader = parse: documents aimed at the seams" {
    var tally: Tally = .{};
    for ([_][]const u8{
        "\xEF\xBB\xBF<a/>",
        "\xEF\xBB\xBF<?xml version='1.0'?><a/>",
        "\xEF\xBB",
        "<",
        "<!",
        "<!-",
        "<![CDATA",
        "<a><![CDATA[",
        "<?xml",
        "<?xml ",
        "<?xml version='1.0'?",
        "<?xmla b?><a/>",
        "<?p?><a><?p?><?p ?><?p  x?y ??></a><?p z?>",
        "<?p",
        "<?p?",
        "<?p x?",
        "<?p\rx\r\ny\r?><a/>",
        "<a/><!--",
        "<a/><!---->\n<!-- - -->",
        "<a><!--a-b--->x</a>",
        "<a>]]></a>",
        "<a>]]&gt;]]]</a>",
        "<a><![CDATA[]]]><![CDATA[]]]]><![CDATA[]]></a>",
        "<a>&#x00000000000000000000000000000041;&#0000000000000000000066;</a>",
        "<a>&#x;</a>",
        "<a>&#;</a>",
        "<a>&#xx41;</a>",
        "<a>&#65x1;</a>",
        "<a>&#1A;</a>",
        "<a>&#1114112;</a>",
        "<a>&#1114111;&#x10FFFF;</a>",
        "<a>&#4294967361;</a>",
        "<a>&;</a>",
        "<a>&quote;</a>",
        "<a>&quot",
        "<a>&lt &gt;</a>",
        "<a>\xF0\x90\x85\x91\xE6\xB0\xB4\xC3\xA9</a>",
        "<a>\xEF\xBF\xBE</a>",
        "<a>\xE6\xB0</a>",
        "<a>\xED\xA0\x80</a>",
        "<a>\x80</a>",
        "<a>\xF0",
        "<a>\x7f\x01</a>",
        // The offset of the error, far from where the run began.
        "<a>0123456789 123456789 123456789\x01</a>",
        "<a>0123456789 &lt; 123456789 123456789\xC3</a>",
        "<a>0123456789 123456789 123456789&no;</a>",
        "<a>0123456789 123456789 123456789&#xg;</a>",
        "<a>0123456789 123456789 123456789]]></a>",
        "<a>0123456789 123456789 123456789",
        "<a><!--0123456789 123456789 123456789--</a>",
        "<a><![CDATA[0123456789 123456789 123456789\x01]]></a>",
        "<?p 0123456789 123456789 123456789\xFF?><a/>",
        "<a b='&#x9;&lt;\t\r\n&quot;\"'/>",
        "<a b='>' c=\"/>'\"></a>",
        "<a b='<'/>",
        "<a b=\"x>",
        "<a b='1'c='2'/>",
        "<a / >",
        "<a b/>",
        "<a b=1/>",
        "<a\n  b = '1'\t></a \n>",
        "<a></a b>",
        "<a></ a>",
        "<a></a'>'>",
        "<a>x</b>",
        "</a>",
        "<a/></a>",
        "<a/><b>",
        "<a/>x",
        "x<a/>",
        "<a/>\xC2\xA0",
        "<p:a xmlns:p='u'></q:a>",
        "<p:a xmlns:p='u'></p.a>",
        "<xmlns:a/>",
        "<xmlns/>",
        "<xml:a><xml:b/></xml:a>",
        "<a xmlns:xml='http://www.w3.org/XML/1998/namespace'><xml:b/></a>",
        "<a xmlns:p='u' xmlns:p='u'/>",
        "<a xmlns='u'><b xmlns=''><c/></b><d/></a>",
        "<a xmlns:p='1'><p:b xmlns:p='2'><p:c/></p:b><p:d/></a>",
        "<a p:x='1' xmlns:p='u' xmlns:q='u' q:x='2'/>",
        "<a xml:lang='cs' xml:id='i'/>",
        "<a ID='1'><b ID='1'/></a>",
        "<!DOCTYPE a><!DOCTYPE a><a/>",
        "<a/><!DOCTYPE a>",
        "<a><!DOCTYPE a></a>",
        "<!DOCTYPEa><a/>",
        "<!DOCTYPE><a/>",
        "<!DOCTYPE \r\n a SYSTEM 'x>y' [<!ENTITY e ']>'><!-- ]> ' -->]><a/>",
        "<!DOCTYPE a [<!--->]>--><!-->]>-->]><a/>",
        "<!DOCTYPE a <!-<!-- > ---> ><a/>",
        "<!DOCTYPE a ]><a/>",
        "<!DOCTYPE a [ > ] [ > ] ><a/>",
        "<!DOCTYPE a [ \xC3\xA9 \x01 ]><a/>",
        "<!DOCTYPE a [ \xC3 ]><a/>",
        "<!DOCTYPE a [",
        "<!DOCTYPE a",
        "<!DOCTYPE a [<!ENTITY e 'x'>]><a>&e;</a>",
        "<!doctype a><a/>",
        "<![cdata[]]>",
        "<a><!ELEMENT a></a>",
    }) |s| {
        compareAll(s, &tally) catch |e| {
            std.debug.print("\"{f}\"\n", .{std.zig.fmtString(s)});
            return e;
        };
    }
    try testing.expect(tally.accepted > 20);
}

// `XML_DIFF_DIR=<directory>` also compares every file below it: the hostile
// set (`tools/gen_hostile.py`), the W3C suite (`tools/xmlconf_fetch.sh`).
test "reader = parse: files named by XML_DIFF_DIR" {
    const dir_path = testing.environ.getPosix("XML_DIFF_DIR") orelse return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(gpa);
    defer walker.deinit();
    var tally: Tally = .{};
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const source = try dir.readFileAlloc(io, entry.path, gpa, .limited(1 << 26));
        defer gpa.free(source);
        // Every chunking of a large file would take minutes.
        if (source.len > 1 << 16) {
            var chunks: Chunks = .{ .data = source, .size = 1 };
            _ = try compare(gpa, source, &chunks.interface, .{ .doctype = .ignore });
        } else compareAll(source, &tally) catch |e| {
            std.debug.print("{s}\n", .{entry.path});
            return e;
        };
    }
    std.debug.print("XML_DIFF_DIR: {any}\n", .{tally});
}

test "libexpat reports the same events" {
    const gpa = testing.allocator;
    var compared: usize = 0;
    var at: usize = 0;
    for (wf.cases) |c| {
        if (c.mode == .entities) continue;
        const v = rv.cases[at];
        at += 1;
        try testing.expectEqualStrings(c.id, v.id);
        var input: std.Io.Reader = .fixed(c.input);
        var r: Reader = .init(gpa, &input, .{ .doctype = .ignore });
        defer r.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        const err: ?anyerror = while (true) {
            switch (r.next() catch |e| break e) {
                .declaration => |d| try out.print(gpa, "?{s}|{s}|{s};", .{
                    d.version, d.encoding, if (d.standalone) |s| if (s) "yes" else "no" else "-",
                }),
                .element_start => |e| {
                    for (e.ns_decls) |d| try out.print(gpa, "N {s}={s};", .{ d.prefix, d.uri });
                    try out.appendSlice(gpa, "S ");
                    try expatName(gpa, &out, e.name);
                    for (e.attributes) |a| {
                        try out.append(gpa, ' ');
                        try expatName(gpa, &out, .{ .prefix = a.prefix, .local = a.local, .uri = a.uri });
                        try out.print(gpa, "={x}", .{a.value});
                    }
                    try out.append(gpa, ';');
                },
                .element_end => |n| {
                    try out.appendSlice(gpa, "E ");
                    try expatName(gpa, &out, n);
                    try out.append(gpa, ';');
                },
                .text => |p| try out.print(gpa, "T {x};", .{p.bytes}),
                .cdata => |p| try out.print(gpa, "D {x};", .{p.bytes}),
                .comment => |p| try out.print(gpa, "C {x};", .{p.bytes}),
                .pi => |p| try out.print(gpa, "P {s} {x};", .{ p.target, p.data }),
                .end_of_document => break null,
            }
        };
        errdefer std.debug.print("'{s}' ({?t})\n", .{ c.id, err });
        if (v.ours) |ours| {
            try testing.expectEqualStrings(ours, if (err) |e| @errorName(e) else "accept");
        } else if (v.events) |want| {
            try testing.expectEqual(null, err);
            try testing.expectEqualStrings(want, out.items);
            compared += 1;
        } else try testing.expect(err != null);
    }
    try testing.expectEqual(rv.cases.len, at);
    try testing.expect(compared > 200);
}

fn expatName(gpa: std.mem.Allocator, out: *std.ArrayList(u8), n: xml.reader.Name) !void {
    try out.print(gpa, "{{{s}}}{s}{s}{s}", .{ n.uri, n.prefix, if (n.prefix.len == 0) "" else ":", n.local });
}

fn expectErr(want: ?xml.reader.Error, got: ?xml.reader.Error) !void {
    return testing.expectEqual(want, got);
}

/// Read `s` to its end; the error, or null.
fn errorOf(s: []const u8, options: xml.reader.Options) !?xml.reader.Error {
    var input: std.Io.Reader = .fixed(s);
    var seen = try see(testing.allocator, &input, options);
    defer seen.deinit();
    return seen.err;
}

test "limits are exact, and errors" {
    const eq = expectErr;
    const deep = "<a><b><c/></b></a>";
    try eq(null, try errorOf(deep, .{ .max_depth = 3 }));
    try eq(error.MaxDepthExceeded, try errorOf(deep, .{ .max_depth = 2 }));
    try eq(error.MaxDepthExceeded, try errorOf("<a/>", .{ .max_depth = 0 }));

    const attrs = "<a b='1' xmlns:c='2' d='3'/>";
    try eq(null, try errorOf(attrs, .{ .max_attributes = 3 }));
    try eq(error.TooManyAttributes, try errorOf(attrs, .{ .max_attributes = 2 }));

    // Names: element, attribute, PI target; the end tag is the element's.
    for ([_][]const u8{ "<abcd></abcd>", "<a abcd='1'/>", "<a><?abcd x?></a>", "<?abcd?><a/>" }) |s| {
        try eq(null, try errorOf(s, .{ .max_name_len = 4 }));
        try eq(error.NameTooLong, try errorOf(s, .{ .max_name_len = 3 }));
    }
    try eq(null, try errorOf("<!DOCTYPE abcd><a/>", .{ .max_name_len = 4, .doctype = .ignore }));
    try eq(error.NameTooLong, try errorOf("<!DOCTYPE abcd><a/>", .{ .max_name_len = 3, .doctype = .ignore }));

    // The value counts as it is handed out: 4 bytes from 8.
    for ([_][]const u8{ "<a b='x&lt;yz'/>", "<a b='wxyz'/>", "<a xmlns='wxyz'/>" }) |s| {
        try eq(null, try errorOf(s, .{ .max_attribute_value = 4 }));
        try eq(error.AttributeValueTooLong, try errorOf(s, .{ .max_attribute_value = 3 }));
    }

    // Tags: start (9), end (6), the XML declaration (21); not the text.
    const tag = "<a b='1'>0123456789</a  >";
    try eq(null, try errorOf(tag, .{ .max_tag_len = 9 }));
    try eq(error.TagTooLong, try errorOf(tag, .{ .max_tag_len = 8 }));
    try eq(error.TagTooLong, try errorOf("<a></a  >", .{ .max_tag_len = 5 }));
    try eq(null, try errorOf("<a></a  >", .{ .max_tag_len = 6 }));
    try eq(null, try errorOf("<?xml version='1.0'?><a/>", .{ .max_tag_len = 21 }));
    try eq(error.TagTooLong, try errorOf("<?xml version='1.0'?><a/>", .{ .max_tag_len = 20 }));
    try eq(error.TagTooLong, try errorOf("<a/>", .{ .max_tag_len = 0 }));
    try eq(null, try errorOf("<aaaa></aaaa>", .{ .max_tag_len = 7 }));
    try eq(error.TagTooLong, try errorOf("<aaaa></aaaa>", .{ .max_tag_len = 6 }));
    // A tag that is broken at a '<' is broken, not long.
    try eq(error.UnexpectedChar, try errorOf("<a b='<" ++ "0123456789012345678901234567890123456789'/>", .{ .max_tag_len = 20 }));
    try eq(error.NamespaceError, try errorOf("<xmlns:a/>", .{}));

    // The smallest window and piece there are.
    try eq(null, try errorOf("<abcdefghijklmnopqrst>\u{10151}\u{10151}</abcdefghijklmnopqrst>", .{ .buffer_size = 0, .max_piece = 0 }));

    // Open elements: the names add up over depth and are given back.
    const open = "<aaaa><bbbb/><bbbb><cc/></bbbb></aaaa>";
    try eq(null, try errorOf(open, .{ .max_open_bytes = 10 }));
    try eq(error.OpenElementsTooLarge, try errorOf(open, .{ .max_open_bytes = 9 }));
    // A declaration costs its bytes and a record.
    const record = try openBytes("<a xmlns:p='uvw'/>") - 5;
    try testing.expect(record >= 32 and record <= 64);
    try testing.expectEqual(record + 6, try openBytes("<a xmlns:pp='uvw'/>"));
    try testing.expectEqual(record + 6, try openBytes("<a xmlns:p='uvwx'/>"));
    try testing.expectEqual(record + 6, try openBytes("<a xmlns:p='uvw'><b/></a>"));
    try testing.expectEqual(2 * record + 10, try openBytes("<a xmlns:p='uvw'><b xmlns:q='xyz'/></a>"));
}

/// The least `max_open_bytes` that lets `s` through.
fn openBytes(s: []const u8) !usize {
    var n: usize = 0;
    while (try errorOf(s, .{ .max_open_bytes = n }) != null) n += 1;
    return n;
}

test "reader = parse: every byte in every place" {
    const gpa = testing.allocator;
    var doc: [64]u8 = undefined;
    for (0..256) |b| {
        const c: u8 = @intCast(b);
        inline for (.{
            "<a>x{c}y</a>",             "<a b='x{c}y'/>",         "<a b=\"x{c}y\"/>", "<a{c}/>",
            "<{c}/>",                   "<a b{c}='1'/>",          "<a b='1'{c}/>",    "<a></a{c}>",
            "<a><![CDATA[x{c}y]]></a>", "<!--x{c}y--><a/>",       "<?p x{c}y?><a/>",  "<?p{c}?><a/>",
            "{c}<a/>",                  "<a/>{c}",                "<a>&#x4{c};</a>",  "<a>&{c}lt;</a>",
            "<!DOCTYPE a{c}><a/>",      "<!DOCTYPE a [{c}]><a/>",
        }) |fmt| {
            const s = try std.mem.print(&doc, fmt, .{c});
            var chunks: Chunks = .{ .data = s, .size = 3 };
            _ = try compare(gpa, s, &chunks.interface, .{ .doctype = .ignore, .buffer_size = 16 });
        }
    }
}

test "the end of the input is asked for once" {
    // A file that grows, or a terminal: more after the end is not read.
    const Grows = struct {
        parts: []const ?[]const u8,
        interface: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("interface", r);
            const part = self.parts[0] orelse {
                self.parts = self.parts[1..];
                return error.EndOfStream;
            };
            const n = try w.write(limit.sliceConst(part));
            self.parts = self.parts[1..];
            return n;
        }
    };
    var input: Grows = .{ .parts = &.{ "<a/>", null, "<b/>", null } };
    var r: Reader = .init(testing.allocator, &input.interface, .{});
    defer r.deinit();
    _ = try r.next();
    _ = try r.next();
    for (0..3) |_| try testing.expect(try r.next() == .end_of_document);
}

test "memory: a name past its limit, values that need rewriting, wide characters" {
    const gpa = testing.allocator;
    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(gpa);

    // Refused after the limit, not after the name.
    try doc.appendSlice(gpa, "<?");
    try doc.appendNTimes(gpa, 'n', 1 << 16);
    {
        var counting: std.testing.FailingAllocator = .init(gpa, .{});
        var input: std.Io.Reader = .fixed(doc.items);
        var r: Reader = .init(counting.allocator(), &input, .{ .max_name_len = 100, .buffer_size = 64 });
        defer r.deinit();
        try testing.expectError(error.NameTooLong, r.next());
        try testing.expect(counting.allocated_bytes < 1024);
    }

    doc.clearRetainingCapacity();
    try doc.appendSlice(gpa, "<r>");
    for (0..2000) |_| try doc.appendSlice(gpa, "<c a='x&amp;y'/>");
    try doc.appendSlice(gpa, "</r>");
    {
        var counting: std.testing.FailingAllocator = .init(gpa, .{});
        var input: std.Io.Reader = .fixed(doc.items);
        var r: Reader = .init(counting.allocator(), &input, .{});
        defer r.deinit();
        for (0..200) |_| _ = try r.next();
        const warm = counting.allocated_bytes;
        while (try r.next() != .end_of_document) {}
        try testing.expectEqual(warm, counting.allocated_bytes);
    }

    // The window never grows for character data, wherever in it the run starts:
    // behind the second tag it starts at the front.
    for ([_][]const u8{ "<a>", "<abcdefghijklmn>" }) |tag| for (0..4) |shift| {
        doc.clearRetainingCapacity();
        try doc.appendSlice(gpa, tag);
        try doc.appendNTimes(gpa, 'x', shift);
        for (0..200) |_| try doc.appendSlice(gpa, "\u{10151}");
        try doc.append(gpa, '<');
        var input: std.Io.Reader = .fixed(doc.items);
        var r: Reader = .init(gpa, &input, .{ .buffer_size = 16 });
        defer r.deinit();
        _ = try r.next();
        try testing.expectEqual(shift + 800, (try r.next()).text.bytes.len);
        try testing.expectEqual(@as(usize, 16), r.buf.len);
    };
}

test "no limit on text, comments, CDATA, PI data, white space or a reference" {
    const gpa = testing.allocator;
    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(gpa);
    const long = 5000;
    try doc.appendNTimes(gpa, ' ', long);
    try doc.appendSlice(gpa, "<!--");
    try doc.appendNTimes(gpa, 'c', long);
    try doc.appendSlice(gpa, "--><?p ");
    try doc.appendNTimes(gpa, ' ', long);
    try doc.appendNTimes(gpa, 'p', long);
    try doc.appendSlice(gpa, "?><a>");
    try doc.appendNTimes(gpa, 't', long);
    try doc.appendSlice(gpa, "&#");
    try doc.appendNTimes(gpa, '0', long);
    try doc.appendSlice(gpa, "65;<![CDATA[");
    try doc.appendNTimes(gpa, ']', long);
    try doc.appendSlice(gpa, "]]></a>");
    try doc.appendNTimes(gpa, '\n', long);
    var input: std.Io.Reader = .fixed(doc.items);
    var tiny: std.testing.FailingAllocator = .init(gpa, .{});
    const options: xml.reader.Options = .{ .max_name_len = 1, .max_tag_len = 4, .max_piece = 64, .buffer_size = 64 };
    const v = try compare(gpa, doc.items, &input, options);
    try testing.expectEqual(null, v.reader);

    // And the memory for it does not grow with it.
    input = .fixed(doc.items);
    var r: Reader = .init(tiny.allocator(), &input, options);
    defer r.deinit();
    while (try r.next() != .end_of_document) {}
    try testing.expect(tiny.allocated_bytes < 4096);
}

test "pieces: any cut leaves characters, CR LF and ]]> whole" {
    const gpa = testing.allocator;
    const text = "ab\u{e9}\r\n\u{6c34}c\r\u{10151}&lt;&#x10151;&#xe9;]]d\r\n\r\n]\u{10151}]>--?>x";
    const want = "ab\u{e9}\n\u{6c34}c\n\u{10151}<\u{10151}\u{e9}]]d\n\n]\u{10151}]>--?>x";
    for (4..want.len + 2) |max_piece| {
        for (1..text.len) |chunk| {
            for ([_]usize{ 16, 17, 19, 64 }) |buffer_size| {
                const options: xml.reader.Options = .{ .max_piece = max_piece, .buffer_size = buffer_size };
                var chunks: Chunks = .{ .data = "<a>" ++ text ++ "</a>", .size = chunk };
                var r: Reader = .init(gpa, &chunks.interface, options);
                defer r.deinit();
                _ = try r.next();
                var got: std.ArrayList(u8) = .empty;
                defer got.deinit(gpa);
                var pieces: usize = 0;
                while (true) {
                    const p = (try r.next()).text;
                    try testing.expect(p.bytes.len <= max_piece);
                    try testing.expect(std.unicode.utf8ValidateSlice(p.bytes));
                    try got.appendSlice(gpa, p.bytes);
                    pieces += 1;
                    if (p.last) break;
                }
                try testing.expectEqualStrings(want, got.items);
                // A run that fits is one piece.
                try testing.expectEqual(max_piece >= want.len, pieces == 1);
                try testing.expectEqualStrings("a", (try r.next()).element_end.local);
            }
        }
    }
    // "]]>" is refused at every distance from a cut and a chunk end.
    var doc: [64]u8 = undefined;
    for (0..24) |n| {
        const s = try std.mem.print(&doc, "<a>{s}]]></a>", .{"0123456789abcdefghijklmn"[0..n]});
        for (4..12) |max_piece| {
            for (1..8) |chunk| {
                var chunks: Chunks = .{ .data = s, .size = chunk };
                var seen = try see(gpa, &chunks.interface, .{ .max_piece = max_piece, .buffer_size = 16 });
                defer seen.deinit();
                try expectErr(error.MalformedCData, seen.err);
            }
        }
    }
}

test "skipElement: from the start tag, from the middle, empty elements" {
    const gpa = testing.allocator;
    const doc = "<r><a><b>x</b>y<c/></a><d/><e>z<f/></e><g/></r>";
    var input: std.Io.Reader = .fixed(doc);
    var r: Reader = .init(gpa, &input, .{ .max_piece = 4 });
    defer r.deinit();
    try r.skipElement(); // nothing open: nothing read
    try testing.expectEqual(@as(u64, 0), r.offset());
    try testing.expectEqualStrings("r", (try r.next()).element_start.name.local);
    try testing.expectEqualStrings("a", (try r.next()).element_start.name.local);
    try testing.expectEqual(@as(usize, 2), r.depth());
    try r.skipElement();
    try testing.expectEqual(@as(usize, 1), r.depth());
    try testing.expectEqualStrings("d", (try r.next()).element_start.name.local);
    try testing.expectEqual(@as(usize, 2), r.depth());
    try r.skipElement();
    try testing.expectEqualStrings("e", (try r.next()).element_start.name.local);
    try testing.expectEqualStrings("z", (try r.next()).text.bytes);
    try r.skipElement(); // the rest of <e>
    try testing.expectEqualStrings("g", (try r.next()).element_start.name.local);
    try testing.expectEqualStrings("g", (try r.next()).element_end.local);
    try r.skipElement(); // the rest of <r>
    try testing.expectEqual(@as(u64, doc.len), r.offset());
    try testing.expect(try r.next() == .end_of_document);
    try r.skipElement();

    // What is skipped is checked.
    input = .fixed("<r><a></b></r>");
    var bad: Reader = .init(gpa, &input, .{});
    defer bad.deinit();
    _ = try bad.next();
    try testing.expectError(error.MismatchedTag, bad.skipElement());
    try testing.expectError(error.MismatchedTag, bad.skipElement());
}

test "names: is, attr, resolveNs in and out of scope" {
    var input: std.Io.Reader = .fixed("<a xmlns='d' xmlns:p='1' p:x='v' x='w'><p:b xmlns:p='2'/></a>");
    var r: Reader = .init(testing.allocator, &input, .{});
    defer r.deinit();
    try testing.expectEqualStrings("", r.resolveNs("").?);
    try testing.expectEqual(null, r.resolveNs("p"));
    const a = (try r.next()).element_start;
    try testing.expect(a.name.is("d", "a"));
    try testing.expect(!a.name.is("", "a"));
    try testing.expect(!a.name.is("d", "b"));
    try testing.expectEqualStrings("v", a.attr("1", "x").?);
    try testing.expectEqualStrings("w", a.attr("", "x").?);
    try testing.expectEqual(null, a.attr("d", "x"));
    try testing.expectEqualStrings("d", r.resolveNs("").?);
    try testing.expectEqualStrings("1", r.resolveNs("p").?);
    try testing.expectEqualStrings(xml.xml_ns, r.resolveNs("xml").?);
    try testing.expectEqualStrings(xml.xmlns_ns, r.resolveNs("xmlns").?);
    try testing.expect((try r.next()).element_start.name.is("2", "b"));
    try testing.expectEqualStrings("2", r.resolveNs("p").?);
    try testing.expect((try r.next()).element_end.is("2", "b"));
    try testing.expectEqualStrings("1", r.resolveNs("p").?);
    _ = try r.next();
    try testing.expectEqual(null, r.resolveNs("p"));
}

test "namespaces: hundreds of bindings, shadowed and given back" {
    const gpa = testing.allocator;
    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(gpa);
    // Four levels of 100 declarations; each level rebinds half of the last.
    for (0..4) |level| {
        try doc.print(gpa, "<p{d}:e", .{level * 50 + 7});
        for (0..100) |i| try doc.print(gpa, " xmlns:p{d}='u{d}-{d}'", .{ level * 50 + i, level, i });
        try doc.print(gpa, " p{d}:x='1'><p{d}:f/><q/>", .{ level * 50 + 60, level * 50 });
    }
    for (0..4) |i| {
        const level = 3 - i;
        try doc.print(gpa, "<p{d}:g p{d}:y=''/></p{d}:e>", .{ level * 50 + 99, level * 50 + 50, level * 50 + 7 });
    }
    var tally: Tally = .{};
    try compareAll(doc.items, &tally);
    try testing.expectEqual(@as(usize, 2), tally.accepted);

    // Nothing relies on fresh memory being zero: looking for the default
    // namespace, which `<q/>` does in vain, walks a chain to its end.
    const dirty = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(dirty);
    @memset(dirty, 0xFF);
    var fixed: std.heap.FixedBufferAllocator = .init(dirty);
    var input: std.Io.Reader = .fixed(doc.items);
    var r: Reader = .init(fixed.allocator(), &input, .{});
    defer r.deinit();
    while (try r.next() != .end_of_document) {}
}

test "namespaces: two prefixes with the same hash" {
    const gpa = testing.allocator;
    var seen: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    defer seen.deinit(gpa);
    var buf: [16]u8 = undefined;
    // 2^17.. prefixes give a pair of equal 32-bit hashes.
    const pair: [2]u32 = for (0..1 << 20) |i| {
        const p = try std.mem.print(&buf, "p{d}", .{i});
        const gop = try seen.getOrPut(gpa, @truncate(std.hash.Wyhash.hash(0, p)));
        if (gop.found_existing) break .{ gop.value_ptr.*, @intCast(i) };
        gop.value_ptr.* = @intCast(i);
    } else return error.NoCollision;
    const doc = try gpa.print("<a xmlns:p{0d}='1' xmlns:p{1d}='2'><p{0d}:b/><p{1d}:b/></a>", .{ pair[0], pair[1] });
    defer gpa.free(doc);
    var tally: Tally = .{};
    try compareAll(doc, &tally);
    try testing.expectEqual(@as(usize, 2), tally.accepted);
}

test "input failure and memory failure come out as errors" {
    var failing: std.Io.Reader = .failing;
    var r: Reader = .init(testing.allocator, &failing, .{});
    defer r.deinit();
    try testing.expectError(error.ReadFailed, r.next());
    try testing.expectError(error.ReadFailed, r.next());

    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            var chunks: Chunks = .{
                .data = "<?t d?><a xmlns='1' xmlns:b='2' b:c='&lt;'>x\r\ny<b:d>&amp;</b:d>" ++
                    "<e a1='' a2='' a3='' a4='' a5='' a6='' a7='' a8='' a9='' b1='' b2='' b3='' b4='' b5='' b6='' b7='' b8=''/></a>",
                .size = 5,
            };
            var reader: Reader = .init(gpa, &chunks.interface, .{ .buffer_size = 16, .max_piece = 4 });
            defer reader.deinit();
            while (true) {
                const event = reader.next() catch |e| {
                    // Still usable for what does not read on.
                    _ = reader.resolveNs("b");
                    return e;
                };
                if (event == .end_of_document) return;
            }
        }
    }.run, .{});
}

test "a one megabyte tag, one byte at a time" {
    // Rescanning the tag after each chunk would be 10^12 steps.
    const gpa = testing.allocator;
    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(gpa);
    try doc.appendSlice(gpa, "<a b='");
    try doc.appendNTimes(gpa, 'x', 1 << 20);
    try doc.appendSlice(gpa, "'/>");
    var chunks: Chunks = .{ .data = doc.items, .size = 1 };
    var r: Reader = .init(gpa, &chunks.interface, .{});
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1 << 20), (try r.next()).element_start.attr("", "b").?.len);
}

/// A worksheet as spreadsheet programs write it, made as it is read.
const Sheet = struct {
    rows: usize,
    row: usize = 0,
    /// Next cell; the row's start tag comes before cell 0.
    cell: usize = columns.len,
    part: [64]u8 = undefined,
    left: []const u8 = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n" ++
        "<worksheet xmlns=\"" ++ ns ++ "\"><sheetData>",
    interface: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    const ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const columns = "ABCDEFGHIJKLMNOPQRST";

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Sheet = @fieldParentPtr("interface", r);
        if (self.left.len == 0) self.left = self.nextPart() orelse return error.EndOfStream;
        const n = try w.write(limit.sliceConst(self.left));
        self.left = self.left[n..];
        return n;
    }

    fn nextPart(self: *Sheet) ?[]const u8 {
        if (self.cell < columns.len) {
            defer self.cell += 1;
            return std.mem.print(&self.part, "<c r=\"{c}{d}\" s=\"3\" t=\"s\"><v>{d}</v></c>{s}", .{
                columns[self.cell], self.row, self.row, if (self.cell + 1 == columns.len) "</row>" else "",
            }) catch unreachable;
        }
        if (self.row > self.rows) return null;
        self.row += 1;
        if (self.row > self.rows) return "</sheetData></worksheet>";
        self.cell = 0;
        return std.mem.print(&self.part, "<row r=\"{d}\">", .{self.row}) catch unreachable;
    }
};

test "a worksheet of 10 000 rows: no allocation after the first 1000" {
    const rows = 10_000;
    // Counts every request, also one that grows a block in place.
    var counting: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var sheet: Sheet = .{ .rows = rows };
    var r: Reader = .init(counting.allocator(), &sheet.interface, .{});
    defer r.deinit();
    var row: usize = 0;
    var cells: usize = 0;
    var warm: [2]usize = undefined;
    while (true) switch (try r.next()) {
        .element_start => |e| if (e.name.is(Sheet.ns, "row")) {
            row += 1;
            try testing.expectEqual(row, try std.fmt.parseInt(usize, e.attr("", "r").?, 10));
            if (row == 1000) warm = .{ counting.alloc_index + counting.resize_index, counting.allocated_bytes };
        } else if (e.name.is(Sheet.ns, "v")) {
            const text = (try r.next()).text;
            try testing.expect(text.last);
            try testing.expectEqual(row, try std.fmt.parseInt(usize, text.bytes, 10));
            cells += 1;
        },
        .end_of_document => break,
        else => {},
    };
    try testing.expectEqual(@as(usize, rows), row);
    try testing.expectEqual(@as(usize, rows * Sheet.columns.len), cells);
    try testing.expectEqual(warm, [2]usize{ counting.alloc_index + counting.resize_index, counting.allocated_bytes });
    try testing.expect(counting.allocated_bytes < 100_000);
}

test "a byte-order mark, and text of white space only" {
    const gpa = testing.allocator;
    for ([_]usize{ 1, 2, 100 }) |size| {
        var chunks: Chunks = .{
            .data = "\xEF\xBB\xBF<?xml version=\"1.0\"?><a> \r\n\t<b xml:space=\"preserve\">  </b>\n<c xml:space=\"default\"> </c></a>",
            .size = size,
        };
        var r: Reader = .init(gpa, &chunks.interface, .{ .buffer_size = 16 });
        defer r.deinit();
        try testing.expectEqualStrings("1.0", (try r.next()).declaration.version);
        try testing.expectEqualStrings("a", (try r.next()).element_start.name.local);
        try testing.expectEqualStrings(" \n\t", (try r.next()).text.bytes);
        try testing.expectEqualStrings("preserve", (try r.next()).element_start.attr(xml.xml_ns, "space").?);
        try testing.expectEqualStrings("  ", (try r.next()).text.bytes);
        try testing.expectEqualStrings("b", (try r.next()).element_end.local);
        try testing.expectEqualStrings("\n", (try r.next()).text.bytes);
        try testing.expectEqualStrings("c", (try r.next()).element_start.name.local);
        try testing.expectEqualStrings(" ", (try r.next()).text.bytes);
        try testing.expectEqualStrings("c", (try r.next()).element_end.local);
        try testing.expectEqualStrings("a", (try r.next()).element_end.local);
        try testing.expect(try r.next() == .end_of_document);
    }
}
