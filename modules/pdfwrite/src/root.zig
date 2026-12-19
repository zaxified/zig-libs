// SPDX-License-Identifier: MIT

//! Writes PDF 1.7 documents: pages with text in embedded TrueType fonts,
//! lines, rectangles, images, links and bookmarks.
//!
//! The caller lays the page out; this module only writes down what stands
//! where. Coordinates are points (1/72 inch) from the **upper left corner** of
//! the page, y down, as layouts count them; a text's y is its baseline.
//!
//! The document goes to a `std.Io.Writer` object by object while it is made,
//! so only one page, the fonts and the images' numbers are in memory. The
//! same calls give the same bytes: nothing here reads a clock or chance.
//!
//! Text can be searched and copied, whatever its script: every font carries
//! the characters of its glyphs (`ToUnicode`).

const std = @import("std");
const fontsubset = @import("fontsubset");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const meta = .{
    .doc = "PDF 1.7 writer: pages of text in embedded, subset TrueType fonts (Identity-H with ToUnicode, so any script can be searched and copied), lines, rectangles, clipping, RGB/grey/alpha images and JPEG pass-through, links, nested bookmarks, document information; streams to a std.Io.Writer, deterministic; typst's pdf-writer/krilla as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .single_owner,
    .model_after = "typst/pdf-writer and krilla (Rust)",
    .deps = .{"fontsubset"},
};

pub const Error = Allocator.Error || Writer.Error || fontsubset.SubsetError || error{
    /// Text that is not UTF-8.
    InvalidUtf8,
    /// A position, size or width that is not a number, or past ±1e9; a width
    /// or dash below zero, a dash of nothing but zeros; a date that is none.
    BadNumber,
    /// The pixels do not fit the width and height, or a JPEG that is damaged
    /// or of a kind PDF viewers do not show alike (CMYK, 12 bits).
    BadImage,
    /// `popClip` without a clip of this page to end.
    NoClip,
};

pub const Color = struct {
    r: u8 = 0,
    g: u8 = 0,
    b: u8 = 0,

    pub const black: Color = .{};
    pub const white: Color = .gray(255);

    pub fn gray(v: u8) Color {
        return .{ .r = v, .g = v, .b = v };
    }
};

pub const Rect = struct { x: f64, y: f64, w: f64, h: f64 };

/// A page's width and height in points.
pub const Size = struct {
    w: f64,
    h: f64,

    pub const a3: Size = .mm(297, 420);
    pub const a4: Size = .mm(210, 297);
    pub const a5: Size = .mm(148, 210);
    pub const letter: Size = .{ .w = 612, .h = 792 };
    pub const legal: Size = .{ .w = 612, .h = 1008 };

    pub fn mm(w: f64, h: f64) Size {
        return .{ .w = w * 72 / 25.4, .h = h * 72 / 25.4 };
    }

    pub fn landscape(s: Size) Size {
        return .{ .w = s.h, .h = s.w };
    }
};

pub const Date = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8 = 0,
    minute: u8 = 0,
    second: u8 = 0,
    /// Minutes east of UTC, less than a day; null: unknown.
    offset: ?i16 = null,

    /// Every field has the digits the file gives it.
    fn valid(c: Date) bool {
        if (c.offset) |o| if (@abs(o) >= 24 * 60) return false;
        return c.year <= 9999 and c.month >= 1 and c.month <= 12 and c.day >= 1 and c.day <= 31 and
            c.hour <= 23 and c.minute <= 59 and c.second <= 59;
    }
};

pub const Options = struct {
    title: []const u8 = "",
    author: []const u8 = "",
    subject: []const u8 = "",
    /// The program the document was made in.
    creator: []const u8 = "",
    created: ?Date = null,
    /// The language of the text, "cs-CZ": screen readers go by it.
    language: []const u8 = "",
    /// Deflate the contents; off to read them while debugging.
    compress: bool = true,
    /// Keep the fonts' instructions for coarse pixel grids; paper and
    /// today's viewers do without.
    hinting: bool = false,
};

pub const FontId = enum(u16) { _ };
pub const ImageId = enum(u32) { _ };

pub const TextStyle = struct {
    font: FontId,
    /// The em, in points.
    size: f64,
    color: Color = .black,
};

pub const Stroke = struct {
    width: f64 = 0.5,
    color: Color = .black,
    /// Lengths of a dash and the gap behind it.
    dash: ?[2]f64 = null,
};

/// Pixels row by row from the top, no padding between rows, 8 bits a channel.
pub const Image = struct {
    width: u32,
    height: u32,
    pixels: union(enum) {
        gray: []const u8,
        rgb: []const u8,
        /// Alpha last, not multiplied into the colours.
        rgba: []const u8,
    },
};

const Font = struct {
    font: fontsubset.Font,
    used: fontsubset.GlyphSet,
    /// The character each glyph of the subset stands for; 0 for none.
    chars: std.ArrayList(u21),
    /// A text names it, if only with characters it lacks.
    named: bool = false,
};

const Bookmark = struct { level: u8, title: []u8, page: u32, y: f64 };

const id_catalog = 1;
const id_pages = 2;
const id_resources = 3;
const id_info = 4;

pub const Document = struct {
    gpa: Allocator,
    out: *Writer,
    opts: Options,
    /// Bytes written so far.
    pos: u64 = 0,
    hash: std.crypto.hash.sha2.Sha256 = .init(.{}),
    /// Where object `i + 1` starts; 0 while it is not written.
    offsets: std.ArrayList(u64) = .empty,
    /// One object, before it goes out.
    scratch: Writer.Allocating,
    window: []u8,
    fonts: std.ArrayList(Font) = .empty,
    images: std.ArrayList(u32) = .empty,
    pages: std.ArrayList(u32) = .empty,
    bookmarks: std.ArrayList(Bookmark) = .empty,

    /// Starts the document. `out` and the strings of `opts` must outlive it.
    /// A call refused for what it was given (any error but `OutOfMemory` and
    /// `WriteFailed`) leaves the document as it was; after those two, or an
    /// error of `finish`, it is good only for `deinit`.
    pub fn init(gpa: Allocator, out: *Writer, opts: Options) Error!Document {
        for ([_][]const u8{ opts.title, opts.author, opts.subject, opts.creator, opts.language }) |s|
            if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
        if (opts.created) |c| if (!c.valid()) return error.BadNumber;
        const window = try gpa.alloc(u8, if (opts.compress) std.compress.flate.max_window_len else 0);
        errdefer gpa.free(window);
        var d: Document = .{
            .gpa = gpa,
            .out = out,
            .opts = opts,
            // the compressor wants a buffer to start with
            .scratch = try .initCapacity(gpa, 4096),
            .window = window,
        };
        errdefer d.scratch.deinit();
        errdefer d.offsets.deinit(gpa);
        for (0..id_info) |_| _ = try d.newId();
        // bytes past 0x7f in the second line tell programs the file is binary
        try d.emit("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");
        return d;
    }

    pub fn deinit(d: *Document) void {
        const gpa = d.gpa;
        for (d.fonts.items) |*f| {
            f.used.deinit(gpa);
            f.chars.deinit(gpa);
        }
        d.fonts.deinit(gpa);
        for (d.bookmarks.items) |b| gpa.free(b.title);
        d.bookmarks.deinit(gpa);
        d.images.deinit(gpa);
        d.pages.deinit(gpa);
        d.offsets.deinit(gpa);
        d.scratch.deinit();
        gpa.free(d.window);
        d.* = undefined;
    }

    /// Takes a TrueType font into the document; its bytes must outlive it.
    /// Only the glyphs used go into the file, nothing when no text names it.
    pub fn addFont(d: *Document, bytes: []const u8, face: u32) Error!FontId {
        const font: fontsubset.Font = try .parse(bytes, face);
        if (!font.embedding.allowsSubset()) return error.EmbeddingForbidden;
        try d.fonts.ensureUnusedCapacity(d.gpa, 1);
        var used: fontsubset.GlyphSet = try .init(d.gpa);
        errdefer used.deinit(d.gpa);
        var chars: std.ArrayList(u21) = .empty;
        try chars.append(d.gpa, 0);
        d.fonts.appendAssumeCapacity(.{ .font = font, .used = used, .chars = chars });
        return @fromBackingInt(@intCast(d.fonts.items.len - 1));
    }

    /// The font as read: its metrics, and whether it has a character.
    pub fn fontInfo(d: *const Document, id: FontId) *const fontsubset.Font {
        return &d.fonts.items[@backingInt(id)].font;
    }

    /// How wide the text will be, in points.
    pub fn textWidth(d: *const Document, style: TextStyle, text: []const u8) error{InvalidUtf8}!f64 {
        const f = d.fontInfo(style.font);
        var units: u64 = 0;
        var it = (try std.unicode.Utf8View.init(text)).iterator();
        while (it.nextCodepoint()) |cp| units += f.advance(f.glyph(cp) orelse 0);
        return @as(f64, @floatFromInt(units)) * style.size / @as(f64, @floatFromInt(f.units_per_em));
    }

    /// Writes an image into the document; it can be drawn any number of times.
    pub fn addImage(d: *Document, img: Image) Error!ImageId {
        const count = @as(u64, img.width) * img.height;
        const data: []const u8, const channels: u64 = switch (img.pixels) {
            .gray => |p| .{ p, 1 },
            .rgb => |p| .{ p, 3 },
            .rgba => |p| .{ p, 4 },
        };
        if (count == 0 or data.len != count *| channels) return error.BadImage;
        if (channels != 4) {
            const space = if (channels == 1) "/DeviceGray" else "/DeviceRGB";
            return d.imageObject(img.width, img.height, space, null, data, .deflate);
        }
        const n: usize = data.len / 4;
        const split = try d.gpa.alloc(u8, data.len);
        defer d.gpa.free(split);
        var opaque_all = true;
        for (0..n) |i| {
            split[i * 3 ..][0..3].* = data[i * 4 ..][0..3].*;
            split[n * 3 + i] = data[i * 4 + 3];
            opaque_all = opaque_all and data[i * 4 + 3] == 255;
        }
        var mask: ?u32 = null;
        if (!opaque_all) {
            const id = try d.imageObject(img.width, img.height, "/DeviceGray", null, split[n * 3 ..], .deflate);
            mask = d.images.pop().?; // it is drawn only through its image
            std.debug.assert(@backingInt(id) == d.images.items.len);
        }
        return d.imageObject(img.width, img.height, "/DeviceRGB", mask, split[0 .. n * 3], .deflate);
    }

    /// The same for a JPEG file, which goes in as it is.
    pub fn addJpeg(d: *Document, bytes: []const u8) Error!ImageId {
        const info = try jpegInfo(bytes);
        return d.imageObject(info.width, info.height, if (info.channels == 1) "/DeviceGray" else "/DeviceRGB", null, bytes, .jpeg);
    }

    /// Starts a page. Finish it with `Page.end` before the next one; a page
    /// freed without it is not in the document, nor are its bookmarks.
    pub fn addPage(d: *Document, size: Size) Error!Page {
        try checkNumbers(&.{ size.w, size.h });
        if (size.w <= 0 or size.h <= 0) return error.BadNumber;
        return .{ .doc = d, .size = size, .id = try d.newId(), .content = .init(d.gpa) };
    }

    /// Writes the fonts, the page tree and the table of objects, and flushes
    /// the writer. The document is complete then; only `deinit` may follow.
    pub fn finish(d: *Document) Error!void {
        const gpa = d.gpa;
        if (d.pages.items.len == 0) { // a document has at least a page
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.end();
        }
        const font_ids = try gpa.alloc(u32, d.fonts.items.len);
        defer gpa.free(font_ids);
        for (d.fonts.items, font_ids) |*f, *id| id.* = if (f.named) try d.writeFont(f) else 0;

        {
            const w = d.begin();
            try w.writeAll("<< /Font <<");
            for (font_ids, 0..) |id, i| if (id != 0) try w.print(" /F{d} {d} 0 R", .{ i, id });
            try w.writeAll(" >> /XObject <<");
            for (d.images.items, 0..) |id, i| try w.print(" /I{d} {d} 0 R", .{ i, id });
            try w.writeAll(" >> >>");
            try d.end(id_resources);
        }
        {
            const w = d.begin();
            try w.writeAll("<< /Type /Pages /Kids [");
            for (d.pages.items, 0..) |id, i| try w.print("{s}{d} 0 R", .{ if (i == 0) "" else " ", id });
            try w.print("] /Count {d} >>", .{d.pages.items.len});
            try d.end(id_pages);
        }
        const outline = try d.writeBookmarks();
        {
            const w = d.begin();
            try w.writeAll("<<");
            const o = &d.opts;
            for ([_]struct { []const u8, []const u8 }{
                .{ "Title", o.title }, .{ "Author", o.author }, .{ "Subject", o.subject }, .{ "Creator", o.creator },
            }) |e| if (e[1].len > 0) {
                try w.print(" /{s} ", .{e[0]});
                try writeString(w, e[1]);
            };
            if (o.created) |c| {
                try w.print(" /CreationDate (D:{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}", .{ c.year, c.month, c.day, c.hour, c.minute, c.second });
                if (c.offset) |off| {
                    const m = @abs(off);
                    if (m == 0) try w.writeByte('Z') else try w.print("{c}{d:0>2}'{d:0>2}'", .{ @as(u8, if (off < 0) '-' else '+'), m / 60, m % 60 });
                }
                try w.writeByte(')');
            }
            try w.writeAll(" >>");
            try d.end(id_info);
        }
        {
            const w = d.begin();
            try w.print("<< /Type /Catalog /Pages {d} 0 R", .{id_pages});
            if (outline) |id| try w.print(" /Outlines {d} 0 R /PageMode /UseOutlines", .{id});
            if (d.opts.language.len > 0) {
                try w.writeAll(" /Lang ");
                try writeString(w, d.opts.language);
            }
            if (d.opts.title.len > 0) try w.writeAll(" /ViewerPreferences << /DisplayDocTitle true >>");
            try w.writeAll(" >>");
            try d.end(id_catalog);
        }

        const table_at = d.pos;
        var h = d.hash;
        const digest = h.finalResult();
        const w = d.begin();
        try w.print("xref\n0 {d}\n0000000000 65535 f \n", .{d.offsets.items.len + 1});
        for (d.offsets.items) |off| {
            // a page that was not ended left its number free
            if (off == 0) try w.writeAll("0000000000 65535 f \n") else try w.print("{d:0>10} 00000 n \n", .{off});
        }
        try w.print("trailer\n<< /Size {d} /Root {d} 0 R /Info {d} 0 R /ID [<{x}> <{x}>] >>\nstartxref\n{d}\n%%EOF\n", .{
            d.offsets.items.len + 1, id_catalog, id_info, digest[0..16], digest[0..16], table_at,
        });
        try d.emit(d.scratch.written());
        try d.out.flush();
    }

    // ── objects ─────────────────────────────────────────────────────────────

    fn newId(d: *Document) Error!u32 {
        try d.offsets.append(d.gpa, 0);
        return @intCast(d.offsets.items.len);
    }

    fn emit(d: *Document, bytes: []const u8) Error!void {
        try d.out.writeAll(bytes);
        d.hash.update(bytes);
        d.pos += bytes.len;
    }

    /// Empties the scratch buffer for one object's text.
    fn begin(d: *Document) *Writer {
        d.scratch.clearRetainingCapacity();
        return &d.scratch.writer;
    }

    /// Writes the scratch buffer as object `id`.
    fn end(d: *Document, id: u32) Error!void {
        std.debug.assert(d.offsets.items[id - 1] == 0);
        d.offsets.items[id - 1] = d.pos;
        var buf: [32]u8 = undefined;
        try d.emit(std.mem.print(&buf, "{d} 0 obj\n", .{id}) catch unreachable);
        try d.emit(d.scratch.written());
        try d.emit("\nendobj\n");
    }

    const Filter = enum { deflate, jpeg };

    /// Writes a stream object. `dict` is the inside of its dictionary without
    /// the length and the filter.
    fn writeStream(d: *Document, id: u32, dict: []const u8, data: []const u8, filter: Filter) Error!void {
        var filter_name: []const u8 = "";
        var body = data;
        switch (filter) {
            .jpeg => filter_name = " /Filter /DCTDecode",
            .deflate => if (d.opts.compress) {
                d.scratch.clearRetainingCapacity();
                const w = &d.scratch.writer;
                var c = try std.compress.flate.Compress.init(w, d.window, .zlib, .default);
                try c.writer.writeAll(data);
                try c.finish();
                filter_name = " /Filter /FlateDecode";
                body = d.scratch.written();
            },
        }
        std.debug.assert(d.offsets.items[id - 1] == 0);
        d.offsets.items[id - 1] = d.pos;
        var buf: [32]u8 = undefined;
        try d.emit(std.mem.print(&buf, "{d} 0 obj\n<< ", .{id}) catch unreachable);
        try d.emit(dict);
        var buf2: [64]u8 = undefined;
        try d.emit(std.mem.print(&buf2, " /Length {d}{s} >>\nstream\n", .{ body.len, filter_name }) catch unreachable);
        try d.emit(body);
        try d.emit("\nendstream\nendobj\n");
    }

    fn imageObject(d: *Document, width: u32, height: u32, space: []const u8, mask: ?u32, data: []const u8, filter: Filter) Error!ImageId {
        try d.images.ensureUnusedCapacity(d.gpa, 1);
        const id = try d.newId();
        var buf: [256]u8 = undefined;
        var w: Writer = .fixed(&buf);
        w.print("/Type /XObject /Subtype /Image /Width {d} /Height {d} /ColorSpace {s} /BitsPerComponent 8", .{ width, height, space }) catch unreachable;
        if (mask) |m| w.print(" /SMask {d} 0 R", .{m}) catch unreachable;
        try d.writeStream(id, w.buffered(), data, filter);
        d.images.appendAssumeCapacity(id);
        return @fromBackingInt(@intCast(d.images.items.len - 1));
    }

    fn writeFont(d: *Document, f: *Font) Error!u32 {
        const gpa = d.gpa;
        const font = &f.font;
        const program = try fontsubset.subset(gpa, font, &f.used, .{ .hinting = d.opts.hinting });
        defer gpa.free(program);

        // "ABCDEF+Name": the letters tell two subsets of one font apart
        var name_buf: [7 + 63 * 3]u8 = undefined;
        var nw: Writer = .fixed(&name_buf);
        var h = std.hash.Wyhash.hash(0, program);
        for (0..6) |_| {
            nw.writeByte('A' + @as(u8, @intCast(h % 26))) catch unreachable;
            h /= 26;
        }
        nw.writeByte('+') catch unreachable;
        var ps_buf: [63]u8 = undefined;
        for (font.postscriptName(&ps_buf) orelse "Font") |c| {
            if (c == '#') nw.writeAll("#23") catch unreachable else nw.writeByte(c) catch unreachable;
        }
        const name = nw.buffered();

        const file_id = try d.newId();
        var len_buf: [32]u8 = undefined;
        try d.writeStream(file_id, std.mem.print(&len_buf, "/Length1 {d}", .{program.len}) catch unreachable, program, .deflate);

        const descriptor_id = try d.newId();
        const mille = struct {
            fn of(units: i32, upem: u16) f64 {
                return @as(f64, @floatFromInt(units)) * 1000 / @as(f64, @floatFromInt(upem));
            }
        }.of;
        const upem = font.units_per_em;
        {
            const w = d.begin();
            // 4: not one of the standard Latin character sets
            const flags: u32 = 4 | @as(u32, @intFromBool(font.fixed_pitch)) | (if (font.italic_angle != 0) @as(u32, 64) else 0);
            try w.print("<< /Type /FontDescriptor /FontName /{s} /Flags {d} /FontBBox [", .{ name, flags });
            for (font.bbox, 0..) |v, i| {
                if (i > 0) try w.writeByte(' ');
                try writeNumber(w, mille(v, upem));
            }
            try w.writeAll("] /ItalicAngle ");
            try writeNumber(w, font.italic_angle);
            try w.writeAll(" /Ascent ");
            try writeNumber(w, mille(font.ascent, upem));
            try w.writeAll(" /Descent ");
            try writeNumber(w, mille(font.descent, upem));
            try w.writeAll(" /CapHeight ");
            try writeNumber(w, mille(font.cap_height orelse font.ascent, upem));
            // the width of a stem is not in the font: a guess by the weight,
            // used only where the font program cannot be
            try w.print(" /StemV {d} /FontFile2 {d} 0 R >>", .{ @as(u32, font.weight) / 5, file_id });
            try d.end(descriptor_id);
        }
        const cid_id = try d.newId();
        {
            const w = d.begin();
            try w.print("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{s} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {d} 0 R /CIDToGIDMap /Identity /DW 1000 /W [0 [", .{ name, descriptor_id });
            for (f.used.glyphs(), 0..) |gid, i| {
                if (i > 0) try w.writeByte(' ');
                try writeNumber(w, mille(font.advance(gid), upem));
            }
            try w.writeAll("]] >>");
            try d.end(cid_id);
        }
        const unicode_id = try d.newId();
        {
            var map: Writer.Allocating = .init(gpa);
            defer map.deinit();
            try writeToUnicode(&map.writer, f.chars.items);
            try d.writeStream(unicode_id, "/Type /CMap /CMapName /Adobe-Identity-UCS", map.written(), .deflate);
        }
        const id = try d.newId();
        const w = d.begin();
        try w.print("<< /Type /Font /Subtype /Type0 /BaseFont /{s} /Encoding /Identity-H /DescendantFonts [{d} 0 R] /ToUnicode {d} 0 R >>", .{ name, cid_id, unicode_id });
        try d.end(id);
        return id;
    }

    /// The tree of bookmarks; null without any.
    fn writeBookmarks(d: *Document) Error!?u32 {
        const list = d.bookmarks.items;
        if (list.len == 0) return null;
        const Node = struct { parent: u32 = 0, prev: u32 = 0, next: u32 = 0, first: u32 = 0, last: u32 = 0, below: u32 = 0 };
        // node 0 is the root; a bookmark's node is its index + 1
        const nodes = try d.gpa.alloc(Node, list.len + 1);
        defer d.gpa.free(nodes);
        @memset(nodes, .{});
        // the last node at each depth, the root at 0
        var path: [256]u32 = @splat(0);
        var depth: usize = 0;
        for (list, 1..) |b, n| {
            const i: u32 = @intCast(n);
            depth = @min(@as(usize, b.level), depth) + 1; // never more than one level down
            const parent = path[depth - 1];
            path[depth] = i;
            nodes[i].parent = parent;
            nodes[i].prev = nodes[parent].last;
            if (nodes[parent].last != 0) nodes[nodes[parent].last].next = i else nodes[parent].first = i;
            nodes[parent].last = i;
        }
        var k = list.len;
        while (k > 0) : (k -= 1) nodes[nodes[k].parent].below += nodes[k].below + 1;

        const base = try d.newId();
        for (list) |_| _ = try d.newId();
        for (nodes, 0..) |n, i| {
            const w = d.begin();
            if (i == 0) {
                try w.print("<< /Type /Outlines /First {d} 0 R /Last {d} 0 R /Count {d} >>", .{ base + n.first, base + n.last, n.below });
            } else {
                const b = list[i - 1];
                try w.writeAll("<< /Title ");
                try writeString(w, b.title);
                try w.print(" /Parent {d} 0 R", .{base + n.parent});
                if (n.prev != 0) try w.print(" /Prev {d} 0 R", .{base + n.prev});
                if (n.next != 0) try w.print(" /Next {d} 0 R", .{base + n.next});
                if (n.first != 0) try w.print(" /First {d} 0 R /Last {d} 0 R /Count {d}", .{ base + n.first, base + n.last, n.below });
                try w.print(" /Dest [{d} 0 R /XYZ null ", .{b.page});
                try writeNumber(w, b.y);
                try w.writeAll(" null] >>");
            }
            try d.end(base + @as(u32, @intCast(i)));
        }
        return base;
    }
};

/// One page being written. `end` puts it into the document; `deinit` frees it
/// in either case.
pub const Page = struct {
    doc: *Document,
    size: Size,
    id: u32,
    content: Writer.Allocating,
    links: std.ArrayList(u32) = .empty,
    clips: u32 = 0,

    pub fn deinit(p: *Page) void {
        const d = p.doc;
        if (d.offsets.items[p.id - 1] == 0) while (d.bookmarks.getLastOrNull()) |b| {
            if (b.page != p.id) break;
            d.gpa.free(b.title);
            _ = d.bookmarks.pop();
        };
        p.content.deinit();
        p.links.deinit(p.doc.gpa);
        p.* = undefined;
    }

    /// Text on one line: its left end at `x`, its baseline at `y`. A
    /// character the font lacks is drawn as the font's "missing" box; ask
    /// `Document.fontInfo` first. Line breaks are the caller's.
    pub fn text(p: *Page, style: TextStyle, x: f64, y: f64, s: []const u8) Error!void {
        try checkNumbers(&.{ style.size, x, y });
        const d = p.doc;
        const f = &d.fonts.items[@backingInt(style.font)];
        var it = (try std.unicode.Utf8View.init(s)).iterator();
        if (s.len == 0) return;
        f.named = true;
        const w = &p.content.writer;
        try writeColor(w, style.color, false);
        try w.print(" BT /F{d} ", .{@backingInt(style.font)});
        try writeNumbers(w, &.{style.size});
        try w.writeAll("Tf ");
        try writeNumbers(w, &.{ x, p.size.h - y });
        try w.writeAll("Td <");
        while (it.nextCodepoint()) |cp| {
            const gid = f.font.glyph(cp) orelse 0;
            try f.chars.ensureUnusedCapacity(d.gpa, 1);
            const id = try f.used.add(d.gpa, gid);
            // two characters can share a glyph (a space and a no-break
            // space): copied text gets the one met first
            if (id == f.chars.items.len) f.chars.appendAssumeCapacity(cp);
            try w.print("{x:0>4}", .{id});
        }
        try w.writeAll("> Tj ET\n");
    }

    pub fn line(p: *Page, x1: f64, y1: f64, x2: f64, y2: f64, stroke: Stroke) Error!void {
        try checkNumbers(&.{ x1, y1, x2, y2 });
        try checkStroke(stroke);
        const w = &p.content.writer;
        try p.beginStroke(stroke);
        try writeNumbers(w, &.{ x1, p.size.h - y1 });
        try w.writeAll("m ");
        try writeNumbers(w, &.{ x2, p.size.h - y2 });
        try w.writeAll("l S\n");
        if (stroke.dash != null) try w.writeAll("[] 0 d\n");
    }

    /// The outline of a rectangle; half the stroke lies outside of it.
    pub fn strokeRect(p: *Page, r: Rect, stroke: Stroke) Error!void {
        try checkRect(r);
        try checkStroke(stroke);
        try p.beginStroke(stroke);
        try p.rectPath(r);
        try p.content.writer.writeAll("S\n");
        if (stroke.dash != null) try p.content.writer.writeAll("[] 0 d\n");
    }

    pub fn fillRect(p: *Page, r: Rect, color: Color) Error!void {
        return p.fillRects(&.{r}, color);
    }

    /// Rectangles filled as one shape: no hairlines between neighbours, which
    /// matters for bar codes.
    pub fn fillRects(p: *Page, rects: []const Rect, color: Color) Error!void {
        if (rects.len == 0) return;
        for (rects) |r| try checkRect(r);
        const w = &p.content.writer;
        try writeColor(w, color, false);
        try w.writeByte(' ');
        for (rects) |r| try p.rectPath(r);
        try w.writeAll("f\n");
    }

    pub fn image(p: *Page, id: ImageId, r: Rect) Error!void {
        try checkRect(r);
        const w = &p.content.writer;
        try w.writeAll("q ");
        try writeNumbers(w, &.{ r.w, 0, 0, r.h, r.x, p.size.h - r.y - r.h });
        try w.print("cm /I{d} Do Q\n", .{@backingInt(id)});
    }

    /// What follows is drawn only inside the rectangle (and inside those
    /// already pushed) until `popClip`.
    pub fn pushClip(p: *Page, r: Rect) Error!void {
        try checkRect(r);
        try p.content.writer.writeAll("q ");
        try p.rectPath(r);
        try p.content.writer.writeAll("W n\n");
        p.clips += 1;
    }

    pub fn popClip(p: *Page) Error!void {
        if (p.clips == 0) return error.NoClip;
        p.clips -= 1;
        try p.content.writer.writeAll("Q\n");
    }

    /// Opens the address when the rectangle is clicked. Bytes an address cannot
    /// have (spaces, controls, anything past ASCII) are percent-coded.
    pub fn link(p: *Page, r: Rect, uri: []const u8) Error!void {
        try checkRect(r);
        const d = p.doc;
        try p.links.ensureUnusedCapacity(d.gpa, 1);
        const id = try d.newId();
        const w = d.begin();
        try w.writeAll("<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [");
        try writeNumbers(w, &.{ r.x, p.size.h - r.y - r.h, r.x + r.w, p.size.h - r.y });
        try w.writeAll("] /A << /S /URI /URI ");
        try w.writeByte('(');
        for (uri) |c| switch (c) {
            '(', ')', '\\' => try w.writeAll(&.{ '\\', c }),
            '!'...'\'', '*'...'[', ']'...'~' => try w.writeByte(c),
            else => try w.print("%{X:0>2}", .{c}),
        };
        try w.writeByte(')');
        try w.writeAll(" >> >>");
        try d.end(id);
        p.links.appendAssumeCapacity(id);
    }

    /// A bookmark that goes to this height of the page. Level 0 is the
    /// outermost; a level that skips some counts as the next one down.
    pub fn bookmark(p: *Page, level: u8, title: []const u8, y: f64) Error!void {
        try checkNumbers(&.{y});
        if (!std.unicode.utf8ValidateSlice(title)) return error.InvalidUtf8;
        const d = p.doc;
        try d.bookmarks.ensureUnusedCapacity(d.gpa, 1);
        d.bookmarks.appendAssumeCapacity(.{ .level = @min(level, 254), .title = try d.gpa.dupe(u8, title), .page = p.id, .y = p.size.h - y });
    }

    /// Writes the page into the document.
    pub fn end(p: *Page) Error!void {
        const d = p.doc;
        while (p.clips > 0) try p.popClip();
        try d.pages.ensureUnusedCapacity(d.gpa, 1);
        const content_id = try d.newId();
        try d.writeStream(content_id, "", p.content.written(), .deflate);
        const w = d.begin();
        try w.print("<< /Type /Page /Parent {d} 0 R /MediaBox [0 0 ", .{id_pages});
        try writeNumbers(w, &.{ p.size.w, p.size.h });
        try w.print("] /Resources {d} 0 R /Contents {d} 0 R", .{ id_resources, content_id });
        if (p.links.items.len > 0) {
            try w.writeAll(" /Annots [");
            for (p.links.items) |id| try w.print("{d} 0 R ", .{id});
            try w.writeByte(']');
        }
        try w.writeAll(" >>");
        try d.end(p.id);
        d.pages.appendAssumeCapacity(p.id);
    }

    fn rectPath(p: *Page, r: Rect) Error!void {
        const w = &p.content.writer;
        try writeNumbers(w, &.{ r.x, p.size.h - r.y - r.h, r.w, r.h });
        try w.writeAll("re ");
    }

    fn beginStroke(p: *Page, s: Stroke) Error!void {
        const w = &p.content.writer;
        try writeColor(w, s.color, true);
        try w.writeByte(' ');
        try writeNumbers(w, &.{s.width});
        try w.writeAll("w ");
        if (s.dash) |dash| {
            try w.writeByte('[');
            try writeNumbers(w, &dash);
            try w.writeAll("] 0 d ");
        }
    }
};

// ── JPEG ────────────────────────────────────────────────────────────────────

pub const JpegInfo = struct { width: u32, height: u32, channels: u8 };

/// The size of a JPEG picture and its channels, 1 or 3.
pub fn jpegInfo(bytes: []const u8) error{BadImage}!JpegInfo {
    if (bytes.len < 4 or bytes[0] != 0xff or bytes[1] != 0xd8) return error.BadImage;
    var pos: usize = 2;
    while (pos + 4 <= bytes.len) {
        if (bytes[pos] != 0xff) return error.BadImage;
        const marker = bytes[pos + 1];
        if (marker == 0xff) { // filling between segments
            pos += 1;
            continue;
        }
        pos += 2;
        switch (marker) {
            0x01, 0xd0...0xd7 => continue, // no length behind them
            0xd9, 0xda => return error.BadImage, // the end, or pixels before a header
            else => {},
        }
        const len: usize = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        if (len < 2 or len > bytes.len - pos) return error.BadImage;
        switch (marker) {
            // lossless, hierarchical and arithmetic frames: not for DCTDecode
            0xc3, 0xc5...0xc7, 0xc9...0xcb, 0xcd...0xcf => return error.BadImage,
            0xc0...0xc2 => {
                if (len < 8) return error.BadImage;
                const s = bytes[pos + 2 ..];
                const info: JpegInfo = .{
                    .height = std.mem.readInt(u16, s[1..3], .big),
                    .width = std.mem.readInt(u16, s[3..5], .big),
                    .channels = s[5],
                };
                if (s[0] != 8 or info.width == 0 or info.height == 0 or (info.channels != 1 and info.channels != 3)) return error.BadImage;
                if (len != 8 + 3 * @as(usize, info.channels)) return error.BadImage; // three bytes for each
                return info;
            },
            else => pos += len,
        }
    }
    return error.BadImage;
}

// ── text of the file ────────────────────────────────────────────────────────

fn checkNumbers(values: []const f64) error{BadNumber}!void {
    for (values) |v| if (!(@abs(v) <= 1e9)) return error.BadNumber;
}

fn checkRect(r: Rect) error{BadNumber}!void {
    return checkNumbers(&.{ r.x, r.y, r.w, r.h });
}

fn checkStroke(s: Stroke) error{BadNumber}!void {
    try checkNumbers(&.{s.width});
    if (s.width < 0) return error.BadNumber;
    const dash = s.dash orelse return;
    try checkNumbers(&dash);
    // a dash of 0 as it is written would be one, too
    if (dash[0] < 0 or dash[1] < 0 or dash[0] + dash[1] < 0.001) return error.BadNumber;
}

/// At most four decimals, no exponent: PDF knows none. `v` is a number that
/// was checked, or a sum of up to three of them.
fn writeNumber(w: *Writer, v: f64) Error!void {
    const n: i64 = @intFromFloat(@round(v * 10000));
    const a = @abs(n);
    if (n < 0) try w.writeByte('-');
    try w.print("{d}", .{a / 10000});
    var rest = a % 10000;
    if (rest == 0) return;
    var digits: usize = 4;
    while (rest % 10 == 0) : (digits -= 1) rest /= 10;
    try w.writeByte('.');
    try w.print("{[v]d:0>[n]}", .{ .v = rest, .n = digits });
}

fn writeNumbers(w: *Writer, values: []const f64) Error!void {
    for (values) |v| {
        try writeNumber(w, v);
        try w.writeByte(' ');
    }
}

fn writeColor(w: *Writer, c: Color, stroke: bool) Error!void {
    const part = struct {
        fn of(v: u8) f64 {
            return @as(f64, @floatFromInt(v)) / 255;
        }
    }.of;
    if (c.r == c.g and c.g == c.b) {
        try writeNumbers(w, &.{part(c.r)});
        return w.writeAll(if (stroke) "G" else "g");
    }
    try writeNumbers(w, &.{ part(c.r), part(c.g), part(c.b) });
    try w.writeAll(if (stroke) "RG" else "rg");
}

/// A string for people: ASCII as it is, anything else in UTF-16.
fn writeString(w: *Writer, s: []const u8) Error!void {
    for (s) |c| {
        if (c >= 0x80) break;
    } else return writeBytes(w, s);
    try w.writeAll("<feff");
    var it = (try std.unicode.Utf8View.init(s)).iterator();
    while (it.nextCodepoint()) |cp| try writeUtf16(w, cp);
    try w.writeByte('>');
}

fn writeBytes(w: *Writer, s: []const u8) Error!void {
    try w.writeByte('(');
    for (s) |c| switch (c) {
        '(', ')', '\\' => {
            try w.writeByte('\\');
            try w.writeByte(c);
        },
        ' '...'\'', '*'...'[', ']'...'~' => try w.writeByte(c),
        else => try w.print("\\{o:0>3}", .{c}),
    };
    try w.writeByte(')');
}

fn writeUtf16(w: *Writer, cp: u21) Error!void {
    if (cp < 0x10000) return w.print("{x:0>4}", .{cp});
    const v = cp - 0x10000;
    try w.print("{x:0>4}{x:0>4}", .{ 0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff) });
}

/// Which character each glyph of the font stands for.
fn writeToUnicode(w: *Writer, chars: []const u21) Error!void {
    try w.writeAll(
        \\/CIDInit /ProcSet findresource begin
        \\12 dict begin
        \\begincmap
        \\/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
        \\/CMapName /Adobe-Identity-UCS def
        \\/CMapType 2 def
        \\1 begincodespacerange
        \\<0000> <ffff>
        \\endcodespacerange
        \\
    );
    var i: usize = 1; // glyph 0 stands for no character
    while (i < chars.len) {
        const n = @min(chars.len - i, 100); // the most a block may hold
        try w.print("{d} beginbfchar\n", .{n});
        for (chars[i..][0..n], i..) |cp, gid| {
            try w.print("<{x:0>4}> <", .{gid});
            try writeUtf16(w, cp);
            try w.writeAll(">\n");
        }
        try w.writeAll("endbfchar\n");
        i += n;
    }
    try w.writeAll("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
}

/// What the tests beside this file reach into; not part of the API.
pub const test_hooks = if (@import("builtin").is_test) struct {
    pub const number = writeNumber;
    pub const toUnicode = writeToUnicode;
} else struct {};

test {
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
}
