// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`PDFWRITE_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `pdfwrite-calls`).
//!
//! Any calls in any order, with numbers at their limits and text of any
//! bytes. Properties:
//!   - calls refused and pages given up leave the document whole: its table
//!     points at every object, every stream has its length and inflates;
//!   - a third of the documents use the CFF fixture, a font of the other embedding,
//!     and a sixth a font with kerning pairs; half the texts ask for kerning;
//!   - `q` and `Q` balance on every page;
//!   - every object, font and shading that is named exists;
//!   - a tagged document (a third of them, with tag calls among the rest):
//!     every drawing is inside one marked-content sequence, none nested, and
//!     the marked contents of each page are the kids the structure tree and
//!     the parent tree hold for it, pages given up included.
//! And any bytes as a JPEG: an `Error` or a size that is not zero.
//! And PNG files (valid ones, with every colour type and depth, and ones broken in a
//! chunk, a CRC, a length, the order, the size of the data): `addPng` gives
//! `BadImage` or an image, a valid file is never refused, and the document
//! stays whole either way.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const pdf = @import("root.zig");
const tests = @import("tests.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { refused, call_refused, whole, text, image, link, bookmark, clip, graphics, pages, jpeg_read, jpeg_refused, png_read, png_refused, png_clean, png_interlaced, png_animated, tagged, tag_open, tag_close, artifact, marked, untagged_refused, cff_font, pattern, pattern_filled, note, highlight, underline, strike_out, annot_tagged, annot_checked, sweep, free_text, free_text_framed, annot_line, annot_square, annot_circle, free_text_font_checked };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn number(src: anytype) f64 {
    const edges = [_]f64{ 0, -1, 1e9, -1e9, 1.0000001e9, 0.00005, std.math.inf(f64), std.math.nan(f64) };
    if (src.index(60) == 0) return edges[src.index(edges.len)];
    return @as(f64, @floatFromInt(src.value(u16))) / 64;
}

fn rect(src: anytype) pdf.Rect {
    return .{ .x = number(src), .y = number(src), .w = number(src), .h = number(src) };
}

fn text(src: anytype, buf: []u8) []const u8 {
    const pieces = [_][]const u8{ "A", "B", " ", "\u{1fa}", "\u{1f600}", "\u{416}", "(", "\\", "\n", "\x00", "\u{10ffff}" };
    var w: std.Io.Writer = .fixed(buf);
    for (0..src.index(8)) |_| w.writeAll(pieces[src.index(pieces.len)]) catch unreachable;
    if (src.index(50) == 0) w.writeByte(0xff) catch unreachable;
    return w.buffered();
}

fn pngChunk(list: *std.ArrayList(u8), gpa: std.mem.Allocator, kind: []const u8, data: []const u8, crc_ok: bool) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, @intCast(data.len), .big);
    try list.appendSlice(gpa, &b);
    try list.appendSlice(gpa, kind);
    try list.appendSlice(gpa, data);
    var crc: std.hash.Crc32 = .init();
    crc.update(kind);
    crc.update(data);
    std.mem.writeInt(u32, &b, crc.final() ^ @as(u32, if (crc_ok) 0 else 1), .big);
    try list.appendSlice(gpa, &b);
}

/// A zlib stream of stored blocks (no compression: the harness is about the chunks and the sizes).
fn pngStored(list: *std.ArrayList(u8), gpa: std.mem.Allocator, raw: []const u8) !void {
    try list.appendSlice(gpa, &.{ 0x78, 0x01 });
    var at: usize = 0;
    while (true) {
        const n = @min(raw.len - at, 65535);
        const last = at + n == raw.len;
        var hdr: [5]u8 = undefined;
        hdr[0] = @intFromBool(last);
        std.mem.writeInt(u16, hdr[1..3], @intCast(n), .little);
        std.mem.writeInt(u16, hdr[3..5], @intCast(~@as(u16, @intCast(n))), .little);
        try list.appendSlice(gpa, &hdr);
        try list.appendSlice(gpa, raw[at..][0..n]);
        at += n;
        if (last) break;
    }
    var a: [4]u8 = undefined;
    std.mem.writeInt(u32, &a, std.hash.Adler32.hash(raw), .big);
    try list.appendSlice(gpa, &a);
}

fn fuzzPng(src: anytype, gpa: std.mem.Allocator) !void {
    var clean = true;
    const ct = ([_]u8{ 0, 2, 3, 4, 6 })[src.index(5)];
    const depth = ([_]u8{ 1, 2, 4, 8, 16 })[src.index(5)];
    if (if (ct == 0) false else if (ct == 3) depth > 8 else depth < 8) clean = false;
    const w: u32 = 1 + @as(u32, @intCast(src.index(6)));
    const h: u32 = 1 + @as(u32, @intCast(src.index(6)));
    var ihdr_w = w;
    switch (src.index(40)) {
        0 => ihdr_w = 0,
        1 => ihdr_w = 16385,
        2 => ihdr_w = 0xffffffff,
        3 => ihdr_w = w + 1, // the data are for fewer columns
        else => {},
    }
    if (ihdr_w != w) clean = false;
    const channels: u32 = switch (ct) {
        0, 3 => 1,
        4 => 2,
        2 => 3,
        else => 4,
    };
    const il = src.index(3) == 0;
    if (il) mark(.png_interlaced);
    // Adam7 passes (start and step of x and y); a plain image is one pass.
    const adam: []const [4]u32 = if (il) &.{ .{ 0, 0, 8, 8 }, .{ 4, 0, 8, 8 }, .{ 0, 4, 4, 8 }, .{ 2, 0, 4, 4 }, .{ 0, 2, 2, 4 }, .{ 1, 0, 2, 2 }, .{ 0, 1, 1, 2 } } else &.{.{ 0, 0, 1, 1 }};
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(gpa);
    for (adam) |ps| {
        const pw = if (w > ps[0]) (w - ps[0] + ps[2] - 1) / ps[2] else 0;
        const ph = if (h > ps[1]) (h - ps[1] + ps[3] - 1) / ps[3] else 0;
        if (pw == 0 or ph == 0) continue;
        const rb = (pw * channels * depth + 7) / 8;
        for (0..ph) |_| {
            try raw.append(gpa, if (src.index(40) == 0) blk: {
                clean = false;
                break :blk src.value(u8);
            } else @intCast(src.index(5)));
            for (0..rb) |_| try raw.append(gpa, src.value(u8));
        }
    }
    switch (src.index(25)) {
        0 => { // one byte short
            clean = false;
            _ = raw.pop();
        },
        1 => { // one byte too many
            clean = false;
            try raw.append(gpa, 0);
        },
        else => {},
    }

    var png: std.ArrayList(u8) = .empty;
    defer png.deinit(gpa);
    try png.appendSlice(gpa, "\x89PNG\r\n\x1a\n");
    if (src.index(60) == 0) {
        clean = false;
        png.items[1] = 'p';
    }
    var hd: [13]u8 = undefined;
    std.mem.writeInt(u32, hd[0..4], ihdr_w, .big);
    std.mem.writeInt(u32, hd[4..8], h, .big);
    hd[8..13].* = .{ depth, ct, 0, 0, @intFromBool(il) };
    if (src.index(40) == 0) {
        clean = false;
        hd[9 + src.index(4)] = src.value(u8);
    }
    const crc_bad = src.index(60) == 0;
    if (crc_bad) clean = false;
    try pngChunk(&png, gpa, "IHDR", &hd, !crc_bad);
    if (src.index(4) == 0) try pngChunk(&png, gpa, "gAMA", "\x00\x00\xb1\x8f", true);
    switch (src.index(30)) {
        0 => { // a critical chunk nobody knows
            clean = false;
            try pngChunk(&png, gpa, "ZZZZ", "", true);
        },
        1, 2, 3 => { // an animation: still the default image
            mark(.png_animated);
            try pngChunk(&png, gpa, "acTL", "\x00\x00\x00\x02\x00\x00\x00\x00", true);
            try pngChunk(&png, gpa, "fcTL", &std.mem.zeroes([26]u8), true);
        },
        else => {},
    }
    var plte: [768]u8 = undefined;
    for (&plte) |*b| b.* = src.value(u8);
    const entries: usize = if (ct == 3 and depth <= 8) (if (src.index(30) == 0) 1 + src.index(@as(usize, 1) << @intCast(depth)) else @as(usize, 1) << @intCast(depth)) else 1 + src.index(256);
    if (ct == 3 and entries < (@as(usize, 1) << @intCast(@min(depth, 8)))) clean = false;
    if (ct == 3 or (ct != 0 and ct != 4 and src.index(3) == 0)) {
        var n = entries;
        if (src.index(30) == 0) { // not a multiple of three
            clean = false;
            n = n * 3 + 1;
        } else n *= 3;
        try pngChunk(&png, gpa, "PLTE", plte[0..@min(n, plte.len)], true);
    }
    if (ct == 0 or ct == 2 or ct == 3) if (src.index(3) == 0) {
        const len: usize = switch (ct) {
            0 => 2,
            2 => 6,
            else => src.index(entries + 1),
        };
        try pngChunk(&png, gpa, "tRNS", plte[0..len], true);
    };
    if (src.index(30) == 0) { // tRNS where it is not allowed or twice, or too long
        clean = false;
        try pngChunk(&png, gpa, "tRNS", plte[0..2], true);
    }
    var z: std.ArrayList(u8) = .empty;
    defer z.deinit(gpa);
    try pngStored(&z, gpa, raw.items);
    const parts = 1 + src.index(3);
    const step = (z.items.len + parts - 1) / parts;
    var at: usize = 0;
    var first = true;
    while (at < z.items.len) : (at += step) {
        if (!first and src.index(30) == 0) { // a chunk inside the run of IDAT
            clean = false;
            try pngChunk(&png, gpa, "tEXt", "k\x00v", true);
        }
        first = false;
        try pngChunk(&png, gpa, "IDAT", z.items[at..@min(z.items.len, at + step)], true);
    }
    if (src.index(4) == 0) { // a second frame behind the default image
        try pngChunk(&png, gpa, "fcTL", &std.mem.zeroes([26]u8), true);
        try pngChunk(&png, gpa, "fdAT", "\x00\x00\x00\x01\x12\x34", true);
    }
    if (src.index(40) != 0) try pngChunk(&png, gpa, "IEND", "", true) else clean = false;
    if (src.index(40) == 0) { // a flipped byte or a cut
        clean = false;
        if (src.index(2) == 0) png.items[src.index(png.items.len)] ^= @as(u8, 1) << @intCast(src.index(8)) else png.shrinkRetainingCapacity(src.index(png.items.len));
    }

    if (pdf.pngInfo(png.items)) |_| {} else |err| if (err != error.BadImage) return err;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{});
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    if (d.addPng(png.items)) |id| {
        mark(.png_read);
        if (clean) mark(.png_clean);
        try p.image(id, .{ .x = 10, .y = 10, .w = 50, .h = 50 });
    } else |err| switch (err) {
        error.BadImage => {
            mark(.png_refused);
            if (clean) return error.ValidPngRefused;
        },
        else => return err,
    }
    try p.end();
    try d.finish();
    const f: tests.File = try .read(gpa, out.written());
    defer f.deinit(gpa);
    for (1..f.offsets.len) |id| {
        if (f.offsets[id] == 0) continue;
        if (std.mem.find(u8, f.object(id), "/Length ") != null) gpa.free(try f.stream(gpa, id));
    }
}

pub fn fuzzCalls(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var jpeg: [40]u8 = undefined;
    const marks = [_]u8{ 0xff, 0xd8, 0xc0, 0xc2, 0xda, 0, 1, 3, 8, 17 };
    for (&jpeg) |*b| b.* = if (src.index(3) == 0) src.value(u8) else marks[src.index(marks.len)];
    if (src.index(4) != 0) jpeg[0..4].* = .{ 0xff, 0xd8, 0xff, 0xc0 };
    if (src.index(2) == 0) { // a frame header, nearly always right
        jpeg[4..7].* = .{ 0, 17, 8 };
        jpeg[11] = if (src.index(2) == 0) 1 else 3;
    }
    if (pdf.jpegInfo(jpeg[0..src.index(jpeg.len + 1)])) |i| {
        mark(.jpeg_read);
        if (i.width == 0 or i.height == 0 or (i.channels != 1 and i.channels != 3)) return error.JpegWithoutSize;
    } else |_| mark(.jpeg_refused);

    try fuzzPng(src, gpa);

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    draw(src, gpa, &out.writer) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return err,
        error.BadNumber, error.InvalidUtf8 => return mark(.refused), // of `init` or `addPage`
        else => return err,
    };
    mark(.whole);

    const f: tests.File = try .read(gpa, out.written());
    defer f.deinit(gpa);
    for (1..f.offsets.len) |id| {
        if (f.offsets[id] == 0) continue; // the number of a page given up
        const o = f.object(id);
        if (std.mem.find(u8, o, "/Length ") != null) {
            const stream = try f.stream(gpa, id);
            defer gpa.free(stream);
            // a pattern's cell keeps its q and Q balanced as a page does, and has no marked content
            if (std.mem.find(u8, o, "/PatternType 1") != null) {
                var depth: i32 = 0;
                var toks = std.mem.tokenizeAny(u8, stream, " \n");
                while (toks.next()) |t| {
                    if (std.mem.eql(u8, t, "q")) depth += 1;
                    if (std.mem.eql(u8, t, "Q")) depth -= 1;
                    if (depth < 0) return error.StateNotBalanced;
                    if (std.mem.eql(u8, t, "BDC") or std.mem.eql(u8, t, "BMC")) return error.MarkedContentInACell;
                }
                if (depth != 0) return error.StateNotBalanced;
            }
        }
        // an annotation that is not a link has the print flag and an appearance that is a form
        if (std.mem.startsWith(u8, o, "<< /Type /Annot /Subtype /") and !std.mem.startsWith(u8, o[26..], "Link")) {
            const flag = std.mem.find(u8, o, " /F ") orelse return error.AnnotationWithoutFlags;
            const bits = try std.fmt.parseInt(u8, std.mem.sliceTo(o[flag + 4 ..], ' '), 10);
            if (bits & 4 == 0 or bits & (1 | 2 | 32) != 0) return error.AnnotationNotPrintable;
            const ap = try f.ref(id, "/AP << /N ");
            if (std.mem.find(u8, f.object(ap), "/Subtype /Form /BBox [") == null) return error.AppearanceIsNoForm;
            mark(.annot_checked);
            if (std.mem.startsWith(u8, o[26..], "FreeText")) {
                // the /DA names a font that the AcroForm's /DR holds
                const da = std.mem.sliceTo(try f.after(id, "/DA (/"), ' ');
                var want: [24]u8 = undefined;
                const key = try std.mem.print(&want, " /{s} ", .{da});
                const cat = f.object(1);
                const dr = std.mem.find(u8, cat, "/AcroForm << /Fields [] /DR << /Font <<") orelse return error.FreeTextWithoutAcroForm;
                if (std.mem.find(u8, cat[dr..], key) == null) return error.DaFontNotInDr;
                mark(.free_text_font_checked);
            }
        }
        // "n 0 R": the object must be there
        var rest = o;
        while (std.mem.find(u8, rest, " 0 R")) |at| : (rest = rest[at + 4 ..]) {
            var from = at;
            while (from > 0 and std.ascii.isDigit(rest[from - 1])) from -= 1;
            if (from == at) continue; // inside a string
            const n = std.fmt.parseInt(usize, rest[from..at], 10) catch continue;
            if (n == 0 or n >= f.offsets.len or f.offsets[n] == 0) return error.NamesAnObjectThatIsNot;
        }
    }
    const ids = try f.pageIds(gpa);
    defer gpa.free(ids);
    const tagged = std.mem.find(u8, f.object(1), "/StructTreeRoot ") != null;
    if (tagged) mark(.tagged);
    for (0..ids.len) |i| {
        const c = try f.page(gpa, i);
        defer gpa.free(c);
        var depth: i32 = 0;
        var it = std.mem.tokenizeAny(u8, c, " \n");
        while (it.next()) |t| {
            if (std.mem.eql(u8, t, "q")) depth += 1;
            if (std.mem.eql(u8, t, "Q")) depth -= 1;
            if (depth < 0) return error.StateNotBalanced;
        }
        if (depth != 0) return error.StateNotBalanced;
        if (tagged) try checkMarked(f, ids[i], c);
        if (std.mem.count(u8, c, " BT ") != std.mem.count(u8, c, " ET\n")) return error.TextNotBalanced;
        if (std.mem.find(u8, c, "/Sh0 ") != null and std.mem.find(u8, f.object(3), "/Sh0 ") == null) return error.NamesAShadingThatIsNot;
        if (std.mem.find(u8, c, "/F0 ") != null and std.mem.find(u8, f.object(3), "/F0 ") == null) return error.NamesAFontThatIsNot;
    }
}

/// What the marked content of a tagged page must be: sequences that are
/// opened and closed, none inside another, text only inside one; and as many
/// as the structure tree and the parent tree hold for the page.
fn checkMarked(f: tests.File, page: usize, c: []const u8) !void {
    var open = false;
    var mcids: usize = 0;
    var it = std.mem.tokenizeAny(u8, c, " \n");
    while (it.next()) |tok| {
        if (std.mem.eql(u8, tok, "BDC") or std.mem.eql(u8, tok, "BMC")) {
            if (open) return error.MarkedContentNested;
            open = true;
            mark(.marked);
        } else if (std.mem.eql(u8, tok, "EMC")) {
            if (!open) return error.MarkedContentNotOpen;
            open = false;
        } else if (std.mem.eql(u8, tok, "BT") or std.mem.eql(u8, tok, "Do") or std.mem.eql(u8, tok, "sh") or std.mem.eql(u8, tok, "S") or std.mem.eql(u8, tok, "f")) {
            if (!open) return error.PaintedOutsideMarkedContent;
        } else if (std.mem.eql(u8, tok, "/MCID")) mcids += 1;
    }
    if (open) return error.MarkedContentNotClosed;
    // the kids the structure tree holds for the page
    const root = try f.ref(1, "/StructTreeRoot ");
    var needle_buf: [48]u8 = undefined;
    const needle = try std.mem.print(&needle_buf, "<< /Type /MCR /Pg {d} 0 R /MCID ", .{page});
    var kids: usize = 0;
    for (root + 2..f.offsets.len) |id| {
        if (f.offsets[id] == 0) continue;
        const o = f.object(id);
        if (!std.mem.startsWith(u8, o, "<< /Type /StructElem")) break;
        kids += std.mem.count(u8, o, needle);
    }
    if (kids != mcids) return error.StructureAndContentDisagree;
    // and the parent tree's array for it
    const o = f.object(page);
    const at = std.mem.find(u8, o, "/StructParents ") orelse return if (mcids == 0) {} else error.NoStructParents;
    const key = std.mem.sliceTo(o[at + 15 ..], ' ');
    const nums = f.object(root + 1);
    var key_buf: [24]u8 = undefined;
    const from = std.mem.find(u8, nums, try std.mem.print(&key_buf, " {s} [", .{key})) orelse
        std.mem.find(u8, nums, try std.mem.print(&key_buf, "[{s} [", .{key})) orelse return error.NoParentTreeEntry;
    const arr = std.mem.sliceTo(nums[from + key.len + 3 ..], ']');
    if (std.mem.count(u8, arr, " 0 R") != mcids) return error.ParentTreeAndContentDisagree;
}

fn draw(src: anytype, gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
    var buf: [64]u8 = undefined;
    var title: [64]u8 = undefined;
    const tagged = src.index(3) == 0;
    var d: pdf.Document = try .init(gpa, w, .{
        .title = text(src, &title),
        .compress = src.index(2) == 0,
        .hinting = src.index(2) == 0,
        .tagged = tagged,
        .language = if (tagged) "en" else "",
    });
    defer d.deinit();
    // a third of the documents carry the CFF font: its own embedding path
    const cff = src.index(3) == 0;
    if (cff) mark(.cff_font);
    const paired = !cff and src.index(4) == 0;
    const font = try d.addFont(if (cff) tests.fixture_cff else if (paired) tests.fixture_kern else tests.fixture, 0);
    var image: ?pdf.ImageId = null;
    var shading: ?pdf.ShadingId = null;
    for (0..src.index(4)) |_| {
        var p = try d.addPage(.{ .w = 100 + number(src), .h = 100 });
        defer p.deinit();
        if (tagged and src.index(2) == 0) p.tagOpen(.p, .{}) catch |err| try refused(err);
        for (0..src.index(12)) |_| call(src, &d, &p, font, &image, &shading, &buf) catch |err| try refused(err);
        if (src.index(10) == 0) continue; // a page given up
        try p.end();
        mark(.pages);
    }
    try d.finish();
}

fn call(src: anytype, d: *pdf.Document, p: *pdf.Page, font: pdf.FontId, image: *?pdf.ImageId, shading: *?pdf.ShadingId, buf: []u8) !void {
    switch (src.index(23)) {
        0, 1 => {
            try p.text(.{ .font = font, .size = number(src), .kerning = src.index(2) == 0 }, number(src), number(src), text(src, buf));
            mark(.text);
        },
        2 => try p.line(number(src), number(src), number(src), number(src), .{ .width = number(src), .dash = if (src.index(2) == 0) .{ number(src), number(src) } else null }),
        3 => try p.fillRects(&.{ rect(src), rect(src) }, .{ .r = src.value(u8) }),
        4 => try p.strokeRect(rect(src), .{}),
        5 => {
            try p.pushClip(rect(src));
            mark(.clip);
        },
        6 => try p.popClip(),
        7 => {
            var pixels: [16]u8 = undefined;
            for (&pixels) |*b| b.* = src.value(u8);
            if (image.* == null) image.* = try d.addImage(.{ .width = 2, .height = @intCast(1 + src.index(2)), .pixels = .{ .rgba = pixels[0..if (src.index(8) == 0) 8 else 16] } });
            try p.image(image.*.?, rect(src));
            mark(.image);
        },
        8 => {
            try p.link(rect(src), text(src, buf));
            mark(.link);
        },
        9 => {
            try p.bookmark(src.value(u8) % 5, text(src, buf), number(src));
            mark(.bookmark);
        },
        10 => {
            try p.textRotated(.{ .font = font, .size = number(src), .kerning = src.index(2) == 0 }, number(src), number(src), number(src), text(src, buf));
            mark(.text);
        },
        11 => {
            var segs: [6]pdf.Segment = undefined;
            for (&segs) |*s| s.* = switch (src.index(6)) {
                0 => .{ .move = point(src) },
                1 => .{ .line = point(src) },
                2 => .{ .curve = .{ .c1 = point(src), .c2 = point(src), .to = point(src) } },
                3 => .{ .curve_v = .{ .c2 = point(src), .to = point(src) } },
                4 => .{ .curve_y = .{ .c1 = point(src), .to = point(src) } },
                else => .close,
            };
            if (src.index(4) != 0) segs[0] = .{ .move = point(src) };
            const style: pdf.PathStyle = .{
                .fill = if (src.index(2) == 0) .{ .g = src.value(u8) } else null,
                .stroke = if (src.index(2) == 0) .{ .width = number(src) } else null,
                .even_odd = src.index(2) == 0,
            };
            const n = src.index(segs.len + 1);
            if (src.index(5) == 0) try p.pushClipPath(segs[0..n], style.even_odd) else try p.path(segs[0..n], style);
            mark(.graphics);
        },
        12 => {
            const style: pdf.PathStyle = .{ .fill = .{ .r = src.value(u8) }, .stroke = if (src.index(2) == 0) .{} else null };
            switch (src.index(3)) {
                0 => try p.ellipse(rect(src), style),
                1 => try p.arc(number(src), number(src), number(src), number(src), number(src), if (src.index(3) == 0) number(src) else @as(f64, @floatFromInt(src.index(721))) - 360, style),
                else => try p.roundedRect(rect(src), number(src), style),
            }
            mark(.graphics);
        },
        14 => {
            try p.tagOpen(@fromBackingInt(@intCast(src.index(20))), .{
                .alt = if (src.index(3) == 0) "" else text(src, buf),
                .lang = if (src.index(4) == 0) "cs" else "",
                .scope = if (src.index(4) == 0) .column else null,
            });
            mark(.tag_open);
        },
        15 => {
            try p.tagClose();
            mark(.tag_close);
        },
        16 => {
            if (src.index(2) == 0) try p.artifactOpen(@fromBackingInt(@intCast(src.index(5)))) else try p.artifactClose();
            mark(.artifact);
        },
        17 => {
            // a tiling pattern: mostly sensible geometry, now and then a number at its limit
            const geo = struct {
                fn of(sr: anytype) f64 {
                    return if (sr.index(10) == 0) number(sr) else @floatFromInt(1 + sr.index(60));
                }
            }.of;
            var t = try d.beginPattern(.{
                .width = geo(src),
                .height = geo(src),
                .x_step = if (src.index(3) == 0) geo(src) else null,
                .y_step = if (src.index(3) == 0) geo(src) else null,
                .matrix = if (src.index(2) == 0) .{} else .{ .a = geo(src) / 8, .b = geo(src) / 8 - 3, .c = geo(src) / 8 - 3, .d = geo(src) / 8, .e = number(src), .f = number(src) },
            });
            defer t.deinit();
            mark(.pattern);
            const tp = &t.page;
            for (0..src.index(6)) |_| (switch (src.index(9)) {
                0 => tp.fillRect(rect(src), .{ .b = src.value(u8) }),
                1 => tp.ellipse(rect(src), .{ .fill = .{ .r = src.value(u8) }, .stroke = if (src.index(2) == 0) .{} else null }),
                2 => if (image.*) |im| tp.image(im, rect(src)) else {},
                3 => tp.pushClip(rect(src)),
                4 => tp.text(.{ .font = font, .size = number(src) }, number(src), number(src), text(src, buf)), // BadPattern
                5 => tp.link(rect(src), text(src, buf)), // BadPattern
                6 => tp.tagOpen(.p, .{}), // BadPattern
                7 => tp.pushGraphicsState(.{ .fill = @as(f64, @floatFromInt(src.index(11))) / 10 }),
                else => tp.line(number(src), number(src), number(src), number(src), .{ .width = number(src) }),
            }) catch |err| try refused(err);
            const id = try t.finish();
            if (src.index(10) == 0) {
                // a colour and a pattern together: refused
                try p.path(&.{ .{ .move = .{ .x = 0, .y = 0 } }, .{ .line = .{ .x = 5, .y = 5 } } }, .{ .fill = .black, .pattern = id });
            } else if (src.index(2) == 0) {
                try p.fillPattern(rect(src), id);
                mark(.pattern_filled);
            } else {
                var segs: [3]pdf.Segment = .{ .{ .move = point(src) }, .{ .line = point(src) }, .{ .line = point(src) } };
                if (src.index(8) == 0) segs[0] = .{ .line = point(src) };
                try p.path(&segs, .{ .pattern = id, .stroke = if (src.index(2) == 0) .{ .width = number(src) } else null, .even_odd = src.index(2) == 0 });
                mark(.pattern_filled);
            }
        },
        18, 19 => {
            // a text note or a markup, now and then inside an `annot` element of a tagged document
            const wrapped = d.opts.tagged and src.index(2) == 0;
            if (wrapped) p.tagOpen(.annot, .{ .alt = if (src.index(3) == 0) "" else text(src, buf) }) catch |err| try refused(err);
            defer if (wrapped) p.tagClose() catch {};
            const spec: pdf.AnnotSpec = .{
                .contents = text(src, buf),
                .author = if (src.index(3) == 0) "\u{416}" else "",
                .modified = if (src.index(4) == 0) .{ .year = src.value(u16), .month = src.value(u8), .day = src.value(u8) } else null,
                .color = if (src.index(2) == 0) .{ .r = src.value(u8) } else null,
            };
            if (src.index(2) == 0) {
                try p.note(point(src), @fromBackingInt(@intCast(src.index(6))), spec);
                mark(.note);
            } else {
                var rects: [3]pdf.Rect = undefined;
                for (&rects) |*r| r.* = if (src.index(8) == 0) rect(src) else .{ .x = number(src), .y = number(src), .w = 1 + @as(f64, @floatFromInt(src.index(50))), .h = 1 + @as(f64, @floatFromInt(src.index(20))) };
                const kind: pdf.MarkupKind = @fromBackingInt(@intCast(src.index(3)));
                try p.markup(kind, rects[0..src.index(4)], spec);
                switch (kind) {
                    .highlight => mark(.highlight),
                    .underline => mark(.underline),
                    .strike_out => mark(.strike_out),
                }
            }
            if (d.opts.tagged and wrapped) mark(.annot_tagged);
        },
        21, 22 => {
            // a free text, a line, a square or a circle, now and then inside an `annot` element of a tagged document
            const wrapped = d.opts.tagged and src.index(2) == 0;
            if (wrapped) p.tagOpen(.annot, .{ .alt = if (src.index(3) == 0) "" else text(src, buf) }) catch |err| try refused(err);
            defer if (wrapped) p.tagClose() catch {};
            const spec: pdf.AnnotSpec = .{
                .contents = text(src, buf),
                .author = if (src.index(3) == 0) "\u{416}" else "",
                .modified = if (src.index(4) == 0) .{ .year = src.value(u16), .month = src.value(u8), .day = src.value(u8) } else null,
            };
            // numbers at their limits now and then, else a box that can be made
            const box: pdf.Rect = if (src.index(8) == 0) rect(src) else .{ .x = number(src), .y = number(src), .w = 1 + @as(f64, @floatFromInt(src.index(80))), .h = 1 + @as(f64, @floatFromInt(src.index(40))) };
            const shape: pdf.ShapeStyle = .{
                .color = .{ .g = src.value(u8) },
                .width = if (src.index(8) == 0) number(src) else 0.5 + @as(f64, @floatFromInt(src.index(4))),
                .dash = if (src.index(3) == 0) .{ number(src), number(src) } else null,
                .fill = if (src.index(2) == 0) .{ .b = src.value(u8) } else null,
            };
            switch (src.index(4)) {
                0 => {
                    const framed = src.index(2) == 0;
                    try p.freeText(box, text(src, buf), .{
                        .font = if (src.index(8) == 0) @fromBackingInt(@intCast(src.index(3))) else font,
                        .size = if (src.index(8) == 0) number(src) else 4 + @as(f64, @floatFromInt(src.index(20))),
                        .color = .{ .r = src.value(u8) },
                        .border = if (framed) .{ .b = src.value(u8) } else null,
                        .border_width = if (src.index(8) == 0) number(src) else 0.5 + @as(f64, @floatFromInt(src.index(3))),
                        .fill = if (src.index(2) == 0) .{ .g = src.value(u8) } else null,
                    }, spec);
                    mark(.free_text);
                    if (framed) mark(.free_text_framed);
                },
                1 => {
                    try p.annotLine(point(src), point(src), shape, spec);
                    mark(.annot_line);
                },
                2 => {
                    try p.annotSquare(box, shape, spec);
                    mark(.annot_square);
                },
                else => {
                    try p.annotCircle(box, shape, spec);
                    mark(.annot_circle);
                },
            }
            if (d.opts.tagged and wrapped) mark(.annot_tagged);
        },
        else => {
            const stops = [_]pdf.Stop{
                .{ .offset = if (src.index(8) == 0) number(src) else 0, .color = .{ .r = src.value(u8) } },
                .{ .offset = if (src.index(8) == 0) number(src) else 0.5, .color = .{ .g = src.value(u8) } },
                .{ .offset = if (src.index(8) == 0) number(src) else 1, .color = .{ .b = src.value(u8) } },
            };
            const s = stops[0 .. 2 + src.index(2)];
            if (shading.* == null or src.index(3) == 0) {
                const kind = src.index(3);
                shading.* = if (kind == 0)
                    try d.addAxialShading(.{ .x0 = number(src), .y0 = number(src), .x1 = number(src), .y1 = number(src), .stops = s })
                else if (kind == 1)
                    try d.addRadialShading(.{ .x0 = number(src), .y0 = number(src), .r0 = number(src), .x1 = number(src), .y1 = number(src), .r1 = number(src), .stops = s })
                else sweep: {
                    const start = number(src);
                    const id = try d.addSweepShading(.{ .cx = number(src), .cy = number(src), .start_angle = start, .end_angle = if (src.index(4) == 0) number(src) else start + 1 + @as(f64, @floatFromInt(src.index(360))), .area = rect(src), .stops = s });
                    mark(.sweep);
                    break :sweep id;
                };
            }
            if (src.index(2) == 0) try p.shade(shading.*.?) else try p.fillShading(rect(src), shading.*.?);
            mark(.graphics);
        },
    }
}

fn point(src: anytype) pdf.Point {
    return .{ .x = number(src), .y = number(src) };
}

/// A call refused for its arguments leaves the document whole; go on.
fn refused(err: anyerror) !void {
    switch (err) {
        error.BadNumber, error.InvalidUtf8, error.BadImage, error.NoClip, error.BadPath, error.BadShading, error.BadPattern, error.BadAnnotation => mark(.call_refused),
        error.Untagged, error.BadTag, error.MissingAlt, error.UnmappedText => {
            mark(.call_refused);
            mark(.untagged_refused);
        },
        else => return err,
    }
}

fn fuzzCallsSmith(_: void, smith: *testing.Smith) !void {
    try fuzzCalls(testing.Smith, smith, testing.allocator);
}

test "fuzz: any calls" {
    try testing.fuzz({}, fuzzCallsSmith, .{});
}

test "fuzz driver: PDFWRITE_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzCalls, .{ .prefix = "PDFWRITE_FUZZ", .name = "pdfwrite-calls" } }});
}

test "fuzz harness: 300 seeds reach every label" {
    counts = @splat(0);
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzCalls(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 300 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
