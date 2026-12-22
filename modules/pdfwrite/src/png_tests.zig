// SPDX-License-Identifier: MIT

//! Tests of PNG input (`Document.addPng`). The PNGs are made here by a small
//! encoder written from the PNG specification (W3C Recommendation, third
//! edition, 2025: chunks 5, filters 9, samples 7), so the decoder is checked
//! against bytes it did not produce. Pillow's files are the oracle of
//! `tools/verapdf_check.py`.

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const t = @import("tests.zig");
const File = t.File;

const gpa = testing.allocator;
const Bytes = std.ArrayList(u8);

// ── a PNG encoder ───────────────────────────────────────────────────────────

fn chunk(list: *Bytes, kind: *const [4]u8, data: []const u8) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, @intCast(data.len), .big);
    try list.appendSlice(gpa, &b);
    try list.appendSlice(gpa, kind);
    try list.appendSlice(gpa, data);
    var crc: std.hash.Crc32 = .init();
    crc.update(kind);
    crc.update(data);
    std.mem.writeInt(u32, &b, crc.final(), .big);
    try list.appendSlice(gpa, &b);
}

fn ihdrFull(list: *Bytes, kind: *const [4]u8, w: u32, h: u32, depth: u8, ct: u8, methods: [3]u8) !void {
    var d: [13]u8 = undefined;
    std.mem.writeInt(u32, d[0..4], w, .big);
    std.mem.writeInt(u32, d[4..8], h, .big);
    d[8..10].* = .{ depth, ct };
    d[10..13].* = methods;
    try chunk(list, kind, &d);
}

fn ihdr(list: *Bytes, w: u32, h: u32, depth: u8, ct: u8, interlace: u8) !void {
    try ihdrFull(list, "IHDR", w, h, depth, ct, .{ 0, 0, interlace });
}

fn zlib(data: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = try .initCapacity(gpa, 256);
    errdefer out.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var c = try std.compress.flate.Compress.init(&out.writer, &window, .zlib, .default);
    try c.writer.writeAll(data);
    try c.finish();
    return out.toOwnedSlice();
}

/// The inflated data in `parts` IDAT chunks.
fn idat(list: *Bytes, raw: []const u8, parts: usize) !void {
    const z = try zlib(raw);
    defer gpa.free(z);
    const step = (z.len + parts - 1) / parts;
    var at: usize = 0;
    while (at < z.len) : (at += step) try chunk(list, "IDAT", z[at..@min(z.len, at + step)]);
}

const signature = "\x89PNG\r\n\x1a\n";

/// Samples of one row packed at `depth` bits, high bits first, the row padded to a byte.
fn pack(list: *Bytes, depth: u8, samples: []const u16) !void {
    var acc: u32 = 0;
    var bits: u8 = 0;
    for (samples) |s| {
        if (depth == 16) {
            try list.append(gpa, @intCast(s >> 8));
            try list.append(gpa, @intCast(s & 0xff));
            continue;
        }
        acc = (acc << @intCast(depth)) | s;
        bits += depth;
        if (bits == 8) {
            try list.append(gpa, @intCast(acc));
            acc = 0;
            bits = 0;
        }
    }
    if (bits != 0) try list.append(gpa, @intCast(acc << @intCast(8 - bits)));
}

fn predictor(f: u8, a: u8, b: u8, c: u8) u8 {
    return switch (f) {
        0 => 0,
        1 => a,
        2 => b,
        3 => @intCast((@as(u16, a) + b) / 2),
        else => blk: {
            const p = @as(i32, a) + b - c;
            const da = @abs(p - a);
            const db = @abs(p - b);
            const dc = @abs(p - c);
            break :blk if (da <= db and da <= dc) a else if (db <= dc) b else c;
        },
    };
}

/// The inflated data: each row (packed samples) filtered with `filters[y % filters.len]`.
fn rows(depth: u8, ct: u8, w: usize, samples: []const u16, filters: []const u8) ![]u8 {
    const per: usize = switch (ct) {
        0, 3 => 1,
        4 => 2,
        2 => 3,
        else => 4,
    };
    const h = samples.len / (w * per);
    var plain: Bytes = .empty;
    defer plain.deinit(gpa);
    for (0..h) |y| try pack(&plain, depth, samples[y * w * per ..][0 .. w * per]);
    const rb = plain.items.len / h;
    const bpp = @max(1, per * depth / 8);
    var out: Bytes = .empty;
    errdefer out.deinit(gpa);
    for (0..h) |y| {
        const f = filters[y % filters.len];
        try out.append(gpa, f);
        for (0..rb) |i| {
            const a: u8 = if (i >= bpp) plain.items[y * rb + i - bpp] else 0;
            const b: u8 = if (y > 0) plain.items[(y - 1) * rb + i] else 0;
            const c: u8 = if (y > 0 and i >= bpp) plain.items[(y - 1) * rb + i - bpp] else 0;
            try out.append(gpa, plain.items[y * rb + i] -% predictor(f, a, b, c));
        }
    }
    return out.toOwnedSlice(gpa);
}

const Spec = struct {
    w: u32,
    depth: u8,
    ct: u8,
    samples: []const u16,
    plte: ?[]const u8 = null,
    trns: ?[]const u8 = null,
    filters: []const u8 = &.{0},
    parts: usize = 1,
    /// Adam7: the samples (in image order) are cut into the seven passes.
    interlace: bool = false,
};

/// The seven Adam7 passes (PNG 3rd edition, 8.2): start and step of x and y.
const passes = [7][4]usize{
    .{ 0, 0, 8, 8 }, .{ 4, 0, 8, 8 }, .{ 0, 4, 4, 8 }, .{ 2, 0, 4, 4 },
    .{ 0, 2, 2, 4 }, .{ 1, 0, 2, 2 }, .{ 0, 1, 1, 2 },
};

/// The inflated data of an interlaced image: each pass is its own small image.
fn interlacedRows(s: Spec, per: usize, h: usize) ![]u8 {
    var out: Bytes = .empty;
    errdefer out.deinit(gpa);
    for (passes, 0..) |ps, pi| {
        var sub: std.ArrayList(u16) = .empty;
        defer sub.deinit(gpa);
        var pw: usize = 0;
        var y = ps[1];
        while (y < h) : (y += ps[3]) {
            pw = 0;
            var x = ps[0];
            while (x < s.w) : (x += ps[2]) {
                try sub.appendSlice(gpa, s.samples[(y * s.w + x) * per ..][0..per]);
                pw += 1;
            }
        }
        if (sub.items.len == 0) continue; // an empty pass has no data at all
        const part = try rows(s.depth, s.ct, pw, sub.items, s.filters[pi % s.filters.len ..]);
        defer gpa.free(part);
        try out.appendSlice(gpa, part);
    }
    return out.toOwnedSlice(gpa);
}

fn encode(s: Spec) ![]u8 {
    var l: Bytes = .empty;
    errdefer l.deinit(gpa);
    const per: usize = switch (s.ct) {
        0, 3 => 1,
        4 => 2,
        2 => 3,
        else => 4,
    };
    const raw = if (s.interlace)
        try interlacedRows(s, per, s.samples.len / (s.w * per))
    else
        try rows(s.depth, s.ct, s.w, s.samples, s.filters);
    defer gpa.free(raw);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, s.w, @intCast(s.samples.len / (s.w * per)), s.depth, s.ct, @intFromBool(s.interlace));
    try chunk(&l, "gAMA", &.{ 0, 1, 0x86, 0xa0 }); // ancillary: ignored
    if (s.plte) |p| try chunk(&l, "PLTE", p);
    if (s.trns) |p| try chunk(&l, "tRNS", p);
    try idat(&l, raw, s.parts);
    try chunk(&l, "IEND", "");
    return l.toOwnedSlice(gpa);
}

// ── reading back ────────────────────────────────────────────────────────────

const Got = struct {
    gray: bool,
    color: []u8,
    mask: ?[]u8,
    mask_gray: bool,
    w: usize,
    h: usize,

    fn deinit(g: Got) void {
        gpa.free(g.color);
        if (g.mask) |m| gpa.free(m);
    }
};

fn roundtrip(png: []const u8) !Got {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer d.deinit();
    const id = try d.addPng(png);
    var p = try d.addPage(.{ .w = 10, .h = 10 });
    defer p.deinit();
    try p.image(id, .{ .x = 0, .y = 0, .w = 5, .h = 5 });
    try p.end();
    try d.finish();
    const f: File = try .read(gpa, out.written());
    defer f.deinit(gpa);
    const img = try f.ref(3, "/I0 ");
    const o = f.object(img);
    const color = try f.stream(gpa, img);
    errdefer gpa.free(color);
    const mask: ?[]u8 = if (std.mem.find(u8, o, "/SMask ") != null) try f.stream(gpa, try f.ref(img, "/SMask ")) else null;
    errdefer if (mask) |m| gpa.free(m);
    const mask_gray = if (mask != null) std.mem.find(u8, f.object(try f.ref(img, "/SMask ")), "/ColorSpace /DeviceGray /BitsPerComponent 8") != null else false;
    return .{
        .mask_gray = mask_gray,
        .gray = std.mem.find(u8, o, "/ColorSpace /DeviceGray") != null,
        .color = color,
        .mask = mask,
        .w = try std.fmt.parseInt(usize, std.mem.sliceTo(try f.after(img, "/Width "), ' '), 10),
        .h = try std.fmt.parseInt(usize, std.mem.sliceTo(try f.after(img, "/Height "), ' '), 10),
    };
}

fn expectImage(png: []const u8, gray: bool, color: []const u8, mask: ?[]const u8) !void {
    const g = try roundtrip(png);
    defer g.deinit();
    try testing.expectEqual(gray, g.gray);
    try testing.expectEqualSlices(u8, color, g.color);
    if (mask) |m| {
        try testing.expectEqualSlices(u8, m, g.mask orelse return error.NoSoftMask);
        try testing.expect(g.mask_gray); // a soft mask is a grey image
    } else try testing.expect(g.mask == null);
}

// ── every colour type and depth ─────────────────────────────────────────────

test "png: grey at every depth, with the samples scaled to 8 bits" {
    // 3 pixels wide, so the sub-byte rows have padding.
    const cases = [_]struct { depth: u8, samples: []const u16, want: []const u8 }{
        .{ .depth = 1, .samples = &.{ 0, 1, 0, 1, 1, 0 }, .want = &.{ 0, 255, 0, 255, 255, 0 } },
        .{ .depth = 2, .samples = &.{ 0, 1, 3, 2, 3, 0 }, .want = &.{ 0, 85, 255, 170, 255, 0 } },
        .{ .depth = 4, .samples = &.{ 0, 5, 15, 10, 15, 0 }, .want = &.{ 0, 85, 255, 170, 255, 0 } },
        .{ .depth = 8, .samples = &.{ 0, 128, 255, 7, 8, 9 }, .want = &.{ 0, 128, 255, 7, 8, 9 } },
        .{ .depth = 16, .samples = &.{ 0, 0x8000, 0xffff, 0x00ff, 0xff00, 0x0101 }, .want = &.{ 0, 128, 255, 1, 254, 1 } },
    };
    for (cases) |c| {
        const png = try encode(.{ .w = 3, .depth = c.depth, .ct = 0, .samples = c.samples });
        defer gpa.free(png);
        try expectImage(png, true, c.want, null);
        const info = try pdf.pngInfo(png);
        try testing.expectEqual(pdf.PngInfo{ .width = 3, .height = 2, .bit_depth = c.depth, .color = .grey }, info);
    }
}

test "png: RGB at 8 and 16 bits" {
    const p8 = try encode(.{ .w = 2, .depth = 8, .ct = 2, .samples = &.{ 1, 2, 3, 4, 5, 6 } });
    defer gpa.free(p8);
    try expectImage(p8, false, &.{ 1, 2, 3, 4, 5, 6 }, null);
    const p16 = try encode(.{ .w = 2, .depth = 16, .ct = 2, .samples = &.{ 0xffff, 0, 0x8000, 0x0101, 0xfe01, 0x0080 } });
    defer gpa.free(p16);
    try expectImage(p16, false, &.{ 255, 0, 128, 1, 253, 0 }, null);
}

test "png: palette at every depth is expanded, tRNS gives the soft mask" {
    const plte = [_]u8{ 255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9 };
    const cases = [_]struct { depth: u8, samples: []const u16 }{
        .{ .depth = 1, .samples = &.{ 0, 1, 0, 1, 1, 0 } },
        .{ .depth = 2, .samples = &.{ 0, 1, 2, 3, 2, 1 } },
        .{ .depth = 4, .samples = &.{ 0, 1, 2, 3, 2, 1 } },
        .{ .depth = 8, .samples = &.{ 0, 1, 2, 3, 2, 1 } },
    };
    for (cases) |c| {
        const png = try encode(.{ .w = 3, .depth = c.depth, .ct = 3, .samples = c.samples, .plte = if (c.depth == 1) plte[0..6] else &plte });
        defer gpa.free(png);
        const one = c.depth == 1;
        const want: []const u8 = if (one) &.{ 255, 0, 0, 0, 255, 0, 255, 0, 0, 0, 255, 0, 0, 255, 0, 255, 0, 0 } else &.{ 255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9, 0, 0, 255, 0, 255, 0 };
        try expectImage(png, false, want, null);
    }
    // tRNS shorter than the palette: the entries it lacks are opaque.
    const png = try encode(.{ .w = 3, .depth = 4, .ct = 3, .samples = &.{ 0, 1, 2, 3, 2, 1 }, .plte = &plte, .trns = &.{ 0, 128 } });
    defer gpa.free(png);
    try expectImage(png, false, &.{ 255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9, 0, 0, 255, 0, 255, 0 }, &.{ 0, 128, 255, 255, 255, 128 });
    // a tRNS that makes everything opaque gives no mask
    const opaque_png = try encode(.{ .w = 3, .depth = 4, .ct = 3, .samples = &.{ 0, 1, 2, 3, 2, 1 }, .plte = &plte, .trns = &.{ 255, 255 } });
    defer gpa.free(opaque_png);
    const g = try roundtrip(opaque_png);
    defer g.deinit();
    try testing.expect(g.mask == null);
}

test "png: grey with alpha and RGBA, 8 and 16 bits" {
    const ga8 = try encode(.{ .w = 2, .depth = 8, .ct = 4, .samples = &.{ 10, 255, 20, 0 } });
    defer gpa.free(ga8);
    try expectImage(ga8, true, &.{ 10, 20 }, &.{ 255, 0 });
    const ga16 = try encode(.{ .w = 2, .depth = 16, .ct = 4, .samples = &.{ 0xffff, 0x8000, 0, 0xffff } });
    defer gpa.free(ga16);
    try expectImage(ga16, true, &.{ 255, 0 }, &.{ 128, 255 });
    const rgba8 = try encode(.{ .w = 2, .depth = 8, .ct = 6, .samples = &.{ 1, 2, 3, 255, 4, 5, 6, 0 } });
    defer gpa.free(rgba8);
    try expectImage(rgba8, false, &.{ 1, 2, 3, 4, 5, 6 }, &.{ 255, 0 });
    const rgba16 = try encode(.{ .w = 1, .depth = 16, .ct = 6, .samples = &.{ 0xffff, 0, 0x8000, 0x8000 } });
    defer gpa.free(rgba16);
    try expectImage(rgba16, false, &.{ 255, 0, 128 }, &.{128});
    // opaque after all: no mask, as `addImage` does
    const solid = try encode(.{ .w = 1, .depth = 8, .ct = 6, .samples = &.{ 7, 8, 9, 255 } });
    defer gpa.free(solid);
    try expectImage(solid, false, &.{ 7, 8, 9 }, null);
    const solid_ga = try encode(.{ .w = 1, .depth = 8, .ct = 4, .samples = &.{ 7, 255 } });
    defer gpa.free(solid_ga);
    try expectImage(solid_ga, true, &.{7}, null);
}

test "png: tRNS colour keys of grey and RGB make those pixels transparent" {
    // grey 8 bits, key 128
    const g8 = try encode(.{ .w = 3, .depth = 8, .ct = 0, .samples = &.{ 0, 128, 255 }, .trns = &.{ 0, 128 } });
    defer gpa.free(g8);
    try expectImage(g8, true, &.{ 0, 128, 255 }, &.{ 255, 0, 255 });
    // grey 2 bits: the key's high bits are not used
    const g2 = try encode(.{ .w = 3, .depth = 2, .ct = 0, .samples = &.{ 0, 1, 2 }, .trns = &.{ 0xff, 0x01 } });
    defer gpa.free(g2);
    try expectImage(g2, true, &.{ 0, 85, 170 }, &.{ 255, 0, 255 });
    // grey 16 bits compares the whole sample
    const g16 = try encode(.{ .w = 2, .depth = 16, .ct = 0, .samples = &.{ 0x1234, 0x1200 }, .trns = &.{ 0x12, 0x34 } });
    defer gpa.free(g16);
    try expectImage(g16, true, &.{ 18, 18 }, &.{ 0, 255 });
    // RGB: all three must match
    const rgb = try encode(.{ .w = 3, .depth = 8, .ct = 2, .samples = &.{ 1, 2, 3, 1, 2, 4, 1, 2, 3 }, .trns = &.{ 0, 1, 0, 2, 0, 3 } });
    defer gpa.free(rgb);
    try expectImage(rgb, false, &.{ 1, 2, 3, 1, 2, 4, 1, 2, 3 }, &.{ 0, 255, 0 });
}

test "png: all five filters, alone and mixed, at depths that change the pixel width" {
    const samples = [_]u16{ 10, 200, 30, 40, 250, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, 170, 180, 19, 21, 22, 23, 24, 25 };
    const want = [_]u8{ 10, 200, 30, 40, 250, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, 170, 180, 19, 21, 22, 23, 24, 25 };
    for ([_][]const u8{ &.{0}, &.{1}, &.{2}, &.{3}, &.{4}, &.{ 1, 2, 3, 4 }, &.{ 4, 3, 2, 1, 0 } }) |f| {
        const png = try encode(.{ .w = 2, .depth = 8, .ct = 2, .samples = &samples, .filters = f });
        defer gpa.free(png);
        try expectImage(png, false, &want, null);
        const g1 = try encode(.{ .w = 3, .depth = 8, .ct = 0, .samples = samples[0..12], .filters = f });
        defer gpa.free(g1);
        try expectImage(g1, true, want[0..12], null);
    }
    // one byte per row of 1 bit pixels: the previous byte is the pixel to the left
    for ([_]u8{ 1, 2, 3, 4 }) |f| {
        const png = try encode(.{ .w = 9, .depth = 1, .ct = 0, .samples = &.{ 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1 }, .filters = &.{f} });
        defer gpa.free(png);
        const g = try roundtrip(png);
        defer g.deinit();
        try testing.expectEqual(@as(usize, 18), g.color.len);
        try testing.expectEqual(@as(u8, 255), g.color[0]);
        try testing.expectEqual(@as(u8, 255), g.color[17]);
        try testing.expectEqual(@as(u8, 0), g.color[1]);
    }
    // 16-bit RGBA: six bytes to the left
    const wide = try encode(.{ .w = 2, .depth = 16, .ct = 6, .samples = &.{ 0x1111, 0x2222, 0x3333, 0xffff, 0x4444, 0x5555, 0x6666, 0xffff }, .filters = &.{4} });
    defer gpa.free(wide);
    try expectImage(wide, false, &.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, null);
}

test "png: IDAT in several chunks, ancillary chunks ignored" {
    const png = try encode(.{ .w = 2, .depth = 8, .ct = 0, .samples = &.{ 1, 2, 3, 4 }, .parts = 3 });
    defer gpa.free(png);
    var n: usize = 0;
    var from: usize = 0;
    while (std.mem.findPos(u8, png, from, "IDAT")) |i| : (from = i + 1) n += 1;
    try testing.expect(n >= 2);
    try expectImage(png, true, &.{ 1, 2, 3, 4 }, null);
}

// ── refusals ────────────────────────────────────────────────────────────────

const simple: Spec = .{ .w = 3, .depth = 8, .ct = 2, .samples = &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18 } };

fn expectRefused(png: []const u8) !void {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: pdf.Document = try .init(gpa, &out.writer, .{});
    defer d.deinit();
    try testing.expectError(error.BadImage, d.addPng(png));
    // the document is as it was: the next picture is the first
    const ok = try encode(.{ .w = 1, .depth = 8, .ct = 0, .samples = &.{5} });
    defer gpa.free(ok);
    try testing.expectEqual(@as(u32, 0), @backingInt(try d.addPng(ok)));
}

test "png: a flipped byte anywhere is refused (a CRC covers every chunk)" {
    const png = try encode(simple);
    defer gpa.free(png);
    const copy = try gpa.dupe(u8, png);
    defer gpa.free(copy);
    for (8..png.len) |i| { // the signature has its own test
        @memcpy(copy, png);
        copy[i] ^= 0x40;
        try expectRefused(copy);
    }
}

test "png: every truncation is refused, and a byte after IEND" {
    const png = try encode(simple);
    defer gpa.free(png);
    for (0..png.len) |n| try expectRefused(png[0..n]);
    const more = try std.mem.concat(gpa, u8, &.{ png, "\x00" });
    defer gpa.free(more);
    try expectRefused(more);
    const more_chunk = try std.mem.concat(gpa, u8, &.{ png, "\x00\x00\x00\x00tEXt\xa8\xc5\x52\x4b" });
    defer gpa.free(more_chunk);
    try expectRefused(more_chunk); // a valid chunk, but behind IEND
}

test "png: signature, header and dimensions" {
    const png = try encode(simple);
    defer gpa.free(png);
    var b = try gpa.dupe(u8, png);
    defer gpa.free(b);
    b[1] = 'p';
    try expectRefused(b);
    try expectRefused("");
    try expectRefused(signature);
    const bad_depth = [_][2]u8{ .{ 1, 2 }, .{ 4, 2 }, .{ 8, 1 }, .{ 16, 3 }, .{ 2, 4 }, .{ 0, 0 }, .{ 8, 5 }, .{ 8, 7 }, .{ 12, 6 }, .{ 1, 6 } };
    for (bad_depth) |c| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 3, 2, c[0], c[1], 0);
        try expectRefused(l.items);
    }
    const sizes = [_][2]u32{ .{ 0, 2 }, .{ 2, 0 }, .{ 16385, 1 }, .{ 1, 16385 }, .{ 4097, 4096 }, .{ 0xffffffff, 1 }, .{ 0x80000000, 0x80000000 } };
    for (sizes) |s| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, s[0], s[1], 8, 0, 0);
        try chunk(&l, "IDAT", "x");
        try chunk(&l, "IEND", "");
        try expectRefused(l.items);
    }
    // the limits themselves are fine as a header
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 4096, 4096, 8, 0, 0);
    try testing.expectEqual(@as(u32, 4096), (try pdf.pngInfo(l.items)).width);
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 16384, 1024, 16, 6, 0);
    try testing.expectEqual(@as(u32, 16384), (try pdf.pngInfo(l.items)).width);
    // a header of the wrong length, a header that is not first, compression and filter methods
    for ([_][]const u8{ "\x00\x00\x00\x03\x01\x00\x00\x00", "xx" }) |junk| {
        l.clearRetainingCapacity();
        try l.appendSlice(gpa, signature);
        try chunk(&l, "IHDR", junk);
        try expectRefused(l.items);
    }
    for ([_]usize{ 10, 11 }) |at| {
        l.clearRetainingCapacity();
        var h: [13]u8 = .{ 0, 0, 0, 3, 0, 0, 0, 2, 8, 0, 0, 0, 0 };
        h[at] = 1;
        try l.appendSlice(gpa, signature);
        try chunk(&l, "IHDR", &h);
        try expectRefused(l.items);
    }
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try chunk(&l, "gAMA", &.{ 0, 0, 0, 1 });
    try expectRefused(l.items);
}

test "png: interlace method 2 and a bad interlaced stream are refused" {
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 1, 1, 8, 0, 2);
    try idat(&l, "\x00\x07", 1);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    // a 1x1 interlaced image has one pass: two rows of data are too many, none too few
    for ([_][]const u8{ "\x00\x07\x00\x07", "" }) |raw| {
        l.clearRetainingCapacity();
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 1, 1, 8, 0, 1);
        try idat(&l, raw, 1);
        try chunk(&l, "IEND", "");
        try expectRefused(l.items);
    }
    // the data of a non-interlaced 3x3 image are the wrong size for an interlaced one
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 3, 3, 8, 0, 1);
    try idat(&l, &[_]u8{ 0, 7, 7, 7, 0, 7, 7, 7, 0, 7, 7, 7 }, 1);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    // a filter type 5 in a pass
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 1, 1, 8, 0, 1);
    try idat(&l, "\x05\x07", 1);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
}

test "png: interlaced images equal the plain ones, every colour type and depth, sizes with empty passes" {
    const Kind = struct { ct: u8, depth: u8 };
    const kinds = [_]Kind{
        .{ .ct = 0, .depth = 1 },  .{ .ct = 0, .depth = 2 }, .{ .ct = 0, .depth = 4 },  .{ .ct = 0, .depth = 8 },
        .{ .ct = 0, .depth = 16 }, .{ .ct = 2, .depth = 8 }, .{ .ct = 2, .depth = 16 }, .{ .ct = 3, .depth = 1 },
        .{ .ct = 3, .depth = 2 },  .{ .ct = 3, .depth = 4 }, .{ .ct = 3, .depth = 8 },  .{ .ct = 4, .depth = 8 },
        .{ .ct = 4, .depth = 16 }, .{ .ct = 6, .depth = 8 }, .{ .ct = 6, .depth = 16 },
    };
    const sizes = [_][2]usize{ .{ 1, 1 }, .{ 2, 1 }, .{ 1, 2 }, .{ 3, 3 }, .{ 5, 2 }, .{ 8, 8 }, .{ 9, 9 }, .{ 10, 3 }, .{ 17, 5 } };
    const plte = [_]u8{ 255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    var prng: std.Random.DefaultPrng = .init(7);
    for (kinds) |k| for (sizes) |sz| {
        const per: usize = switch (k.ct) {
            0, 3 => 1,
            4 => 2,
            2 => 3,
            else => 4,
        };
        const limit: u32 = if (k.ct == 3) (@as(u32, 1) << @intCast(@min(k.depth, 3))) else if (k.depth == 16) 0x10000 else @as(u32, 1) << @intCast(k.depth);
        const samples = try gpa.alloc(u16, sz[0] * sz[1] * per);
        defer gpa.free(samples);
        for (samples) |*v| v.* = @intCast(prng.random().uintLessThan(u32, limit));
        const entries: usize = @min(@as(usize, 1) << @intCast(@min(k.depth, 3)), 8);
        const spec: Spec = .{
            .w = @intCast(sz[0]),
            .depth = k.depth,
            .ct = k.ct,
            .samples = samples,
            .plte = if (k.ct == 3) plte[0 .. entries * 3] else null,
            .filters = &.{ 0, 1, 2, 3, 4, 4, 2 },
        };
        var plain_spec = spec;
        plain_spec.filters = &.{0};
        const plain = try encode(plain_spec);
        defer gpa.free(plain);
        var il_spec = spec;
        il_spec.interlace = true;
        const il = try encode(il_spec);
        defer gpa.free(il);
        errdefer std.debug.print("ct {d} depth {d} {d}x{d}\n", .{ k.ct, k.depth, sz[0], sz[1] });
        const a = try roundtrip(plain);
        defer a.deinit();
        const b = try roundtrip(il);
        defer b.deinit();
        try testing.expectEqual(a.gray, b.gray);
        try testing.expectEqualSlices(u8, a.color, b.color);
        try testing.expectEqual(a.mask == null, b.mask == null);
        if (a.mask) |m| try testing.expectEqualSlices(u8, m, b.mask.?);
        try testing.expect((try pdf.pngInfo(il)).interlaced);
        try testing.expect(!(try pdf.pngInfo(plain)).interlaced);
    };
}

test "png: an interlaced image puts the seven passes where the standard says" {
    // 4x2 grey 8 bit, pixel value = 10*y + x. Pass 1 holds (0,0); pass 2 none
    // (x0 = 4 >= 4); pass 3 none (y0 = 4 >= 2); pass 4 (2,0); pass 5 none
    // (y0 = 2); pass 6 (1,0) and (3,0); pass 7 the whole row y = 1.
    const raw = [_]u8{
        0, 0, // pass 1
        0, 2, // pass 4
        0, 1, 3, // pass 6
        0, 10, 11, 12, 13, // pass 7
    };
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 4, 2, 8, 0, 1);
    try idat(&l, &raw, 1);
    try chunk(&l, "IEND", "");
    try expectImage(l.items, true, &.{ 0, 1, 2, 3, 10, 11, 12, 13 }, null);
}

test "png: an animated file is drawn as its default image" {
    // acTL before IDAT, fcTL for the default image, a second frame's fcTL and fdAT after it.
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 2, 1, 8, 0, 0);
    try chunk(&l, "acTL", &.{ 0, 0, 0, 2, 0, 0, 0, 0 });
    try chunk(&l, "fcTL", &std.mem.zeroes([26]u8));
    try idat(&l, "\x00\x01\x02", 1);
    try chunk(&l, "fcTL", &std.mem.zeroes([26]u8));
    try chunk(&l, "fdAT", &.{ 0, 0, 0, 1, 0xde, 0xad });
    try chunk(&l, "IEND", "");
    try expectImage(l.items, true, &.{ 1, 2 }, null);
    // the default image is the IDAT, whichever frame it is
    // (an fdAT between two IDAT chunks still breaks the run)
    // a damaged animation chunk is refused as any chunk is
    const bad = try gpa.dupe(u8, l.items);
    defer gpa.free(bad);
    const at = std.mem.find(u8, bad, "acTL").?;
    bad[at + 4] ^= 1;
    try expectRefused(bad);
    const bad2 = try gpa.dupe(u8, l.items);
    defer gpa.free(bad2);
    bad2[std.mem.find(u8, bad2, "fdAT").? + 5] ^= 1;
    try expectRefused(bad2);
    // an animation without an IDAT is refused
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 2, 1, 8, 0, 0);
    try chunk(&l, "acTL", &.{ 0, 0, 0, 1, 0, 0, 0, 0 });
    try chunk(&l, "fcTL", &std.mem.zeroes([26]u8));
    try chunk(&l, "fdAT", &.{ 0, 0, 0, 1, 0xde, 0xad });
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    // an fdAT inside the IDAT run breaks the run
    const z = try zlib("\x00\x01\x02");
    defer gpa.free(z);
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 2, 1, 8, 0, 0);
    try chunk(&l, "IDAT", z[0..4]);
    try chunk(&l, "fdAT", &.{ 0, 0, 0, 1 });
    try chunk(&l, "IDAT", z[4..]);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
}

test "png: chunk order and critical chunks" {
    const Case = struct { pre: []const [2][]const u8 = &.{}, mid: []const [2][]const u8 = &.{}, post: []const [2][]const u8 = &.{}, ct: u8 = 0, ok: bool = false, iend: bool = true, idat: bool = true };
    const g2 = "\x00\x00";
    const cases = [_]Case{
        .{ .ok = true },
        .{ .iend = false }, // no IEND
        .{ .idat = false }, // no IDAT
        .{ .pre = &.{.{ "zzzz", "" }}, .ok = true }, // unknown ancillary: ignored
        .{ .pre = &.{.{ "ZZZZ", "" }} }, // unknown critical
        .{ .pre = &.{.{ "PLTE", "\x00\x00\x00" }} }, // palette in a grey image
        .{ .ct = 3 }, // palette image without PLTE
        .{ .pre = &.{ .{ "tRNS", g2 }, .{ "tRNS", g2 } } }, // two
        .{ .pre = &.{.{ "tRNS", "\x00" }} }, // wrong length
        .{ .pre = &.{.{ "IHDR", "" }} }, // a second header
        .{ .mid = &.{.{ "tEXt", "" }} }, // between IDATs: the run is broken
        .{ .post = &.{.{ "tRNS", g2 }} }, // behind IDAT
        .{ .post = &.{ .{ "tEXt", "" }, .{ "IDAT", "x" } } }, // IDAT run broken
        .{ .post = &.{.{ "IEND", "" }} }, // two IENDs
    };
    for (cases, 0..) |c, ci| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 2, 2, 8, c.ct, 0);
        for (c.pre) |p| try chunk(&l, p[0][0..4], p[1]);
        if (c.idat) {
            const z = try zlib("\x00\x01\x02\x00\x03\x04");
            defer gpa.free(z);
            if (c.mid.len == 0) {
                try chunk(&l, "IDAT", z);
            } else {
                try chunk(&l, "IDAT", z[0..4]);
                for (c.mid) |p| try chunk(&l, p[0][0..4], p[1]);
                try chunk(&l, "IDAT", z[4..]);
            }
        }
        for (c.post) |p| try chunk(&l, p[0][0..4], p[1]);
        if (c.iend) try chunk(&l, "IEND", "");
        errdefer std.debug.print("case {d}\n", .{ci});
        if (c.ok) {
            try roundtripAny(l.items);
        } else try expectRefused(l.items);
    }
    // IEND with data
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 1, 1, 8, 0, 0);
    try idat(&l, "\x00\x07", 1);
    try chunk(&l, "IEND", "x");
    try expectRefused(l.items);
}

fn roundtripAny(png: []const u8) !void {
    const g = try roundtrip(png);
    g.deinit();
}

test "png: PLTE and tRNS rules" {
    const idx = "\x00\x00\x01";
    const z = try zlib(idx);
    defer gpa.free(z);
    const Case = struct { depth: u8 = 8, ct: u8 = 3, plte: []const u8, trns: ?[]const u8 = null, trns_first: bool = false, ok: bool = false };
    const cases = [_]Case{
        .{ .plte = "\x01\x02\x03\x04\x05\x06", .ok = true },
        .{ .plte = "\x01\x02\x03\x04\x05" }, // not a multiple of 3
        .{ .plte = "" }, // empty
        .{ .plte = "\x01\x02\x03\x04\x05\x06", .depth = 1, .ok = true },
        .{ .plte = "\x01\x02\x03\x04\x05\x06\x07\x08\x09", .depth = 1 }, // more entries than the depth has
        .{ .plte = "\x01\x02\x03\x04\x05\x06", .trns = "\x01\x02\x03" }, // tRNS longer than the palette
        .{ .plte = "\x01\x02\x03\x04\x05\x06", .trns = "\x01\x02", .ok = true },
        .{ .plte = "\x01\x02\x03\x04\x05\x06", .trns = "\x01", .trns_first = true }, // before PLTE
        .{ .ct = 2, .plte = "\x01\x02\x03", .ok = true }, // a suggested palette of an RGB picture
        .{ .ct = 4, .plte = "\x01\x02\x03" },
        .{ .ct = 2, .plte = "" }, // an empty suggested palette
        .{ .ct = 2, .plte = "\x01\x02\x03\x04" }, // not a multiple of 3
        .{ .ct = 2, .plte = "\x01\x02\x03", .trns = "\x00\x01", .trns_first = false }, // RGB tRNS of 2 bytes
    };
    for (cases, 0..) |c, ci| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 1, 1, c.depth, c.ct, 0);
        if (c.trns_first) if (c.trns) |tr| try chunk(&l, "tRNS", tr);
        try chunk(&l, "PLTE", c.plte);
        if (!c.trns_first) if (c.trns) |tr| try chunk(&l, "tRNS", tr);
        const raw: []const u8 = switch (c.ct) {
            3 => "\x00\x00",
            2 => "\x00\x01\x02\x03",
            else => "\x00\x01\x02",
        };
        const zz = try zlib(raw);
        defer gpa.free(zz);
        try chunk(&l, "IDAT", zz);
        try chunk(&l, "IEND", "");
        errdefer std.debug.print("case {d}\n", .{ci});
        if (c.ok) try roundtripAny(l.items) else try expectRefused(l.items);
    }
    // tRNS in an image that has an alpha channel
    for ([_]u8{ 4, 6 }) |ct| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 1, 1, 8, ct, 0);
        try chunk(&l, "tRNS", "\x00\x00");
        try idat(&l, if (ct == 4) "\x00\x01\x02" else "\x00\x01\x02\x03\x04", 1);
        try chunk(&l, "IEND", "");
        try expectRefused(l.items);
    }
    // an index the palette does not have
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 1, 1, 8, 3, 0);
    try chunk(&l, "PLTE", "\x01\x02\x03");
    try idat(&l, "\x00\x01", 1);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
}

/// A PNG of 3x2 8-bit grey whose IDAT holds `raw` as given.
fn withRaw(raw: []const u8, z_edit: ?*const fn ([]u8) void) ![]u8 {
    var l: Bytes = .empty;
    errdefer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 3, 2, 8, 0, 0);
    const z = try zlib(raw);
    defer gpa.free(z);
    if (z_edit) |f| f(z);
    try chunk(&l, "IDAT", z);
    try chunk(&l, "IEND", "");
    return l.toOwnedSlice(gpa);
}

test "png: the inflated size must be the one the header says" {
    const good = try withRaw("\x00\x01\x02\x03\x00\x04\x05\x06", null);
    defer gpa.free(good);
    try expectImage(good, true, &.{ 1, 2, 3, 4, 5, 6 }, null);
    for ([_][]const u8{
        "\x00\x01\x02\x03\x00\x04\x05", // one short
        "\x00\x01\x02\x03\x00\x04\x05\x06\x00", // one more
        "\x00\x01\x02\x03", // a row short
        "",
        "\x00\x01\x02\x03\x00\x04\x05\x06\x00\x04\x05\x06\x00\x04\x05\x06", // an inflated size twice as long
    }) |raw| {
        const p = try withRaw(raw, null);
        defer gpa.free(p);
        try expectRefused(p);
    }
    // a decompression bomb: 16 MiB of zeros in a few hundred bytes
    const big = try gpa.alloc(u8, 16 << 20);
    defer gpa.free(big);
    @memset(big, 0);
    const bomb = try withRaw(big, null);
    defer gpa.free(bomb);
    try testing.expect(bomb.len < 1 << 20);
    try expectRefused(bomb);
    // an unknown filter type
    const f5 = try withRaw("\x05\x01\x02\x03\x00\x04\x05\x06", null);
    defer gpa.free(f5);
    try expectRefused(f5);
    // the Adler-32 of the zlib stream is checked, and so is its header
    const bad_adler = try withRaw("\x00\x01\x02\x03\x00\x04\x05\x06", struct {
        fn f(z: []u8) void {
            z[z.len - 1] ^= 1;
        }
    }.f);
    defer gpa.free(bad_adler);
    try expectRefused(bad_adler); // the CRC of the chunk is made over the edit, so only Adler can catch it
    const bad_header = try withRaw("\x00\x01\x02\x03\x00\x04\x05\x06", struct {
        fn f(z: []u8) void {
            z[0] = 0x79;
        }
    }.f);
    defer gpa.free(bad_header);
    try expectRefused(bad_header);
    // bytes after the zlib stream, in the last IDAT
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 3, 2, 8, 0, 0);
    const z = try zlib("\x00\x01\x02\x03\x00\x04\x05\x06");
    defer gpa.free(z);
    const zz = try std.mem.concat(gpa, u8, &.{ z, "\x00" });
    defer gpa.free(zz);
    try chunk(&l, "IDAT", zz);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    // not deflate at all
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 3, 2, 8, 0, 0);
    try chunk(&l, "IDAT", "this is not a zlib stream");
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
}

// ── the document ────────────────────────────────────────────────────────────

test "png: images are drawn like any other, the same calls give the same bytes" {
    const a = try encode(.{ .w = 2, .depth = 8, .ct = 6, .samples = &.{ 1, 2, 3, 100, 4, 5, 6, 200 } });
    defer gpa.free(a);
    const b = try encode(.{ .w = 1, .depth = 8, .ct = 0, .samples = &.{9} });
    defer gpa.free(b);
    var x: std.Io.Writer.Allocating = .init(gpa);
    defer x.deinit();
    var y: std.Io.Writer.Allocating = .init(gpa);
    defer y.deinit();
    for ([_]*std.Io.Writer.Allocating{ &x, &y }) |out| {
        var d: pdf.Document = try .init(gpa, &out.writer, .{});
        defer d.deinit();
        const img0 = try d.addPng(a);
        const img1 = try d.addPng(b);
        const img2 = try d.addJpeg(&.{ 0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 0, 2, 0, 2, 1, 1, 0x11, 0, 0xff, 0xda });
        try testing.expectEqual(@as(u32, 0), @backingInt(img0));
        try testing.expectEqual(@as(u32, 1), @backingInt(img1));
        try testing.expectEqual(@as(u32, 2), @backingInt(img2));
        var p = try d.addPage(.a4);
        defer p.deinit();
        try p.image(img0, .{ .x = 10, .y = 10, .w = 20, .h = 20 });
        try p.image(img1, .{ .x = 40, .y = 10, .w = 20, .h = 20 });
        try p.end();
        try d.finish();
    }
    try testing.expectEqualSlices(u8, x.written(), y.written());
    const f: File = try .read(gpa, x.written());
    defer f.deinit(gpa);
    _ = try f.after(try f.ref(3, "/I0 "), "/SMask ");
}

test "png: out of memory frees everything" {
    const png = try encode(.{ .w = 3, .depth = 4, .ct = 3, .samples = &.{ 0, 1, 2, 3, 2, 1 }, .plte = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c", .trns = "\x00\x80", .parts = 2 });
    defer gpa.free(png);
    const Run = struct {
        fn run(g: std.mem.Allocator, bytes: []const u8) !void {
            var out: std.Io.Writer.Discarding = .init(&.{});
            var d: pdf.Document = try .init(g, &out.writer, .{});
            defer d.deinit();
            _ = d.addPng(bytes) catch |err| return if (err == error.WriteFailed) error.OutOfMemory else err;
            try d.finish();
        }
    };
    try testing.checkAllAllocationFailures(gpa, Run.run, .{png});
}

test "png: a chunk type of anything but letters, and a palette longer than 256 entries" {
    for ([_][4]u8{ "ab1d".*, "ab d".*, "ab\x00d".*, "ab\xe9d".* }) |kind| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 1, 1, 8, 0, 0);
        try chunk(&l, &kind, "");
        try idat(&l, "\x00\x07", 1);
        try chunk(&l, "IEND", "");
        try expectRefused(l.items); // the CRC is right; the name is not one
    }
    const pal = try gpa.alloc(u8, 257 * 3);
    defer gpa.free(pal);
    @memset(pal, 7);
    for ([_]struct { depth: u8, entries: usize, ok: bool }{
        .{ .depth = 16, .entries = 256, .ok = true },
        .{ .depth = 16, .entries = 257, .ok = false },
        .{ .depth = 8, .entries = 257, .ok = false },
    }) |c| {
        var l: Bytes = .empty;
        defer l.deinit(gpa);
        try l.appendSlice(gpa, signature);
        try ihdr(&l, 1, 1, c.depth, 2, 0);
        try chunk(&l, "PLTE", pal[0 .. c.entries * 3]);
        try idat(&l, if (c.depth == 16) "\x00\x01\x02\x03\x04\x05\x06" else "\x00\x01\x02\x03", 1);
        try chunk(&l, "IEND", "");
        if (c.ok) try roundtripAny(l.items) else try expectRefused(l.items);
    }
}

// ── header and chunk rules, each tried on a file that is right in every other way ──

/// A file whose data are right for the header (zero samples), and the chunks the caller adds
/// before IDAT. For the header's own refusals: nothing else in it is wrong.
fn zeros(w: u32, h: u32, depth: u8, ct: u8, methods: [3]u8, before: []const [2][]const u8) ![]u8 {
    var l: Bytes = .empty;
    errdefer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdrFull(&l, "IHDR", w, h, depth, ct, methods);
    for (before) |c| try chunk(&l, c[0][0..4], c[1]);
    const ch: usize = switch (ct) {
        0, 3 => 1,
        4 => 2,
        2 => 3,
        else => 4,
    };
    const rb = (w * ch * depth + 7) / 8;
    const raw = try gpa.alloc(u8, h * (rb + 1));
    defer gpa.free(raw);
    @memset(raw, 0);
    try idat(&l, raw, 1);
    try chunk(&l, "IEND", "");
    return l.toOwnedSlice(gpa);
}

fn expectAccepted(png: []const u8) !void {
    var out: std.Io.Writer.Discarding = .init(&.{});
    var d: pdf.Document = try .init(gpa, &out.writer, .{ .compress = false });
    defer d.deinit();
    _ = try d.addPng(png);
}

test "png: each header rule refuses a file that is otherwise right" {
    const one_entry = [_][2][]const u8{.{ "PLTE", "\x01\x02\x03" }};
    const Case = struct { w: u32 = 1, h: u32 = 1, depth: u8 = 8, ct: u8 = 0, m: [3]u8 = .{ 0, 0, 0 }, before: []const [2][]const u8 = &.{}, ok: bool = false };
    const cases = [_]Case{
        .{ .ok = true },
        .{ .ct = 3, .before = &one_entry, .ok = true },
        .{ .ct = 3, .depth = 16, .before = &one_entry }, // a palette of 16 bits
        .{ .ct = 2, .depth = 4 },
        .{ .ct = 6, .depth = 2 },
        .{ .ct = 4, .depth = 1 },
        .{ .ct = 0, .depth = 3 },
        .{ .ct = 5 },
        .{ .m = .{ 1, 0, 0 } }, // compression method
        .{ .m = .{ 0, 1, 0 } }, // filter method
        .{ .m = .{ 0, 0, 2 } }, // interlace method 2
        .{ .m = .{ 0, 0, 1 }, .ok = true }, // Adam7
        .{ .w = 0 },
        .{ .h = 0 },
        .{ .w = 16385 },
        .{ .h = 16385 },
        .{ .w = 16384, .ok = true },
        .{ .h = 16384, .ok = true },
        .{ .w = 4097, .h = 4096 },
        .{ .w = 4096, .h = 4096, .ok = true },
    };
    for (cases, 0..) |c, ci| {
        const png = try zeros(c.w, c.h, c.depth, c.ct, c.m, c.before);
        defer gpa.free(png);
        errdefer std.debug.print("case {d}\n", .{ci});
        if (c.ok) try expectAccepted(png) else try expectRefused(png);
    }
}

test "png: chunk rules, each on a file that is otherwise right" {
    const g2 = "\x00\x00";
    const rgb_plte = [_][2][]const u8{.{ "PLTE", "\x01\x02\x03" }};
    const Case = struct { ct: u8 = 0, before: []const [2][]const u8, ok: bool = false };
    const cases = [_]Case{
        .{ .before = &.{}, .ok = true },
        .{ .before = &.{.{ "tRNS", g2 }}, .ok = true },
        .{ .before = &.{.{ "fcTL", "\x00\x00\x00\x00" }}, .ok = true }, // animation chunks are skipped
        .{ .before = &.{.{ "fdAT", "\x00\x00\x00\x00" }}, .ok = true },
        .{ .before = &.{.{ "acTL", "\x00\x00\x00\x02\x00\x00\x00\x00" }}, .ok = true },
        .{ .ct = 2, .before = &rgb_plte, .ok = true },
        .{ .ct = 2, .before = &(rgb_plte ++ rgb_plte) }, // two palettes
        .{ .ct = 2, .before = &.{ .{ "tRNS", "\x00\x00\x00\x00\x00\x00" }, .{ "PLTE", "\x01\x02\x03" } } }, // palette behind tRNS
        .{ .ct = 2, .before = &.{.{ "tRNS", g2 }} }, // RGB tRNS is six bytes
    };
    for (cases, 0..) |c, ci| {
        const png = try zeros(1, 1, 8, c.ct, .{ 0, 0, 0 }, c.before);
        defer gpa.free(png);
        errdefer std.debug.print("case {d}\n", .{ci});
        if (c.ok) try expectAccepted(png) else try expectRefused(png);
    }
    // a chunk that is not IHDR where the header should be, with a header's 13 bytes
    var l: Bytes = .empty;
    defer l.deinit(gpa);
    try l.appendSlice(gpa, signature);
    try ihdrFull(&l, "gAMA", 1, 1, 8, 0, .{ 0, 0, 0 });
    try idat(&l, "\x00\x00", 1);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    // a palette behind the first IDAT
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 1, 1, 8, 2, 0);
    try idat(&l, "\x00\x00\x00\x00", 1);
    try chunk(&l, "PLTE", "\x01\x02\x03");
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    // another chunk in the run of IDATs, the data themselves being right
    l.clearRetainingCapacity();
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 2, 1, 8, 0, 0);
    const z = try zlib("\x00\x01\x02");
    defer gpa.free(z);
    try chunk(&l, "IDAT", z[0..5]);
    try chunk(&l, "tEXt", "k\x00v");
    try chunk(&l, "IDAT", z[5..]);
    try chunk(&l, "IEND", "");
    try expectRefused(l.items);
    l.clearRetainingCapacity(); // the same without the chunk in between
    try l.appendSlice(gpa, signature);
    try ihdr(&l, 2, 1, 8, 0, 0);
    try chunk(&l, "IDAT", z[0..5]);
    try chunk(&l, "IDAT", z[5..]);
    try chunk(&l, "IEND", "");
    try expectAccepted(l.items);
}

test "png: random pictures at every depth, with every filter, come back as written" {
    var prng = std.Random.DefaultPrng.init(0x706e67);
    const r = prng.random();
    const cts = [_]u8{ 0, 2, 4, 6 };
    for (cts) |ct| for ([_]u8{ 8, 16 }) |depth| for ([_]u8{ 1, 2, 3, 4, 0 }) |f| {
        const w = 7;
        const h = 6;
        const per: usize = switch (ct) {
            0 => 1,
            4 => 2,
            2 => 3,
            else => 4,
        };
        var samples: [w * h * 4]u16 = undefined;
        for (samples[0 .. w * h * per]) |*v| v.* = if (depth == 16) r.int(u16) else r.int(u8);
        const png = try encode(.{ .w = w, .depth = depth, .ct = ct, .samples = samples[0 .. w * h * per], .filters = &.{f} });
        defer gpa.free(png);
        const g = try roundtrip(png);
        defer g.deinit();
        const keep: usize = if (ct == 0 or ct == 4) 1 else 3;
        for (0..w * h) |px| for (0..keep) |k| {
            const v = samples[px * per + k];
            const want: u8 = if (depth == 16) @intCast((@as(u32, v) * 255 + 32767) / 65535) else @intCast(v);
            try testing.expectEqual(want, g.color[px * keep + k]);
        };
    };
}
