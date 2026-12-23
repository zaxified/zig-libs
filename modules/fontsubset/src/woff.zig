// SPDX-License-Identifier: MIT

//! WOFF 2.0 and WOFF 1.0 (W3C Recommendations): the web font `subset` wrote,
//! packed the way a browser downloads it.
//!
//! WOFF 2.0 puts every table into one Brotli stream (quality 11, font mode:
//! what fontTools uses), `glyf` and `loca` after the transform of §5.1–5.3
//! (fontTools' default, and fontTools' bytes): outlines split
//! into streams of contour counts, point counts, flags, coordinate triplets,
//! components, bounding boxes and instructions, `loca` left for the decoder
//! to rebuild. A CFF font's tables go in as they are (the spec defines no
//! CFF transform). The transform of `hmtx` (§5.4) is there on request, off by
//! default as in fontTools. WOFF 1.0 compresses each table with zlib on its own (level
//! 6, fontTools' default), `head` stored as it is, a table that does not
//! shrink stored as it is.
//!
//! Only a font `subset` wrote is read here, but an outline is copied from the
//! source font byte for byte, so every offset, count and length is checked:
//! a glyph that cannot be transformed is `error.Malformed`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const flate = std.compress.flate;
const brotli = @import("brotli");

pub const Error = Allocator.Error || error{Malformed};

/// The tags a WOFF 2.0 directory names by their index (§4.1); 63 means the
/// tag itself follows.
pub const known_tags = [63]*const [4]u8{
    "cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2", "post", "cvt ", "fpgm", "glyf", "loca", "prep",
    "CFF ", "VORG", "EBDT", "EBLC", "gasp", "hdmx", "kern", "LTSH", "PCLT", "VDMX", "vhea", "vmtx", "BASE",
    "GDEF", "GPOS", "GSUB", "EBSC", "JSTF", "MATH", "CBDT", "CBLC", "COLR", "CPAL", "SVG ", "sbix", "acnt",
    "avar", "bdat", "bloc", "bsln", "cvar", "fdsc", "feat", "fmtx", "fvar", "gvar", "hsty", "just", "lcar",
    "mort", "morx", "opbd", "prop", "trak", "Zapf", "Silf", "Glat", "Gloc", "Feat", "Sill",
};

/// Index 63: the tag is written out.
const arbitrary_tag: u8 = 63;

fn knownIndex(t: *const [4]u8) u8 {
    for (known_tags, 0..) |k, i| if (std.mem.eql(u8, k, t)) return @intCast(i);
    return arbitrary_tag;
}

/// A table of the font file, with the check sum its directory gives.
const Table = struct { tag: *const [4]u8, checksum: u32, data: []const u8 };

/// The tables of a font file, in the order of its directory (`subset`
/// sorts it, as both formats want).
fn readTables(gpa: Allocator, sfnt: []const u8) Error![]Table {
    const count = try at(u16, sfnt, 4);
    const tables = try gpa.alloc(Table, count);
    errdefer gpa.free(tables);
    for (tables, 0..) |*t, i| {
        const rec = 12 + i * 16;
        const len: usize = try at(u32, sfnt, rec + 12);
        const off: usize = try at(u32, sfnt, rec + 8);
        if (off > sfnt.len or sfnt.len - off < len) return error.Malformed;
        t.* = .{ .tag = sfnt[rec..][0..4], .checksum = try at(u32, sfnt, rec + 4), .data = sfnt[off..][0..len] };
    }
    return tables;
}

fn find(tables: []const Table, name: *const [4]u8) ?[]const u8 {
    for (tables) |t| if (std.mem.eql(u8, t.tag, name)) return t.data;
    return null;
}

// ── WOFF 2.0 ────────────────────────────────────────────────────────────────

/// A font file (`ttf`/`otf`, one face) as WOFF 2.0; the caller frees it. The
/// `head` table goes in as it is: `subset` already set its flag for "a
/// lossless modifying transform" (bit 11), so its check sum adjustment is
/// that of the font file given. `hmtx_transform` asks for the transformed
/// `hmtx` (§5.4) too: the side bearings that equal their glyph's `xMin` are
/// left out (both arrays, or the one that can be).
pub fn woff2(gpa: Allocator, sfnt: []const u8, hmtx_transform: bool) Error![]u8 {
    const tables = try readTables(gpa, sfnt);
    defer gpa.free(tables);
    const head = find(tables, "head") orelse return error.Malformed;
    const index_format = try at(u16, head, 50);
    if (index_format > 1) return error.Malformed;

    var glyf_t: ?Transformed = null;
    defer if (glyf_t) |g| gpa.free(g.data);
    if (find(tables, "glyf")) |glyf| if (find(tables, "loca")) |loca| {
        const maxp = find(tables, "maxp") orelse return error.Malformed;
        glyf_t = try transformGlyf(gpa, glyf, loca, try at(u16, maxp, 4), index_format);
    };

    // only beside a transformed `glyf`, from whose boxes a decoder takes the bearings
    const hmtx_t: ?[]u8 = if (hmtx_transform and glyf_t != null) try transformHmtx(gpa, tables, index_format == 1) else null;
    defer if (hmtx_t) |h| gpa.free(h);

    var dir: std.ArrayList(u8) = .empty;
    defer dir.deinit(gpa);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    var sfnt_size: usize = 12 + 16 * tables.len;
    for (tables) |t| {
        const is_glyf = std.mem.eql(u8, t.tag, "glyf");
        const glyf_or_loca = is_glyf or std.mem.eql(u8, t.tag, "loca");
        const index = knownIndex(t.tag);
        const is_hmtx = hmtx_t != null and std.mem.eql(u8, t.tag, "hmtx");
        // glyf and loca: version 0 is the transform, 3 none; hmtx: 1 is the transform; else 0 is none
        const version: u8 = if (glyf_or_loca and glyf_t == null) 3 else @intFromBool(is_hmtx);
        try dir.append(gpa, index | version << 6);
        if (index == arbitrary_tag) try dir.appendSlice(gpa, t.tag);
        try putBase128(gpa, &dir, try size32(t.data.len));
        var decoded_len = t.data.len;
        if (glyf_or_loca and glyf_t != null) {
            const g = glyf_t.?;
            // loca is rebuilt from glyf: nothing of it is stored
            const stored: []const u8 = if (is_glyf) g.data else &.{};
            try putBase128(gpa, &dir, try size32(stored.len));
            try data.appendSlice(gpa, stored);
            if (is_glyf) decoded_len = g.bound;
        } else if (is_hmtx) {
            try putBase128(gpa, &dir, try size32(hmtx_t.?.len));
            try data.appendSlice(gpa, hmtx_t.?);
        } else try data.appendSlice(gpa, t.data);
        sfnt_size += std.mem.alignForward(usize, decoded_len, 4);
    }

    const compressed = try brotli.compressWith(gpa, data.items, .{ .effort = .q11, .mode = .font });
    defer gpa.free(compressed);
    const len = std.mem.alignForward(usize, woff2_header_len + dir.items.len + compressed.len, 4);
    const out = try gpa.alloc(u8, len);
    errdefer gpa.free(out);
    @memset(out, 0);
    @memcpy(out[0..4], "wOF2");
    put(u32, out, 4, try at(u32, sfnt, 0)); // the font's own version: TrueType or 'OTTO'
    put(u32, out, 8, try size32(len));
    put(u16, out, 12, @intCast(tables.len));
    // the size a decoder needs; the spec makes it a hint, and `glyf` comes back larger than given
    put(u32, out, 16, try size32(sfnt_size));
    put(u32, out, 20, @intCast(compressed.len));
    put(u32, out, 24, try at(u32, head, 4)); // major and minor version: the font's revision, as fontTools
    // no metadata, no private block: the offsets and lengths stay 0
    @memcpy(out[woff2_header_len..][0..dir.items.len], dir.items);
    @memcpy(out[woff2_header_len + dir.items.len ..][0..compressed.len], compressed);
    return out;
}

const woff2_header_len = 48;

/// The transformed `glyf`, and the most bytes the `glyf` a decoder rebuilds
/// from it can take.
const Transformed = struct { data: []u8, bound: usize };

/// The streams of the transformed `glyf`, in the order they are written.
const Stream = enum { n_contour, n_points, flag, glyph, composite, bbox, instruction };

/// `glyf` and `loca` as WOFF 2.0's transformed `glyf` (§5.1). Null when a
/// glyph has cubic curves (flag bit 7), which the transform cannot carry:
/// then both tables go in as they are, as fontTools does.
fn transformGlyf(gpa: Allocator, glyf: []const u8, loca: []const u8, num_glyphs: u16, index_format: u16) Error!?Transformed {
    const ends = try glyphEnds(gpa, glyf, loca, num_glyphs, index_format == 1);
    defer gpa.free(ends);
    var s: [@typeInfo(Stream).@"enum".field_names.len]std.ArrayList(u8) = @splat(.empty);
    defer for (&s) |*l| l.deinit(gpa);
    const bbox_bitmap = try gpa.alloc(u8, ((@as(usize, num_glyphs) + 31) >> 5) << 2);
    defer gpa.free(bbox_bitmap);
    @memset(bbox_bitmap, 0);
    const overlap = try gpa.alloc(u8, (@as(usize, num_glyphs) + 7) >> 3);
    defer gpa.free(overlap);
    @memset(overlap, 0);
    var has_overlap = false;
    var flags: std.ArrayList(u8) = .empty; // one per point
    defer flags.deinit(gpa);
    var deltas: std.ArrayList([2]i32) = .empty;
    defer deltas.deinit(gpa);

    for (0..num_glyphs) |i| {
        const g = glyf[ends[i]..ends[i + 1]];
        const contours: i16 = if (g.len == 0) 0 else try at(i16, g, 0);
        // every negative count is a composite (as `subset` reads it); the transform knows -1
        try putInt(i16, gpa, &s[@backingInt(Stream.n_contour)], @max(contours, -1));
        if (contours == 0) continue; // empty: no box either
        if (g.len < 10) return error.Malformed;
        const bit = @as(u8, 0x80) >> @intCast(i & 7);
        if (contours < 0) {
            try composite(gpa, &s, g);
            // a composite's box is always written: the decoder cannot compute it
            bbox_bitmap[i >> 3] |= bit;
            try s[@backingInt(Stream.bbox)].appendSlice(gpa, g[2..10]);
            continue;
        }

        // simple: points per contour, from the end points
        const c: usize = @intCast(contours);
        var points: usize = 0;
        for (0..c) |k| {
            const end: usize = try at(u16, g, 10 + k * 2);
            if (end + 1 < points) return error.Malformed; // end points go back
            const in_contour = std.math.cast(u16, end + 1 - points) orelse return error.Malformed;
            try put255(gpa, &s[@backingInt(Stream.n_points)], in_contour);
            points = end + 1;
        }
        const ilen: usize = try at(u16, g, 10 + c * 2);
        var p = 12 + c * 2;
        if (ilen > g.len - p) return error.Malformed;
        const instructions = g[p..][0..ilen];
        p += ilen;

        flags.clearRetainingCapacity();
        while (flags.items.len < points) {
            const f = try at(u8, g, p);
            p += 1;
            var run: usize = 1;
            if (f & 0x08 != 0) { // repeated so many more times
                run += try at(u8, g, p);
                p += 1;
            }
            if (run > points - flags.items.len) return error.Malformed;
            if (f & 0x80 != 0) return null; // a cubic curve
            try flags.appendNTimes(gpa, f, run);
        }
        // x, then y: one byte with its sign in the flag, none (the same as before) or two bytes
        try deltas.resize(gpa, points);
        for ([2]u8{ 0x02, 0x04 }, [2]u8{ 0x10, 0x20 }, 0..) |short, same, axis| {
            for (flags.items, deltas.items) |f, *d| {
                d[axis] = if (f & short != 0) byte: {
                    const b: i32 = try at(u8, g, p);
                    p += 1;
                    break :byte if (f & same != 0) b else -b;
                } else if (f & same != 0) 0 else word: {
                    const w = try at(i16, g, p);
                    p += 2;
                    break :word w;
                };
            }
        }

        var x: i64 = 0;
        var y: i64 = 0;
        var box: [4]i64 = .{ std.math.maxInt(i64), std.math.maxInt(i64), std.math.minInt(i64), std.math.minInt(i64) };
        for (flags.items, deltas.items) |f, d| {
            try putTriplet(gpa, &s, d[0], d[1], f & 0x01 != 0);
            x += d[0];
            y += d[1];
            box = .{ @min(box[0], x), @min(box[1], y), @max(box[2], x), @max(box[3], y) };
        }
        // the box is written only when it is not the one the points give
        for (box, 0..) |v, k| {
            if (v != try at(i16, g, 2 + k * 2)) {
                bbox_bitmap[i >> 3] |= bit;
                try s[@backingInt(Stream.bbox)].appendSlice(gpa, g[2..10]);
                break;
            }
        }
        if (flags.items[0] & 0x40 != 0) { // OVERLAP_SIMPLE, kept in a bitmap of its own
            overlap[i >> 3] |= bit;
            has_overlap = true;
        }
        try put255(gpa, &s[@backingInt(Stream.glyph)], @intCast(ilen));
        try s[@backingInt(Stream.instruction)].appendSlice(gpa, instructions);
    }

    var header: [36]u8 = @splat(0);
    put(u16, &header, 2, @intFromBool(has_overlap)); // option flags: bit 0, the overlap bitmap
    put(u16, &header, 4, num_glyphs);
    put(u16, &header, 6, index_format);
    var total: usize = header.len + bbox_bitmap.len + if (has_overlap) overlap.len else 0;
    for (s, 0..) |l, k| {
        const size = l.items.len + if (k == @backingInt(Stream.bbox)) bbox_bitmap.len else 0;
        put(u32, &header, 8 + k * 4, try size32(size));
        total += l.items.len;
    }
    const out = try gpa.alloc(u8, total);
    errdefer gpa.free(out);
    var w: std.Io.Writer = .fixed(out);
    w.writeAll(&header) catch unreachable; // `total` counts every byte
    for (s, 0..) |l, k| {
        if (k == @backingInt(Stream.bbox)) w.writeAll(bbox_bitmap) catch unreachable;
        w.writeAll(l.items) catch unreachable;
    }
    if (has_overlap) w.writeAll(overlap) catch unreachable;
    std.debug.assert(w.end == total);
    return .{ .data = out, .bound = try glyfBound(glyf, ends) };
}

/// `hmtx` as WOFF 2.0's transformed `hmtx` (§5.4), as fontTools writes it: a
/// flag byte, the advances, then each array of side bearings only when one of
/// its bearings differs from its glyph's `xMin` (0 for a glyph without
/// contours). Null when neither can be left out.
fn transformHmtx(gpa: Allocator, tables: []const Table, long_loca: bool) Error!?[]u8 {
    const hmtx = find(tables, "hmtx") orelse return null;
    const glyf = find(tables, "glyf") orelse return null;
    const loca = find(tables, "loca") orelse return null;
    const num_glyphs = try at(u16, find(tables, "maxp") orelse return error.Malformed, 4);
    const metrics: usize = try at(u16, find(tables, "hhea") orelse return error.Malformed, 34);
    if (metrics > num_glyphs or (metrics == 0 and num_glyphs != 0)) return error.Malformed;
    const bearings = num_glyphs - metrics;
    if (hmtx.len != 4 * metrics + 2 * bearings) return error.Malformed;
    const ends = try glyphEnds(gpa, glyf, loca, num_glyphs, long_loca);
    defer gpa.free(ends);

    var has: [2]bool = .{ false, false }; // of the two arrays, which must be written
    for (0..num_glyphs) |i| {
        const g = glyf[ends[i]..ends[i + 1]];
        const x_min: i16 = if (g.len == 0 or try at(i16, g, 0) == 0) 0 else try at(i16, g, 2);
        const long = i < metrics;
        const off = if (long) i * 4 + 2 else metrics * 4 + (i - metrics) * 2;
        if (try at(i16, hmtx, off) != x_min) has[@intFromBool(!long)] = true;
    }
    if (has[0] and has[1]) return null;

    const size = 1 + 2 * metrics + (if (has[0]) 2 * metrics else 0) + (if (has[1]) 2 * bearings else 0);
    const out = try gpa.alloc(u8, size);
    out[0] = @as(u8, @intFromBool(!has[0])) | @as(u8, @intFromBool(!has[1])) << 1;
    var w: usize = 1;
    for (0..metrics) |i| {
        @memcpy(out[w..][0..2], hmtx[i * 4 ..][0..2]);
        w += 2;
    }
    if (has[0]) for (0..metrics) |i| {
        @memcpy(out[w..][0..2], hmtx[i * 4 + 2 ..][0..2]);
        w += 2;
    };
    if (has[1]) @memcpy(out[w..], hmtx[metrics * 4 ..]);
    return out;
}

/// A composite glyph's components into their stream, its instructions into theirs.
fn composite(gpa: Allocator, s: *[7]std.ArrayList(u8), g: []const u8) Error!void {
    var p: usize = 10;
    var instructions = false;
    while (true) {
        const flags = try at(u16, g, p);
        // flags and glyph, the arguments (bytes or words), a scale, two scales or a matrix
        const size: usize = 4 + @as(usize, if (flags & 0x0001 != 0) 4 else 2) +
            @as(usize, if (flags & 0x0008 != 0) 2 else if (flags & 0x0040 != 0) 4 else if (flags & 0x0080 != 0) 8 else 0);
        if (size > g.len - p) return error.Malformed;
        p += size;
        instructions = instructions or flags & 0x0100 != 0;
        if (flags & 0x0020 == 0) break; // no more components
    }
    try s[@backingInt(Stream.composite)].appendSlice(gpa, g[10..p]);
    if (!instructions) return;
    const ilen: usize = try at(u16, g, p);
    if (ilen > g.len - p - 2) return error.Malformed;
    try put255(gpa, &s[@backingInt(Stream.glyph)], @intCast(ilen));
    try s[@backingInt(Stream.instruction)].appendSlice(gpa, g[p + 2 ..][0..ilen]);
}

/// The offset of every glyph in `glyf`, and of its end, from `loca`. They
/// only rise, so glyphs share no bytes.
fn glyphEnds(gpa: Allocator, glyf: []const u8, loca: []const u8, num_glyphs: u16, long: bool) Error![]u32 {
    const ends = try gpa.alloc(u32, @as(usize, num_glyphs) + 1);
    errdefer gpa.free(ends);
    var prev: u32 = 0;
    for (ends, 0..) |*e, i| {
        const v: u32 = if (long) try at(u32, loca, i * 4) else @as(u32, try at(u16, loca, i * 2)) * 2;
        if (v < prev or v > glyf.len) return error.Malformed;
        e.* = v;
        prev = v;
    }
    return ends;
}

/// The most bytes the `glyf` a WOFF 2.0 decoder rebuilds can take, for
/// outlines at `ends`: per glyph its header, end points and instructions,
/// a flag and two coordinates of two bytes per point, and padding to 4
/// (a decoder may pad each glyph to 4: fontTools does before it transforms,
/// for the reference decoder). A composite comes back no longer
/// than it was. `subset` takes long `loca` offsets when this passes what
/// short ones can address, or the decoder's offsets would overflow.
pub fn glyfBound(glyf: []const u8, ends: []const u32) Error!usize {
    var total: usize = 0;
    for (ends[0 .. ends.len - 1], ends[1..]) |from, to| {
        if (from > to or to > glyf.len) return error.Malformed;
        const g = glyf[from..to];
        if (g.len == 0) continue;
        const contours = try at(i16, g, 0);
        if (contours < 0) {
            total +|= g.len + 3;
        } else if (contours > 0) {
            const c: usize = @intCast(contours);
            const points = @as(usize, try at(u16, g, 8 + c * 2)) + 1;
            const ilen: usize = try at(u16, g, 10 + c * 2);
            total +|= 10 + 2 * c + 2 + ilen + 5 * points + 3; // saturates on a 32-bit usize
        }
    }
    return total;
}

/// A point's move as a flag (on the curve or not, and how the move is
/// written) and one to four bytes (§5.2's triplet encoding, the shortest
/// form for the move, chosen as fontTools chooses).
fn putTriplet(gpa: Allocator, s: *[7]std.ArrayList(u8), dx: i32, dy: i32, on_curve: bool) Allocator.Error!void {
    const ax: u32 = @abs(dx);
    const ay: u32 = @abs(dy);
    const off_bit: u32 = if (on_curve) 0 else 128;
    const x_sign: u32 = @intFromBool(dx >= 0);
    const y_sign: u32 = @intFromBool(dy >= 0);
    const signs = x_sign + 2 * y_sign;
    var b: [4]u8 = undefined;
    const flag: u32, const n: usize = if (dx == 0 and ay < 1280) f: {
        b[0] = @truncate(ay);
        break :f .{ ((ay & 0xf00) >> 7) + y_sign, 1 };
    } else if (dy == 0 and ax < 1280) f: {
        b[0] = @truncate(ax);
        break :f .{ 10 + ((ax & 0xf00) >> 7) + x_sign, 1 };
    } else if (ax < 65 and ay < 65) f: {
        b[0] = @intCast(((ax - 1) & 0xf) << 4 | ((ay - 1) & 0xf));
        break :f .{ 20 + ((ax - 1) & 0x30) + (((ay - 1) & 0x30) >> 2) + signs, 1 };
    } else if (ax < 769 and ay < 769) f: {
        b[0] = @truncate(ax - 1);
        b[1] = @truncate(ay - 1);
        break :f .{ 84 + 12 * (((ax - 1) & 0x300) >> 8) + (((ay - 1) & 0x300) >> 6) + signs, 2 };
    } else if (ax < 4096 and ay < 4096) f: {
        b[0] = @intCast(ax >> 4);
        b[1] = @intCast((ax & 0xf) << 4 | ay >> 8);
        b[2] = @truncate(ay);
        break :f .{ 120 + signs, 3 };
    } else f: {
        b[0] = @intCast(ax >> 8);
        b[1] = @truncate(ax);
        b[2] = @intCast(ay >> 8);
        b[3] = @truncate(ay);
        break :f .{ 124 + signs, 4 };
    };
    try s[@backingInt(Stream.flag)].append(gpa, @intCast(off_bit + flag));
    try s[@backingInt(Stream.glyph)].appendSlice(gpa, b[0..n]);
}

/// 255UInt16 (§3), in its shortest form, as fontTools writes it.
fn put255(gpa: Allocator, l: *std.ArrayList(u8), v: u16) Allocator.Error!void {
    if (v < 253) return l.append(gpa, @intCast(v));
    if (v < 506) return l.appendSlice(gpa, &.{ 255, @intCast(v - 253) });
    if (v < 762) return l.appendSlice(gpa, &.{ 254, @intCast(v - 506) });
    return l.appendSlice(gpa, &.{ 253, @intCast(v >> 8), @truncate(v) });
}

/// UIntBase128 (§3): seven bits a byte, the most significant first, no
/// leading zeros.
fn putBase128(gpa: Allocator, l: *std.ArrayList(u8), v: u32) Allocator.Error!void {
    var size: usize = 1;
    var rest = v >> 7;
    while (rest != 0) : (rest >>= 7) size += 1;
    for (0..size) |i| {
        const b: u8 = @truncate(v >> @intCast(7 * (size - 1 - i)));
        try l.append(gpa, if (i + 1 < size) b | 0x80 else b & 0x7f);
    }
}

// ── WOFF 1.0 ────────────────────────────────────────────────────────────────

/// A font file as WOFF 1.0; the caller frees it. The tables are the font's,
/// each zlib-compressed when that makes it smaller; a decoder gets the same
/// font file back, byte for byte.
pub fn woff1(gpa: Allocator, sfnt: []const u8) Error![]u8 {
    const tables = try readTables(gpa, sfnt);
    defer gpa.free(tables);
    const head = find(tables, "head") orelse return error.Malformed;
    const dir_end = woff1_header_len + tables.len * 20;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try out.appendNTimes(gpa, 0, dir_end);

    const window = try gpa.alloc(u8, flate.max_window_len);
    defer gpa.free(window);
    const z = try gpa.create(flate.Compress); // ~224 KiB of tables: not on the stack
    defer gpa.destroy(z);
    var zout: std.Io.Writer.Allocating = try .initCapacity(gpa, 4096);
    defer zout.deinit();
    for (tables, 0..) |t, i| {
        var body = t.data;
        // `head` as it is, as fontTools stores it
        if (!std.mem.eql(u8, t.tag, "head")) {
            zout.clearRetainingCapacity();
            // writing into `Allocating` fails only when it cannot grow
            z.* = flate.Compress.init(&zout.writer, window, .zlib, .default) catch return error.OutOfMemory;
            z.writer.writeAll(t.data) catch return error.OutOfMemory;
            z.finish() catch return error.OutOfMemory;
            if (zout.written().len < t.data.len) body = zout.written();
        }
        const rec = woff1_header_len + i * 20;
        @memcpy(out.items[rec..][0..4], t.tag);
        put(u32, out.items, rec + 4, try size32(out.items.len));
        put(u32, out.items, rec + 8, @intCast(body.len));
        put(u32, out.items, rec + 12, @intCast(t.data.len));
        put(u32, out.items, rec + 16, t.checksum);
        try out.appendSlice(gpa, body);
        try out.appendNTimes(gpa, 0, std.mem.alignForward(usize, body.len, 4) - body.len);
    }
    const o = out.items;
    @memcpy(o[0..4], "wOFF");
    put(u32, o, 4, try at(u32, sfnt, 0));
    put(u32, o, 8, try size32(o.len));
    put(u16, o, 12, @intCast(tables.len));
    put(u32, o, 16, try size32(sfnt.len)); // the font file a decoder writes: this one
    put(u32, o, 20, try at(u32, head, 4)); // major and minor version: the font's revision
    return out.toOwnedSlice(gpa);
}

const woff1_header_len = 44;

// ── bytes ───────────────────────────────────────────────────────────────────

fn size32(n: usize) error{Malformed}!u32 {
    return std.math.cast(u32, n) orelse error.Malformed;
}

fn at(comptime T: type, data: []const u8, off: usize) error{Malformed}!T {
    const n = @divExact(@bitSizeOf(T), 8);
    if (off > data.len or data.len - off < n) return error.Malformed;
    return std.mem.readInt(T, data[off..][0..n], .big);
}

fn put(comptime T: type, out: []u8, off: usize, v: T) void {
    std.mem.writeInt(T, out[off..][0..@divExact(@bitSizeOf(T), 8)], v, .big);
}

fn putInt(comptime T: type, gpa: Allocator, l: *std.ArrayList(u8), v: T) Allocator.Error!void {
    var b: [@divExact(@bitSizeOf(T), 8)]u8 = undefined;
    std.mem.writeInt(T, &b, v, .big);
    try l.appendSlice(gpa, &b);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const back = @import("woff_test.zig");

test "255UInt16 in its shortest form, read back" {
    const gpa = testing.allocator;
    const cases = [_]struct { u16, []const u8 }{
        .{ 0, &.{0} },               .{ 252, &.{252} },               .{ 253, &.{ 255, 0 } },
        .{ 505, &.{ 255, 252 } },    .{ 506, &.{ 254, 0 } },          .{ 761, &.{ 254, 255 } },
        .{ 762, &.{ 253, 2, 250 } }, .{ 65535, &.{ 253, 255, 255 } },
    };
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(gpa);
    for (cases) |c| {
        l.clearRetainingCapacity();
        try put255(gpa, &l, c[0]);
        try testing.expectEqualSlices(u8, c[1], l.items);
        var cur: back.Cursor = .{ .data = l.items };
        try testing.expectEqual(c[0], try cur.short255());
    }
}

test "UIntBase128 without leading zeros, read back" {
    const gpa = testing.allocator;
    const cases = [_]struct { u32, []const u8 }{
        .{ 0, &.{0} },                                    .{ 127, &.{0x7f} },                                  .{ 128, &.{ 0x81, 0x00 } },
        .{ 16383, &.{ 0xff, 0x7f } },                     .{ 16384, &.{ 0x81, 0x80, 0x00 } },                  .{ 24567, &.{ 0x81, 0xbf, 0x77 } },
        .{ 1 << 28, &.{ 0x81, 0x80, 0x80, 0x80, 0x00 } }, .{ 0xffffffff, &.{ 0x8f, 0xff, 0xff, 0xff, 0x7f } },
    };
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(gpa);
    for (cases) |c| {
        l.clearRetainingCapacity();
        try putBase128(gpa, &l, c[0]);
        try testing.expectEqualSlices(u8, c[1], l.items);
        var cur: back.Cursor = .{ .data = l.items };
        try testing.expectEqual(c[0], try cur.base128());
    }
}

test "triplets: every form, both signs, at the limits, in the shortest form" {
    const gpa = testing.allocator;
    const values = [_]i32{ 0, 1, 15, 16, 63, 64, 65, 255, 256, 767, 768, 769, 1279, 1280, 4095, 4096, 32767, -1, -16, -64, -65, -768, -769, -1279, -1280, -4095, -4096, -32768 };
    var s: [7]std.ArrayList(u8) = @splat(.empty);
    defer for (&s) |*l| l.deinit(gpa);
    for (values) |dx| for (values) |dy| for ([_]bool{ true, false }) |on| {
        for (&s) |*l| l.clearRetainingCapacity();
        try putTriplet(gpa, &s, dx, dy, on);
        const flags = s[@backingInt(Stream.flag)].items;
        try testing.expectEqual(1, flags.len);
        try testing.expectEqual(on, flags[0] < 128);
        var cur: back.Cursor = .{ .data = s[@backingInt(Stream.glyph)].items };
        try testing.expectEqual([2]i32{ dx, dy }, try back.triplet(flags[0], &cur));
        try testing.expectEqual(cur.data.len, cur.pos);
        // the form fontTools chooses: the first that holds the move
        const ax = @abs(dx);
        const ay = @abs(dy);
        const want: usize = if ((dx == 0 and ay < 1280) or (dy == 0 and ax < 1280)) 1 else if (ax < 65 and ay < 65) 1 else if (ax < 769 and ay < 769) 2 else if (ax < 4096 and ay < 4096) 3 else 4;
        try testing.expectEqual(want, cur.data.len);
    };
}

test "the most bytes a decoder rebuilds" {
    // a simple glyph of two contours (end points 3 and 9), 3 bytes of instructions;
    // an empty one; a composite of 20 bytes; one with no contours but a box
    var glyf: [16 + 20 + 10]u8 = @splat(0);
    put(i16, &glyf, 0, 2);
    put(u16, &glyf, 10, 3);
    put(u16, &glyf, 12, 9);
    put(u16, &glyf, 14, 3);
    put(i16, &glyf, 16, -1);
    try testing.expectEqual(10 + 4 + 2 + 3 + 5 * 10 + 3, try glyfBound(&glyf, &.{ 0, 16 }));
    try testing.expectEqual(20 + 3, try glyfBound(&glyf, &.{ 16, 16, 36 }));
    try testing.expectEqual(0, try glyfBound(&glyf, &.{ 36, 46 }));
    try testing.expectEqual((10 + 4 + 2 + 3 + 5 * 10 + 3) + 23, try glyfBound(&glyf, &.{ 0, 16, 36, 36, 46 }));
    try testing.expectError(error.Malformed, glyfBound(&glyf, &.{ 16, 0 }));
    try testing.expectError(error.Malformed, glyfBound(&glyf, &.{ 0, 47 }));
    try testing.expectError(error.Malformed, glyfBound(glyf[0..15], &.{ 0, 15 })); // the instructions' length cut off
}

test "a table without a known tag is named in full" {
    const gpa = testing.allocator;
    const head: [54]u8 = @splat(7);
    const sfnt = try back.writeSfnt(gpa, 0x00010000, &.{
        .{ .tag = "head".*, .data = &head },
        .{ .tag = "zzzz".*, .data = "the rest" },
    });
    defer gpa.free(sfnt);
    var h = head;
    put(u16, &h, 50, 0);
    const font = try back.writeSfnt(gpa, 0x00010000, &.{ .{ .tag = "head".*, .data = &h }, .{ .tag = "zzzz".*, .data = "the rest" } });
    defer gpa.free(font);
    try testing.expectError(error.Malformed, woff2(gpa, sfnt, false)); // index format 0x0707
    const w2 = try woff2(gpa, font, false);
    defer gpa.free(w2);
    try testing.expectEqualSlices(u8, &.{ 1, 54, 63, 'z', 'z', 'z', 'z', 8 }, w2[48..56]);
    const b2 = try back.decodeWoff2(gpa, w2);
    defer gpa.free(b2);
    try testing.expectEqualSlices(u8, font, b2);
    const w1 = try woff1(gpa, font);
    defer gpa.free(w1);
    const b1 = try back.decodeWoff1(gpa, w1);
    defer gpa.free(b1);
    try testing.expectEqualSlices(u8, font, b1);
    // a font file without head is not one `subset` wrote
    const headless = try back.writeSfnt(gpa, 0x00010000, &.{.{ .tag = "zzzz".*, .data = "the rest" }});
    defer gpa.free(headless);
    try testing.expectError(error.Malformed, woff2(gpa, headless, false));
    try testing.expectError(error.Malformed, woff1(gpa, headless));
}

test "the transformed hmtx is fontTools' byte for byte" {
    const gpa = testing.allocator;
    const goldens = [_]struct { []const u8, []const u8 }{
        .{ @embedFile("testdata/subset_hinted.ttf"), @embedFile("testdata/woff2_hmtx_hinted.bin") },
        .{ @embedFile("testdata/subset_unhinted.ttf"), @embedFile("testdata/woff2_hmtx_unhinted.bin") },
    };
    for (goldens) |g| {
        const sfnt, const want = g;
        const tables = try readTables(gpa, sfnt);
        defer gpa.free(tables);
        const t = (try transformHmtx(gpa, tables, try at(u16, find(tables, "head").?, 50) == 1)).?;
        defer gpa.free(t);
        try testing.expectEqualSlices(u8, want, t);
    }
}

test "the hmtx transform leaves out each array of side bearings on its own" {
    const gpa = testing.allocator;
    // three glyphs, two with an advance of their own: a box from x = 5, none, a box from x = -3
    var glyf: [20]u8 = @splat(0);
    put(i16, &glyf, 0, 1);
    put(i16, &glyf, 2, 5);
    put(i16, &glyf, 10, 1);
    put(i16, &glyf, 12, -3);
    const loca = [_]u8{ 0, 0, 0, 5, 0, 5, 0, 10 };
    var maxp: [6]u8 = @splat(0);
    put(u16, &maxp, 4, 3);
    var hhea: [36]u8 = @splat(0);
    put(u16, &hhea, 34, 2);
    const Case = struct { lsb: [3]i16, flags: ?u8, len: usize };
    for ([_]Case{
        .{ .lsb = .{ 5, 0, -3 }, .flags = 3, .len = 5 }, // both left out
        .{ .lsb = .{ 5, 1, -3 }, .flags = 2, .len = 9 }, // an empty glyph's xMin is 0
        .{ .lsb = .{ 5, 0, 7 }, .flags = 1, .len = 7 },
        .{ .lsb = .{ 4, 0, 7 }, .flags = null, .len = 0 }, // nothing to leave out
    }) |c| {
        var hmtx: [10]u8 = undefined;
        put(u16, &hmtx, 0, 600);
        put(i16, &hmtx, 2, c.lsb[0]);
        put(u16, &hmtx, 4, 700);
        put(i16, &hmtx, 6, c.lsb[1]);
        put(i16, &hmtx, 8, c.lsb[2]);
        const tables = [_]Table{
            .{ .tag = "glyf", .checksum = 0, .data = &glyf },
            .{ .tag = "hhea", .checksum = 0, .data = &hhea },
            .{ .tag = "hmtx", .checksum = 0, .data = &hmtx },
            .{ .tag = "loca", .checksum = 0, .data = &loca },
            .{ .tag = "maxp", .checksum = 0, .data = &maxp },
        };
        const got = try transformHmtx(gpa, &tables, false);
        defer if (got) |t| gpa.free(t);
        const flags = c.flags orelse {
            try testing.expectEqual(null, got);
            continue;
        };
        try testing.expectEqual(flags, got.?[0]);
        try testing.expectEqual(c.len, got.?.len);
        var whole: std.ArrayList(u8) = .empty;
        defer whole.deinit(gpa);
        try back.rebuildHmtx(gpa, got.?, 2, 3, 0, &glyf, &loca, &whole);
        try testing.expectEqualSlices(u8, &hmtx, whole.items);
    }
    // metrics past the glyphs, none at all, and an `hmtx` of another length
    for ([_]struct { u16, usize }{ .{ 4, 10 }, .{ 0, 6 }, .{ 2, 9 }, .{ 2, 12 } }) |c| {
        put(u16, &hhea, 34, c[0]);
        const hmtx: [12]u8 = @splat(0);
        const tables = [_]Table{
            .{ .tag = "glyf", .checksum = 0, .data = &glyf },
            .{ .tag = "hhea", .checksum = 0, .data = &hhea },
            .{ .tag = "hmtx", .checksum = 0, .data = hmtx[0..c[1]] },
            .{ .tag = "loca", .checksum = 0, .data = &loca },
            .{ .tag = "maxp", .checksum = 0, .data = &maxp },
        };
        try testing.expectError(error.Malformed, transformHmtx(gpa, &tables, false));
    }
}

test "the hmtx transform takes a glyph without contours to have an xMin of 0" {
    const gpa = testing.allocator;
    // one glyph of ten bytes with no contours and a box from x = 9
    var glyf: [10]u8 = @splat(0);
    put(i16, &glyf, 2, 9);
    const loca = [_]u8{ 0, 0, 0, 5 };
    var maxp: [6]u8 = @splat(0);
    put(u16, &maxp, 4, 1);
    var hhea: [36]u8 = @splat(0);
    put(u16, &hhea, 34, 1);
    const hmtx = [_]u8{ 2, 88, 0, 0 };
    const tables = [_]Table{
        .{ .tag = "glyf", .checksum = 0, .data = &glyf },
        .{ .tag = "hhea", .checksum = 0, .data = &hhea },
        .{ .tag = "hmtx", .checksum = 0, .data = &hmtx },
        .{ .tag = "loca", .checksum = 0, .data = &loca },
        .{ .tag = "maxp", .checksum = 0, .data = &maxp },
    };
    const got = (try transformHmtx(gpa, &tables, false)).?;
    defer gpa.free(got);
    try testing.expectEqualSlices(u8, &.{ 3, 2, 88 }, got);
}

test "the transformed glyf is fontTools' byte for byte" {
    const gpa = testing.allocator;
    const goldens = [_]struct { []const u8, []const u8 }{
        .{ @embedFile("testdata/subset_hinted.ttf"), @embedFile("testdata/woff2_glyf_hinted.bin") },
        .{ @embedFile("testdata/subset_unhinted.ttf"), @embedFile("testdata/woff2_glyf_unhinted.bin") },
    };
    for (goldens) |g| {
        const sfnt, const want = g;
        const tables = try readTables(gpa, sfnt);
        defer gpa.free(tables);
        const head = find(tables, "head").?;
        const t = (try transformGlyf(gpa, find(tables, "glyf").?, find(tables, "loca").?, try at(u16, find(tables, "maxp").?, 4), try at(u16, head, 50))).?;
        defer gpa.free(t.data);
        try testing.expectEqualSlices(u8, want, t.data);
    }
}

test "a glyf bound past 32 bits is exact on 64 and saturates on 32" {
    const gpa = testing.allocator;
    // one contour of 65 536 points: the bound is 5 bytes a point
    var glyph: [14]u8 = @splat(0);
    std.mem.writeInt(u16, glyph[0..2], 1, .big);
    std.mem.writeInt(u16, glyph[10..12], 0xffff, .big);
    const n = 13_200;
    // and behind them a composite, its bound its own length and three
    const glyf = try gpa.alloc(u8, (n + 1) * glyph.len);
    defer gpa.free(glyf);
    const ends = try gpa.alloc(u32, n + 2);
    defer gpa.free(ends);
    ends[0] = 0;
    for (ends[1 .. n + 1], 0..) |*e, i| {
        @memcpy(glyf[i * glyph.len ..][0..glyph.len], &glyph);
        e.* = @intCast((i + 1) * glyph.len);
    }
    ends[n + 1] = @intCast(glyf.len);
    @memset(glyf[n * glyph.len ..], 0xff);
    const one = 10 + 2 + 2 + 5 * 65_536 + 3;
    try testing.expectEqual(@as(usize, @intCast(@min(@as(u64, n) * one + glyph.len + 3, std.math.maxInt(usize)))), try glyfBound(glyf, ends));
}
