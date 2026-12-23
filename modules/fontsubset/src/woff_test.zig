// SPDX-License-Identifier: MIT

//! WOFF 2.0 and WOFF 1.0 read back, for the tests and the fuzz harness. The
//! decoder is written from the W3C texts, not from the encoder: it rebuilds
//! the font file (each glyph padded to 4, as decoders may) and
//! refuses what the texts forbid, and what this module never writes
//! (metadata, other transforms, streams with bytes left over, a font file
//! larger than the header said).

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const brotli = @import("brotli");
const fs = @import("root.zig");
const woff = @import("woff.zig");

const Bad = error{BadWoff};

fn rd(comptime T: type, data: []const u8, off: usize) Bad!T {
    const n = @divExact(@bitSizeOf(T), 8);
    if (off > data.len or data.len - off < n) return error.BadWoff;
    return std.mem.readInt(T, data[off..][0..n], .big);
}

fn wr(comptime T: type, out: []u8, off: usize, v: T) void {
    std.mem.writeInt(T, out[off..][0..@divExact(@bitSizeOf(T), 8)], v, .big);
}

fn append(gpa: Allocator, l: *std.ArrayList(u8), comptime T: type, v: T) !void {
    var b: [@divExact(@bitSizeOf(T), 8)]u8 = undefined;
    std.mem.writeInt(T, &b, v, .big);
    try l.appendSlice(gpa, &b);
}

/// A stream read front to back.
pub const Cursor = struct {
    data: []const u8,
    pos: usize = 0,

    pub fn take(c: *Cursor, n: usize) Bad![]const u8 {
        if (n > c.data.len - c.pos) return error.BadWoff;
        defer c.pos += n;
        return c.data[c.pos..][0..n];
    }

    pub fn int(c: *Cursor, comptime T: type) Bad!T {
        const n = @divExact(@bitSizeOf(T), 8);
        return std.mem.readInt(T, (try c.take(n))[0..n], .big);
    }

    /// 255UInt16 (WOFF 2.0 §3): every form a decoder must accept.
    pub fn short255(c: *Cursor) Bad!u16 {
        const code = try c.int(u8);
        return switch (code) {
            253 => try c.int(u16),
            254 => @as(u16, try c.int(u8)) + 506,
            255 => @as(u16, try c.int(u8)) + 253,
            else => code,
        };
    }

    /// UIntBase128 (§3): no leading zeros, at most five bytes, 32 bits.
    pub fn base128(c: *Cursor) Bad!u32 {
        var v: u32 = 0;
        for (0..5) |i| {
            const b = try c.int(u8);
            if (i == 0 and b == 0x80) return error.BadWoff;
            if (v & 0xfe000000 != 0) return error.BadWoff;
            v = v << 7 | (b & 0x7f);
            if (b & 0x80 == 0) return v;
        }
        return error.BadWoff;
    }

    fn done(c: Cursor) bool {
        return c.pos == c.data.len;
    }
};

/// A point's move from its triplet flag and bytes (WOFF 2.0 §5.2).
pub fn triplet(flag: u8, c: *Cursor) Bad![2]i32 {
    const f = flag & 0x7f;
    const n: usize = if (f < 84) 1 else if (f < 120) 2 else if (f < 124) 3 else 4;
    const b = try c.take(n);
    const sign = struct {
        fn of(bits: u8, v: i32) i32 {
            return if (bits & 1 != 0) v else -v;
        }
    }.of;
    const b0: i32 = b[0];
    if (f < 10) return .{ 0, sign(f, (@as(i32, f & 14) << 7) + b0) };
    if (f < 20) return .{ sign(f, (@as(i32, (f - 10) & 14) << 7) + b0), 0 };
    if (f < 84) {
        const k: i32 = f - 20;
        return .{ sign(f, 1 + (k & 0x30) + (b0 >> 4)), sign(f >> 1, 1 + ((k & 0x0c) << 2) + (b0 & 0x0f)) };
    }
    if (f < 120) {
        const k: i32 = f - 84;
        return .{ sign(f, 1 + (@divTrunc(k, 12) << 8) + b0), sign(f >> 1, 1 + ((@mod(k, 12) >> 2) << 8) + b[1]) };
    }
    if (f < 124) return .{ sign(f, (b0 << 4) + (b[1] >> 4)), sign(f >> 1, (@as(i32, b[1] & 0x0f) << 8) + b[2]) };
    return .{ sign(f, (b0 << 8) + b[1]), sign(f >> 1, (@as(i32, b[2]) << 8) + b[3]) };
}

pub const Entry = struct { tag: [4]u8, data: []const u8 };

/// A font file of `tables`, in the order given (sorted by the caller), each
/// table's check sum computed; `head` goes in as it is.
pub fn writeSfnt(gpa: Allocator, version: u32, tables: []const Entry) ![]u8 {
    var size: usize = 12;
    for (tables) |t| size += 16 + std.mem.alignForward(usize, t.data.len, 4);
    const out = try gpa.alloc(u8, size);
    @memset(out, 0);
    const n: u16 = @intCast(tables.len);
    const exp = std.math.log2_int(u16, n);
    wr(u32, out, 0, version);
    wr(u16, out, 4, n);
    wr(u16, out, 6, @as(u16, 16) << exp);
    wr(u16, out, 8, exp);
    wr(u16, out, 10, n * 16 - (@as(u16, 16) << exp));
    var pos: usize = 12 + @as(usize, n) * 16;
    for (tables, 0..) |t, i| {
        @memcpy(out[pos..][0..t.data.len], t.data);
        const padded = std.mem.alignForward(usize, t.data.len, 4);
        var sum: u32 = 0;
        for (std.mem.bytesAsSlice([4]u8, out[pos..][0..padded])) |w| sum +%= std.mem.readInt(u32, &w, .big);
        if (std.mem.eql(u8, &t.tag, "head")) sum -%= try rd(u32, t.data, 8);
        const rec = 12 + i * 16;
        @memcpy(out[rec..][0..4], &t.tag);
        wr(u32, out, rec + 4, sum);
        wr(u32, out, rec + 8, @intCast(pos));
        wr(u32, out, rec + 12, @intCast(t.data.len));
        pos += padded;
    }
    return out;
}

/// The font file a WOFF 2.0 file holds.
pub fn decodeWoff2(gpa: Allocator, bytes: []const u8) ![]u8 {
    if (bytes.len < 48 or !std.mem.eql(u8, bytes[0..4], "wOF2")) return error.BadWoff;
    const flavor = try rd(u32, bytes, 4);
    if (try rd(u32, bytes, 8) != bytes.len) return error.BadWoff;
    const n = try rd(u16, bytes, 12);
    if (n == 0 or try rd(u16, bytes, 14) != 0) return error.BadWoff;
    const total_sfnt = try rd(u32, bytes, 16);
    const compressed_len = try rd(u32, bytes, 20);
    for (bytes[28..48]) |b| if (b != 0) return error.BadWoff; // no metadata, no private block

    const Rec = struct { tag: [4]u8, orig: u32, transformed: bool, stored: u32 };
    const recs = try gpa.alloc(Rec, n);
    defer gpa.free(recs);
    var dir: Cursor = .{ .data = bytes, .pos = 48 };
    var stored_total: usize = 0;
    for (recs) |*r| {
        const flags = try dir.int(u8);
        const index = flags & 63;
        r.tag = if (index == 63) (try dir.take(4))[0..4].* else woff.known_tags[index].*;
        r.orig = try dir.base128();
        const glyf_or_loca = std.mem.eql(u8, &r.tag, "glyf") or std.mem.eql(u8, &r.tag, "loca");
        r.transformed = switch (flags >> 6) {
            0 => glyf_or_loca,
            1 => if (std.mem.eql(u8, &r.tag, "hmtx")) true else return error.BadWoff,
            3 => if (glyf_or_loca) false else return error.BadWoff,
            else => return error.BadWoff, // no other transform is written here
        };
        r.stored = if (r.transformed) try dir.base128() else r.orig;
        if (r.transformed and std.mem.eql(u8, &r.tag, "loca") and r.stored != 0) return error.BadWoff;
        stored_total += r.stored;
    }
    if (compressed_len > bytes.len - dir.pos) return error.BadWoff;
    if (std.mem.alignForward(usize, dir.pos + compressed_len, 4) != bytes.len) return error.BadWoff;
    for (bytes[dir.pos + compressed_len ..]) |b| if (b != 0) return error.BadWoff;
    const stream = brotli.decompress(gpa, bytes[dir.pos..][0..compressed_len], .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.BadWoff,
    };
    defer gpa.free(stream);
    if (stream.len != stored_total) return error.BadWoff;

    var glyf: std.ArrayList(u8) = .empty;
    defer glyf.deinit(gpa);
    var loca: std.ArrayList(u8) = .empty;
    defer loca.deinit(gpa);
    var index_format: ?u16 = null;
    const entries = try gpa.alloc(Entry, n);
    defer gpa.free(entries);
    var pos: usize = 0;
    var transformed: usize = 0;
    var hmtx_at: ?usize = null;
    var hmtx: std.ArrayList(u8) = .empty;
    defer hmtx.deinit(gpa);
    for (recs, entries, 0..) |r, *e, i| {
        var data = stream[pos..][0..r.stored];
        pos += r.stored;
        if (r.transformed and std.mem.eql(u8, &r.tag, "hmtx")) {
            hmtx_at = i; // after the loop: it needs `hhea`, `maxp` and the rebuilt `glyf`
        } else if (r.transformed) {
            transformed += 1;
            if (std.mem.eql(u8, &r.tag, "glyf")) {
                index_format = try rebuildGlyf(gpa, data, &glyf, &loca);
                data = glyf.items;
            } else {
                // loca comes after glyf (the directory is sorted), its length the one the format gives
                if (index_format == null or loca.items.len != r.orig) return error.BadWoff;
                data = loca.items;
            }
        }
        e.* = .{ .tag = r.tag, .data = data };
    }
    if (transformed != 0 and transformed != 2) return error.BadWoff; // glyf and loca together
    if (hmtx_at) |i| {
        if (index_format == null) return error.BadWoff; // the bearings come from the rebuilt glyf
        var metrics: ?usize = null;
        var num: ?usize = null;
        for (entries) |e| {
            if (std.mem.eql(u8, &e.tag, "hhea")) metrics = try rd(u16, e.data, 34);
            if (std.mem.eql(u8, &e.tag, "maxp")) num = try rd(u16, e.data, 4);
        }
        try rebuildHmtx(gpa, entries[i].data, metrics orelse return error.BadWoff, num orelse return error.BadWoff, index_format.?, glyf.items, loca.items, &hmtx);
        if (hmtx.items.len != recs[i].orig) return error.BadWoff;
        entries[i].data = hmtx.items;
    }
    if (index_format) |fmt| for (entries) |e| {
        if (std.mem.eql(u8, &e.tag, "head") and try rd(u16, e.data, 50) != fmt) return error.BadWoff;
    };
    const sfnt = try writeSfnt(gpa, flavor, entries);
    if (sfnt.len > total_sfnt) {
        gpa.free(sfnt);
        return error.BadWoff; // the header promised less
    }
    return sfnt;
}

/// `hmtx` from its transformed form (§5.4): a bearing array left out is the
/// glyphs' `xMin`, read in the rebuilt `glyf`.
pub fn rebuildHmtx(gpa: Allocator, t: []const u8, metrics: usize, num: usize, fmt: u16, glyf: []const u8, loca: []const u8, out: *std.ArrayList(u8)) !void {
    var c: Cursor = .{ .data = t };
    const flags = try c.int(u8);
    if (flags & 0xfc != 0 or flags == 0) return error.BadWoff;
    if (metrics == 0 or metrics > num) return error.BadWoff;
    const advances = try c.take(2 * metrics);
    const lsb: ?[]const u8 = if (flags & 1 == 0) try c.take(2 * metrics) else null;
    const rest: ?[]const u8 = if (flags & 2 == 0) try c.take(2 * (num - metrics)) else null;
    if (!c.done()) return error.BadWoff;
    for (0..num) |i| {
        const from: usize, const to: usize = if (fmt == 1)
            .{ try rd(u32, loca, i * 4), try rd(u32, loca, i * 4 + 4) }
        else
            .{ 2 * @as(usize, try rd(u16, loca, i * 2)), 2 * @as(usize, try rd(u16, loca, i * 2 + 2)) };
        const x_min: i16 = if (from == to) 0 else try rd(i16, glyf, from + 2);
        if (i < metrics) {
            try out.appendSlice(gpa, advances[i * 2 ..][0..2]);
            if (lsb) |l| try out.appendSlice(gpa, l[i * 2 ..][0..2]) else try append(gpa, out, i16, x_min);
        } else if (rest) |r| {
            try out.appendSlice(gpa, r[(i - metrics) * 2 ..][0..2]);
        } else try append(gpa, out, i16, x_min);
    }
}

/// `glyf` and `loca` from a transformed `glyf` (§5.1, §5.3); answers the
/// index format.
fn rebuildGlyf(gpa: Allocator, t: []const u8, glyf: *std.ArrayList(u8), loca: *std.ArrayList(u8)) !u16 {
    var h: Cursor = .{ .data = t };
    if (try h.int(u16) != 0) return error.BadWoff;
    const option = try h.int(u16);
    if (option & 0xfffe != 0) return error.BadWoff;
    const num: usize = try h.int(u16);
    const fmt = try h.int(u16);
    if (fmt > 1) return error.BadWoff;
    var sizes: [7]u32 = undefined;
    for (&sizes) |*s| s.* = try h.int(u32);
    var st: [7]Cursor = undefined;
    for (&st, sizes) |*c, size| c.* = .{ .data = try h.take(size) };
    const overlap: []const u8 = if (option & 1 != 0) try h.take((num + 7) >> 3) else &.{};
    if (!h.done()) return error.BadWoff;
    const contours_s, const points_s, const flag_s, const glyph_s, const composite_s, const bbox_s, const instruction_s =
        .{ &st[0], &st[1], &st[2], &st[3], &st[4], &st[5], &st[6] };
    const bitmap = try bbox_s.take(((num + 31) >> 5) << 2);

    var ends: std.ArrayList(u16) = .empty;
    defer ends.deinit(gpa);
    var pts: std.ArrayList([3]i32) = .empty; // x, y, on the curve
    defer pts.deinit(gpa);
    for (0..num) |i| {
        try putLoca(gpa, loca, fmt, glyf.items.len);
        const c = try contours_s.int(i16);
        const bit = @as(u8, 0x80) >> @intCast(i & 7);
        const has_box = bitmap[i >> 3] & bit != 0;
        if (c == 0) {
            if (has_box) return error.BadWoff;
            continue;
        }
        if (c < -1) return error.BadWoff;
        const start = glyf.items.len;
        try glyf.appendNTimes(gpa, 0, 10);
        wr(i16, glyf.items, start, c);
        if (c == -1) {
            if (!has_box) return error.BadWoff; // a composite's box is always given
            const from = composite_s.pos;
            var instructions = false;
            while (true) {
                const flags = try composite_s.int(u16);
                _ = try composite_s.take(2 + @as(usize, if (flags & 1 != 0) 4 else 2) +
                    @as(usize, if (flags & 0x08 != 0) 2 else if (flags & 0x40 != 0) 4 else if (flags & 0x80 != 0) 8 else 0));
                instructions = instructions or flags & 0x100 != 0;
                if (flags & 0x20 == 0) break;
            }
            try glyf.appendSlice(gpa, composite_s.data[from..composite_s.pos]);
            if (instructions) {
                const ilen = try glyph_s.short255();
                try append(gpa, glyf, u16, ilen);
                try glyf.appendSlice(gpa, try instruction_s.take(ilen));
            }
            @memcpy(glyf.items[start + 2 ..][0..8], try bbox_s.take(8));
        } else {
            ends.clearRetainingCapacity();
            var total: u32 = 0;
            const nc: usize = @intCast(c);
            for (0..nc) |_| {
                total += try points_s.short255();
                if (total == 0 or total > 0x10000) return error.BadWoff;
                try ends.append(gpa, @intCast(total - 1));
            }
            const flags = try flag_s.take(total);
            pts.clearRetainingCapacity();
            var x: i32 = 0;
            var y: i32 = 0;
            for (flags) |f| {
                const d = try triplet(f, glyph_s);
                x += d[0];
                y += d[1];
                try pts.append(gpa, .{ x, y, @intFromBool(f & 0x80 == 0) });
            }
            const ilen = try glyph_s.short255();
            for (ends.items) |e| try append(gpa, glyf, u16, e);
            try append(gpa, glyf, u16, ilen);
            try glyf.appendSlice(gpa, try instruction_s.take(ilen));
            const overlaps = i >> 3 < overlap.len and overlap[i >> 3] & bit != 0;
            for (pts.items, 0..) |p, k| try glyf.append(gpa, @as(u8, @intCast(p[2])) | @as(u8, if (k == 0 and overlaps) 0x40 else 0));
            for (0..2) |axis| {
                var prev: i32 = 0;
                for (pts.items) |p| {
                    try append(gpa, glyf, i16, std.math.cast(i16, p[axis] - prev) orelse return error.BadWoff);
                    prev = p[axis];
                }
            }
            if (has_box) {
                @memcpy(glyf.items[start + 2 ..][0..8], try bbox_s.take(8));
            } else {
                var box: [4]i32 = .{ std.math.maxInt(i32), std.math.maxInt(i32), std.math.minInt(i32), std.math.minInt(i32) };
                for (pts.items) |p| box = .{ @min(box[0], p[0]), @min(box[1], p[1]), @max(box[2], p[0]), @max(box[3], p[1]) };
                for (box, 0..) |v, k| wr(i16, glyf.items, start + 2 + k * 2, std.math.cast(i16, v) orelse return error.BadWoff);
            }
        }
        try glyf.appendNTimes(gpa, 0, std.mem.alignForward(usize, glyf.items.len, 4) - glyf.items.len);
    }
    try putLoca(gpa, loca, fmt, glyf.items.len);
    for (st) |c| if (!c.done()) return error.BadWoff; // every byte of every stream used
    return fmt;
}

fn putLoca(gpa: Allocator, loca: *std.ArrayList(u8), fmt: u16, offset: usize) !void {
    if (fmt == 1) return append(gpa, loca, u32, @intCast(offset));
    if (offset > 2 * 0xffff) return error.BadWoff; // short offsets cannot address it
    try append(gpa, loca, u16, @intCast(offset / 2));
}

/// The font file a WOFF 1.0 file holds.
pub fn decodeWoff1(gpa: Allocator, bytes: []const u8) ![]u8 {
    if (bytes.len < 44 or !std.mem.eql(u8, bytes[0..4], "wOFF")) return error.BadWoff;
    if (try rd(u32, bytes, 8) != bytes.len) return error.BadWoff;
    const n = try rd(u16, bytes, 12);
    if (n == 0 or try rd(u16, bytes, 14) != 0) return error.BadWoff;
    for (bytes[24..44]) |b| if (b != 0) return error.BadWoff; // no metadata, no private block
    const entries = try gpa.alloc(Entry, n);
    defer gpa.free(entries);
    var owned: std.ArrayList([]u8) = .empty;
    defer {
        for (owned.items) |o| gpa.free(o);
        owned.deinit(gpa);
    }
    for (entries, 0..) |*e, i| {
        const rec = 44 + i * 20;
        const off: usize = try rd(u32, bytes, rec + 4);
        const comp: usize = try rd(u32, bytes, rec + 8);
        const orig: usize = try rd(u32, bytes, rec + 12);
        e.tag = bytes[rec..][0..4].*;
        if (i > 0 and std.mem.order(u8, &entries[i - 1].tag, &e.tag) != .lt) return error.BadWoff; // sorted
        if (off % 4 != 0 or off > bytes.len or comp > bytes.len - off or comp > orig) return error.BadWoff;
        const raw = bytes[off..][0..comp];
        if (comp == orig) {
            e.data = raw;
            continue;
        }
        try owned.ensureUnusedCapacity(gpa, 1);
        var in: std.Io.Reader = .fixed(raw);
        var z: std.compress.flate.Decompress = .init(&in, .zlib, &.{});
        const data = z.reader.allocRemaining(gpa, .limited(orig)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BadWoff,
        };
        owned.appendAssumeCapacity(data);
        // std reads the Adler-32 trailer without comparing it
        if (data.len != orig or z.container_metadata.zlib.adler != std.hash.Adler32.hash(data)) return error.BadWoff;
        e.data = data;
    }
    const sfnt = try writeSfnt(gpa, try rd(u32, bytes, 4), entries);
    errdefer gpa.free(sfnt);
    if (sfnt.len != try rd(u32, bytes, 16)) return error.BadWoff;
    for (0..n) |i| if (try rd(u32, sfnt, 12 + i * 16 + 4) != try rd(u32, bytes, 44 + i * 20 + 16)) return error.BadWoff;
    return sfnt;
}

/// A glyph as what it draws: of a simple one its box, end points,
/// instructions, and each point (absolute, on the curve or not, the overlap
/// flag of the first); of a composite its box, components and instructions;
/// of an empty one nothing.
fn canonical(gpa: Allocator, g: []const u8, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    if (g.len == 0) return;
    const c = try rd(i16, g, 0);
    if (c == 0) return;
    try out.appendSlice(gpa, g[2..10]);
    if (c < 0) {
        var cur: Cursor = .{ .data = g, .pos = 10 };
        var instructions = false;
        while (true) {
            const flags = try cur.int(u16);
            _ = try cur.take(2 + @as(usize, if (flags & 1 != 0) 4 else 2) +
                @as(usize, if (flags & 0x08 != 0) 2 else if (flags & 0x40 != 0) 4 else if (flags & 0x80 != 0) 8 else 0));
            instructions = instructions or flags & 0x100 != 0;
            if (flags & 0x20 == 0) break;
        }
        try out.appendSlice(gpa, g[10..cur.pos]);
        if (instructions) try out.appendSlice(gpa, try cur.take(try cur.int(u16)));
        return;
    }
    const nc: usize = @intCast(c);
    var cur: Cursor = .{ .data = g, .pos = 10 };
    try out.appendSlice(gpa, try cur.take(nc * 2));
    const ilen = try cur.int(u16);
    try out.appendSlice(gpa, try cur.take(ilen));
    const points = @as(usize, try rd(u16, g, 8 + nc * 2)) + 1;
    var flags: std.ArrayList(u8) = .empty;
    defer flags.deinit(gpa);
    while (flags.items.len < points) {
        const f = try cur.int(u8);
        const run: usize = if (f & 0x08 != 0) @as(usize, try cur.int(u8)) + 1 else 1;
        try flags.appendNTimes(gpa, f, run);
    }
    var xy: [2]std.ArrayList(i32) = .{ .empty, .empty };
    defer for (&xy) |*l| l.deinit(gpa);
    for ([2]u8{ 0x02, 0x04 }, [2]u8{ 0x10, 0x20 }, &xy) |short, same, *l| {
        var v: i32 = 0;
        for (flags.items[0..points]) |f| {
            v += if (f & short != 0) (if (f & same != 0) @as(i32, try cur.int(u8)) else -@as(i32, try cur.int(u8))) else if (f & same != 0) 0 else try cur.int(i16);
            try l.append(gpa, v);
        }
    }
    for (flags.items[0..points], xy[0].items, xy[1].items, 0..) |f, x, y, k| {
        try out.append(gpa, f & (if (k == 0) @as(u8, 0x41) else 0x01));
        try append(gpa, out, i32, x);
        try append(gpa, out, i32, y);
    }
}

fn glyphOf(f: *const fs.Font, gid: usize) ![]const u8 {
    const from: usize, const to: usize = if (f.long_loca)
        .{ try rd(u32, f.loca, gid * 4), try rd(u32, f.loca, gid * 4 + 4) }
    else
        .{ @as(usize, try rd(u16, f.loca, gid * 2)) * 2, @as(usize, try rd(u16, f.loca, gid * 2 + 2)) * 2 };
    if (from > to or to > f.glyf.len) return error.BadWoff;
    return f.glyf[from..to];
}

fn tableOf(sfnt: []const u8, name: *const [4]u8) !?[]const u8 {
    for (0..try rd(u16, sfnt, 4)) |i| {
        const rec = 12 + i * 16;
        if (!std.mem.eql(u8, sfnt[rec..][0..4], name)) continue;
        const off = try rd(u32, sfnt, rec + 8);
        return sfnt[off..][0..try rd(u32, sfnt, rec + 12)];
    }
    return null;
}

/// `b` draws every glyph as `a` does and has every other table of `a` (and
/// no more), the same bytes; `head` may differ only in its check sum
/// adjustment, bit 11 of its flags and the index format.
pub fn expectSameFont(gpa: Allocator, a: []const u8, b: []const u8) !void {
    const fa: fs.Font = try .parse(a, 0);
    const fb: fs.Font = try .parse(b, 0);
    if (fa.glyph_count != fb.glyph_count or fa.outlines != fb.outlines) return error.FontsDiffer;
    if (fa.outlines == .truetype) {
        var ca: std.ArrayList(u8) = .empty;
        defer ca.deinit(gpa);
        var cb: std.ArrayList(u8) = .empty;
        defer cb.deinit(gpa);
        for (0..fa.glyph_count) |g| {
            // a glyph carried as it is (the null transform) needs no reading: a damaged
            // outline that a cubic flag kept from the transform is carried, not refused
            if (std.mem.eql(u8, try glyphOf(&fa, g), try glyphOf(&fb, g))) continue;
            try canonical(gpa, try glyphOf(&fa, g), &ca);
            try canonical(gpa, try glyphOf(&fb, g), &cb);
            if (!std.mem.eql(u8, ca.items, cb.items)) return error.GlyphsDiffer;
        }
    }
    if (try rd(u16, a, 4) != try rd(u16, b, 4)) return error.TablesDiffer;
    for (0..try rd(u16, a, 4)) |i| {
        const name = a[12 + i * 16 ..][0..4];
        const ta = (try tableOf(a, name)).?;
        const tb = try tableOf(b, name) orelse return error.TablesDiffer;
        if (std.mem.eql(u8, name, "glyf") or std.mem.eql(u8, name, "loca")) continue;
        if (std.mem.eql(u8, name, "head")) {
            if (ta.len != tb.len) return error.TablesDiffer;
            for (ta, tb, 0..) |x, y, k| {
                const free: u8 = switch (k) {
                    8...11 => 0xff,
                    16 => 0x08,
                    51 => 0x01,
                    else => 0,
                };
                if ((x ^ y) & ~free != 0) return error.TablesDiffer;
            }
        } else if (!std.mem.eql(u8, ta, tb)) return error.TablesDiffer;
    }
}

// ── tests ───────────────────────────────────────────────────────────────────

const fixture = @embedFile("testdata/fixture.ttf");
const fixture_cff = @embedFile("testdata/fixture_cff.otf");
const fixture_cid = @embedFile("testdata/fixture_cid.otf");

fn subsetOf(bytes: []const u8, text: []const u21, opts: fs.Options) ![]u8 {
    const f: fs.Font = try .parse(bytes, 0);
    var set: fs.GlyphSet = try .init(testing.allocator);
    defer set.deinit(testing.allocator);
    for (text) |cp| _ = try set.add(testing.allocator, f.glyph(cp).?);
    return fs.subset(testing.allocator, &f, &set, opts);
}

/// The WOFF 2.0 directory's flags byte of a table.
fn woff2Flags(bytes: []const u8, name: *const [4]u8) !u8 {
    var dir: Cursor = .{ .data = bytes, .pos = 48 };
    for (0..try rd(u16, bytes, 12)) |_| {
        const flags = try dir.int(u8);
        const tag = if (flags & 63 == 63) (try dir.take(4))[0..4] else woff.known_tags[flags & 63];
        _ = try dir.base128();
        const glyf_or_loca = std.mem.eql(u8, tag, "glyf") or std.mem.eql(u8, tag, "loca");
        const hmtx_form = std.mem.eql(u8, tag, "hmtx") and flags >> 6 == 1;
        if ((glyf_or_loca and flags >> 6 == 0) or hmtx_form) _ = try dir.base128();
        if (std.mem.eql(u8, tag, name)) return flags;
    }
    return error.NoSuchTable;
}

const Case = struct { []const u8, []const u21 };
const cases = [_]Case{
    .{ fixture, &.{ 'A', 0x1fa, 0xbd, 0x1f600 } },
    .{ fixture_cff, &.{ 'D', 'B', 'F', 0x1f600 } },
    .{ fixture_cid, &.{ 0x4e0b, 0x4e01, 0x4e08 } },
};

test "WOFF 2.0: the web font comes back, its outlines drawn the same" {
    const gpa = testing.allocator;
    for (cases) |c| for ([_]bool{ true, false }) |hinting| {
        const plain = try subsetOf(c[0], c[1], .{ .cmap = true, .hinting = hinting });
        defer gpa.free(plain);
        const packed_font = try subsetOf(c[0], c[1], .{ .flavor = .woff2, .hinting = hinting });
        defer gpa.free(packed_font);
        try testing.expect(packed_font.len < plain.len);
        try testing.expectEqualSlices(u8, plain[0..4], packed_font[4..8]);
        try testing.expectEqual(try rd(u32, (try tableOf(plain, "head")).?, 4), try rd(u32, packed_font, 24));
        const back = try decodeWoff2(gpa, packed_font);
        defer gpa.free(back);
        try expectSameFont(gpa, plain, back);
        // the flag of a lossless modifying transform, and the sum of the file that has it
        const head = (try tableOf(back, "head")).?;
        try testing.expectEqual(0x0803, try rd(u16, head, 16));
        try testing.expectEqual(try rd(u32, (try tableOf(plain, "head")).?, 8) -% 0x10000000, try rd(u32, head, 8));
        const truetype = c[0].ptr == fixture.ptr;
        if (truetype) {
            try testing.expectEqual(10, try woff2Flags(packed_font, "glyf")); // transform 0
            try testing.expectEqual(11, try woff2Flags(packed_font, "loca"));
        } else {
            try testing.expectEqual(13, try woff2Flags(packed_font, "CFF "));
            try testing.expectError(error.NoSuchTable, woff2Flags(packed_font, "glyf"));
        }
        try testing.expectEqual(0, try woff2Flags(packed_font, "cmap"));
        try testing.expectEqual(6, try woff2Flags(packed_font, "OS/2"));
    };
}

test "WOFF 2.0 with the hmtx transform: the same metrics back, off unless asked" {
    const gpa = testing.allocator;
    for (cases) |c| {
        const plain = try subsetOf(c[0], c[1], .{ .cmap = true });
        defer gpa.free(plain);
        const without = try subsetOf(c[0], c[1], .{ .flavor = .woff2 });
        defer gpa.free(without);
        const with = try subsetOf(c[0], c[1], .{ .flavor = .woff2, .woff2_hmtx = true });
        defer gpa.free(with);
        const back = try decodeWoff2(gpa, with);
        defer gpa.free(back);
        try expectSameFont(gpa, plain, back);
        try testing.expectEqualSlices(u8, (try tableOf(plain, "hmtx")).?, (try tableOf(back, "hmtx")).?);
        try testing.expectEqual(3, try woff2Flags(without, "hmtx"));
        // CFF outlines have no transform
        const truetype = c[0].ptr == fixture.ptr;
        try testing.expectEqual(@as(u8, if (truetype) 3 | 1 << 6 else 3), try woff2Flags(with, "hmtx"));
        if (!truetype) try testing.expectEqualSlices(u8, without, with);
    }
}

test "WOFF 2.0 of a font file: every table but glyf and loca the same bytes" {
    const gpa = testing.allocator;
    for (cases) |c| {
        const plain = try subsetOf(c[0], c[1], .{ .cmap = true });
        defer gpa.free(plain);
        const packed_font = try woff.woff2(gpa, plain, false);
        defer gpa.free(packed_font);
        const back = try decodeWoff2(gpa, packed_font);
        defer gpa.free(back);
        try expectSameFont(gpa, plain, back);
        try testing.expectEqualSlices(u8, (try tableOf(plain, "head")).?, (try tableOf(back, "head")).?);
        // without a transform the font file comes back whole
        if (c[0].ptr != fixture.ptr) try testing.expectEqualSlices(u8, plain, back);
    }
}

test "WOFF 1.0 gives the font file back byte for byte" {
    const gpa = testing.allocator;
    for (cases) |c| {
        const plain = try subsetOf(c[0], c[1], .{ .cmap = true });
        defer gpa.free(plain);
        const packed_font = try subsetOf(c[0], c[1], .{ .flavor = .woff });
        defer gpa.free(packed_font);
        const back = try decodeWoff1(gpa, packed_font);
        defer gpa.free(back);
        try testing.expectEqualSlices(u8, plain, back);
        try testing.expect(packed_font.len < plain.len);
        try testing.expectEqualSlices(u8, plain[0..4], packed_font[4..8]);
        try testing.expectEqual(try rd(u32, (try tableOf(plain, "head")).?, 4), try rd(u32, packed_font, 20));
        // head as it is; the outlines compressed
        for (0..try rd(u16, packed_font, 12)) |i| {
            const rec = 44 + i * 20;
            const tag = packed_font[rec..][0..4];
            const comp = try rd(u32, packed_font, rec + 8);
            const orig = try rd(u32, packed_font, rec + 12);
            if (std.mem.eql(u8, tag, "head")) try testing.expectEqual(orig, comp);
            if (std.mem.eql(u8, tag, "glyf") or std.mem.eql(u8, tag, "CFF ")) try testing.expect(comp < orig);
        }
    }
}

/// The fixture with its outlines replaced by `glyf` (glyph ids from 0, short offsets).
fn craftedFont(glyf: []const u8, loca: []const u8, count: u16) !fs.Font {
    var f: fs.Font = try .parse(fixture, 0);
    f.glyf = glyf;
    f.loca = loca;
    f.long_loca = false;
    f.glyph_count = count;
    f.metric_count = 1;
    f.cmap = null;
    return f;
}

fn subsetAll(f: *const fs.Font, opts: fs.Options) ![]u8 {
    var set: fs.GlyphSet = try .init(testing.allocator);
    defer set.deinit(testing.allocator);
    for (1..f.glyph_count) |g| _ = try set.add(testing.allocator, @intCast(g));
    return fs.subset(testing.allocator, f, &set, opts);
}

// a simple glyph: three points, the first with the overlap flag, the second
// off the curve, the box wider than the points (-5), two bytes of instructions
const simple = [_]u8{ 0, 1, 0xff, 0xfb, 0, 0, 0, 100, 0, 50, 0, 2, 0, 2, 0xb0, 0x01, 0x71, 0x32, 0x35, 100, 50, 0 };
// a composite of it, moved by bytes, with one byte of instructions
const compound = [_]u8{ 0xff, 0xff, 0, 0, 0, 0, 0, 100, 0, 50, 0x01, 0x02, 0, 1, 10, 20, 0, 1, 0x2c, 0 };

test "WOFF 2.0: overlap flag, a box not the points', a composite with instructions" {
    const gpa = testing.allocator;
    const glyf = simple ++ compound;
    const loca = [_]u8{ 0, 0, 0, 0, 0, simple.len / 2, 0, glyf.len / 2 };
    const f = try craftedFont(&glyf, &loca, 3);
    const plain = try subsetAll(&f, .{ .cmap = true });
    defer gpa.free(plain);
    const packed_font = try subsetAll(&f, .{ .flavor = .woff2 });
    defer gpa.free(packed_font);
    const back = try decodeWoff2(gpa, packed_font);
    defer gpa.free(back);
    try expectSameFont(gpa, plain, back);
    const b: fs.Font = try .parse(back, 0);
    try testing.expectEqual(0x41, (try glyphOf(&b, 1))[16]); // the first flag: on the curve, overlap
    try testing.expectEqual(-5, try rd(i16, try glyphOf(&b, 1), 2));
}

test "WOFF 2.0: cubic curves keep glyf and loca as they are" {
    const gpa = testing.allocator;
    var glyf = simple;
    glyf[17] |= 0x80; // the second point's flag
    const loca = [_]u8{ 0, 0, 0, 0, 0, simple.len / 2 };
    const f = try craftedFont(&glyf, &loca, 2);
    const plain = try subsetAll(&f, .{ .cmap = true });
    defer gpa.free(plain);
    const packed_font = try subsetAll(&f, .{ .flavor = .woff2 });
    defer gpa.free(packed_font);
    try testing.expectEqual(10 | 3 << 6, try woff2Flags(packed_font, "glyf"));
    try testing.expectEqual(11 | 3 << 6, try woff2Flags(packed_font, "loca"));
    const back = try decodeWoff2(gpa, packed_font);
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, (try tableOf(plain, "glyf")).?, (try tableOf(back, "glyf")).?);
    try testing.expectEqualSlices(u8, (try tableOf(plain, "loca")).?, (try tableOf(back, "loca")).?);
}

test "WOFF 2.0: outlines the transform cannot carry are refused" {
    const gpa = testing.allocator;
    const loca = [_]u8{ 0, 0, 0, 0, 0, 12 };
    const damaged = [_][24]u8{
        // end points that go back
        .{ 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0x31, 0x31, 0x31, 0, 0, 0, 0, 0 },
        // a repeated flag past the points
        .{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0x39, 5, 0, 0, 0, 0, 0, 0, 0, 0 },
        // a composite's instructions past its end
        .{ 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02, 0, 1, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0 },
        // a contour of 65 536 points, its flags cut short
        .{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0x39, 0xff, 0, 0, 0, 0, 0, 0, 0, 0 },
    };
    for (damaged) |glyf| {
        const f = try craftedFont(&glyf, &loca, 2);
        const plain = try subsetAll(&f, .{ .cmap = true });
        gpa.free(plain);
        try testing.expectError(error.Malformed, subsetAll(&f, .{ .flavor = .woff2 }));
        const w1 = try subsetAll(&f, .{ .flavor = .woff }); // WOFF 1.0 carries any bytes
        gpa.free(w1);
    }
}

test "WOFF 2.0: a contour of 65 536 points is refused" {
    // all at the origin: 256 flags repeated 255 times more
    var glyf: [14 + 512]u8 = @splat(0);
    glyf[1] = 1;
    wr(u16, &glyf, 10, 0xffff);
    for (0..256) |i| glyf[14 + 2 * i ..][0..2].* = .{ 0x39, 0xff };
    const loca = [_]u8{ 0, 0, 0, 0, 0x01, 0x07 };
    const f = try craftedFont(&glyf, &loca, 2);
    const plain = try subsetAll(&f, .{ .cmap = true });
    testing.allocator.free(plain);
    try testing.expectError(error.Malformed, subsetAll(&f, .{ .flavor = .woff2 }));
}

/// The offset of a table's record in a font file's directory.
fn recordOf(sfnt: []const u8, name: *const [4]u8) !usize {
    for (0..try rd(u16, sfnt, 4)) |i| if (std.mem.eql(u8, sfnt[12 + i * 16 ..][0..4], name)) return 12 + i * 16;
    return error.BadWoff;
}

test "WOFF 2.0 and 1.0 of a font file that subset does not write" {
    const gpa = testing.allocator;
    const glyf = simple ++ compound;
    const loca = [_]u8{ 0, 0, 0, 0, 0, simple.len / 2, 0, glyf.len / 2 };
    const f = try craftedFont(&glyf, &loca, 3);
    const plain = try subsetAll(&f, .{ .cmap = true });
    defer gpa.free(plain);
    const Patch = struct { table: *const [4]u8, in_dir: bool, at: usize, bytes: []const u8, woff1_too: bool };
    const patches = [_]Patch{
        // a table that passes the end of the file (its length in the directory)
        .{ .table = "name", .in_dir = true, .at = 12, .bytes = &.{ 0, 1, 0, 0 }, .woff1_too = true },
        // a head too short for its index format
        .{ .table = "head", .in_dir = true, .at = 12, .bytes = &.{ 0, 0, 0, 40 }, .woff1_too = false },
        // loca offsets that go back
        .{ .table = "loca", .in_dir = false, .at = 2, .bytes = &.{ 0, 16 }, .woff1_too = false },
        // a loca offset past the end of glyf
        .{ .table = "loca", .in_dir = false, .at = 6, .bytes = &.{ 0, 0xff }, .woff1_too = false },
        // a simple glyph's instructions past its end
        .{ .table = "glyf", .in_dir = false, .at = 12, .bytes = &.{ 0, 64 }, .woff1_too = false },
        // a component past the composite's end (a two by two matrix in 20 bytes)
        .{ .table = "glyf", .in_dir = false, .at = simple.len + 10, .bytes = &.{ 0, 0x81 }, .woff1_too = false },
    };
    for (patches) |p| {
        const sfnt = try gpa.dupe(u8, plain);
        defer gpa.free(sfnt);
        const rec = try recordOf(sfnt, p.table);
        const off = if (p.in_dir) rec + p.at else try rd(u32, sfnt, rec + 8) + p.at;
        @memcpy(sfnt[off..][0..p.bytes.len], p.bytes);
        try testing.expectError(error.Malformed, woff.woff2(gpa, sfnt, false));
        if (p.woff1_too) {
            try testing.expectError(error.Malformed, woff.woff1(gpa, sfnt));
        } else gpa.free(try woff.woff1(gpa, sfnt)); // WOFF 1.0 reads no outline
    }
}

test "WOFF 2.0: a contour count below -1 is a composite" {
    const gpa = testing.allocator;
    var glyf = simple ++ compound;
    glyf[simple.len + 1] = 0xfe; // -2
    const loca = [_]u8{ 0, 0, 0, 0, 0, simple.len / 2, 0, glyf.len / 2 };
    const f = try craftedFont(&glyf, &loca, 3);
    const plain = try subsetAll(&f, .{ .cmap = true });
    defer gpa.free(plain);
    const packed_font = try subsetAll(&f, .{ .flavor = .woff2 });
    defer gpa.free(packed_font);
    const back = try decodeWoff2(gpa, packed_font);
    defer gpa.free(back);
    try expectSameFont(gpa, plain, back);
    const b: fs.Font = try .parse(back, 0);
    try testing.expectEqual(-1, try rd(i16, try glyphOf(&b, 2), 0));
}

test "WOFF 2.0: long offsets when the glyf a decoder rebuilds could pass 128 KiB" {
    const gpa = testing.allocator;
    // 120 glyphs of 256 points at the origin, 16 bytes each: 1 297 bytes each rebuilt
    const count = 120;
    const one = [_]u8{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0, 0, 0x39, 0xff };
    var glyf: [count * one.len]u8 = undefined;
    for (0..count) |i| glyf[i * one.len ..][0..one.len].* = one;
    var loca: [(count + 1) * 2]u8 = undefined;
    for (0..count + 1) |i| wr(u16, &loca, i * 2, @intCast(i * one.len / 2));
    const f = try craftedFont(&glyf, &loca, count);
    const plain = try subsetAll(&f, .{ .cmap = true });
    defer gpa.free(plain);
    try testing.expect(!(try fs.Font.parse(plain, 0)).long_loca);
    const packed_font = try subsetAll(&f, .{ .flavor = .woff2 });
    defer gpa.free(packed_font);
    const back = try decodeWoff2(gpa, packed_font);
    defer gpa.free(back);
    try testing.expect((try fs.Font.parse(back, 0)).long_loca);
    try expectSameFont(gpa, plain, back);
    // one glyph fewer still fits short offsets: 101 * 1297 = 130 997
    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    for (1..101) |g| _ = try set.add(gpa, @intCast(g));
    const fewer = try fs.subset(gpa, &f, &set, .{ .flavor = .woff2 });
    defer gpa.free(fewer);
    const fewer_back = try decodeWoff2(gpa, fewer);
    defer gpa.free(fewer_back);
    try testing.expect(!(try fs.Font.parse(fewer_back, 0)).long_loca);
}

test "WOFF 2.0: short offsets while the glyf a decoder rebuilds just fits them" {
    const gpa = testing.allocator;
    // 102 glyphs of 253 points and 3 bytes of instructions: 1 285 bytes each, 131 070 in all
    const count = 102;
    const one = [_]u8{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252, 0, 3, 1, 2, 3, 0x39, 252, 0 };
    var glyf: [count * one.len]u8 = undefined;
    for (0..count) |i| glyf[i * one.len ..][0..one.len].* = one;
    var loca: [(count + 1) * 2]u8 = undefined;
    for (0..count + 1) |i| wr(u16, &loca, i * 2, @intCast(i * one.len / 2));
    const f = try craftedFont(&glyf, &loca, count);
    const plain = try subsetAll(&f, .{ .cmap = true });
    defer gpa.free(plain);
    const packed_font = try subsetAll(&f, .{ .flavor = .woff2 });
    defer gpa.free(packed_font);
    const back = try decodeWoff2(gpa, packed_font);
    defer gpa.free(back);
    try testing.expect(!(try fs.Font.parse(back, 0)).long_loca);
    try expectSameFont(gpa, plain, back);
}

test "out of memory frees everything: WOFF 2.0 and WOFF 1.0" {
    const Run = struct {
        fn run(gpa: Allocator, bytes: []const u8, flavor: fs.Options.Flavor) !void {
            const f: fs.Font = try .parse(bytes, 0);
            var set: fs.GlyphSet = try .init(gpa);
            defer set.deinit(gpa);
            for ([_]u21{ 'D', 0x1fa, 0x4e08 }) |cp| if (f.glyph(cp)) |g| {
                _ = try set.add(gpa, g);
            };
            gpa.free(try fs.subset(gpa, &f, &set, .{ .flavor = flavor }));
        }
    };
    for ([_][]const u8{ fixture, fixture_cff }) |bytes| for ([_]fs.Options.Flavor{ .woff, .woff2 }) |flavor|
        try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{ bytes, flavor });
}
