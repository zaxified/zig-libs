// SPDX-License-Identifier: MIT

//! OpenType fonts read for embedding, with TrueType (`glyf`) or PostScript
//! (`CFF `) outlines: the character map, advance widths and the metrics a
//! document format needs, and a **subset** that holds only the glyphs used,
//! renumbered from 0.
//!
//! The order of use decides the new glyph ids, so a writer can emit text while
//! it still collects glyphs: `GlyphSet.add` answers the id the glyph will have
//! in the subset. The glyphs that composites are made of are added behind them
//! by `subset`.
//!
//! The result is a font program for embedding, not a font to install: it has
//! no `cmap`, `name`, `OS/2`, `post` or layout tables. A TrueType subset is
//! PDF's `FontFile2`; of a CFF one, the `CFF ` table (`Font.cff` of the
//! subset parsed again) is a CID-keyed font for `FontFile3` /CIDFontType0C.
//! `Options.cmap` makes a web font instead: with a `cmap` of the characters
//! kept, `name`, `OS/2` and `post`, and its `GSUB`, `GPOS` and `GDEF`
//! subset as fontTools does (the glyphs the kept features' substitutions can
//! make added); `Options.flavor` packs it as WOFF 2.0 (Brotli, `glyf`/`loca`
//! transformed) or WOFF 1.0 (zlib) for a browser.
//! Every read is checked: a damaged or hostile font is an error, never a crash.

const std = @import("std");
const Allocator = std.mem.Allocator;
const cff = @import("cff.zig");
const woff = @import("woff.zig");
const layout = @import("layout.zig");

pub const meta = .{
    .doc = "OpenType font reader and subsetter for embedding fonts in documents, TrueType (glyf) and CFF outlines: cmap (formats 4 and 12), advance widths, vertical metrics, PostScript name, embedding permission, TTC faces, and a subset of the glyphs used, renumbered in their order of use, with the components of composite glyphs, hinting kept or dropped; CFF subsets CID-keyed with their subroutines pruned and renumbered; optionally a cmap of the characters kept, for web fonts, packed as WOFF2 (Brotli, glyf/loca transform) or WOFF; typst's subsetter as the model, fontTools as the oracle",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "typst/subsetter (Rust); pyftsubset (fontTools)",
    .deps = .{"brotli"},
};

pub const Error = error{
    /// The bytes are not an OpenType font or collection.
    NotAFont,
    /// CFF2 outlines (a variable font's); `glyf` and CFF (version 1) are read.
    CffOutlines,
    /// A variable font: its glyphs depend on axes.
    VariableFont,
    /// The collection has no face of this index.
    NoSuchFace,
    /// A table embedding needs is missing.
    MissingTable,
    /// A table ends early, or an offset or count in it is impossible.
    Malformed,
};

pub const SubsetError = Error || Allocator.Error || error{
    /// A glyph of the set is not in the font.
    NoSuchGlyph,
    /// The font's OS/2 `fsType` forbids embedding or subsetting.
    EmbeddingForbidden,
    /// A CFF glyph of the set is an accented one built by `seac`, which a
    /// CID-keyed subset cannot express.
    SeacGlyph,
};

/// What the font's OS/2 `fsType` allows.
pub const Embedding = struct {
    level: Level = .installable,
    /// The font may be embedded only whole.
    no_subsetting: bool = false,
    /// Only bitmaps may be embedded.
    bitmap_only: bool = false,

    pub const Level = enum { installable, editable, preview_and_print, restricted };

    pub fn fromFsType(fs_type: u16) Embedding {
        return .{
            // several bits set (fonts before OS/2 version 3): the least strict one counts
            .level = if (fs_type & 0x000e == 0) .installable else if (fs_type & 0x0008 != 0) .editable else if (fs_type & 0x0004 != 0) .preview_and_print else .restricted,
            .no_subsetting = fs_type & 0x0100 != 0,
            .bitmap_only = fs_type & 0x0200 != 0,
        };
    }

    /// Whether a subset of the outlines may be put into a document.
    pub fn allowsSubset(e: Embedding) bool {
        return e.level != .restricted and !e.no_subsetting and !e.bitmap_only;
    }
};

const Cmap = struct {
    table: []const u8,
    format: enum { segments, groups },
};

/// One face of an OpenType font. It points into the bytes it was parsed from,
/// which must outlive it. All measures are in font units, `units_per_em` to
/// the em; y goes up.
pub const Font = struct {
    /// What the glyphs are drawn with.
    outlines: Outlines,
    /// The `CFF ` table of a font with CFF outlines; of a subset, the font
    /// program PDF embeds as `FontFile3` /CIDFontType0C.
    cff: ?[]const u8,
    head: []const u8,
    hhea: []const u8,
    hmtx: []const u8,
    maxp: []const u8,
    loca: []const u8,
    glyf: []const u8,
    cvt: ?[]const u8,
    fpgm: ?[]const u8,
    prep: ?[]const u8,
    name_table: ?[]const u8,
    os2: ?[]const u8,
    post: ?[]const u8,
    cmap: ?Cmap,
    /// The table directory, read again for the layout tables only a web
    /// font needs (a damaged one does not refuse a subset for PDF).
    directory: Directory,
    long_loca: bool,
    /// Entries of `hmtx` with an advance of their own.
    metric_count: u16,

    glyph_count: u16,
    units_per_em: u16,
    /// xMin, yMin, xMax, yMax over all glyphs.
    bbox: [4]i16,
    /// From `hhea`; the descent is negative below the baseline.
    ascent: i16,
    descent: i16,
    line_gap: i16,
    /// From OS/2 version 2 and later.
    cap_height: ?i16,
    x_height: ?i16,
    /// OS/2 weight class, 400 regular, 700 bold; 400 without OS/2.
    weight: u16,
    /// Degrees counter-clockwise from the vertical: negative for text that leans right.
    italic_angle: f32,
    fixed_pitch: bool,
    embedding: Embedding,

    pub const Outlines = enum { truetype, cff };

    /// Reads the face `index` of a collection, or a plain font with index 0.
    pub fn parse(data: []const u8, index: u32) Error!Font {
        const start = try faceOffset(data, index);
        const version = at(u32, data, start) catch return error.NotAFont;
        switch (version) {
            0x00010000, tag("true"), tag("OTTO") => {},
            else => return error.NotAFont,
        }
        const dir: Directory = .{ .data = data, .start = start + 12, .count = try at(u16, data, start + 4) };
        if (try dir.find("fvar") != null) return error.VariableFont;
        const glyf = try dir.find("glyf");
        const cff_table = if (glyf == null) try dir.find("CFF ") else null;
        if (glyf == null and cff_table == null) return if (try dir.find("CFF2") != null) error.CffOutlines else error.MissingTable;

        const head = try dir.need("head");
        const hhea = try dir.need("hhea");
        const maxp = try dir.need("maxp");
        const hmtx = try dir.need("hmtx");
        if (head.len < 54 or hhea.len < 36) return error.Malformed;
        const glyph_count = try at(u16, maxp, 4);
        const upem = try at(u16, head, 18);
        if (upem < 16 or upem > 16384 or glyph_count == 0) return error.Malformed;
        var loca: []const u8 = &.{};
        var long_loca = false;
        if (cff_table) |t| {
            const c = try cff.Cff.parse(t);
            if (c.charstrings.count < glyph_count) return error.Malformed;
        } else {
            loca = try dir.need("loca");
            long_loca = switch (try at(i16, head, 50)) {
                0 => false,
                1 => true,
                else => return error.Malformed,
            };
            const loca_need = (@as(usize, glyph_count) + 1) * @as(usize, if (long_loca) 4 else 2);
            if (loca.len < loca_need) return error.Malformed;
        }
        const metric_count = try at(u16, hhea, 34);
        if (metric_count == 0 or metric_count > glyph_count or hmtx.len < @as(usize, metric_count) * 4) return error.Malformed;

        const os2 = try dir.find("OS/2");
        const post = try dir.find("post");
        return .{
            .outlines = if (cff_table == null) .truetype else .cff,
            .cff = cff_table,
            .head = head,
            .hhea = hhea,
            .hmtx = hmtx,
            .maxp = maxp,
            .loca = loca,
            .glyf = glyf orelse &.{},
            .cvt = try dir.find("cvt "),
            .fpgm = try dir.find("fpgm"),
            .prep = try dir.find("prep"),
            .name_table = try dir.find("name"),
            .os2 = os2,
            .post = post,
            .cmap = if (try dir.find("cmap")) |t| try pickCmap(t) else null,
            .directory = dir,
            .long_loca = long_loca,
            .metric_count = metric_count,
            .glyph_count = glyph_count,
            .units_per_em = upem,
            .bbox = .{ try at(i16, head, 36), try at(i16, head, 38), try at(i16, head, 40), try at(i16, head, 42) },
            .ascent = try at(i16, hhea, 4),
            .descent = try at(i16, hhea, 6),
            .line_gap = try at(i16, hhea, 8),
            .x_height = if (os2) |t| if (try at(u16, t, 0) >= 2) try at(i16, t, 86) else null else null,
            .cap_height = if (os2) |t| if (try at(u16, t, 0) >= 2) try at(i16, t, 88) else null else null,
            .weight = if (os2) |t| try at(u16, t, 4) else 400,
            .italic_angle = if (post) |t| @as(f32, @floatFromInt(try at(i32, t, 4))) / 65536 else 0,
            .fixed_pitch = if (post) |t| try at(u32, t, 12) != 0 else false,
            .embedding = if (os2) |t| .fromFsType(try at(u16, t, 8)) else .{},
        };
    }

    /// The glyph of a character; null when the font has none (glyph 0 is the
    /// "missing" box).
    pub fn glyph(f: *const Font, cp: u21) ?u16 {
        const map = f.cmap orelse return null;
        const gid = (switch (map.format) {
            .segments => lookupSegments(map.table, cp),
            .groups => lookupGroups(map.table, cp),
        } catch return null) orelse return null;
        return if (gid == 0 or gid >= f.glyph_count) null else gid;
    }

    /// How far the pen moves after the glyph, in font units. A glyph not in
    /// the font answers the last advance, as `hmtx` defines it.
    pub fn advance(f: *const Font, gid: u16) u16 {
        const i: usize = @min(gid, f.metric_count - 1);
        return at(u16, f.hmtx, i * 4) catch unreachable; // `parse` checked the length
    }

    /// The same in thousandths of the em, the unit of PDF's widths, rounded.
    pub fn advanceMille(f: *const Font, gid: u16) u32 {
        return (@as(u32, f.advance(gid)) * 1000 + f.units_per_em / 2) / f.units_per_em;
    }

    /// The PostScript name ("Inter-SemiBold"); null when the font has none or
    /// it is not a name of printable ASCII without delimiters. 63 bytes are
    /// always enough.
    pub fn postscriptName(f: *const Font, buf: []u8) ?[]const u8 {
        return (findName(f.name_table orelse return null, 6, buf) catch null) orelse null;
    }

    fn leftSideBearing(f: *const Font, gid: u16) i16 {
        const m: usize = f.metric_count;
        const off = if (gid < m) @as(usize, gid) * 4 + 2 else m * 4 + (gid - m) * 2;
        return at(i16, f.hmtx, off) catch 0; // some fonts leave the tail out
    }

    fn outline(f: *const Font, gid: u16) Error![]const u8 {
        const i: usize = gid;
        const from: usize, const to: usize = if (f.long_loca)
            .{ try at(u32, f.loca, i * 4), try at(u32, f.loca, i * 4 + 4) }
        else
            .{ @as(usize, try at(u16, f.loca, i * 2)) * 2, @as(usize, try at(u16, f.loca, i * 2 + 2)) * 2 };
        if (from > to or to > f.glyf.len) return error.Malformed;
        return f.glyf[from..to];
    }
};

/// How many faces the file holds: 1 for a plain font.
pub fn faceCount(data: []const u8) Error!u32 {
    const first = at(u32, data, 0) catch return error.NotAFont;
    if (first != tag("ttcf")) return 1;
    return try at(u32, data, 8);
}

/// The glyphs a document uses, in the order of their first use; that order is
/// their number in the subset. Glyph 0 (the "missing" box) is always first.
pub const GlyphSet = struct {
    /// `order[new] = old`.
    order: std.ArrayList(u16),
    index: std.AutoHashMapUnmanaged(u16, u16),

    pub fn init(gpa: Allocator) Allocator.Error!GlyphSet {
        var s: GlyphSet = .{ .order = .empty, .index = .empty };
        errdefer s.deinit(gpa);
        _ = try s.add(gpa, 0);
        return s;
    }

    pub fn deinit(s: *GlyphSet, gpa: Allocator) void {
        s.order.deinit(gpa);
        s.index.deinit(gpa);
        s.* = undefined;
    }

    /// Takes the glyph in and answers the id it has in the subset.
    pub fn add(s: *GlyphSet, gpa: Allocator, gid: u16) Allocator.Error!u16 {
        try s.order.ensureUnusedCapacity(gpa, 1);
        const e = try s.index.getOrPut(gpa, gid);
        if (!e.found_existing) {
            e.value_ptr.* = @intCast(s.order.items.len);
            s.order.appendAssumeCapacity(gid);
        }
        return e.value_ptr.*;
    }

    /// The id in the subset; null for a glyph not taken in.
    pub fn get(s: *const GlyphSet, gid: u16) ?u16 {
        return s.index.get(gid);
    }

    /// The font's own glyph ids, in the subset's order.
    pub fn glyphs(s: *const GlyphSet) []const u16 {
        return s.order.items;
    }

    fn clone(s: *const GlyphSet, gpa: Allocator) Allocator.Error!GlyphSet {
        var order = try s.order.clone(gpa);
        errdefer order.deinit(gpa);
        return .{ .order = order, .index = try s.index.clone(gpa) };
    }
};

pub const Options = struct {
    /// Keep the instructions that fit TrueType outlines to a coarse pixel
    /// grid. Paper and today's screens do without; a subset is then often half
    /// the size. CFF subsets keep their hints either way: they are small.
    hinting: bool = true,
    /// Subset although the font's `fsType` forbids it (the caller has a licence
    /// that says otherwise).
    ignore_embedding: bool = false,
    /// Write a web font: a `cmap` of every character of the font's map whose
    /// glyph is in the set (format 4, and format 12 when one lies beyond the
    /// basic plane), and the `name`, `OS/2` and `post` (version 3, no glyph
    /// names) a browser's font sanitizer asks for. Off for PDF, where text is
    /// shown by glyph id (Identity-H) and those tables are dead weight.
    cmap: bool = false,
    /// How the file is packed. `.woff2` and `.woff` are what a browser is
    /// served, and imply `cmap`.
    flavor: Flavor = .sfnt,
    /// A web font (`cmap`, or `flavor` other than `.sfnt`) keeps `GSUB`,
    /// `GPOS` and `GDEF` subset to its glyphs, as fontTools' subsetter does:
    /// its default features only (`layout_features`), and the glyphs their
    /// substitutions can make from the set (ligatures, alternates, contextual
    /// forms) added behind the set's, so the page shapes as with the whole
    /// font. False leaves the layout tables out. A subset for PDF never has
    /// them, whatever this says: it shows glyphs by id.
    layout: bool = true,

    pub const Flavor = enum {
        /// An OpenType font file (`.ttf`, `.otf`), as embedded in a PDF.
        sfnt,
        /// WOFF 1.0: each table zlib-compressed; a decoder gets the font
        /// file of `.sfnt` back byte for byte.
        woff,
        /// WOFF 2.0: all tables in one Brotli stream (quality 11, as
        /// fontTools), `glyf` and `loca` transformed (a TrueType font only);
        /// `head` says so in its flags (bit 11). A decoder gets the same
        /// outlines, instructions and boxes back, not the same bytes. The
        /// smallest of the three, by far for TrueType.
        woff2,
    };
};

/// A table of the subset.
const Table = struct { name: *const [4]u8, data: []const u8 };

/// A font with only the glyphs of `set` and the components they are made of;
/// the caller frees it. Ids: first `set`'s, then (a web font with `layout`)
/// the glyphs GSUB's substitutions can make of them, ascending, then the
/// components in the order they were met. A CFF font becomes CID-keyed,
/// CID = glyph id.
pub fn subset(gpa: Allocator, font: *const Font, set: *const GlyphSet, opts: Options) SubsetError![]u8 {
    if (!opts.ignore_embedding and !font.embedding.allowsSubset()) return error.EmbeddingForbidden;
    var all = try set.clone(gpa);
    defer all.deinit(gpa);
    for (all.order.items) |gid| if (gid >= font.glyph_count) return error.NoSuchGlyph;
    const web = opts.cmap or opts.flavor != .sfnt;
    var layout_in: layout.Tables = .{};
    if (web and opts.layout) {
        const dir = font.directory;
        layout_in = .{ .gsub = try dir.find("GSUB"), .gpos = try dir.find("GPOS"), .gdef = try dir.find("GDEF") };
    }
    if (layout_in.gsub) |gsub| {
        var reached: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, font.glyph_count);
        defer reached.deinit(gpa);
        for (all.order.items) |gid| reached.set(gid);
        try layout.closure(gpa, gsub, &reached);
        var it = reached.iterator(.{});
        while (it.next()) |gid| _ = try all.add(gpa, @intCast(gid));
    }
    // the glyphs the layout tables keep: not the components added below
    const layout_glyphs = all.order.items.len;

    var tables: std.ArrayList(Table) = .empty;
    defer tables.deinit(gpa);
    var glyf: std.ArrayList(u8) = .empty;
    defer glyf.deinit(gpa);
    var loca: []u8 = &.{};
    defer gpa.free(loca);
    var program: []u8 = &.{};
    defer gpa.free(program);
    var long_loca = false;
    switch (font.outlines) {
        .truetype => {
            long_loca = try glyfSubset(gpa, font, &all, opts.hinting, opts.flavor == .woff2, &glyf, &loca);
            try tables.appendSlice(gpa, &.{ .{ .name = "glyf", .data = glyf.items }, .{ .name = "loca", .data = loca } });
            if (opts.hinting) for ([_]Table{
                .{ .name = "cvt ", .data = font.cvt orelse &.{} },
                .{ .name = "fpgm", .data = font.fpgm orelse &.{} },
                .{ .name = "prep", .data = font.prep orelse &.{} },
            }) |t| if (t.data.len > 0) try tables.append(gpa, t);
        },
        .cff => {
            const c: cff.Cff = try .parse(font.cff.?);
            program = try cff.subset(gpa, &c, all.order.items);
            try tables.append(gpa, .{ .name = "CFF ", .data = program });
        },
    }
    const order = all.order.items;

    // the last advances, when equal, are written once
    var metrics = order.len;
    while (metrics > 1 and font.advance(order[metrics - 1]) == font.advance(order[metrics - 2])) metrics -= 1;
    const hmtx = try gpa.alloc(u8, metrics * 4 + (order.len - metrics) * 2);
    defer gpa.free(hmtx);
    for (order, 0..) |old, n| {
        const lsb = font.leftSideBearing(old);
        if (n < metrics) {
            put(u16, hmtx, n * 4, font.advance(old));
            put(i16, hmtx, n * 4 + 2, lsb);
        } else put(i16, hmtx, metrics * 4 + (n - metrics) * 2, lsb);
    }

    var new_head = font.head[0..54].*;
    put(u32, &new_head, 8, 0); // the whole file's check sum, below
    put(i16, &new_head, 50, @intFromBool(long_loca));
    if (opts.flavor == .woff2) new_head[16] |= 0x08; // flags bit 11: a lossless modifying transform
    var new_hhea = font.hhea[0..36].*;
    put(u16, &new_hhea, 34, @intCast(metrics));
    const maxp = try gpa.dupe(u8, font.maxp);
    defer gpa.free(maxp);
    put(u16, maxp, 4, @intCast(order.len));
    try tables.appendSlice(gpa, &.{
        .{ .name = "head", .data = &new_head },
        .{ .name = "hhea", .data = &new_hhea },
        .{ .name = "hmtx", .data = hmtx },
        .{ .name = "maxp", .data = maxp },
    });

    var cmap: std.ArrayList(u8) = .empty;
    defer cmap.deinit(gpa);
    var os2: []u8 = &.{};
    defer gpa.free(os2);
    var post: [32]u8 = @splat(0);
    var layout_out: layout.Subset = .{};
    defer layout_out.deinit(gpa);
    if (web) {
        const chars = try keptCharacters(gpa, font, set);
        defer gpa.free(chars);
        try writeCmap(gpa, &cmap, chars);
        try tables.append(gpa, .{ .name = "cmap", .data = cmap.items });
        if (font.name_table) |t| try tables.append(gpa, .{ .name = "name", .data = t });
        if (font.os2) |t| {
            os2 = try gpa.dupe(u8, t);
            if (os2.len >= 68 and chars.len > 0) { // the first and the last character
                put(u16, os2, 64, @intCast(@min(chars[0].cp, 0xffff)));
                put(u16, os2, 66, @intCast(@min(chars[chars.len - 1].cp, 0xffff)));
            }
            try tables.append(gpa, .{ .name = "OS/2", .data = os2 });
        }
        // version 3: the header without glyph names
        if (font.post) |t| @memcpy(post[0..@min(t.len, 32)], t[0..@min(t.len, 32)]);
        put(u32, &post, 0, 0x00030000);
        try tables.append(gpa, .{ .name = "post", .data = &post });
        if (layout_in.gsub != null or layout_in.gpos != null or layout_in.gdef != null) {
            const map = try gpa.alloc(u16, font.glyph_count);
            defer gpa.free(map);
            @memset(map, layout.none);
            for (order[0..layout_glyphs], 0..) |old, new| map[old] = @intCast(new);
            layout_out = try layout.subset(gpa, layout_in, map, opts.hinting);
            for ([_]struct { *const [4]u8, ?[]u8 }{ .{ "GDEF", layout_out.gdef }, .{ "GPOS", layout_out.gpos }, .{ "GSUB", layout_out.gsub } }) |t|
                if (t[1]) |b| try tables.append(gpa, .{ .name = t[0], .data = b });
        }
    }
    const sfnt = try writeFont(gpa, if (font.outlines == .cff) tag("OTTO") else 0x00010000, tables.items);
    if (opts.flavor == .sfnt) return sfnt;
    defer gpa.free(sfnt);
    return if (opts.flavor == .woff2) woff.woff2(gpa, sfnt) else woff.woff1(gpa, sfnt);
}

/// The outlines of `all`, which grows by the components of composites, and
/// their offsets; answers whether the offsets are long. For WOFF 2.0 they are
/// also long when the `glyf` a decoder rebuilds could pass what short ones
/// address.
fn glyfSubset(gpa: Allocator, font: *const Font, all: *GlyphSet, hinting: bool, woff2: bool, glyf: *std.ArrayList(u8), loca_out: *[]u8) SubsetError!bool {
    // components may have components: the list grows while it is read
    var i: usize = 0;
    var raw_len: usize = 0;
    while (i < all.order.items.len) : (i += 1) {
        const data = try font.outline(all.order.items[i]);
        raw_len += data.len;
        // offsets only rise in a right `loca`, so glyphs share no bytes; one
        // that falls could make the subset of a small file grow without bound
        if (raw_len > font.glyf.len) return error.Malformed;
        var it = try Components.init(data) orelse continue;
        while (try it.next()) |c| {
            if (c.glyph >= font.glyph_count) return error.Malformed;
            _ = try all.add(gpa, c.glyph);
        }
    }
    const order = all.order.items;
    const ends = try gpa.alloc(u32, order.len + 1);
    defer gpa.free(ends);
    ends[0] = 0;
    try glyf.ensureTotalCapacity(gpa, raw_len + order.len);
    for (order, ends[1..]) |old, *end| {
        try writeOutline(gpa, glyf, try font.outline(old), all, hinting);
        if (glyf.items.len % 2 != 0) try glyf.append(gpa, 0);
        end.* = std.math.cast(u32, glyf.items.len) orelse return error.Malformed;
    }
    const long_loca = glyf.items.len > 2 * 0xffff or (woff2 and try woff.glyfBound(glyf.items, ends) > 2 * 0xffff);
    const loca = try gpa.alloc(u8, ends.len * @as(usize, if (long_loca) 4 else 2));
    for (ends, 0..) |end, n| {
        if (long_loca) put(u32, loca, n * 4, end) else put(u16, loca, n * 2, @intCast(end / 2));
    }
    loca_out.* = loca;
    return long_loca;
}

/// A font file of `tables`, its directory sorted, its sums right.
fn writeFont(gpa: Allocator, version: u32, tables: []Table) SubsetError![]u8 {
    std.sort.pdq(Table, tables, {}, struct {
        fn less(_: void, a: Table, b: Table) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.less);
    const count: u16 = @intCast(tables.len);
    var size: usize = 12;
    for (tables) |t| size += 16 + std.mem.alignForward(usize, t.data.len, 4);
    if (size > std.math.maxInt(u32)) return error.Malformed;
    const out = try gpa.alloc(u8, size);
    errdefer gpa.free(out);
    @memset(out, 0);
    const exp = std.math.log2_int(u16, count);
    const range = @as(u16, 16) << exp;
    put(u32, out, 0, version);
    put(u16, out, 4, count);
    put(u16, out, 6, range);
    put(u16, out, 8, exp);
    put(u16, out, 10, count * 16 - range);
    var rec: usize = 12;
    var pos: usize = 12 + @as(usize, count) * 16;
    var head_at: usize = 0;
    for (tables) |t| {
        const d = t.data;
        @memcpy(out[pos..][0..d.len], d);
        if (std.mem.eql(u8, t.name, "head")) head_at = pos;
        const padded = std.mem.alignForward(usize, d.len, 4);
        @memcpy(out[rec..][0..4], t.name);
        put(u32, out, rec + 4, checksum(out[pos..][0..padded]));
        put(u32, out, rec + 8, @intCast(pos));
        put(u32, out, rec + 12, @intCast(d.len));
        rec += 16;
        pos += padded;
    }
    put(u32, out, head_at + 8, file_checksum -% checksum(out));
    return out;
}

/// A character of the subset's map and its glyph's new id.
const Char = struct { cp: u21, gid: u16 };

/// Every character of the font's map whose glyph `set` holds, in order. The
/// map is read through `Font.glyph`, so it answers what a lookup answers.
fn keptCharacters(gpa: Allocator, font: *const Font, set: *const GlyphSet) SubsetError![]Char {
    var chars: std.ArrayList(Char) = .empty;
    defer chars.deinit(gpa);
    const map = font.cmap orelse return chars.toOwnedSlice(gpa);
    switch (map.format) {
        .segments => for (0..0x10000) |cp| {
            const g = font.glyph(@intCast(cp)) orelse continue;
            if (set.get(g)) |new| try chars.append(gpa, .{ .cp = @intCast(cp), .gid = new });
        },
        .groups => {
            // each group's glyphs of the set, found in the set's sorted ids
            const ids = try gpa.dupe(u16, set.glyphs());
            defer gpa.free(ids);
            std.sort.pdq(u16, ids, {}, std.sort.asc(u16));
            const t = map.table;
            const groups = try at(u32, t, 12);
            if (groups > (t.len -| 16) / 12) return error.Malformed;
            for (0..groups) |i| {
                const first = try at(u32, t, 16 + i * 12);
                const last = try at(u32, t, 20 + i * 12);
                const g0 = try at(u32, t, 24 + i * 12);
                if (last < first or first > 0x10ffff or g0 > 0xffff) continue;
                const g_end = @min(@as(u64, g0) + (last - first), 0xffff);
                const from = std.sort.lowerBound(u16, ids, @as(u16, @intCast(g0)), orderU16);
                for (ids[from..]) |g| {
                    if (g > g_end) break;
                    const cp = @as(u64, first) + (g - g0);
                    if (cp > 0x10ffff or font.glyph(@intCast(cp)) != g) continue;
                    if (chars.items.len == 0x110000) return error.Malformed; // groups over each other
                    try chars.append(gpa, .{ .cp = @intCast(cp), .gid = set.get(g).? });
                }
            }
            std.sort.pdq(Char, chars.items, {}, struct {
                fn less(_: void, a: Char, b: Char) bool {
                    return a.cp < b.cp;
                }
            }.less);
            // a character met in two groups is kept once
            var n: usize = 0;
            for (chars.items) |c| {
                if (n > 0 and chars.items[n - 1].cp == c.cp) continue;
                chars.items[n] = c;
                n += 1;
            }
            chars.shrinkRetainingCapacity(n);
        },
    }
    return chars.toOwnedSlice(gpa);
}

fn orderU16(key: u16, x: u16) std.math.Order {
    return std.math.order(key, x);
}

/// A `cmap` of `chars` (sorted): format 4 for the basic plane, as platforms
/// (0, 3) and (3, 1); format 12 for all planes, as (0, 4) and (3, 10), when a
/// character lies beyond the basic plane or format 4 cannot hold them.
fn writeCmap(gpa: Allocator, out: *std.ArrayList(u8), chars: []const Char) SubsetError!void {
    // format 4: runs of characters whose glyphs follow them, one delta each
    var four: std.ArrayList(u8) = .empty;
    defer four.deinit(gpa);
    var segments: std.ArrayList([3]u16) = .empty; // start, end, delta
    defer segments.deinit(gpa);
    var wide = false;
    for (chars) |c| {
        if (c.cp > 0xffff) {
            wide = true;
            continue;
        }
        const cp: u16 = @intCast(c.cp);
        const delta = c.gid -% cp;
        if (segments.items.len > 0) {
            const s = &segments.items[segments.items.len - 1];
            if (s[1] +% 1 == cp and s[1] != 0xffff and s[2] == delta) {
                s[1] = cp;
                continue;
            }
        }
        try segments.append(gpa, .{ cp, cp, delta });
    }
    if (segments.items.len == 0 or segments.items[segments.items.len - 1][1] != 0xffff)
        try segments.append(gpa, .{ 0xffff, 0xffff, 1 }); // the end, to glyph 0
    const seg_count = segments.items.len;
    const four_len = 16 + seg_count * 8;
    const has_four = four_len <= 0xffff;
    if (has_four) {
        const n: u16 = @intCast(seg_count);
        const exp = std.math.log2_int(u16, n);
        const search: u16 = @as(u16, 2) << exp;
        const t = try four.addManyAsSlice(gpa, four_len);
        @memset(t, 0);
        put(u16, t, 0, 4);
        put(u16, t, 2, @intCast(four_len));
        put(u16, t, 6, n * 2);
        put(u16, t, 8, search);
        put(u16, t, 10, exp);
        put(u16, t, 12, n * 2 - search);
        for (segments.items, 0..) |s, i| {
            put(u16, t, 14 + i * 2, s[1]);
            put(u16, t, 16 + seg_count * 2 + i * 2, s[0]);
            put(u16, t, 16 + seg_count * 4 + i * 2, s[2]);
        }
    }

    // format 12: runs of characters and glyphs that both go up by one
    var twelve: std.ArrayList(u8) = .empty;
    defer twelve.deinit(gpa);
    if (wide or !has_four) {
        try twelve.appendSlice(gpa, &(@as([16]u8, @splat(0))));
        var groups: u32 = 0;
        var prev: ?Char = null;
        for (chars) |c| {
            if (prev) |p| if (p.cp + 1 == c.cp and p.gid +% 1 == c.gid and p.gid != 0xffff) {
                put(u32, twelve.items, twelve.items.len - 8, c.cp);
                prev = c;
                continue;
            };
            var g: [12]u8 = undefined;
            put(u32, &g, 0, c.cp);
            put(u32, &g, 4, c.cp);
            put(u32, &g, 8, c.gid);
            try twelve.appendSlice(gpa, &g);
            groups += 1;
            prev = c;
        }
        put(u16, twelve.items, 0, 12);
        put(u32, twelve.items, 4, @intCast(twelve.items.len));
        put(u32, twelve.items, 12, groups);
    }

    const records: u16 = 2 * (@as(u16, @intFromBool(has_four)) + @intFromBool(twelve.items.len > 0));
    const four_at: u32 = 4 + @as(u32, records) * 8;
    const twelve_at: u32 = four_at + @as(u32, @intCast(four.items.len));
    var head: [4]u8 = undefined;
    put(u16, &head, 0, 0);
    put(u16, &head, 2, records);
    try out.appendSlice(gpa, &head);
    const all = [_]struct { u16, u16, bool, u32 }{
        .{ 0, 3, true, four_at }, .{ 0, 4, false, twelve_at }, .{ 3, 1, true, four_at }, .{ 3, 10, false, twelve_at },
    };
    for (all) |r| {
        const platform, const encoding, const is_four, const off = r;
        if (if (is_four) !has_four else twelve.items.len == 0) continue;
        var rec: [8]u8 = undefined;
        put(u16, &rec, 0, platform);
        put(u16, &rec, 2, encoding);
        put(u32, &rec, 4, off);
        try out.appendSlice(gpa, &rec);
    }
    try out.appendSlice(gpa, four.items);
    try out.appendSlice(gpa, twelve.items);
}

/// What the 32-bit words of a whole font add up to.
const file_checksum: u32 = 0xb1b0afba;

// ── tables ──────────────────────────────────────────────────────────────────

fn tag(comptime s: *const [4]u8) u32 {
    return std.mem.readInt(u32, s, .big);
}

fn at(comptime T: type, data: []const u8, off: usize) error{Malformed}!T {
    const n = @divExact(@bitSizeOf(T), 8);
    if (off > data.len or data.len - off < n) return error.Malformed;
    return std.mem.readInt(T, data[off..][0..n], .big);
}

fn put(comptime T: type, out: []u8, off: usize, v: T) void {
    std.mem.writeInt(T, out[off..][0..@divExact(@bitSizeOf(T), 8)], v, .big);
}

/// The sum of big-endian words; the length is a multiple of 4.
fn checksum(data: []const u8) u32 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i < data.len) : (i += 4) sum +%= std.mem.readInt(u32, data[i..][0..4], .big);
    return sum;
}

fn faceOffset(data: []const u8, index: u32) Error!usize {
    const n = try faceCount(data);
    if (index >= n) return error.NoSuchFace;
    if (try at(u32, data, 0) != tag("ttcf")) return 0;
    return try at(u32, data, 12 + @as(usize, index) * 4);
}

/// The table directory. Read in any order: some fonts do not sort it.
const Directory = struct {
    data: []const u8,
    start: usize,
    count: u16,

    /// The table of this tag; null when the font has none.
    pub fn find(d: Directory, name: *const [4]u8) Error!?[]const u8 {
        for (0..d.count) |i| {
            const rec = d.start + i * 16;
            const off: usize = try at(u32, d.data, rec + 8);
            const len: usize = try at(u32, d.data, rec + 12);
            if (!std.mem.eql(u8, d.data[rec..][0..4], name)) continue;
            if (off > d.data.len or d.data.len - off < len) return error.Malformed;
            return d.data[off..][0..len];
        }
        return null;
    }

    fn need(d: Directory, name: *const [4]u8) Error![]const u8 {
        return try d.find(name) orelse error.MissingTable;
    }
};

/// The Unicode subtable to use: all planes (format 12) before the basic plane
/// (format 4). A font for symbols only (3, 0) has no Unicode map.
fn pickCmap(t: []const u8) Error!?Cmap {
    const n = try at(u16, t, 2);
    var best: ?Cmap = null;
    for (0..n) |i| {
        const platform = try at(u16, t, 4 + i * 8);
        const encoding = try at(u16, t, 6 + i * 8);
        const off: usize = try at(u32, t, 8 + i * 8);
        const unicode = switch (platform) {
            0 => encoding != 5, // 5: variation sequences
            3 => encoding == 1 or encoding == 10,
            else => false,
        };
        if (!unicode) continue;
        switch (try at(u16, t, off)) {
            4 => if (best == null) {
                best = .{ .table = t[off..], .format = .segments };
            },
            12 => return .{ .table = t[off..], .format = .groups },
            else => {},
        }
    }
    return best;
}

fn lookupSegments(t: []const u8, cp: u21) Error!?u16 {
    const c = std.math.cast(u16, cp) orelse return null;
    const bytes: usize = try at(u16, t, 6) & ~@as(u16, 1); // 2 per segment
    var lo: usize = 0;
    var hi: usize = bytes / 2;
    while (lo < hi) { // the first segment that ends at or after c
        const mid = (lo + hi) / 2;
        if (try at(u16, t, 14 + mid * 2) < c) lo = mid + 1 else hi = mid;
    }
    if (lo == bytes / 2) return null;
    const start = try at(u16, t, 16 + bytes + lo * 2);
    if (c < start) return null;
    const delta = try at(u16, t, 16 + bytes * 2 + lo * 2);
    const range_at = 16 + bytes * 3 + lo * 2;
    const range = try at(u16, t, range_at);
    if (range == 0) return c +% delta;
    const gid = try at(u16, t, range_at + range + @as(usize, c - start) * 2);
    return if (gid == 0) null else gid +% delta;
}

fn lookupGroups(t: []const u8, cp: u21) Error!?u16 {
    var lo: usize = 0;
    var hi: usize = try at(u32, t, 12);
    if (hi > (t.len -| 16) / 12) return error.Malformed;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const rec = 16 + mid * 12;
        const first = try at(u32, t, rec);
        if (cp < first) {
            hi = mid;
        } else if (cp > try at(u32, t, rec + 4)) {
            lo = mid + 1;
        } else return std.math.cast(u16, @as(u64, try at(u32, t, rec + 8)) + (cp - first));
    }
    return null;
}

fn findName(t: []const u8, id: u16, buf: []u8) Error!?[]const u8 {
    const n = try at(u16, t, 2);
    const strings: usize = try at(u16, t, 4);
    for (0..n) |i| {
        const rec = 6 + i * 12;
        if (try at(u16, t, rec + 6) != id) continue;
        const wide = switch (try at(u16, t, rec)) { // UTF-16 or a one-byte set
            0, 3 => true,
            1 => false,
            else => continue,
        };
        const len: usize = try at(u16, t, rec + 8);
        const off = strings + try at(u16, t, rec + 10);
        if (off > t.len or t.len - off < len) return error.Malformed;
        const s = t[off..][0..len];
        if (asciiName(s, wide, buf)) |name| return name;
    }
    return null;
}

fn asciiName(s: []const u8, wide: bool, buf: []u8) ?[]const u8 {
    const step: usize = if (wide) 2 else 1;
    if (s.len == 0 or s.len % step != 0 or s.len / step > buf.len) return null;
    for (buf[0 .. s.len / step], 0..) |*o, i| {
        if (wide and s[i * 2] != 0) return null;
        const c = s[i * step + step - 1];
        switch (c) {
            '(', ')', '<', '>', '[', ']', '{', '}', '/', '%' => return null,
            '!'...'$', '&', '\'', '*'...'.', '0'...';', '=', '?'...'Z', '\\', '^'...'z', '|', '~' => o.* = c,
            else => return null,
        }
    }
    return buf[0 .. s.len / step];
}

// ── outlines ────────────────────────────────────────────────────────────────

const flag_args_are_words: u16 = 0x0001;
const flag_scale: u16 = 0x0008;
const flag_more: u16 = 0x0020;
const flag_two_scales: u16 = 0x0040;
const flag_matrix: u16 = 0x0080;
const flag_instructions: u16 = 0x0100;

/// The glyphs a composite one is made of.
const Components = struct {
    data: []const u8,
    pos: usize = 10,
    done: bool = false,
    /// Instructions follow the last component.
    instructions: bool = false,

    const One = struct { at: usize, glyph: u16 };

    /// Null when the glyph is empty or has outlines of its own.
    fn init(data: []const u8) Error!?Components {
        if (data.len == 0) return null;
        if (data.len < 10) return error.Malformed;
        return if (try at(i16, data, 0) >= 0) null else .{ .data = data };
    }

    fn next(c: *Components) Error!?One {
        if (c.done) return null;
        const start = c.pos;
        const flags = try at(u16, c.data, start);
        const gid = try at(u16, c.data, start + 2);
        c.pos += 4;
        c.pos += if (flags & flag_args_are_words != 0) 4 else 2;
        c.pos += if (flags & flag_scale != 0) 2 else if (flags & flag_two_scales != 0) 4 else if (flags & flag_matrix != 0) 8 else 0;
        if (c.pos > c.data.len) return error.Malformed;
        c.instructions = c.instructions or flags & flag_instructions != 0;
        c.done = flags & flag_more == 0;
        return .{ .at = start, .glyph = gid };
    }
};

fn writeOutline(gpa: Allocator, out: *std.ArrayList(u8), data: []const u8, set: *const GlyphSet, hinting: bool) SubsetError!void {
    const base = out.items.len;
    var it = try Components.init(data) orelse {
        if (hinting or data.len == 0) return out.appendSlice(gpa, data);
        const contours: usize = @intCast(try at(i16, data, 0));
        if (contours == 0) return out.appendSlice(gpa, data);
        const len_at = 10 + contours * 2;
        const rest = len_at + 2 + @as(usize, try at(u16, data, len_at));
        if (rest > data.len) return error.Malformed;
        try out.appendSlice(gpa, data[0..len_at]);
        try out.appendSlice(gpa, &.{ 0, 0 }); // no instructions
        // without the padding behind them, which was right for the old length
        const last_point: usize = try at(u16, data, len_at - 2);
        return out.appendSlice(gpa, data[rest..][0..try pointsLength(data[rest..], last_point + 1)]);
    };
    try out.appendSlice(gpa, data);
    while (try it.next()) |c| {
        put(u16, out.items, base + c.at + 2, set.get(c.glyph).?); // `subset` added it
        if (!hinting) out.items[base + c.at] &= ~@as(u8, flag_instructions >> 8);
    }
    if (!hinting and it.instructions) out.shrinkRetainingCapacity(base + it.pos);
}

/// How many bytes the flags and coordinates of `points` points take.
fn pointsLength(data: []const u8, points: usize) Error!usize {
    var pos: usize = 0;
    var coords: usize = 0;
    var left = points;
    while (left > 0) {
        const flags = try at(u8, data, pos);
        pos += 1;
        var run: usize = 1;
        if (flags & 0x08 != 0) { // repeated so many more times
            run += try at(u8, data, pos);
            pos += 1;
        }
        if (run > left) return error.Malformed;
        left -= run;
        // a coordinate: one byte, the same as before (none), or two bytes
        const x: usize = if (flags & 0x02 != 0) 1 else if (flags & 0x10 != 0) 0 else 2;
        const y: usize = if (flags & 0x04 != 0) 1 else if (flags & 0x20 != 0) 0 else 2;
        coords += run * (x + y);
    }
    if (coords > data.len - pos) return error.Malformed;
    return pos + coords;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const fixture = @embedFile("testdata/fixture.ttf");

test {
    _ = @import("fuzz_test.zig");
    _ = @import("cff.zig");
    _ = @import("woff_test.zig");
    _ = @import("layout_test.zig");
}

fn tableOf(data: []const u8, name: *const [4]u8) ![]const u8 {
    const dir: Directory = .{ .data = data, .start = 12, .count = try at(u16, data, 4) };
    return dir.need(name);
}

/// The fixture with one field of a table changed, parsed and given up.
fn parsePatched(name: *const [4]u8, off: usize, v: u16) !Font {
    const bytes = try testing.allocator.dupe(u8, fixture);
    defer testing.allocator.free(bytes);
    put(u16, bytes, @intFromPtr((try tableOf(fixture, name)).ptr) - @intFromPtr(fixture.ptr) + off, v);
    return .parse(bytes, 0); // only its numbers may be looked at
}

/// The same with a table's record in the directory changed.
fn parseRecord(name: *const [4]u8, new_name: *const [4]u8, cut: u32) !Font {
    const bytes = try testing.allocator.dupe(u8, fixture);
    defer testing.allocator.free(bytes);
    const rec = std.mem.find(u8, bytes, name).?;
    bytes[rec..][0..4].* = new_name.*;
    put(u32, bytes, rec + 12, try at(u32, bytes, rec + 12) - cut);
    return .parse(bytes, 0);
}

test "the limits of a font's numbers" {
    for ([_]u16{ 16, 16384 }) |upem| try testing.expectEqual(upem, (try parsePatched("head", 18, upem)).units_per_em);
    for ([_]u16{ 15, 16385 }) |upem| try testing.expectError(error.Malformed, parsePatched("head", 18, upem));
    // `subset` copies all 54 bytes of `head`
    try testing.expectError(error.Malformed, parseRecord("head", "head", @intCast((try tableOf(fixture, "head")).len - 53)));
    // `loca` has an entry more than there are glyphs
    const f: Font = try .parse(fixture, 0);
    const entry: u32 = if (f.long_loca) 4 else 2;
    const spare: u32 = @intCast(f.loca.len - (@as(usize, f.glyph_count) + 1) * entry);
    _ = try parseRecord("loca", "loca", spare);
    try testing.expectError(error.Malformed, parseRecord("loca", "loca", spare + entry));
    // more advances than glyphs, though the table holds them
    try testing.expect(f.metric_count > 2);
    try testing.expectError(error.Malformed, parsePatched("maxp", 4, f.metric_count - 1));
    _ = try parsePatched("maxp", 4, f.metric_count);
    // CFF2 is refused by name; outlines of `glyf` read as CFF are damaged
    try testing.expectError(error.CffOutlines, parseRecord("glyf", "CFF2", 0));
    try testing.expectError(error.Malformed, parseRecord("glyf", "CFF ", 0));
    try testing.expectError(error.MissingTable, parseRecord("glyf", "xxxx", 0));
    // the heights came with version 2 of OS/2
    const two = try parsePatched("OS/2", 0, 2);
    try testing.expectEqual(f.x_height.?, two.x_height.?);
    try testing.expectEqual(f.cap_height.?, two.cap_height.?);
    const one = try parsePatched("OS/2", 0, 1);
    try testing.expect(one.x_height == null and one.cap_height == null);
}

test "a font with the basic plane's map only" {
    const bytes = try testing.allocator.dupe(u8, fixture);
    defer testing.allocator.free(bytes);
    const cmap = bytes[@intFromPtr((try tableOf(fixture, "cmap")).ptr) - @intFromPtr(fixture.ptr) ..];
    for (0..try at(u16, cmap, 2)) |i| {
        if (try at(u16, cmap, try at(u32, cmap, 8 + i * 8)) == 12) put(u16, cmap, 4 + i * 8, 9); // no such platform
    }
    const f: Font = try .parse(bytes, 0);
    try testing.expectEqual(.segments, f.cmap.?.format);
    try testing.expectEqual(@as(?u16, 2), f.glyph('A'));
    try testing.expectEqual(@as(?u16, null), f.glyph(0x1f600));
}

test "a character whose glyph the font does not have" {
    var f: Font = try .parse(fixture, 0);
    const a = f.glyph('A').?;
    f.glyph_count = a + 1;
    try testing.expectEqual(@as(?u16, a), f.glyph('A'));
    f.glyph_count = a;
    try testing.expectEqual(@as(?u16, null), f.glyph('A'));
}

test "names: wide, odd, at the end of the table, after an empty one" {
    const name = struct {
        fn of(s: []const u8, wide: bool) ?[]const u8 {
            const S = struct {
                var buf: [4]u8 = undefined;
            };
            return asciiName(s, wide, &S.buf);
        }
    }.of;
    try testing.expectEqualStrings("AB", name("\x00A\x00B", true).?);
    try testing.expectEqualStrings("ABCD", name("ABCD", false).?);
    try testing.expect(name("ABCDE", false) == null and name("", false) == null);
    try testing.expect(name("\x00A\x00", true) == null);
    try testing.expect(name("\x00A\x01B", true) == null);

    // two records, platform 1: an empty string where the table ends, "Ab" before it
    var t: [32]u8 = @splat(0);
    put(u16, &t, 2, 2);
    put(u16, &t, 4, 30);
    for ([_][3]u16{ .{ 6, 0, 2 }, .{ 18, 2, 0 } }) |r| {
        put(u16, &t, r[0], 1);
        put(u16, &t, r[0] + 6, 6);
        put(u16, &t, r[0] + 8, r[1]);
        put(u16, &t, r[0] + 10, r[2]);
    }
    t[30..32].* = "Ab".*;
    var buf: [63]u8 = undefined;
    try testing.expectEqualStrings("Ab", (try findName(&t, 6, &buf)).?);
    put(u16, &t, 18 + 8, 3);
    try testing.expectError(error.Malformed, findName(&t, 6, &buf));
}

test "equal advances at the end are written once" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture, 0);
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    for ("AB") |c| _ = try set.add(gpa, f.glyph(c).?);
    try testing.expectEqual(f.advance(2), f.advance(3));
    const got = try subset(gpa, &f, &set, .{});
    defer gpa.free(got);
    try testing.expectEqual(2, (try Font.parse(got, 0)).metric_count);
    try testing.expectEqual(2 * 4 + 2, (try tableOf(got, "hmtx")).len);
}

test "glyphs without outlines" {
    const f: Font = try .parse(fixture, 0);
    try testing.expectEqual(0, (try f.outline(f.glyph(' ').?)).len);
    const none: [10]u8 = @splat(0); // no contours, only the box
    try testing.expect(try Components.init(&none) == null);
    try testing.expectError(error.Malformed, Components.init(none[0..9]));
}

test "characters, advances and left side bearings as fontTools reads them" {
    const f: Font = try .parse(fixture, 0);
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/glyphs.tsv"), '\n');
    var n: usize = 0;
    while (lines.next()) |line| : (n += 1) {
        var cols = std.mem.splitScalar(u8, line, '\t');
        const cp = try std.fmt.parseInt(u21, cols.next().?, 16);
        const gid = try std.fmt.parseInt(u16, cols.next().?, 10);
        try testing.expectEqual(@as(?u16, if (gid == 0) null else gid), f.glyph(cp));
        try testing.expectEqual(try std.fmt.parseInt(u16, cols.next().?, 10), f.advance(gid));
        try testing.expectEqual(try std.fmt.parseInt(i16, cols.next().?, 10), f.leftSideBearing(gid));
    }
    try testing.expect(n > 20);
}

test "the basic plane's map alone answers the same for its characters" {
    var f: Font = try .parse(fixture, 0);
    try testing.expectEqual(.groups, f.cmap.?.format);
    const cmap = try tableOf(fixture, "cmap");
    const n = try at(u16, cmap, 2);
    const four = for (0..n) |i| {
        const off = try at(u32, cmap, 8 + i * 8);
        if (try at(u16, cmap, off) == 4) break cmap[off..];
    } else return error.NoFormat4;
    var g = f;
    g.cmap = .{ .table = four, .format = .segments };
    for (0..0x10000) |cp| try testing.expectEqual(f.glyph(@intCast(cp)), g.glyph(@intCast(cp)));
    try testing.expectEqual(@as(?u16, null), g.glyph(0x1f600));
    try testing.expect(f.glyph(0x1f600) != null);
    try testing.expectEqual(@as(?u16, null), f.glyph(0x1f602));
}

test "metrics, names and permission" {
    const f: Font = try .parse(fixture, 0);
    try testing.expectEqual(1000, f.units_per_em);
    try testing.expectEqual(950, f.ascent);
    try testing.expectEqual(-250, f.descent);
    try testing.expectEqual(40, f.line_gap);
    try testing.expectEqual(@as(?i16, 700), f.cap_height);
    try testing.expectEqual(@as(?i16, 500), f.x_height);
    try testing.expectEqual(600, f.weight);
    try testing.expectEqual(-9.5, f.italic_angle);
    try testing.expect(!f.fixed_pitch);
    try testing.expect(f.embedding.allowsSubset());
    var buf: [63]u8 = undefined;
    try testing.expectEqualStrings("Fixture-SemiBold", f.postscriptName(&buf).?);
    try testing.expectEqualStrings("Fixture-SemiBold", f.postscriptName(buf[0..16]).?);
    try testing.expectEqual(@as(?[]const u8, null), f.postscriptName(buf[0..15]));
}

test "a width in thousandths of the em is rounded" {
    var f: Font = try .parse(fixture, 0);
    const a = f.glyph('A').?;
    try testing.expectEqual(600, f.advance(a));
    try testing.expectEqual(600, f.advanceMille(a));
    f.units_per_em = 2048;
    try testing.expectEqual(293, f.advanceMille(a)); // 292.97
    f.units_per_em = 2000;
    try testing.expectEqual(300, f.advanceMille(a));
    f.units_per_em = 1777;
    try testing.expectEqual(338, f.advanceMille(a)); // 337.65
}

/// The glyphs of the goldens, with every component, in ascending order.
fn goldenSet() !GlyphSet {
    var set: GlyphSet = try .init(testing.allocator);
    errdefer set.deinit(testing.allocator);
    var ids: [32]u16 = undefined;
    var n: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/subset_glyphs.txt"), '\n');
    while (lines.next()) |l| : (n += 1) ids[n] = try std.fmt.parseInt(u16, l, 10);
    for (ids[0..n]) |g| _ = try set.add(testing.allocator, g);
    return set;
}

test "outlines, offsets and metrics are the bytes fontTools writes" {
    const f: Font = try .parse(fixture, 0);
    var set = try goldenSet();
    defer set.deinit(testing.allocator);
    const goldens = [_]struct { []const u8, bool }{
        .{ @embedFile("testdata/subset_hinted.ttf"), true },
        .{ @embedFile("testdata/subset_unhinted.ttf"), false },
    };
    for (goldens) |g| {
        const want, const hinting = g;
        const got = try subset(testing.allocator, &f, &set, .{ .hinting = hinting });
        defer testing.allocator.free(got);
        for ([_]*const [4]u8{ "glyf", "loca", "hmtx" }) |name|
            try testing.expectEqualSlices(u8, try tableOf(want, name), try tableOf(got, name));
        for ([_]*const [4]u8{ "cvt ", "fpgm", "prep" }) |name| {
            if (hinting)
                try testing.expectEqualSlices(u8, try tableOf(fixture, name), try tableOf(got, name))
            else
                try testing.expectError(error.MissingTable, tableOf(got, name));
        }
    }
}

test "the file: directory sorted, sums right, tables aligned" {
    const f: Font = try .parse(fixture, 0);
    var set: GlyphSet = try .init(testing.allocator);
    defer set.deinit(testing.allocator);
    _ = try set.add(testing.allocator, f.glyph('A').?);
    const got = try subset(testing.allocator, &f, &set, .{});
    defer testing.allocator.free(got);
    try testing.expectEqual(0, got.len % 4);
    try testing.expectEqual(file_checksum, checksum(got));
    try testing.expectEqual(9, try at(u16, got, 4));
    // 9 tables: the largest power of two below is 8
    try testing.expectEqual(128, try at(u16, got, 6));
    try testing.expectEqual(3, try at(u16, got, 8));
    try testing.expectEqual(16, try at(u16, got, 10));
    var last: [4]u8 = @splat(0);
    var padding: usize = 0;
    for (0..9) |i| {
        const rec = got[12 + i * 16 ..][0..16];
        try testing.expect(std.mem.order(u8, &last, rec[0..4]) == .lt);
        last = rec[0..4].*;
        const off = try at(u32, rec, 8);
        try testing.expectEqual(0, off % 4);
        const len = try at(u32, rec, 12);
        const padded = std.mem.alignForward(usize, len, 4);
        for (got[off + len .. off + padded]) |b| try testing.expectEqual(0, b);
        padding += padded - len;
        var sum = checksum(got[off..][0..padded]);
        if (std.mem.eql(u8, rec[0..4], "head")) sum -%= try at(u32, got, off + 8);
        try testing.expectEqual(try at(u32, rec, 4), sum);
    }
    try testing.expect(padding > 0);
}

test "ids follow the order of use and components come behind" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture, 0);
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    const composite = f.glyph(0x1fa).?; // Å with acute: made of Å (itself made of A and a ring) and an acute
    const b = f.glyph('B').?;
    try testing.expectEqual(1, try set.add(gpa, composite));
    try testing.expectEqual(2, try set.add(gpa, b));
    try testing.expectEqual(1, try set.add(gpa, composite));
    try testing.expectEqual(@as(?u16, 2), set.get(b));
    try testing.expectEqual(@as(?u16, null), set.get(f.glyph('A').?));
    const got = try subset(gpa, &f, &set, .{});
    defer gpa.free(got);
    try testing.expectEqual(3, set.glyphs().len); // the caller's set stays

    const s: Font = try .parse(got, 0);
    // .notdef, the composite, B, then Å, acute, A, ring
    const want = [_]u16{ 0, composite, b, f.glyph(0xc5).?, f.glyph(0x301).?, f.glyph('A').?, f.glyph(0x30a).? };
    try testing.expectEqual(want.len, s.glyph_count);
    for (want, 0..) |old, new| {
        const gid: u16 = @intCast(new);
        try testing.expectEqual(f.advance(old), s.advance(gid));
        try testing.expectEqual(f.leftSideBearing(old), s.leftSideBearing(gid));
        const before = try f.outline(old);
        const after = try s.outline(gid);
        var x = try Components.init(before) orelse {
            try testing.expectEqualSlices(u8, before, after);
            continue;
        };
        var y = (try Components.init(after)).?;
        while (try x.next()) |c| try testing.expectEqual(c.glyph, want[(try y.next()).?.glyph]);
        try testing.expectEqual(null, try y.next());
    }
}

test "a font past 128 KiB of outlines gets long offsets" {
    const gpa = testing.allocator;
    // one glyph after another of 1000 bytes, 150 of them
    const count = 150;
    const one = 1000;
    var font: Font = try .parse(fixture, 0);
    const glyf = try gpa.alloc(u8, count * one);
    defer gpa.free(glyf);
    @memset(glyf, 0);
    const loca = try gpa.alloc(u8, (count + 1) * 4);
    defer gpa.free(loca);
    for (0..count + 1) |i| put(u32, loca, i * 4, @intCast(i * one));
    for (0..count) |i| glyf[i * one + 999] = @intCast(i);
    font.glyf = glyf;
    font.loca = loca;
    font.long_loca = true;
    font.glyph_count = count;
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    // 131 glyphs fit short offsets (131000 <= 131070), 132 do not
    for (1..131) |i| _ = try set.add(gpa, @intCast(i));
    for ([_]bool{ false, true }) |long| {
        if (long) _ = try set.add(gpa, 131);
        const got = try subset(gpa, &font, &set, .{});
        defer gpa.free(got);
        const s: Font = try .parse(got, 0);
        try testing.expectEqual(long, s.long_loca);
        for (0..s.glyph_count) |i| try testing.expectEqualSlices(u8, glyf[i * one ..][0..one], try s.outline(@intCast(i)));
    }
}

test "the length of flags and coordinates" {
    // a repeated flag with two-byte coordinates, a byte each, none
    const data = [_]u8{ 0x08, 2 } ++ [_]u8{0x06} ++ [_]u8{0x30} ++ @as([14]u8, @splat(9)) ++ [_]u8{ 0, 0, 0 };
    try testing.expectEqual(18, try pointsLength(&data, 5));
    try testing.expectEqual(0, try pointsLength(&data, 0));
    try testing.expectError(error.Malformed, pointsLength(&data, 2)); // the run goes past the points
    try testing.expectError(error.Malformed, pointsLength(data[0..17], 5));
    try testing.expectError(error.Malformed, pointsLength(data[0..3], 5));
    try testing.expectError(error.Malformed, pointsLength(data[0..1], 5));
}

test "dropping instructions drops the old padding too" {
    const gpa = testing.allocator;
    var f: Font = try .parse(fixture, 0);
    // one contour of one point, one byte of instructions, padded to 4
    const glyf = [_]u8{ 0, 1 } ++ @as([8]u8, @splat(0)) ++ [_]u8{ 0, 0, 0, 1, 0x2d, 0x37, 5, 6, 0, 0 };
    f.glyf = &glyf;
    f.loca = &.{ 0, 0, 0, glyf.len / 2 };
    f.long_loca = false;
    f.glyph_count = 1;
    f.metric_count = 1;
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    const got = try subset(gpa, &f, &set, .{ .hinting = false });
    defer gpa.free(got);
    const want = [_]u8{ 0, 1 } ++ @as([8]u8, @splat(0)) ++ [_]u8{ 0, 0, 0, 0, 0x37, 5, 6, 0 };
    try testing.expectEqualSlices(u8, &want, try tableOf(got, "glyf"));
}

test "what is not a TrueType font is refused by name" {
    const gpa = testing.allocator;
    try testing.expectError(error.NotAFont, Font.parse("", 0));
    try testing.expectError(error.NotAFont, Font.parse("wOFFxxxxxxxxxxxx", 0));
    try testing.expectError(error.MissingTable, Font.parse("OTTO\x00\x00\x00\x00\x00\x00\x00\x00", 0));
    try testing.expectError(error.NoSuchFace, Font.parse(fixture, 1));
    try testing.expectError(error.MissingTable, Font.parse("\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 0));
    const bytes = try gpa.dupe(u8, fixture);
    defer gpa.free(bytes);
    const name_rec = std.mem.find(u8, bytes, "name").?;
    bytes[name_rec..][0..4].* = "fvar".*;
    try testing.expectError(error.VariableFont, Font.parse(bytes, 0));
    for (0..fixture.len) |n| if (Font.parse(fixture[0..n], 0)) |_| return error.TruncatedFontParsed else |_| {};
}

test "the directory need not be sorted" {
    const bytes = try testing.allocator.dupe(u8, fixture);
    defer testing.allocator.free(bytes);
    const n = try at(u16, bytes, 4);
    const records = std.mem.bytesAsSlice([16]u8, bytes[12..][0 .. @as(usize, n) * 16]);
    std.mem.reverse([16]u8, records);
    const f: Font = try .parse(bytes, 0);
    try testing.expectEqual((try Font.parse(fixture, 0)).glyph('A'), f.glyph('A'));
}

test "a face of a collection" {
    const gpa = testing.allocator;
    // two faces; the second one's directory points into the same file
    const shift = 20;
    const bytes = try gpa.alloc(u8, shift + fixture.len);
    defer gpa.free(bytes);
    @memcpy(bytes[0..4], "ttcf");
    put(u32, bytes, 4, 0x00010000);
    put(u32, bytes, 8, 2);
    put(u32, bytes, 12, 0xffffff);
    put(u32, bytes, 16, shift);
    @memcpy(bytes[shift..], fixture);
    for (0..try at(u16, fixture, 4)) |i| {
        const off = shift + 12 + i * 16 + 8;
        put(u32, bytes, off, try at(u32, bytes, off) + shift);
    }
    try testing.expectEqual(2, try faceCount(bytes));
    try testing.expectEqual(1, try faceCount(fixture));
    const f: Font = try .parse(bytes, 1);
    try testing.expectEqual((try Font.parse(fixture, 0)).glyph('A'), f.glyph('A'));
    try testing.expectError(error.NotAFont, Font.parse(bytes, 0));
    try testing.expectError(error.NoSuchFace, Font.parse(bytes, 2));
}

test "permission to embed" {
    const E = Embedding;
    try testing.expectEqual(E{ .level = .installable }, E.fromFsType(0));
    try testing.expectEqual(E{ .level = .restricted }, E.fromFsType(2));
    try testing.expectEqual(E{ .level = .preview_and_print }, E.fromFsType(4));
    try testing.expectEqual(E{ .level = .editable }, E.fromFsType(8));
    try testing.expectEqual(E{ .level = .preview_and_print }, E.fromFsType(6)); // the least strict
    // bit 0 is reserved and says nothing
    try testing.expectEqual(E{ .level = .installable }, E.fromFsType(1));
    try testing.expectEqual(E{ .level = .restricted }, E.fromFsType(3));
    try testing.expect(E.fromFsType(4).allowsSubset());
    for ([_]u16{ 2, 0x100, 0x200 }) |fs| {
        const gpa = testing.allocator;
        var f: Font = try .parse(fixture, 0);
        f.embedding = .fromFsType(fs);
        var set: GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        try testing.expectError(error.EmbeddingForbidden, subset(gpa, &f, &set, .{}));
        gpa.free(try subset(gpa, &f, &set, .{ .ignore_embedding = true }));
    }
}

test "glyphs that are not there, components in a circle, outlines that overlap" {
    const gpa = testing.allocator;
    var f: Font = try .parse(fixture, 0);
    {
        var set: GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        _ = try set.add(gpa, f.glyph_count);
        try testing.expectError(error.NoSuchGlyph, subset(gpa, &f, &set, .{}));
    }
    // glyph 0 made of itself: kept once, not followed for ever
    var glyf: [16]u8 = @splat(0);
    put(i16, &glyf, 0, -1);
    var loca: [8]u8 = @splat(0);
    put(u16, &loca, 2, 8);
    f.glyf = &glyf;
    f.loca = &loca;
    f.long_loca = false;
    f.glyph_count = 1;
    f.metric_count = 1;
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    gpa.free(try subset(gpa, &f, &set, .{}));
    put(u16, &glyf, 12, 1); // a component the font does not have, though `loca` goes on
    put(u16, &loca, 4, 8);
    try testing.expectError(error.Malformed, subset(gpa, &f, &set, .{}));
    // two glyphs, both all of the bytes
    put(i16, &glyf, 0, 0);
    put(u16, &loca, 4, 0);
    put(u16, &loca, 6, 8);
    f.glyph_count = 3;
    _ = try set.add(gpa, 2);
    try testing.expectError(error.Malformed, subset(gpa, &f, &set, .{}));
}

test "out of memory frees everything" {
    const Run = struct {
        fn run(gpa: Allocator) !void {
            const f: Font = try .parse(fixture, 0);
            var set: GlyphSet = try .init(gpa);
            defer set.deinit(gpa);
            _ = try set.add(gpa, f.glyph(0x1fa).?);
            gpa.free(try subset(gpa, &f, &set, .{ .hinting = false }));
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
}

// ── CFF outlines and the web font ───────────────────────────────────────────

const fixture_cff = @embedFile("testdata/fixture_cff.otf");
const fixture_cid = @embedFile("testdata/fixture_cid.otf");

/// The glyphs of `text`, in its order.
fn setOf(f: *const Font, text: []const u21) !GlyphSet {
    var set: GlyphSet = try .init(testing.allocator);
    errdefer set.deinit(testing.allocator);
    for (text) |cp| _ = try set.add(testing.allocator, f.glyph(cp).?);
    return set;
}

fn subsetText(bytes: []const u8, text: []const u21, opts: Options) ![]u8 {
    const f: Font = try .parse(bytes, 0);
    var set = try setOf(&f, text);
    defer set.deinit(testing.allocator);
    return subset(testing.allocator, &f, &set, opts);
}

/// The CFF of a font and its first font dict.
fn cffOf(f: *const Font) !struct { cff.Cff, cff.Fd } {
    const c: cff.Cff = try .parse(f.cff.?);
    return .{ c, try c.fd(0) };
}

test "a font with CFF outlines is read" {
    const f: Font = try .parse(fixture_cff, 0);
    try testing.expectEqual(.cff, f.outlines);
    try testing.expectEqual(10, f.glyph_count);
    try testing.expectEqual(2048, f.units_per_em);
    try testing.expectEqual(@as(?u16, 2), f.glyph('A'));
    try testing.expectEqual(f.glyph('A'), f.glyph(0x391)); // two characters, one glyph
    try testing.expectEqual(@as(?u16, 9), f.glyph(0x1f600));
    try testing.expectEqual(440, f.advance(2));
    try testing.expectEqual(0, f.glyf.len);
    var buf: [63]u8 = undefined;
    try testing.expectEqualStrings("FixtureCFF-Regular", f.postscriptName(&buf).?);
    const c, const fd = try cffOf(&f);
    try testing.expect(!c.cid);
    try testing.expectEqual(1300, fd.subrs.count);
    try testing.expectEqual(5, c.global.count);
    try testing.expect(fd.matrix != null); // 1/2048, from the Top DICT
    try testing.expectEqual(.truetype, (try Font.parse(fixture, 0)).outlines);
    try testing.expectEqual(@as(?[]const u8, null), (try Font.parse(fixture, 0)).cff);
}

test "a CFF subset is CID-keyed, its subroutines the used ones, numbered anew" {
    const got = try subsetText(fixture_cff, &.{ 'D', 'C', 'B', 'A' }, .{});
    defer testing.allocator.free(got);
    const s: Font = try .parse(got, 0);
    try testing.expectEqual(5, s.glyph_count);
    try testing.expectEqual(@as(?Cmap, null), s.cmap);
    try testing.expectEqual(tag("OTTO"), try at(u32, got, 0));
    try testing.expectEqual(file_checksum, checksum(got));
    const c, const fd = try cffOf(&s);
    try testing.expect(c.cid);
    try testing.expectEqual(1, c.fdCount());
    try testing.expectEqual(5, c.charstrings.count);
    try testing.expectEqualStrings("FixtureCFF-Regular", c.name);
    // local 3 and 700 of 1300 (bias 1131) are now 0 and 1 (bias 107)
    try testing.expectEqual(2, fd.subrs.count);
    try testing.expectEqualSlices(u8, &.{ 139, 189, 1, 239, 139, 21, 33, 10, 14 }, try c.charstrings.get(4)); // A
    try testing.expectEqualSlices(u8, &.{ 32, 10, 189, 189, 5, 11 }, try fd.subrs.get(1));
    // global 0 and 1 stay, 1 calls 0
    try testing.expectEqual(2, c.global.count);
    try testing.expectEqualSlices(u8, &.{ 32, 29, 11 }, try c.global.get(1));
    // the Private DICT as it was, the matrix of the Top DICT in the font dict
    const src_c, const src_fd = try cffOf(&(try Font.parse(fixture_cff, 0)));
    try testing.expectEqualSlices(u8, src_fd.matrix.?, fd.matrix.?);
    try testing.expectEqual(null, c.matrix);
    try testing.expectEqualSlices(u8, src_c.bbox.?, c.bbox.?);
    try testing.expect(std.mem.startsWith(u8, fd.private, src_fd.private[0 .. src_fd.private.len - 6]));
    // CID = glyph id: charset format 2 from 1
    for (0..5) |g| try testing.expectEqual(0, c.fdOf(@intCast(g)));
}

test "a call whose number another subroutine left keeps the local subroutines as they are" {
    const src: Font = try .parse(fixture_cff, 0);
    const got = try subsetText(fixture_cff, &.{ 'F', 'A' }, .{});
    defer testing.allocator.free(got);
    const s: Font = try .parse(got, 0);
    const c, const fd = try cffOf(&s);
    const src_c, const src_fd = try cffOf(&src);
    try testing.expectEqual(1300, fd.subrs.count);
    for (0..1300) |i| try testing.expectEqualSlices(u8, try src_fd.subrs.get(i), try fd.subrs.get(i));
    try testing.expectEqualSlices(u8, try src_c.charstrings.get(src.glyph('F').?), try c.charstrings.get(1));
    try testing.expectEqualSlices(u8, try src_c.charstrings.get(src.glyph('A').?), try c.charstrings.get(2));
    try testing.expectEqual(0, c.global.count); // the globals are still pruned: none used
}

test "a glyph built by seac is refused when it is asked for, not when it is in the font" {
    try testing.expectError(error.SeacGlyph, subsetText(fixture_cff, &.{0xc1}, .{}));
    const got = try subsetText(fixture_cff, &.{ 'A', 0xb4 }, .{});
    testing.allocator.free(got);
}

test "a CID-keyed subset keeps the font dicts in use, in their order" {
    const src: Font = try .parse(fixture_cid, 0);
    const src_c: cff.Cff = try .parse(src.cff.?);
    // glyphs 9 (FD2), 4 (FD2), 5 (FD0); FD1 goes
    const got = try subsetText(fixture_cid, &.{ 0x4e09, 0x4e04, 0x4e05 }, .{});
    defer testing.allocator.free(got);
    const s: Font = try .parse(got, 0);
    const c: cff.Cff = try .parse(s.cff.?);
    try testing.expectEqual(2, c.fdCount());
    for ([_]u8{ 0, 1, 1, 0 }, 0..) |fd, g| try testing.expectEqual(fd, c.fdOf(@intCast(g)));
    try testing.expectEqualSlices(u8, (try src_c.fd(2)).matrix.?, (try c.fd(1)).matrix.?);
    try testing.expectEqual(null, (try c.fd(0)).matrix);
    try testing.expectEqual(0, (try c.fd(1)).subrs.count);
    // .notdef calls local 0, glyph 5 local 1, which calls global 0
    try testing.expectEqual(2, (try c.fd(0)).subrs.count);
    try testing.expectEqual(1, c.global.count);
}

test "a global subroutine's local calls are renumbered only for one font dict" {
    // global 2 calls local 0 of the caller's font dict: glyph 8 is in FD0, 11 in FD1
    const one = try subsetText(fixture_cid, &.{0x4e08}, .{});
    defer testing.allocator.free(one);
    const c1: cff.Cff = try .parse((try Font.parse(one, 0)).cff.?);
    try testing.expectEqual(1, (try c1.fd(0)).subrs.count);
    const two = try subsetText(fixture_cid, &.{ 0x4e08, 0x4e0b }, .{});
    defer testing.allocator.free(two);
    const c2: cff.Cff = try .parse((try Font.parse(two, 0)).cff.?);
    try testing.expectEqual(3, (try c2.fd(0)).subrs.count);
    try testing.expectEqual(2, (try c2.fd(1)).subrs.count);
}

test "a subset of a whole subset is the same file" {
    const gpa = testing.allocator;
    for ([_][]const u8{ fixture_cff, fixture_cid, fixture }, [_][]const u21{ &.{ 'B', 'F', 'D' }, &.{ 0x4e0b, 0x4e01, 0x4e08 }, &.{ 'A', 0x1fa } }) |bytes, text| {
        for ([_]bool{ false, true }) |web| {
            const once = try subsetText(bytes, text, .{ .cmap = web });
            defer gpa.free(once);
            const s: Font = try .parse(once, 0);
            var all: GlyphSet = try .init(gpa);
            defer all.deinit(gpa);
            for (0..s.glyph_count) |g| _ = try all.add(gpa, @intCast(g));
            const twice = try subset(gpa, &s, &all, .{ .cmap = web });
            defer gpa.free(twice);
            try testing.expectEqualSlices(u8, once, twice);
        }
    }
}

test "the web font: a map of the characters kept, name, OS/2 and post 3" {
    const gpa = testing.allocator;
    for ([_][]const u8{ fixture, fixture_cff }) |bytes| {
        const f: Font = try .parse(bytes, 0);
        for ([_][]const u21{ &.{ 'B', 'A', 0x1f600 }, &.{ 'B', 'A' } }) |text| {
            var set = try setOf(&f, text);
            defer set.deinit(gpa);
            const got = try subset(gpa, &f, &set, .{ .cmap = true });
            defer gpa.free(got);
            const s: Font = try .parse(got, 0);
            // every character of the source whose glyph was asked for, nothing else
            var n: usize = 0;
            for (0..0x110000) |cp| {
                const want: ?u16 = if (f.glyph(@intCast(cp))) |g| set.get(g) else null;
                try testing.expectEqual(want, s.glyph(@intCast(cp)));
                n += @intFromBool(want != null);
            }
            try testing.expect(n >= text.len);
            const wide = text.len == 3;
            try testing.expectEqual(@as(@TypeOf(s.cmap.?.format), if (wide) .groups else .segments), s.cmap.?.format);
            const cmap = try tableOf(got, "cmap");
            try testing.expectEqual(@as(u16, if (wide) 4 else 2), try at(u16, cmap, 2));
            try testing.expectEqualSlices(u8, f.name_table.?, s.name_table.?);
            try testing.expectEqual(0x00030000, try at(u32, s.post.?, 0));
            try testing.expectEqual(f.italic_angle, s.italic_angle);
            try testing.expectEqual(32, s.post.?.len);
            try testing.expectEqual(f.os2.?.len, s.os2.?.len);
            try testing.expectEqual(@as(u16, 'A'), try at(u16, s.os2.?, 64));
            try testing.expectEqual(@as(u16, if (wide) 0xffff else if (bytes.ptr == fixture.ptr) 'B' else 0x391), try at(u16, s.os2.?, 66));
            try testing.expectEqualSlices(u8, f.os2.?[0..64], s.os2.?[0..64]);
        }
    }
}

test "a font without a map, OS/2 or post still gives a web font" {
    const gpa = testing.allocator;
    var f: Font = try .parse(fixture, 0);
    f.cmap = null;
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    _ = try set.add(gpa, 2);
    {
        // no characters: OS/2's first and last stay
        const got = try subset(gpa, &f, &set, .{ .cmap = true });
        defer gpa.free(got);
        const s: Font = try .parse(got, 0);
        try testing.expectEqualSlices(u8, f.os2.?, s.os2.?);
        const cmap = try tableOf(got, "cmap");
        // two records, (0,3) and (3,1), share one format 4 table holding only the final segment
        try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 20, 0, 3, 0, 1, 0, 0, 0, 20 }, cmap[0..20]);
        try testing.expectEqualSlices(u8, &.{ 0, 4, 0, 24, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 1, 0, 0 }, cmap[20..]);
    }
    f.os2 = null;
    f.post = null;
    f.name_table = null;
    const got = try subset(gpa, &f, &set, .{ .cmap = true });
    defer gpa.free(got);
    const s: Font = try .parse(got, 0);
    try testing.expectEqual(@as(?u16, null), s.glyph('A'));
    try testing.expectEqual(null, s.os2);
    try testing.expectEqual(null, s.name_table);
    try testing.expectEqual(0x00030000, try at(u32, s.post.?, 0));
    try testing.expectEqual(32, s.post.?.len);
}

test "characters the basic plane's format cannot hold go to format 12 alone" {
    const gpa = testing.allocator;
    // every other character: a segment each, more than 65 535 bytes of them
    var chars: std.ArrayList(Char) = .empty;
    defer chars.deinit(gpa);
    for (0..9000) |i| try chars.append(gpa, .{ .cp = @intCast(i * 2), .gid = @intCast(1 + i % 7) });
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try writeCmap(gpa, &out, chars.items);
    try testing.expectEqual(2, try at(u16, out.items, 2));
    const map = (try pickCmap(out.items)).?;
    try testing.expectEqual(.groups, map.format);
    var f: Font = try .parse(fixture, 0);
    f.cmap = map;
    f.glyph_count = 8;
    for (chars.items) |c| try testing.expectEqual(@as(?u16, c.gid), f.glyph(c.cp));
    try testing.expectEqual(@as(?u16, null), f.glyph(1));
    // the header of format 4: 3 segments, the search range 4, entry selector 1, shift 2
    out.clearRetainingCapacity();
    try writeCmap(gpa, &out, &.{ .{ .cp = 'a', .gid = 1 }, .{ .cp = 'b', .gid = 2 }, .{ .cp = 'd', .gid = 3 } });
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 20, 0, 3, 0, 1, 0, 0, 0, 20 }, out.items[0..20]);
    try testing.expectEqualSlices(u8, &.{ 0, 4, 0, 40, 0, 0, 0, 6, 0, 4, 0, 1, 0, 2 }, out.items[20..34]);
    // 8000 such segments still fit: format 4 and 12 (characters beyond the plane need it)
    out.clearRetainingCapacity();
    try writeCmap(gpa, &out, chars.items[0..8000]);
    try testing.expectEqual(2, try at(u16, out.items, 2));
    try testing.expectEqual(4, try at(u16, out.items, try at(u32, out.items, 8)));
    // characters at the end of the plane, glyphs that wrap
    out.clearRetainingCapacity();
    try writeCmap(gpa, &out, &.{ .{ .cp = 0xfffe, .gid = 0xfffe }, .{ .cp = 0xffff, .gid = 0xffff }, .{ .cp = 0x10000, .gid = 0 }, .{ .cp = 0x10001, .gid = 1 } });
    f.cmap = (try pickCmap(out.items)).?;
    f.glyph_count = 0xffff;
    try testing.expectEqual(@as(?u16, 0xfffe), f.glyph(0xfffe));
    try testing.expectEqual(@as(?u16, null), f.glyph(0xffff)); // not below glyph_count
    try testing.expectEqual(@as(?u16, 1), f.glyph(0x10001));
    // one group across the end of the plane, a new one where the glyphs wrap
    try testing.expectEqual(16 + 2 * 12, try at(u32, out.items, try at(u32, out.items, 16) + 4));
}

test "a damaged CFF font is refused" {
    // every truncation
    for (0..fixture_cff.len) |n| if (Font.parse(fixture_cff[0..n], 0)) |_| return error.TruncatedFontParsed else |_| {};
    // fewer charstrings than glyphs
    const bytes = try testing.allocator.dupe(u8, fixture_cid);
    defer testing.allocator.free(bytes);
    const maxp = @intFromPtr((try tableOf(fixture_cid, "maxp")).ptr) - @intFromPtr(fixture_cid.ptr);
    put(u16, bytes, maxp + 4, 13);
    try testing.expectError(error.Malformed, Font.parse(bytes, 0));
    put(u16, bytes, maxp + 4, 0); // no glyphs at all
    try testing.expectError(error.Malformed, Font.parse(bytes, 0));
    put(u16, bytes, maxp + 4, 12);
    _ = try Font.parse(bytes, 0);
}

test "a TrueType font that also has a CFF table is TrueType" {
    try testing.expectEqual(.truetype, (try parseRecord("OS/2", "CFF ", 0)).outlines);
}

test "hinting kept for a font without hinting tables adds none" {
    const gpa = testing.allocator;
    var f: Font = try .parse(fixture, 0);
    f.cvt = null;
    f.fpgm = null;
    f.prep = null;
    var set = try setOf(&f, &.{'A'});
    defer set.deinit(gpa);
    const got = try subset(gpa, &f, &set, .{ .hinting = true });
    defer gpa.free(got);
    for ([_]*const [4]u8{ "cvt ", "fpgm", "prep" }) |name| try testing.expectError(error.MissingTable, tableOf(got, name));
}

test "an OS/2 table of 68 bytes gets its first and last character" {
    const gpa = testing.allocator;
    var f: Font = try .parse(fixture, 0);
    f.os2 = f.os2.?[0..68];
    try testing.expect(try at(u16, f.os2.?, 64) != 'B');
    var set = try setOf(&f, &.{'B'});
    defer set.deinit(gpa);
    const got = try subset(gpa, &f, &set, .{ .cmap = true });
    defer gpa.free(got);
    const os2 = try tableOf(got, "OS/2");
    try testing.expectEqual(68, os2.len);
    try testing.expectEqual('B', try at(u16, os2, 64));
    try testing.expectEqual('B', try at(u16, os2, 66));
}

test "U+FFFF is a character of the basic plane's map" {
    const gpa = testing.allocator;
    var map: std.ArrayList(u8) = .empty;
    defer map.deinit(gpa);
    try writeCmap(gpa, &map, &.{ .{ .cp = 'A', .gid = 1 }, .{ .cp = 0xffff, .gid = 2 } });
    var f: Font = try .parse(fixture, 0);
    f.cmap = (try pickCmap(map.items)).?;
    try testing.expectEqual(@as(?u16, 2), f.glyph(0xffff));
    var set = try setOf(&f, &.{ 0xffff, 'A' });
    defer set.deinit(gpa);
    const got = try subset(gpa, &f, &set, .{ .cmap = true });
    defer gpa.free(got);
    const s: Font = try .parse(got, 0);
    try testing.expectEqual(@as(?u16, 1), s.glyph(0xffff));
    try testing.expectEqual(@as(?u16, 2), s.glyph('A'));
    try testing.expectEqual(2, try at(u16, try tableOf(got, "cmap"), 2)); // format 4 alone
}

test "a character two groups map is written once" {
    const gpa = testing.allocator;
    // format 12: U+10000 and U+10001 to glyphs 1 and 2, U+10001 to glyph 2 again
    const map = [_]u8{
        0, 0, 0, 1, 0, 3, 0, 10, 0, 0, 0, 12, //
        0, 12, 0, 0, 0, 0, 0, 40, 0, 0, 0, 0, 0, 0, 0, 2, //
        0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, //
        0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 2,
    };
    var f: Font = try .parse(fixture, 0);
    f.cmap = (try pickCmap(&map)).?;
    try testing.expectEqual(@as(?u16, 2), f.glyph(0x10001));
    var set = try setOf(&f, &.{ 0x10000, 0x10001 });
    defer set.deinit(gpa);
    const got = try subset(gpa, &f, &set, .{ .cmap = true });
    defer gpa.free(got);
    const s: Font = try .parse(got, 0);
    try testing.expectEqual(.groups, s.cmap.?.format);
    try testing.expectEqual(1, try at(u32, s.cmap.?.table, 12)); // one group
    try testing.expectEqual(@as(?u16, 2), s.glyph(0x10001));
}

test "out of memory frees everything: CFF and the web font" {
    const Run = struct {
        fn run(gpa: Allocator, bytes: []const u8) !void {
            const f: Font = try .parse(bytes, 0);
            var set: GlyphSet = try .init(gpa);
            defer set.deinit(gpa);
            for ([_]u21{ 'D', 'B', 0x1f600, 0x4e08, 0x4e0b }) |cp| if (f.glyph(cp)) |g| {
                _ = try set.add(gpa, g);
            };
            gpa.free(try subset(gpa, &f, &set, .{ .cmap = true }));
        }
    };
    for ([_][]const u8{ fixture_cff, fixture_cid, fixture }) |bytes|
        try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{bytes});
}
