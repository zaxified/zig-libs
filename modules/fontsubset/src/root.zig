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
const variation = @import("var.zig");
const limit = @import("limit.zig");
const kern = @import("kern.zig");

pub const meta = .{
    .doc = "OpenType font reader and subsetter for embedding fonts in documents, TrueType (glyf) and CFF outlines: cmap (formats 4 and 12), advance widths, vertical metrics, PostScript name, embedding permission, TTC faces, and a subset of the glyphs used, renumbered in their order of use, with the components of composite glyphs, hinting kept or dropped; CFF subsets CID-keyed with their subroutines pruned and renumbered; optionally a cmap of the characters kept, for web fonts, packed as WOFF2 (Brotli, glyf/loca transform) or WOFF; typst's subsetter as the model, fontTools as the oracle",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "typst/subsetter (Rust); pyftsubset (fontTools)",
    .deps = .{ "brotli", "keyedhash" },
};

pub const Error = error{
    /// The bytes are not an OpenType font or collection.
    NotAFont,
    /// CFF2 outlines (a variable font's); `glyf` and CFF (version 1) are read.
    CffOutlines,
    /// A variable font this module cannot pin to a location: CFF or CFF2
    /// outlines with `fvar`, or an `avar` of version 2 with a variation store.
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
    /// `Options.axes` names an axis the font does not have (any axis, for a
    /// font that is not variable), names one twice, or gives a value that is
    /// not a number.
    InvalidAxis,
};

/// An axis of a variable font (`Font.axis`).
pub const Axis = variation.Axis;
/// An axis pinned to a value in its own units (`Options.axes`).
pub const AxisValue = variation.AxisValue;
/// A named instance of a variable font (`Font.namedInstance`).
pub const NamedInstance = variation.NamedInstance;
/// `Options.layout_features`.
pub const LayoutFeatures = layout.Features;
/// `Options.layout_scripts`.
pub const LayoutScripts = layout.Scripts;
/// A script of `LayoutScripts.only`.
pub const LayoutScript = layout.ScriptChoice;
pub const Kerning = kern.Kerning;
pub const KerningOptions = kern.Options;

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
    /// A variable font's `fvar`, `gvar`, `avar`, `cvar` and `MVAR`, their
    /// headers checked; null for a static font. The other fields and
    /// methods answer the default instance; `subset` writes the one
    /// `Options.axes` asks for.
    variation: ?variation.Tables,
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
        const fvar = try dir.find("fvar");
        const glyf = try dir.find("glyf");
        // only TrueType outlines are pinned (CFF2's blends are not read)
        if (fvar != null and glyf == null) return error.VariableFont;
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
        const tables: ?variation.Tables = if (fvar) |t|
            try .read(t, try dir.find("gvar"), try dir.find("avar"), try dir.find("cvar"), try dir.find("MVAR"), glyph_count)
        else
            null;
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
            .variation = tables,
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

    /// How many axes a variable font has; 0 for a static one.
    pub fn axisCount(f: *const Font) u16 {
        return if (f.variation) |v| v.axis_count else 0;
    }

    /// Axis `i` of `fvar`, in its order; null past the last.
    pub fn axis(f: *const Font, i: u16) ?Axis {
        const v = &(f.variation orelse return null);
        return if (i < v.axis_count) v.axis(i) else null;
    }

    /// How many named instances `fvar` lists.
    pub fn namedInstanceCount(f: *const Font) u16 {
        return if (f.variation) |v| v.instance_count else 0;
    }

    /// Named instance `i`, its axes written into `buf` (at least
    /// `axisCount()` long), ready for `Options.axes`; null past the last.
    pub fn namedInstance(f: *const Font, i: u16, buf: []AxisValue) ?NamedInstance {
        const v = &(f.variation orelse return null);
        if (i >= v.instance_count or buf.len < v.axis_count) return null;
        return v.instance(i, buf);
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
    /// grid, and the hints of CFF outlines (stems, hint masks, the Private
    /// DICT's blue values and stem snaps). Paper and today's screens do
    /// without; a TrueType subset is then often half the size. Off, a CFF
    /// charstring loses its hint operators the way fontTools' `remove_hints`
    /// does; a charstring that cannot be dehinted safely (stack arithmetic
    /// before a hint operator) keeps its hints.
    hinting: bool = true,
    /// CFF only: inline every subroutine call, so the subset has no
    /// subroutines (fontTools' `desubroutinize`). Larger, but needs no
    /// subroutine bias or nesting limit at the reader. A charstring whose
    /// subroutine number is not a literal is refused as `Malformed`.
    desubroutinize: bool = false,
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
    /// `.woff2` of a TrueType font: the transform of `hmtx` as well (WOFF 2.0
    /// §5.4), which leaves out the side bearings that equal their glyph's
    /// `xMin`. A few hundred bytes on a subset. Off by default, as in
    /// fontTools. Ignored by the other flavors and for CFF outlines.
    woff2_hmtx: bool = false,
    /// A web font (`cmap`, or `flavor` other than `.sfnt`) keeps `GSUB`,
    /// `GPOS` and `GDEF` subset to its glyphs, as fontTools' subsetter does:
    /// its default features only (`layout_features`), and the glyphs their
    /// substitutions can make from the set (ligatures, alternates, contextual
    /// forms) added behind the set's, so the page shapes as with the whole
    /// font. False leaves the layout tables out. A subset for PDF never has
    /// them, whatever this says: it shows glyphs by id.
    layout: bool = true,
    /// The features a web font's layout tables keep (fontTools'
    /// `--layout-features`): `.default` is fontTools' default list (`kern`,
    /// `liga`, `calt`, the Arabic and Indic forms, …), `.all` every feature
    /// (`*`), `.only` the tags given. Their substitutions are the ones whose
    /// glyphs the closure adds.
    layout_features: LayoutFeatures = .default,
    /// The scripts they keep (fontTools' `--layout-scripts`): `.all` (the
    /// default), or `.only` those given, each with all its language systems
    /// (`.{ .tag = "latn".* }`) or only those named (`.lang = "TRK ".*`,
    /// `"dflt".*` for the script's default), as fontTools' `latn.TRK`.
    layout_scripts: LayoutScripts = .all,
    /// A variable font's instance: each axis by its tag, in its own units
    /// (`.{ .tag = "wght".*, .value = 700 }`), as fontTools' instancer pins
    /// every axis. An axis not named keeps its default; a value outside the
    /// axis's range is clamped to it, as fontTools clamps. The subset is a
    /// static font: outlines, advances and side bearings at the location,
    /// `cvt ` (with hinting) by `cvar`, `hhea`, `OS/2` and `post` by `MVAR`;
    /// `fvar`, `gvar`, `avar`, `cvar`, `HVAR`, `MVAR` and `STAT` are not
    /// written. A variable font with no axes named gives its default
    /// instance. The work and the memory of an instance are bounded by a budget
    /// of points, 2^24 plus 64 a byte of `glyf` and `gvar`: a crafted font of
    /// ~100 KB that spends all of it holds around a gigabyte while `subset`
    /// runs (a real font spends a small part); a caller with less gives
    /// `subset` an allocator that refuses at its limit. A web font's GSUB, GPOS and GDEF are the location's too, as
    /// the instancer makes them: the first `FeatureVariations` record whose
    /// conditions hold there puts its features in place (glyphs it
    /// substitutes enter the closure), and GDEF's item variation deltas
    /// are added, rounded, to the anchors, value records and ligature
    /// carets they vary.
    axes: []const AxisValue = &.{},
    /// The most memory the call may hold at one time, its result included;
    /// a font that needs more is `Malformed`. It bounds what a hostile font
    /// can make the call take, whatever table it uses for it. The default is
    /// far above what the largest real fonts need (`default_max_working_memory`).
    max_working_memory: usize = default_max_working_memory,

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

/// The default of `Options.max_working_memory` and `Kerning.Options`' own.
pub const default_max_working_memory = limit.default;

/// A table of the subset.
const Table = struct { name: *const [4]u8, data: []const u8 };

/// A font with only the glyphs of `set` and the components they are made of;
/// the caller frees it. Ids: first `set`'s, then (a web font with `layout`)
/// the glyphs GSUB's substitutions can make of them, ascending, then the
/// components in the order they were met. A CFF font becomes CID-keyed,
/// CID = glyph id.
pub fn subset(gpa: Allocator, font: *const Font, set: *const GlyphSet, opts: Options) SubsetError![]u8 {
    var held: limit.Limit = .{ .child = gpa, .left = opts.max_working_memory };
    return subsetWithin(held.allocator(), font, set, opts) catch |e| if (held.hit) error.Malformed else e;
}

fn subsetWithin(gpa: Allocator, font: *const Font, set: *const GlyphSet, opts: Options) SubsetError![]u8 {
    if (!opts.ignore_embedding and !font.embedding.allowsSubset()) return error.EmbeddingForbidden;
    if (font.variation == null and opts.axes.len > 0) return error.InvalidAxis;
    var all = try set.clone(gpa);
    defer all.deinit(gpa);
    for (all.order.items) |gid| if (gid >= font.glyph_count) return error.NoSuchGlyph;
    // scratch of a variable font's instance
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const loc: ?variation.Location = if (font.variation) |v| try v.location(arena, opts.axes) else null;
    const web = opts.cmap or opts.flavor != .sfnt;
    var layout_in: layout.Tables = .{};
    const layout_opts: layout.Options = .{
        .hinting = opts.hinting,
        .location = if (loc) |*l| l else null,
        .features = opts.layout_features,
        .scripts = opts.layout_scripts,
        // the layout tables are written in up to four passes; those of a real
        // font are no longer than the source's
        .write_limit = (16 *| font.directory.data.len) +| (4 << 20),
    };
    if (web and opts.layout) {
        const dir = font.directory;
        layout_in = .{ .gsub = try dir.find("GSUB"), .gpos = try dir.find("GPOS"), .gdef = try dir.find("GDEF") };
    }
    if (layout_in.gsub) |gsub| {
        var reached: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, font.glyph_count);
        defer reached.deinit(gpa);
        for (all.order.items) |gid| reached.set(gid);
        try layout.closure(gpa, gsub, &reached, layout_opts);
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
    var inst: ?Instanced = null;
    switch (font.outlines) {
        .truetype => {
            if (loc) |*l| {
                inst = try instanceGlyf(gpa, arena, font, &all, l, opts.hinting, &glyf);
                long_loca = try writeLoca(gpa, glyf.items, inst.?.ends, opts.flavor == .woff2, &loca);
            } else long_loca = try glyfSubset(gpa, font, &all, opts.hinting, opts.flavor == .woff2, &glyf, &loca);
            try tables.appendSlice(gpa, &.{ .{ .name = "glyf", .data = glyf.items }, .{ .name = "loca", .data = loca } });
            const cvt: []const u8 = if (loc != null and opts.hinting) try instanceCvt(arena, font, &loc.?) else font.cvt orelse &.{};
            if (opts.hinting) for ([_]Table{
                .{ .name = "cvt ", .data = cvt },
                .{ .name = "fpgm", .data = font.fpgm orelse &.{} },
                .{ .name = "prep", .data = font.prep orelse &.{} },
            }) |t| if (t.data.len > 0) try tables.append(gpa, t);
        },
        .cff => {
            const c: cff.Cff = try .parse(font.cff.?);
            program = try cff.subset(gpa, &c, all.order.items, .{ .hinting = opts.hinting, .desubroutinize = opts.desubroutinize });
            try tables.append(gpa, .{ .name = "CFF ", .data = program });
        },
    }
    const order = all.order.items;
    const metrics: []const Metric = if (inst) |i| i.metrics else blk: {
        const m = try arena.alloc(Metric, order.len);
        for (m, order) |*x, old| x.* = .{ .advance = font.advance(old), .lsb = font.leftSideBearing(old) };
        break :blk m;
    };

    // the last advances, when equal, are written once
    var n_long = order.len;
    while (n_long > 1 and metrics[n_long - 1].advance == metrics[n_long - 2].advance) n_long -= 1;
    const hmtx = try gpa.alloc(u8, n_long * 4 + (order.len - n_long) * 2);
    defer gpa.free(hmtx);
    for (metrics, 0..) |m, n| {
        if (n < n_long) {
            put(u16, hmtx, n * 4, m.advance);
            put(i16, hmtx, n * 4 + 2, m.lsb);
        } else put(i16, hmtx, n_long * 4 + (n - n_long) * 2, m.lsb);
    }

    var new_head = font.head[0..54].*;
    put(u32, &new_head, 8, 0); // the whole file's check sum, below
    put(i16, &new_head, 50, @intFromBool(long_loca));
    if (opts.flavor == .woff2) new_head[16] |= 0x08; // flags bit 11: a lossless modifying transform
    var new_hhea = font.hhea[0..36].*;
    put(u16, &new_hhea, 34, @intCast(n_long));
    // a variable font's OS/2 and post at the location (written for the web font only)
    var os2: []u8 = &.{};
    defer gpa.free(os2);
    if (font.os2) |t| os2 = try gpa.dupe(u8, t);
    var post: [32]u8 = @splat(0);
    if (font.post) |t| @memcpy(post[0..@min(t.len, 32)], t[0..@min(t.len, 32)]);
    if (inst) |i| {
        for (0..4) |k| put(i16, &new_head, 36 + k * 2, i.box[k]);
        for (0..4) |k| put(u16, &new_hhea, 10 + k * 2, i.hhea[k]);
        try instanceMetrics(arena, font, &loc.?, &new_hhea, if (font.os2 != null) os2 else null, if (font.post != null) &post else null);
    }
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
    var layout_out: layout.Subset = .{};
    defer layout_out.deinit(gpa);
    if (web) {
        const chars = try keptCharacters(gpa, font, set);
        defer gpa.free(chars);
        try writeCmap(gpa, &cmap, chars);
        try tables.append(gpa, .{ .name = "cmap", .data = cmap.items });
        if (font.name_table) |t| try tables.append(gpa, .{ .name = "name", .data = t });
        if (font.os2 != null) {
            if (os2.len >= 68 and chars.len > 0) { // the first and the last character
                put(u16, os2, 64, @intCast(@min(chars[0].cp, 0xffff)));
                put(u16, os2, 66, @intCast(@min(chars[chars.len - 1].cp, 0xffff)));
            }
            try tables.append(gpa, .{ .name = "OS/2", .data = os2 });
        }
        // version 3: the header without glyph names
        put(u32, &post, 0, 0x00030000);
        try tables.append(gpa, .{ .name = "post", .data = &post });
        if (layout_in.gsub != null or layout_in.gpos != null or layout_in.gdef != null) {
            const map = try gpa.alloc(u16, font.glyph_count);
            defer gpa.free(map);
            @memset(map, layout.none);
            for (order[0..layout_glyphs], 0..) |old, new| map[old] = @intCast(new);
            layout_out = try layout.subset(gpa, layout_in, map, layout_opts);
            for ([_]struct { *const [4]u8, ?[]u8 }{ .{ "GDEF", layout_out.gdef }, .{ "GPOS", layout_out.gpos }, .{ "GSUB", layout_out.gsub } }) |t|
                if (t[1]) |b| try tables.append(gpa, .{ .name = t[0], .data = b });
        }
    }
    const sfnt = try writeFont(gpa, if (font.outlines == .cff) tag("OTTO") else 0x00010000, tables.items);
    if (opts.flavor == .sfnt) return sfnt;
    defer gpa.free(sfnt);
    // WOFF compresses at about a second a megabyte, so what goes into it is
    // bounded by the font it came from: a subset of a real font is no longer
    // than its source, and a few hundred kilobytes must not buy seconds
    if (sfnt.len > (4 *| font.directory.data.len) +| (1 << 20)) return error.Malformed;
    return if (opts.flavor == .woff2) woff.woff2(gpa, sfnt, opts.woff2_hmtx) else woff.woff1(gpa, sfnt);
}

/// A glyph's advance and left side bearing, as `hmtx` holds them.
const Metric = struct { advance: u16, lsb: i16 };

/// Adds the components of the composites of `all` behind them (components may
/// have components: the list grows while it is read); answers how many bytes
/// of outlines that is.
fn addComponents(gpa: Allocator, font: *const Font, all: *GlyphSet) SubsetError!usize {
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
    return raw_len;
}

/// The outlines of `all`, which grows by the components of composites, and
/// their offsets; answers whether the offsets are long.
fn glyfSubset(gpa: Allocator, font: *const Font, all: *GlyphSet, hinting: bool, woff2: bool, glyf: *std.ArrayList(u8), loca_out: *[]u8) SubsetError!bool {
    const raw_len = try addComponents(gpa, font, all);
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
    return writeLoca(gpa, glyf.items, ends, woff2, loca_out);
}

/// `loca` of the glyphs ending at `ends` (the first entry 0); answers whether
/// the offsets are long. For WOFF 2.0 they are also long when the `glyf` a
/// decoder rebuilds could pass what short ones address.
fn writeLoca(gpa: Allocator, glyf: []const u8, ends: []const u32, woff2: bool, loca_out: *[]u8) SubsetError!bool {
    const long_loca = glyf.len > 2 * 0xffff or (woff2 and try woff.glyfBound(glyf, ends) > 2 * 0xffff);
    const loca = try gpa.alloc(u8, ends.len * @as(usize, if (long_loca) 4 else 2));
    for (ends, 0..) |end, n| {
        if (long_loca) put(u32, loca, n * 4, end) else put(u16, loca, n * 2, @intCast(end / 2));
    }
    loca_out.* = loca;
    return long_loca;
}

// ── variable fonts ──────────────────────────────────────────────────────────

/// What `instanceGlyf` gives `subset` besides the outlines.
const Instanced = struct {
    /// Where each glyph's outline ends in `glyf`, the first entry 0.
    ends: []u32,
    metrics: []Metric,
    /// `head`'s box: of the glyphs written that have contours or components.
    box: [4]i16,
    /// `hhea`'s advanceWidthMax, minLeftSideBearing, minRightSideBearing
    /// and xMaxExtent, as fontTools recalculates them.
    hhea: [4]u16,
};

/// A simple glyph's parts.
const Simple = struct {
    ends_bytes: []const u8,
    ends: []usize,
    instructions: []const u8,
    flags: []const u8,
    /// x and y of each point.
    xy: []const i32,
};

/// A component of a composite glyph.
const Comp = struct {
    flags: u16,
    glyph: u16,
    /// An offset (`ARGS_ARE_XY_VALUES`) or two point numbers.
    args: [2]i32,
    transform: []const u8,
};

/// A glyph of a variable font at the location.
const VarGlyph = struct {
    kind: enum { empty, simple, composite } = .empty,
    contours: i16 = 0,
    simple: Simple = undefined,
    comps: []const Comp = &.{},
    /// A composite's instructions.
    instructions: []const u8 = &.{},
    /// x and y of each point, or of each component's offset, deltas added,
    /// unrounded (fontTools rounds them when it writes the font).
    pts: []const f64 = &.{},
    /// The phantom points' x: where the glyph starts and where it ends.
    left: f64 = 0,
    right: f64 = 0,
    box: ?[4]i64 = null,
};

const flag_args_xy: u16 = 0x0002;
const flag_overlap_compound: u16 = 0x0400;
const flag_scaled_offset: u16 = 0x0800;
const flag_unscaled_offset: u16 = 0x1000;
/// Components inside components, deeper than any font needs; a circle ends here.
const max_component_depth = 64;

fn readSimple(arena: Allocator, data: []const u8) SubsetError!Simple {
    const nc: usize = @intCast(try at(i16, data, 0));
    const ilen_at = 10 + nc * 2;
    const ilen: usize = try at(u16, data, ilen_at);
    if (data.len - ilen_at - 2 < ilen) return error.Malformed;
    const ends = try arena.alloc(usize, nc);
    for (ends, 0..) |*e, k| {
        e.* = try at(u16, data, 10 + k * 2);
        // fontTools' inferred deltas assume end points that do not go back
        if (k > 0 and e.* < ends[k - 1]) return error.Malformed;
    }
    const n = ends[nc - 1] + 1;
    var pos = ilen_at + 2 + ilen;
    const flags = try arena.alloc(u8, n);
    var k: usize = 0;
    while (k < n) {
        const f = try at(u8, data, pos);
        pos += 1;
        var run: usize = 1;
        if (f & 0x08 != 0) {
            run += try at(u8, data, pos);
            pos += 1;
        }
        if (run > n - k) return error.Malformed;
        @memset(flags[k..][0..run], f);
        k += run;
    }
    const xy = try arena.alloc(i32, n * 2);
    for ([_]u8{ 0x02, 0x04 }, [_]u8{ 0x10, 0x20 }, 0..) |short, same, axis| {
        var v: i32 = 0;
        for (flags, 0..) |f, p| {
            const step: i32 = if (f & short != 0) blk: {
                const b: i32 = try at(u8, data, pos);
                pos += 1;
                break :blk if (f & same != 0) b else -b;
            } else if (f & same != 0) 0 else blk: {
                pos += 2;
                break :blk try at(i16, data, pos - 2);
            };
            v = std.math.add(i32, v, step) catch return error.Malformed;
            xy[p * 2 + axis] = v;
        }
    }
    return .{ .ends_bytes = data[10..ilen_at], .ends = ends, .instructions = data[ilen_at + 2 ..][0..ilen], .flags = flags, .xy = xy };
}

fn readComposite(arena: Allocator, data: []const u8) SubsetError!struct { []const Comp, []const u8 } {
    var comps: std.ArrayList(Comp) = .empty;
    var pos: usize = 10;
    var instructions = false;
    while (true) {
        const flags = try at(u16, data, pos);
        var c: Comp = .{ .flags = flags, .glyph = try at(u16, data, pos + 2), .args = undefined, .transform = &.{} };
        pos += 4;
        const xy = flags & flag_args_xy != 0;
        if (flags & flag_args_are_words != 0) {
            c.args = if (xy) .{ try at(i16, data, pos), try at(i16, data, pos + 2) } else .{ try at(u16, data, pos), try at(u16, data, pos + 2) };
            pos += 4;
        } else {
            c.args = if (xy) .{ try at(i8, data, pos), try at(i8, data, pos + 1) } else .{ try at(u8, data, pos), try at(u8, data, pos + 1) };
            pos += 2;
        }
        const t: usize = if (flags & flag_scale != 0) 2 else if (flags & flag_two_scales != 0) 4 else if (flags & flag_matrix != 0) 8 else 0;
        if (data.len - @min(pos, data.len) < t) return error.Malformed;
        c.transform = data[pos..][0..t];
        pos += t;
        // fontTools cannot tell which way the offset goes when both say so
        if (xy and t > 0 and flags & flag_scaled_offset != 0 and flags & flag_unscaled_offset != 0) return error.Malformed;
        instructions = instructions or flags & flag_instructions != 0;
        try comps.append(arena, c);
        if (flags & flag_more == 0) break;
    }
    if (!instructions) return .{ comps.items, &.{} };
    const ilen: usize = try at(u16, data, pos);
    if (data.len - pos - 2 < ilen) return error.Malformed;
    return .{ comps.items, data[pos + 2 ..][0..ilen] };
}

/// The glyph `old` at `loc`: its points and phantom points with every tuple
/// of `gvar` applied (fontTools' `_getCoordinatesAndControls`, then its
/// instancer): the phantom points start where the glyph's box starts less
/// its left side bearing and end an advance further.
fn readVarGlyph(arena: Allocator, scratch: Allocator, font: *const Font, v: *const variation.Tables, loc: *const variation.Location, old: u16, budget: *u64) SubsetError!VarGlyph {
    const data = try font.outline(old);
    var g: VarGlyph = .{};
    var x_min: i32 = 0; // fontTools' for a glyph without outline bytes
    var orig: std.ArrayList(i32) = .empty;
    var ends: std.ArrayList(usize) = .empty;
    if (data.len > 0) {
        if (data.len < 10) return error.Malformed;
        g.contours = try at(i16, data, 0);
        x_min = try at(i16, data, 2);
        if (g.contours > 0) {
            g.kind = .simple;
            g.simple = try readSimple(arena, data);
            try orig.appendSlice(arena, g.simple.xy);
            try ends.appendSlice(arena, g.simple.ends);
        } else if (g.contours < 0) {
            g.kind = .composite;
            g.comps, g.instructions = try readComposite(arena, data);
            for (g.comps, 0..) |c, k| {
                // a component placed by its points moves nothing
                try orig.appendSlice(arena, if (c.flags & flag_args_xy != 0) &c.args else &.{ 0, 0 });
                try ends.append(arena, k);
            }
        }
    }
    const n = orig.items.len / 2;
    try variation.spend(budget, n + 4);
    const left = x_min - font.leftSideBearing(old);
    try orig.appendSlice(arena, &.{ left, 0, left + font.advance(old), 0, 0, 0, 0, 0 });
    try ends.appendSlice(arena, &.{ n, n + 1, n + 2, n + 3 });
    const acc = try arena.alloc(f64, orig.items.len);
    @memset(acc, 0);
    if (v.gvar) |*gv| if (try variation.Store.ofGlyph(try gv.glyph(old))) |store|
        try variation.apply(scratch, store, gv.shared, v.axis_count, loc, .{ .point_count = n + 4, .width = 2, .orig = orig.items, .ends = ends.items }, acc, budget);
    const pts = try arena.alloc(f64, orig.items.len);
    for (pts, orig.items, acc) |*p, o, d| p.* = @as(f64, @floatFromInt(o)) + d;
    g.pts = pts[0 .. n * 2];
    g.left = pts[n * 2];
    g.right = pts[n * 2 + 2];
    return g;
}

/// The boxes of the glyphs of a variable font's instance, as fontTools
/// computes them from the unrounded points.
const VarBoxes = struct {
    glyphs: []VarGlyph,
    all: *const GlyphSet,
    arena: Allocator,
    budget: *u64,

    fn box(cx: *VarBoxes, i: usize, depth: usize) SubsetError![4]i64 {
        const g = &cx.glyphs[i];
        if (g.box) |b| return b;
        if (depth > max_component_depth) return error.Malformed;
        const b: [4]i64 = switch (g.kind) {
            .empty => @splat(0),
            .simple => try intBounds(g.pts),
            .composite => try cx.compositeBox(i, depth),
        };
        g.box = b;
        return b;
    }

    /// fontTools' `tryRecalcBoundsComposite` (components only moved, by
    /// whole units: their boxes moved, empty ones left out), else the box of
    /// every point drawn.
    fn compositeBox(cx: *VarBoxes, i: usize, depth: usize) SubsetError![4]i64 {
        const g = &cx.glyphs[i];
        const moved_only = for (g.comps, 0..) |c, k| {
            if (c.flags & flag_args_xy == 0 or c.transform.len > 0) break false;
            if (@floor(g.pts[k * 2]) != g.pts[k * 2] or @floor(g.pts[k * 2 + 1]) != g.pts[k * 2 + 1]) break false;
        } else true;
        if (moved_only) {
            var b: ?[4]i64 = null;
            for (g.comps, 0..) |c, k| {
                const cb = try cx.box(cx.all.get(c.glyph).?, depth + 1);
                if (cb[0] == cb[2] and cb[1] == cb[3]) continue;
                const x: i64 = @intFromFloat(g.pts[k * 2]);
                const y: i64 = @intFromFloat(g.pts[k * 2 + 1]);
                const m: [4]i64 = .{ cb[0] + x, cb[1] + y, cb[2] + x, cb[3] + y };
                b = if (b) |o| .{ @min(o[0], m[0]), @min(o[1], m[1]), @max(o[2], m[2]), @max(o[3], m[3]) } else m;
            }
            return b orelse @splat(0);
        }
        var pts: std.ArrayList(f64) = .empty;
        try cx.flatten(i, depth, &pts);
        return intBounds(pts.items);
    }

    /// fontTools' `getCoordinates` with rounding: the points of a glyph
    /// with its components drawn in, a simple glyph's points rounded before
    /// they are moved, transformed, and placed by offset or by points.
    fn flatten(cx: *VarBoxes, i: usize, depth: usize, out: *std.ArrayList(f64)) SubsetError!void {
        if (depth > max_component_depth) return error.Malformed;
        const g = &cx.glyphs[i];
        switch (g.kind) {
            // every visit costs a step, or a tangle of composites over empty glyphs
            // (each part held twice, level after level) would be walked 2^depth times
            .empty => try variation.spend(cx.budget, 1),
            .simple => {
                try variation.spend(cx.budget, g.pts.len / 2);
                try out.ensureUnusedCapacity(cx.arena, g.pts.len);
                for (g.pts) |p| out.appendAssumeCapacity(variation.otRound(p));
            },
            .composite => {
                try variation.spend(cx.budget, 1 + g.comps.len);
                const base = out.items.len;
                for (g.comps, 0..) |c, k| {
                    const child_at = out.items.len;
                    try cx.flatten(cx.all.get(c.glyph).?, depth + 1, out);
                    const child = out.items[child_at..];
                    // the part's points are walked again at every level above
                    // them, to be transformed and placed
                    try variation.spend(cx.budget, child.len / 2);
                    const m = matrixOf(c);
                    if (c.flags & flag_args_xy == 0) {
                        if (m) |t| transform(child, t);
                        const first: usize = @intCast(c.args[0]);
                        const second: usize = @intCast(c.args[1]);
                        if (base + first * 2 + 1 >= child_at or second * 2 + 1 >= child.len) return error.Malformed;
                        translate(child, out.items[base + first * 2] - child[second * 2], out.items[base + first * 2 + 1] - child[second * 2 + 1]);
                    } else {
                        const x = g.pts[k * 2];
                        const y = g.pts[k * 2 + 1];
                        if (m) |t| {
                            // the offset scaled too only when the flag asks (fontTools' default)
                            if (c.flags & flag_scaled_offset != 0) {
                                translate(child, x, y);
                                transform(child, t);
                            } else {
                                transform(child, t);
                                translate(child, x, y);
                            }
                        } else translate(child, x, y);
                    }
                }
            },
        }
    }

    fn matrixOf(c: Comp) ?[4]f64 {
        const t = c.transform;
        const f = struct {
            fn f(d: []const u8, off: usize) f64 {
                return @as(f64, @floatFromInt(std.mem.readInt(i16, d[off..][0..2], .big))) / 16384;
            }
        }.f;
        if (c.flags & flag_scale != 0) return .{ f(t, 0), 0, 0, f(t, 0) };
        if (c.flags & flag_two_scales != 0) return .{ f(t, 0), 0, 0, f(t, 2) };
        if (c.flags & flag_matrix != 0) return .{ f(t, 0), f(t, 2), f(t, 4), f(t, 6) };
        return null;
    }

    fn transform(pts: []f64, t: [4]f64) void {
        var k: usize = 0;
        while (k < pts.len) : (k += 2) {
            const x = pts[k];
            const y = pts[k + 1];
            pts[k] = x * t[0] + y * t[2];
            pts[k + 1] = x * t[1] + y * t[3];
        }
    }

    fn translate(pts: []f64, x: f64, y: f64) void {
        var k: usize = 0;
        while (k < pts.len) : (k += 2) {
            pts[k] += x;
            pts[k + 1] += y;
        }
    }
};

/// The box of x, y pairs, each side rounded (fontTools' `calcIntBounds`);
/// 0, 0, 0, 0 for none.
fn intBounds(pts: []const f64) SubsetError![4]i64 {
    if (pts.len == 0) return @splat(0);
    var b: [4]f64 = .{ pts[0], pts[1], pts[0], pts[1] };
    var k: usize = 2;
    while (k < pts.len) : (k += 2) {
        b[0] = @min(b[0], pts[k]);
        b[1] = @min(b[1], pts[k + 1]);
        b[2] = @max(b[2], pts[k]);
        b[3] = @max(b[3], pts[k + 1]);
    }
    var out: [4]i64 = undefined;
    for (&out, b) |*o, v| o.* = try variation.roundInt(v);
    return out;
}

fn int16(v: i64) SubsetError!i16 {
    return std.math.cast(i16, v) orelse error.Malformed;
}

/// The outlines of `all` (which grows by the components of composites) at
/// `loc`: each glyph's points moved and rounded, its box, advance and left
/// side bearing as fontTools' instancer and its writer give them (the
/// overlap flag set on each glyph's first point or component, as fontTools'
/// default `KEEP_AND_SET_FLAGS`).
fn instanceGlyf(gpa: Allocator, arena: Allocator, font: *const Font, all: *GlyphSet, loc: *const variation.Location, hinting: bool, glyf: *std.ArrayList(u8)) SubsetError!Instanced {
    _ = try addComponents(gpa, font, all);
    const v = &font.variation.?;
    const order = all.order.items;
    // the points worked on: what the bytes read could ask for, and room for any real font
    var budget: u64 = (1 << 24) + 64 * (@as(u64, font.glyf.len) + if (v.gvar) |g| g.data.len else 0);
    const glyphs = try arena.alloc(VarGlyph, order.len);
    // what a glyph's tuples need goes with the glyph: many glyphs may name the
    // same shared point numbers
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    for (glyphs, order) |*g, old| {
        g.* = try readVarGlyph(arena, scratch.allocator(), font, v, loc, old, &budget);
        _ = scratch.reset(.retain_capacity);
    }
    var boxes: VarBoxes = .{ .glyphs = glyphs, .all = all, .arena = arena, .budget = &budget };
    const out: Instanced = .{
        .ends = try arena.alloc(u32, order.len + 1),
        .metrics = try arena.alloc(Metric, order.len),
        .box = undefined,
        .hhea = undefined,
    };
    out.ends[0] = 0;
    var head: ?[4]i64 = null;
    var advance_max: u16 = 0;
    var sides: ?[3]i64 = null; // min left and right side bearing, max extent
    for (glyphs, out.metrics, out.ends[1..], 0..) |*g, *m, *end, i| {
        const b = try boxes.box(i, 0);
        const advance = try variation.roundInt(g.right - g.left);
        m.* = .{
            .advance = std.math.cast(u16, @max(advance, 0)) orelse return error.Malformed,
            .lsb = try int16(try variation.roundInt(@as(f64, @floatFromInt(b[0])) - g.left)),
        };
        advance_max = @max(advance_max, m.advance);
        if (g.kind != .empty) {
            head = if (head) |h| .{ @min(h[0], b[0]), @min(h[1], b[1]), @max(h[2], b[2]), @max(h[3], b[3]) } else b;
            const width = b[2] - b[0];
            const s: [3]i64 = .{ m.lsb, @as(i64, m.advance) - m.lsb - width, m.lsb + width };
            sides = if (sides) |o| .{ @min(o[0], s[0]), @min(o[1], s[1]), @max(o[2], s[2]) } else s;
        }
        try writeVarGlyph(gpa, glyf, g, b, all, hinting);
        if (glyf.items.len % 2 != 0) try glyf.append(gpa, 0);
        end.* = std.math.cast(u32, glyf.items.len) orelse return error.Malformed;
    }
    var result = out;
    const h = head orelse @as([4]i64, @splat(0));
    for (&result.box, h) |*o, x| o.* = try int16(x);
    const s = sides orelse @as([3]i64, @splat(0));
    result.hhea = .{ advance_max, @bitCast(try int16(s[0])), @bitCast(try int16(s[1])), @bitCast(try int16(s[2])) };
    return result;
}

/// A glyph at the location, written as fontTools writes it: a simple
/// glyph's points rounded and packed anew, a composite's offsets rounded
/// (in words when they no longer fit a byte), instructions kept with
/// `hinting`.
fn writeVarGlyph(gpa: Allocator, out: *std.ArrayList(u8), g: *const VarGlyph, b: [4]i64, set: *const GlyphSet, hinting: bool) SubsetError!void {
    if (g.kind == .empty) return;
    var head: [10]u8 = undefined;
    put(i16, &head, 0, if (g.kind == .composite) -1 else g.contours);
    for (0..4) |k| put(i16, &head, 2 + k * 2, try int16(b[k]));
    try out.appendSlice(gpa, &head);
    if (g.kind == .composite) {
        for (g.comps, 0..) |c, k| {
            var flags = c.flags & ~flag_args_are_words;
            if (k == 0) flags |= flag_overlap_compound;
            if (!hinting) flags &= ~flag_instructions;
            var args: [2]i64 = .{ c.args[0], c.args[1] };
            const words = if (c.flags & flag_args_xy != 0) blk: {
                args = .{ try variation.roundInt(g.pts[k * 2]), try variation.roundInt(g.pts[k * 2 + 1]) };
                break :blk !(args[0] >= -128 and args[0] <= 127 and args[1] >= -128 and args[1] <= 127);
            } else c.flags & flag_args_are_words != 0;
            if (words) flags |= flag_args_are_words;
            var rec: [8]u8 = undefined;
            put(u16, &rec, 0, flags);
            put(u16, &rec, 2, set.get(c.glyph).?);
            if (words) {
                for (args, 0..) |a, j| put(u16, &rec, 4 + j * 2, if (c.flags & flag_args_xy != 0) @bitCast(try int16(a)) else @intCast(a));
                try out.appendSlice(gpa, &rec);
            } else {
                rec[4] = @truncate(@as(u64, @bitCast(args[0])));
                rec[5] = @truncate(@as(u64, @bitCast(args[1])));
                try out.appendSlice(gpa, rec[0..6]);
            }
            try out.appendSlice(gpa, c.transform);
        }
        if (hinting and g.instructions.len > 0) {
            var len: [2]u8 = undefined;
            put(u16, &len, 0, @intCast(g.instructions.len));
            try out.appendSlice(gpa, &len);
            try out.appendSlice(gpa, g.instructions);
        }
        return;
    }
    const s = g.simple;
    try out.appendSlice(gpa, s.ends_bytes);
    const ins = if (hinting) s.instructions else &.{};
    var len: [2]u8 = undefined;
    put(u16, &len, 0, @intCast(ins.len));
    try out.appendSlice(gpa, &len);
    try out.appendSlice(gpa, ins);
    const n = s.flags.len;
    var flags: std.ArrayList(u8) = .empty;
    defer flags.deinit(gpa);
    var coords: [2]std.ArrayList(u8) = .{ .empty, .empty };
    defer for (&coords) |*c| c.deinit(gpa);
    try flags.ensureTotalCapacity(gpa, n);
    var prev: [2]i64 = .{ 0, 0 };
    for (0..n) |k| {
        // on curve, overlap and cubic as the source has them; overlap on the first point
        var f: u8 = (s.flags[k] & 0xc1) | @as(u8, if (k == 0) 0x40 else 0);
        for (0..2) |axis| {
            const c = try int16(try variation.roundInt(g.pts[k * 2 + axis]));
            const d = @as(i64, c) - prev[axis];
            prev[axis] = c;
            const short: u8 = if (axis == 0) 0x02 else 0x04;
            const same: u8 = if (axis == 0) 0x10 else 0x20;
            if (d == 0) {
                f |= same;
            } else if (d >= -255 and d <= 255) {
                f |= short | @as(u8, if (d > 0) same else 0);
                try coords[axis].append(gpa, @intCast(@abs(d)));
            } else {
                var w: [2]u8 = undefined;
                put(i16, &w, 0, try int16(d));
                try coords[axis].appendSlice(gpa, &w);
            }
        }
        flags.appendAssumeCapacity(f);
    }
    // runs of one flag, repeated
    var k: usize = 0;
    while (k < n) {
        const f = flags.items[k];
        var run: usize = 1;
        while (k + run < n and run < 256 and flags.items[k + run] == f) run += 1;
        if (run > 1) try out.appendSlice(gpa, &.{ f | 0x08, @intCast(run - 1) }) else try out.append(gpa, f);
        k += run;
    }
    try out.appendSlice(gpa, coords[0].items);
    try out.appendSlice(gpa, coords[1].items);
}

/// `cvt ` at the location (`cvar`); the source's when it has no `cvar`.
fn instanceCvt(arena: Allocator, font: *const Font, loc: *const variation.Location) SubsetError![]const u8 {
    const cvt = font.cvt orelse return &.{};
    const v = &font.variation.?;
    const cvar = v.cvar orelse return cvt;
    if (cvt.len % 2 != 0) return error.Malformed;
    const n = cvt.len / 2;
    const acc = try arena.alloc(f64, n);
    @memset(acc, 0);
    var budget: u64 = (1 << 24) + 64 * @as(u64, cvar.len);
    try variation.apply(arena, .ofCvar(cvar), null, v.axis_count, loc, .{ .point_count = n, .width = 1 }, acc, &budget);
    const out = try arena.dupe(u8, cvt);
    for (acc, 0..) |d, i| if (d != 0) {
        put(i16, out, i * 2, try int16(@as(i64, try at(i16, cvt, i * 2)) + try variation.roundInt(d)));
    };
    return out;
}

/// `hhea`, `OS/2` and `post` at the location, as fontTools' instancer sets
/// them: `MVAR`'s deltas (hhea's ascender, descender and line gap follow
/// OS/2's typographic ones when they were equal), then OS/2's weight and
/// width classes and post's italic angle from the `wght`, `wdth` and `slnt`
/// axes (fontTools' `set_default_weight_width_slant`).
fn instanceMetrics(arena: Allocator, font: *const Font, loc: *const variation.Location, hhea: *[36]u8, os2: ?[]u8, post: ?*[32]u8) SubsetError!void {
    const v = &font.variation.?;
    const synced = if (os2) |t| t.len >= 74 and std.mem.eql(u8, t[68..74], hhea[4..10]) else false;
    if (v.mvar) |*m| {
        const scratch = try arena.alloc(f64, v.axis_count);
        var left: u64 = variation.delta_budget_steps;
        for (0..m.count) |i| {
            const field = variation.mvarField(m.tag(@intCast(i))) orelse continue;
            const t: []u8 = switch (field.table) {
                .os2 => os2 orelse continue,
                .post => post orelse continue,
                .hhea => hhea,
            };
            if (t.len < @as(usize, field.offset) + 2) continue; // an OS/2 too old to have the field
            try variation.spend(&left, try m.cost(@intCast(i)));
            const d = try m.delta(@intCast(i), loc, scratch);
            if (d == 0) continue;
            if (field.unsigned) {
                put(u16, t, field.offset, std.math.cast(u16, @as(i64, try at(u16, t, field.offset)) + d) orelse return error.Malformed);
            } else put(i16, t, field.offset, try int16(@as(i64, try at(i16, t, field.offset)) + d));
        }
    }
    if (synced) @memcpy(hhea[4..10], os2.?[68..74]);
    for (0..v.axis_count) |a| {
        const t = v.axis(@intCast(a)).tag;
        const user = loc.user[a];
        if (os2) |o| if (o.len >= 8) {
            if (std.mem.eql(u8, &t, "wght")) put(u16, o, 4, @intFromFloat(variation.otRound(std.math.clamp(user, 1, 1000))));
            if (std.mem.eql(u8, &t, "wdth")) put(u16, o, 6, @intFromFloat(variation.otRound(widthClass(std.math.clamp(user, 50, 200)))));
        };
        if (post) |p| if (std.mem.eql(u8, &t, "slnt")) put(i32, p, 4, @intFromFloat(variation.otRound(std.math.clamp(user, -90, 90) * 65536)));
    }
}

/// fontTools' `WDTH_VALUE_TO_OS2_WIDTH_CLASS`, read between its points.
fn widthClass(w: f64) f64 {
    const keys = [_]f64{ 50, 62.5, 75, 87.5, 100, 112.5, 125, 150, 200 };
    for (keys, 0..) |k, i| {
        if (w == k) return @floatFromInt(i + 1);
        if (w < k) {
            const a = keys[i - 1];
            const va: f64 = @floatFromInt(i);
            return va + (va + 1 - va) * (w - a) / (k - a);
        }
    }
    unreachable; // clamped to 50..200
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
            var covered: usize = 0; // the characters the groups name together
            for (0..groups) |i| {
                const first = try at(u32, t, 16 + i * 12);
                const last = try at(u32, t, 20 + i * 12);
                const g0 = try at(u32, t, 24 + i * 12);
                if (last < first or first > 0x10ffff or g0 > 0xffff) continue;
                // groups are sorted and apart; ones lying over each other make the walk below
                // as long as their number times the glyphs, a few bytes a group
                covered += @min(last, 0x10ffff) - first + 1;
                if (covered > 0x110000) return error.Malformed;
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
    const rec = std.math.mul(usize, index, 4) catch return error.Malformed; // 32-bit usize
    return try at(u32, data, std.math.add(usize, 12, rec) catch return error.Malformed);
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
    _ = @import("dehint.zig");
    _ = @import("woff_test.zig");
    _ = @import("layout.zig");
    _ = @import("layout_test.zig");
    _ = @import("kern_test.zig");
    _ = @import("limit.zig");
    _ = @import("cost_test.zig");
    _ = @import("cost_search_test.zig");
    _ = @import("var.zig");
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
    // a table named fvar that is not one; CFF outlines with fvar are not pinned
    const name_rec = std.mem.find(u8, bytes, "name").?;
    bytes[name_rec..][0..4].* = "fvar".*;
    try testing.expectError(error.Malformed, Font.parse(bytes, 0));
    const cff_bytes = try gpa.dupe(u8, fixture_cff);
    defer gpa.free(cff_bytes);
    const cff_name = std.mem.find(u8, cff_bytes, "name").?;
    cff_bytes[cff_name..][0..4].* = "fvar".*;
    try testing.expectError(error.VariableFont, Font.parse(cff_bytes, 0));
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

// ── variable fonts ──────────────────────────────────────────────────────────

const fixture_var = @embedFile("testdata/fixture_var.ttf");

/// Every glyph of `f`, in its order.
fn wholeSet(f: *const Font) !GlyphSet {
    var set: GlyphSet = try .init(testing.allocator);
    errdefer set.deinit(testing.allocator);
    for (1..f.glyph_count) |g| _ = try set.add(testing.allocator, @intCast(g));
    return set;
}

/// What `tools/make_var_fixture.py` writes of an instance, read from ours.
fn describeInstance(arena: Allocator, got: []const u8, w: *std.Io.Writer) !void {
    const s: Font = try .parse(got, 0);
    for (0..s.glyph_count) |i| {
        const gid: u16 = @intCast(i);
        const data = try s.outline(gid);
        var box: [4]i16 = @splat(0);
        if (data.len > 0) for (&box, 0..) |*b, k| {
            b.* = try at(i16, data, 2 + k * 2);
        };
        try w.print("glyph {d} {d} {d} {d} {d} {d} {d} ", .{ gid, s.advance(gid), s.leftSideBearing(gid), box[0], box[1], box[2], box[3] });
        if (data.len == 0) {
            try w.writeAll("\n");
            continue;
        }
        if (try at(i16, data, 0) < 0) {
            const comps, _ = try readComposite(arena, data);
            for (comps, 0..) |c, k| try w.print("{s}{c}{d}:{d},{d}", .{ if (k == 0) "" else " ", @as(u8, if (c.flags & flag_args_xy != 0) 'c' else 'a'), c.glyph, c.args[0], c.args[1] });
        } else {
            const sg = try readSimple(arena, data);
            for (0..sg.flags.len) |k| try w.print("{s}{d},{d}", .{ if (k == 0) "" else " ", sg.xy[k * 2], sg.xy[k * 2 + 1] });
        }
        try w.writeAll("\n");
    }
    const cvt = try tableOf(got, "cvt ");
    try w.writeAll("cvt");
    for (0..cvt.len / 2) |k| try w.print(" {d}", .{try at(i16, cvt, k * 2)});
    const h = try tableOf(got, "hhea");
    try w.print("\nhhea {d} {d} {d} {d} {d} {d} {d} {d} {d} {d}\n", .{
        try at(i16, h, 4),  try at(i16, h, 6),  try at(i16, h, 8),  try at(u16, h, 10), try at(i16, h, 12),
        try at(i16, h, 14), try at(i16, h, 16), try at(i16, h, 18), try at(i16, h, 20), try at(i16, h, 22),
    });
    const o = try tableOf(got, "OS/2");
    try w.print("os2 {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d}\n", .{
        try at(u16, o, 4),  try at(u16, o, 6),  try at(i16, o, 68), try at(i16, o, 70), try at(i16, o, 72), try at(u16, o, 74),
        try at(u16, o, 76), try at(i16, o, 86), try at(i16, o, 88), try at(i16, o, 26), try at(i16, o, 28),
    });
    const p = try tableOf(got, "post");
    try w.print("post {d} {d} {d}\n", .{ try at(i32, p, 4), try at(i16, p, 8), try at(i16, p, 10) });
    const hd = try tableOf(got, "head");
    try w.print("head {d} {d} {d} {d}\n", .{ try at(i16, hd, 36), try at(i16, hd, 38), try at(i16, hd, 40), try at(i16, hd, 42) });
}

/// The axes of a goldens' `location` line.
fn axesOf(line: []const u8, buf: []AxisValue) ![]AxisValue {
    var it = std.mem.tokenizeScalar(u8, line["location".len..], ' ');
    var n: usize = 0;
    while (it.next()) |t| : (n += 1) {
        const eq = std.mem.findScalar(u8, t, '=').?;
        buf[n] = .{ .tag = t[0..4].*, .value = try std.fmt.parseFloat(f64, t[eq + 1 ..]) };
    }
    return buf[0..n];
}

test "instances are fontTools' at every location of the goldens" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture_var, 0);
    try testing.expectEqual(2, f.axisCount());
    var set = try wholeSet(&f);
    defer set.deinit(gpa);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var blocks = std.mem.splitSequence(u8, @embedFile("testdata/var_goldens.txt"), "location");
    _ = blocks.next();
    var n: usize = 0;
    while (blocks.next()) |rest| : (n += 1) {
        const block = rest[0 .. rest.len - 1]; // up to the next "location"
        const first_end = std.mem.findScalar(u8, rest, '\n').?;
        var buf: [4]AxisValue = undefined;
        const axes = try axesOf(try std.mem.concat(arena_state.allocator(), u8, &.{ "location", rest[0..first_end] }), &buf);
        const got = try subset(gpa, &f, &set, .{ .cmap = true, .axes = axes });
        defer gpa.free(got);
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        try describeInstance(arena_state.allocator(), got, &out.writer);
        var want_lines = std.mem.splitScalar(u8, block[first_end + 1 ..], '\n');
        var got_lines = std.mem.splitScalar(u8, out.written(), '\n');
        while (want_lines.next()) |want| {
            if (want.len == 0) continue;
            const line = got_lines.next() orelse return error.MissingLine;
            testing.expectEqualStrings(want, line) catch |e| {
                std.debug.print("at location{s}\n", .{rest[0..first_end]});
                return e;
            };
        }
        // the variation tables are not written
        for ([_]*const [4]u8{ "fvar", "gvar", "avar", "cvar", "HVAR", "MVAR", "STAT" }) |t| try testing.expectError(error.MissingTable, tableOf(got, t));
        try testing.expectEqual(null, (try Font.parse(got, 0)).variation);
    }
    try testing.expectEqual(13, n);
}

test "the default instance has the default outlines, re-encoded" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture_var, 0);
    var set = try wholeSet(&f);
    defer set.deinit(gpa);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const got = try subset(gpa, &f, &set, .{});
    defer gpa.free(got);
    const s: Font = try .parse(got, 0);
    for (0..f.glyph_count) |i| {
        const g: u16 = @intCast(i);
        try testing.expectEqual(f.advance(g), s.advance(g));
        try testing.expectEqual(f.leftSideBearing(g), s.leftSideBearing(g));
        const a = try f.outline(g);
        const b = try s.outline(g);
        if (a.len == 0) {
            try testing.expectEqual(0, b.len);
            continue;
        }
        try testing.expectEqualSlices(u8, a[2..10], b[2..10]); // the box
        if (try at(i16, a, 0) > 0) {
            const x = try readSimple(arena, a);
            const y = try readSimple(arena, b);
            try testing.expectEqualSlices(i32, x.xy, y.xy);
            try testing.expectEqualSlices(u8, x.ends_bytes, y.ends_bytes);
            try testing.expectEqualSlices(u8, x.instructions, y.instructions);
            for (x.flags, y.flags, 0..) |p, q, k| try testing.expectEqual(p & 1 | @as(u8, if (k == 0) 0x40 else 0), q & 0x41);
        } else {
            const x, _ = try readComposite(arena, a);
            const y, _ = try readComposite(arena, b);
            for (x, y, 0..) |p, q, k| {
                try testing.expectEqual(p.args, q.args);
                try testing.expectEqual(p.glyph, q.glyph);
                try testing.expectEqualSlices(u8, p.transform, q.transform);
                try testing.expectEqual(k == 0, q.flags & flag_overlap_compound != 0);
            }
        }
    }
    try testing.expectEqualSlices(u8, f.cvt.?, try tableOf(got, "cvt "));
}

test "axes and named instances" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture_var, 0);
    const wght = f.axis(0).?;
    try testing.expectEqualStrings("wght", &wght.tag);
    try testing.expectEqual(Axis{ .tag = "wght".*, .min = 100, .default = 400, .max = 900, .name_id = wght.name_id, .hidden = false }, wght);
    try testing.expectEqual(@as(f64, 125), f.axis(1).?.max);
    try testing.expectEqual(null, f.axis(2));
    try testing.expectEqual(4, f.namedInstanceCount());
    var buf: [2]AxisValue = undefined;
    try testing.expectEqual(null, f.namedInstance(4, &buf));
    try testing.expectEqual(null, f.namedInstance(0, buf[0..1]));
    const bold = f.namedInstance(3, &buf).?;
    try testing.expectEqual(@as(f64, 700), bold.axes[0].value);
    try testing.expectEqual(@as(f64, 75), bold.axes[1].value);
    try testing.expect(bold.postscript_name_id != null);
    var ps: [63]u8 = undefined;
    try testing.expect((try findName(f.name_table.?, bold.postscript_name_id.?, &ps)) != null);
    // the named instance's axes are the location written
    var set = try setOf(&f, &.{ 'A', 0xc1 });
    defer set.deinit(gpa);
    const by_name = try subset(gpa, &f, &set, .{ .axes = bold.axes });
    defer gpa.free(by_name);
    const by_hand = try subset(gpa, &f, &set, .{ .axes = &.{ .{ .tag = "wdth".*, .value = 75 }, .{ .tag = "wght".*, .value = 700 } } });
    defer gpa.free(by_hand);
    try testing.expectEqualSlices(u8, by_hand, by_name);
    // a static font has none of them
    const s: Font = try .parse(fixture, 0);
    try testing.expectEqual(0, s.axisCount());
    try testing.expectEqual(null, s.axis(0));
    try testing.expectEqual(0, s.namedInstanceCount());
    try testing.expectEqual(null, s.namedInstance(0, &buf));
}

test "axes the font does not have, twice, or not a number are refused; values out of range are clamped" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture_var, 0);
    var set = try setOf(&f, &.{'A'});
    defer set.deinit(gpa);
    for ([_][]const AxisValue{
        &.{.{ .tag = "slnt".*, .value = 0 }},
        &.{ .{ .tag = "wght".*, .value = 500 }, .{ .tag = "wght".*, .value = 500 } },
        &.{.{ .tag = "wght".*, .value = std.math.nan(f64) }},
    }) |axes| try testing.expectError(error.InvalidAxis, subset(gpa, &f, &set, .{ .axes = axes }));
    const s: Font = try .parse(fixture, 0);
    var s_set = try setOf(&s, &.{'A'});
    defer s_set.deinit(gpa);
    try testing.expectError(error.InvalidAxis, subset(gpa, &s, &s_set, .{ .axes = &.{.{ .tag = "wght".*, .value = 400 }} }));
    // infinities are clamped like any value past the end
    const inf = try subset(gpa, &f, &set, .{ .axes = &.{.{ .tag = "wght".*, .value = std.math.inf(f64) }} });
    defer gpa.free(inf);
    const max = try subset(gpa, &f, &set, .{ .axes = &.{.{ .tag = "wght".*, .value = 900 }} });
    defer gpa.free(max);
    try testing.expectEqualSlices(u8, max, inf);
}

test "an instance without hinting, packed, and subset again" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture_var, 0);
    var set = try setOf(&f, &.{ 0xc5, 'A', 0x1d00, ' ' });
    defer set.deinit(gpa);
    const axes: []const AxisValue = &.{ .{ .tag = "wght".*, .value = 650 }, .{ .tag = "wdth".*, .value = 110 } };
    const hinted = try subset(gpa, &f, &set, .{ .axes = axes });
    defer gpa.free(hinted);
    const plain = try subset(gpa, &f, &set, .{ .axes = axes, .hinting = false });
    defer gpa.free(plain);
    try testing.expectError(error.MissingTable, tableOf(plain, "cvt "));
    const h: Font = try .parse(hinted, 0);
    const p: Font = try .parse(plain, 0);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    for (0..h.glyph_count) |i| {
        const a = try h.outline(@intCast(i));
        const b = try p.outline(@intCast(i));
        try testing.expectEqual(h.advance(@intCast(i)), p.advance(@intCast(i)));
        if (a.len == 0 or try at(i16, a, 0) < 0) continue;
        const x = try readSimple(arena_state.allocator(), a);
        const y = try readSimple(arena_state.allocator(), b);
        try testing.expectEqualSlices(i32, x.xy, y.xy);
        try testing.expectEqual(0, y.instructions.len);
    }
    // a static font again: its subset of all of it is the same file
    for ([_]bool{ false, true }) |web| {
        const once = try subset(gpa, &f, &set, .{ .axes = axes, .cmap = web });
        defer gpa.free(once);
        const s: Font = try .parse(once, 0);
        var all = try wholeSet(&s);
        defer all.deinit(gpa);
        const twice = try subset(gpa, &s, &all, .{ .cmap = web });
        defer gpa.free(twice);
        try testing.expectEqualSlices(u8, once, twice);
    }
    for ([_]Options.Flavor{ .woff, .woff2 }) |flavor| gpa.free(try subset(gpa, &f, &set, .{ .axes = axes, .flavor = flavor }));
}

/// The variable fixture with `bytes` written at `off` of table `name`.
fn patchVar(name: *const [4]u8, off: usize, bytes: []const u8) ![]u8 {
    const out = try testing.allocator.dupe(u8, fixture_var);
    const t = try tableOf(fixture_var, name);
    @memcpy(out[@intFromPtr(t.ptr) - @intFromPtr(fixture_var.ptr) + off ..][0..bytes.len], bytes);
    return out;
}

test "damaged variation tables are refused" {
    const gpa = testing.allocator;
    const Case = struct { []const u8, usize, []const u8, anyerror };
    for ([_]Case{
        .{ "fvar", 0, &.{ 0, 2 }, error.Malformed }, // version
        .{ "fvar", 10, &.{ 0, 19 }, error.Malformed }, // axis record size
        .{ "fvar", 14, &.{ 0, 11 }, error.Malformed }, // instance record size
        .{ "fvar", 12, &.{ 0x10, 0 }, error.Malformed }, // instances past the end
        .{ "fvar", 16 + 8, &.{ 0x7f, 0, 0, 0 }, error.Malformed }, // default above the maximum
        .{ "fvar", 16 + 20, "wght", error.Malformed }, // two axes of one tag
        .{ "gvar", 0, &.{ 0, 2 }, error.Malformed },
        .{ "gvar", 4, &.{ 0, 3 }, error.Malformed }, // axes other than fvar's
        .{ "gvar", 12, &.{ 0, 10 }, error.Malformed }, // more glyphs than the font
        .{ "gvar", 8, &.{ 0xff, 0, 0, 0 }, error.Malformed }, // shared tuples past the end
        .{ "avar", 0, &.{ 0, 3 }, error.Malformed },
        .{ "avar", 6, &.{ 0, 1 }, error.Malformed }, // axes other than fvar's
        .{ "avar", 8, &.{ 0x7f, 0 }, error.Malformed }, // pairs past the end
        .{ "cvar", 0, &.{ 0, 2 }, error.Malformed },
        .{ "MVAR", 0, &.{ 0, 2 }, error.Malformed },
        .{ "MVAR", 6, &.{ 0, 7 }, error.Malformed }, // record size
        .{ "MVAR", 8, &.{ 0x10, 0 }, error.Malformed }, // records past the end
        .{ "MVAR", 10, &.{ 0, 0 }, error.Malformed }, // records without a store
    }) |c| {
        const bytes = try patchVar(c[0][0..4], c[1], c[2]);
        defer gpa.free(bytes);
        testing.expectError(c[3], Font.parse(bytes, 0)) catch |e| {
            std.debug.print("{s} at {d}\n", .{ c[0], c[1] });
            return e;
        };
    }
    // a store damaged where only subsetting reads it
    const f_ok: Font = try .parse(fixture_var, 0);
    var set = try setOf(&f_ok, &.{'A'});
    defer set.deinit(gpa);
    const axes: []const AxisValue = &.{.{ .tag = "wght".*, .value = 900 }};
    const mvar = try tableOf(fixture_var, "MVAR");
    var idx: [4]u8 = undefined;
    put(u16, &idx, 0, 0);
    put(u16, &idx, 2, 99); // an item VarData 0 does not have
    const bad_item = try patchVar("MVAR", 12 + 4, &idx);
    defer gpa.free(bad_item);
    try testing.expectError(error.Malformed, subset(gpa, &(try Font.parse(bad_item, 0)), &set, .{ .axes = axes }));
    // an unknown tag's item is never looked up
    const zzzz = std.mem.find(u8, mvar, "zzzz").?;
    put(u16, &idx, 2, 99);
    const unknown = try patchVar("MVAR", zzzz + 4, &idx);
    defer gpa.free(unknown);
    gpa.free(try subset(gpa, &(try Font.parse(unknown, 0)), &set, .{ .axes = axes }));
    // every truncation of the font is refused or read, never a crash
    for (0..fixture_var.len) |n| if (Font.parse(fixture_var[0..n], 0)) |_| return error.TruncatedFontParsed else |_| {};
}

test "a glyph's variation data damaged" {
    const gpa = testing.allocator;
    const f: Font = try .parse(fixture_var, 0);
    const a = f.glyph('A').?;
    const data = try f.variation.?.gvar.?.glyph(a);
    const at_data = @intFromPtr(data.ptr) - @intFromPtr(fixture_var.ptr);
    var set = try setOf(&f, &.{'A'});
    defer set.deinit(gpa);
    const axes: []const AxisValue = &.{.{ .tag = "wght".*, .value = 900 }};
    // every byte of A's tuples changed, every truncation of them: refused or made, never a crash
    const bytes = try gpa.dupe(u8, fixture_var);
    defer gpa.free(bytes);
    var made: usize = 0;
    for (0..data.len) |i| for ([_]u8{ 0x00, 0x7f, 0x80, 0xff }) |v| {
        @memcpy(bytes, fixture_var);
        bytes[at_data + i] = v;
        const g: Font = try .parse(bytes, 0);
        if (subset(gpa, &g, &set, .{ .axes = axes })) |out| {
            gpa.free(out);
            made += 1;
        } else |e| try testing.expectEqual(error.Malformed, e);
    };
    try testing.expect(made > 0);
    // a glyph's data shorter than a header has no variations
    var g: Font = try .parse(fixture_var, 0);
    var v = g.variation.?;
    var store_gv = v.gvar.?;
    store_gv.glyph_count = a; // A past gvar's glyphs: no variations
    v.gvar = store_gv;
    g.variation = v;
    const moved = try subset(gpa, &g, &set, .{ .axes = axes });
    defer gpa.free(moved);
    const still = try subset(gpa, &g, &set, .{});
    defer gpa.free(still);
    try testing.expectEqualSlices(u8, try tableOf(still, "glyf"), try tableOf(moved, "glyf"));
}

test "out of memory frees everything: an instance" {
    const Run = struct {
        fn run(gpa: Allocator) !void {
            const f: Font = try .parse(fixture_var, 0);
            var set: GlyphSet = try .init(gpa);
            defer set.deinit(gpa);
            for ([_]u21{ 0xc5, 0x1d00, 'B' }) |cp| _ = try set.add(gpa, f.glyph(cp).?);
            gpa.free(try subset(gpa, &f, &set, .{ .cmap = true, .axes = &.{.{ .tag = "wght".*, .value = 650 }} }));
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
}

test "a simple glyph's points: end points that go back, runs past the points, repeated flags" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // two contours ending at points 3 and 1
    try testing.expectError(error.Malformed, readSimple(arena, &.{ 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 1, 0, 0, 0x31, 0x31 }));
    // one point, its flag repeated once more
    try testing.expectError(error.Malformed, readSimple(arena, &.{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x39, 1 }));
    // three points from one flag repeated twice, their coordinates in words
    const s = try readSimple(arena, &.{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0x09, 2, 0, 1, 0, 2, 0xff, 0xff, 0, 4, 0, 5, 0, 6 });
    try testing.expectEqualSlices(i32, &.{ 1, 4, 3, 9, 2, 15 }, s.xy);
}

test "a composite's components: signed offsets, transforms cut short, both offset flags, instructions" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // A at -300, 128 in words, the acute at -128, 127 in bytes with instructions
    const data = [_]u8{ 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x23, 0, 2, 0xfe, 0xd4, 0x00, 0x80, 0x01, 0x02, 0, 3, 0x80, 0x7f, 0, 2, 0xb0, 1 };
    const comps, const ins = try readComposite(arena, &data);
    try testing.expectEqual(2, comps.len);
    try testing.expectEqual([2]i32{ -300, 128 }, comps[0].args);
    try testing.expectEqual([2]i32{ -128, 127 }, comps[1].args);
    try testing.expectEqualSlices(u8, &.{ 0xb0, 1 }, ins);
    // instructions one byte short
    try testing.expectError(error.Malformed, readComposite(arena, data[0 .. data.len - 1]));
    // a scale without its bytes
    try testing.expectError(error.Malformed, readComposite(arena, &.{ 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x0a, 0, 2, 0, 0 }));
    // an offset both scaled and unscaled
    try testing.expectError(error.Malformed, readComposite(arena, &.{ 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0x18, 0x0a, 0, 2, 0, 0, 0x40, 0 }));
}

test "glyphs written at a location: flags, short and long steps, runs, component offsets, instructions" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const f: Font = try .parse(fixture_var, 0);
    var set = try wholeSet(&f);
    defer set.deinit(gpa);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var no_ends: [0]usize = .{};
    // the flags' high bits kept, a step of 256 in a word, of 255 in a byte, none as "same"
    const four: VarGlyph = .{ .kind = .simple, .contours = 1, .simple = .{
        .ends_bytes = &.{ 0, 3 },
        .ends = &no_ends,
        .instructions = &.{},
        .flags = &.{ 0x01, 0x81, 0x01, 0x01 },
        .xy = &.{},
    }, .pts = &.{ 0, 0, 256, 0, 256, 0, 1, 255 } };
    try writeVarGlyph(gpa, &out, &four, .{ 0, 0, 256, 255 }, &set, true);
    try testing.expectEqualSlices(u8, &.{ 0, 1, 0, 0, 0, 0, 1, 0, 0, 255, 0, 3, 0, 0, 0x71, 0xa1, 0x31, 0x27, 0x01, 0x00, 0xff, 0xff }, out.items);
    // 258 points that do not move: a run of 256 at most
    const many_flags = try arena.alloc(u8, 258);
    @memset(many_flags, 0x01);
    const many_pts = try arena.alloc(f64, 258 * 2);
    @memset(many_pts, 0);
    const many: VarGlyph = .{ .kind = .simple, .contours = 1, .simple = .{
        .ends_bytes = &.{ 1, 1 },
        .ends = &no_ends,
        .instructions = &.{},
        .flags = many_flags,
        .xy = &.{},
    }, .pts = many_pts };
    out.clearRetainingCapacity();
    try writeVarGlyph(gpa, &out, &many, @splat(0), &set, true);
    try testing.expectEqualSlices(u8, &.{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0x71, 0x39, 255, 0x31 }, out.items);
    const back = try readSimple(arena, out.items);
    try testing.expectEqual(258, back.flags.len);
    for (back.xy) |c| try testing.expectEqual(0, c);
    // offsets that fit a byte and that do not, points in bytes, the instructions with hinting only
    const comps = [_]Comp{
        .{ .flags = flag_args_xy | flag_more, .glyph = 2, .args = .{ 0, 0 }, .transform = &.{} },
        .{ .flags = flag_args_xy | flag_more, .glyph = 3, .args = .{ 0, 0 }, .transform = &.{} },
        .{ .flags = flag_instructions, .glyph = 4, .args = .{ 1, 0 }, .transform = &.{} },
    };
    const comp: VarGlyph = .{ .kind = .composite, .contours = -1, .comps = &comps, .instructions = &.{ 0xb0, 1 }, .pts = &.{ -128, 127, 0, 128, 0, 0 } };
    const head = [_]u8{ 0xff, 0xff, 0, 1, 0, 2, 0, 3, 0, 4 };
    const recs = [_]u8{ 0x04, 0x22, 0, 2, 0x80, 0x7f, 0x00, 0x23, 0, 3, 0, 0, 0, 128 };
    out.clearRetainingCapacity();
    try writeVarGlyph(gpa, &out, &comp, .{ 1, 2, 3, 4 }, &set, true);
    try testing.expectEqualSlices(u8, &(head ++ recs ++ [_]u8{ 0x01, 0x00, 0, 4, 1, 0, 0, 2, 0xb0, 1 }), out.items);
    out.clearRetainingCapacity();
    try writeVarGlyph(gpa, &out, &comp, .{ 1, 2, 3, 4 }, &set, false);
    try testing.expectEqualSlices(u8, &(head ++ recs ++ [_]u8{ 0x00, 0x00, 0, 4, 1, 0 }), out.items);
    try testing.expectError(error.Malformed, int16(40000));
    try testing.expectEqual(-32768, try int16(-32768));
}

/// The variable fixture's glyphs at its default location, for `VarBoxes`
/// (`set` the whole font, so a glyph's index is its id).
fn varBoxesOf(arena: Allocator, f: *const Font, set: *const GlyphSet, budget: *u64) !VarBoxes {
    const v = &f.variation.?;
    const loc = try v.location(arena, &.{});
    const glyphs = try arena.alloc(VarGlyph, set.order.items.len);
    for (glyphs, set.order.items) |*g, old| g.* = try readVarGlyph(arena, arena, f, v, &loc, old, budget);
    return .{ .glyphs = glyphs, .all = set, .arena = arena, .budget = budget };
}

test "boxes of composites: offsets not whole, empty components, transforms, depth and budget" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const f: Font = try .parse(fixture_var, 0);
    var set = try wholeSet(&f);
    defer set.deinit(gpa);
    var budget: u64 = 1 << 20;
    var boxes = try varBoxesOf(arena, &f, &set, &budget);
    // glyph 1 is the empty space, 2 is A (20,0 .. 580,700, its point 1 at 300,700),
    // 3 the acute (100,600 .. 260,760), 4 the ring (its point 0 at 0,0, 0,-60 .. 120,60)
    const a: Comp = .{ .flags = flag_args_xy, .glyph = 2, .args = .{ 0, 0 }, .transform = &.{} };
    const Case = struct { []const Comp, []const f64, [4]i64 };
    for ([_]Case{
        // an offset not whole: every point drawn, then rounded
        .{ &.{ a, .{ .flags = flag_args_xy, .glyph = 3, .args = .{ 0, 0 }, .transform = &.{} } }, &.{ 0, 0, 150.6, 10.6 }, .{ 20, 0, 580, 771 } },
        // x alone not whole, the acute past A's right side
        .{ &.{ a, .{ .flags = flag_args_xy, .glyph = 3, .args = .{ 0, 0 }, .transform = &.{} } }, &.{ 0, 0, 450.6, 10 }, .{ 20, 0, 711, 770 } },
        // an empty component moved far is left out
        .{ &.{ a, .{ .flags = flag_args_xy, .glyph = 1, .args = .{ 0, 0 }, .transform = &.{} } }, &.{ 0, 0, -500, -500 }, .{ 20, 0, 580, 700 } },
        // the ring halved, then its point 0 on A's point 1
        .{ &.{ a, .{ .flags = flag_scale, .glyph = 4, .args = .{ 1, 0 }, .transform = &.{ 0x20, 0 } } }, &.{ 0, 0, 0, 0 }, .{ 20, 0, 580, 730 } },
        // y halved by the second of two scales
        .{ &.{.{ .flags = flag_args_xy | flag_two_scales, .glyph = 2, .args = .{ 0, 0 }, .transform = &.{ 0x40, 0, 0x20, 0 } }}, &.{ 0, 0 }, .{ 20, 0, 580, 350 } },
        // a matrix: y gains half of x
        .{ &.{.{ .flags = flag_args_xy | flag_matrix, .glyph = 2, .args = .{ 0, 0 }, .transform = &.{ 0x40, 0, 0x20, 0, 0, 0, 0x40, 0 } }}, &.{ 0, 0 }, .{ 20, 10, 580, 850 } },
    }) |c| {
        boxes.glyphs[5] = .{ .kind = .composite, .contours = -1, .comps = c[0], .pts = c[1] };
        try testing.expectEqual(c[2], try boxes.box(5, 0));
    }
    // deeper than any font: refused (B, glyph 8, not yet boxed)
    var pts: std.ArrayList(f64) = .empty;
    try testing.expectError(error.Malformed, boxes.box(8, max_component_depth + 1));
    try testing.expectError(error.Malformed, boxes.flatten(8, max_component_depth + 1, &pts));
    // drawing B's seven points spends seven steps
    const before = budget;
    try boxes.flatten(8, 0, &pts);
    try testing.expectEqual(before - 7, budget);
    try testing.expectEqual(14, pts.items.len);
}

test "a glyph's points spend the budget; outlines too short, cvt of an odd length" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const f: Font = try .parse(fixture_var, 0);
    var v = f.variation.?;
    v.gvar = null;
    const loc = try v.location(arena, &.{});
    // A's seven points and four phantom points, no variation data
    var budget: u64 = 100;
    _ = try readVarGlyph(arena, arena, &f, &v, &loc, 2, &budget);
    try testing.expectEqual(100 - 11, budget);
    // six bytes of outline: shorter than a glyph's header
    var g = f;
    g.long_loca = true;
    g.loca = &.{ 0, 0, 0, 0, 0, 0, 0, 6 };
    g.glyf = &.{ 0, 0, 0, 0, 0, 0 };
    try testing.expectError(error.Malformed, readVarGlyph(arena, arena, &g, &v, &loc, 0, &budget));
    // a cvt of an odd length
    var c = f;
    c.cvt = f.cvt.?[0 .. f.cvt.?.len - 1];
    try testing.expectError(error.Malformed, instanceCvt(arena, &c, &loc));
}

test "an instance's metrics: an advance below 0, an old OS/2, classes and the angle past their ranges" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const f: Font = try .parse(fixture_var, 0);
    var set = try setOf(&f, &.{'A'});
    defer set.deinit(gpa);
    // A's advance 5, 20 less at wght 100: none
    const thin = try patchVar("hmtx", 2 * 4, &.{ 0, 5 });
    defer gpa.free(thin);
    const thin_out = try subset(gpa, &(try Font.parse(thin, 0)), &set, .{ .axes = &.{.{ .tag = "wght".*, .value = 100 }} });
    defer gpa.free(thin_out);
    try testing.expectEqual(0, (try Font.parse(thin_out, 0)).advance(1));
    // an OS/2 of version 0 has no x or cap height for MVAR to move
    const loc = try f.variation.?.location(arena, &.{.{ .tag = "wght".*, .value = 900 }});
    var hhea = (try tableOf(fixture_var, "hhea"))[0..36].*;
    var os2 = (try tableOf(fixture_var, "OS/2"))[0..78].*;
    var post = (try tableOf(fixture_var, "post"))[0..32].*;
    try instanceMetrics(arena, &f, &loc, &hhea, &os2, &post);
    try testing.expectEqual(900, try at(u16, &os2, 4));
    // wght up to 1200 and wdth up to 200: the classes stop at 1000 and 9 (a web font keeps OS/2)
    const wide = try patchVar("fvar", 16 + 12, &.{ 0x04, 0xb0, 0, 0 });
    defer gpa.free(wide);
    const fvar_at = @intFromPtr((try tableOf(fixture_var, "fvar")).ptr) - @intFromPtr(fixture_var.ptr);
    @memcpy(wide[fvar_at + 36 + 12 ..][0..4], &[_]u8{ 0, 200, 0, 0 });
    const wide_out = try subset(gpa, &(try Font.parse(wide, 0)), &set, .{ .cmap = true, .axes = &.{ .{ .tag = "wght".*, .value = 1100 }, .{ .tag = "wdth".*, .value = 200 } } });
    defer gpa.free(wide_out);
    const wide_os2 = try tableOf(wide_out, "OS/2");
    try testing.expectEqual(1000, try at(u16, wide_os2, 4));
    try testing.expectEqual(9, try at(u16, wide_os2, 6));
    // wdth named slnt: the angle stops at 90 degrees
    const slanted = try patchVar("fvar", 36, "slnt");
    defer gpa.free(slanted);
    const slanted_out = try subset(gpa, &(try Font.parse(slanted, 0)), &set, .{ .cmap = true, .axes = &.{.{ .tag = "slnt".*, .value = 100 }} });
    defer gpa.free(slanted_out);
    try testing.expectEqual(90 << 16, try at(i32, try tableOf(slanted_out, "post"), 4));
}

test "a component placed by a point the glyph does not have" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const f: Font = try .parse(fixture_var, 0);
    var set = try setOf(&f, &.{0xc5});
    defer set.deinit(gpa);
    const aring = try f.outline(6);
    const comps, _ = try readComposite(arena_state.allocator(), aring);
    try testing.expectEqual(0, comps[1].flags & flag_args_xy);
    const first_at = @intFromPtr(aring.ptr) - @intFromPtr(fixture_var.ptr) + 10 + 4 + @as(usize, if (comps[0].flags & flag_args_are_words != 0) 4 else 2) + comps[0].transform.len + 4;
    const bytes = try gpa.dupe(u8, fixture_var);
    defer gpa.free(bytes);
    if (comps[1].flags & flag_args_are_words != 0) put(u16, bytes, first_at, 50) else bytes[first_at] = 50;
    try testing.expectError(error.Malformed, subset(gpa, &(try Font.parse(bytes, 0)), &set, .{}));
}

// ── no-panic sweep, 2026-12-22 ──────────────────────────────────────────────

test "sweep: a tangle of composites is paid for from the budget, empty leaves and composites too" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // glyph i holds glyph i+1 twice, scaled (so every point is drawn, not boxed): 2^depth
    // visits of the empty last glyph
    for ([_]usize{ 3, 20 }, [_]bool{ true, false }) |depth, fits| {
        var set: GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        for (1..depth + 1) |g| _ = try set.add(gpa, @intCast(g));
        const glyphs = try arena.alloc(VarGlyph, depth + 1);
        for (glyphs[0..depth], 0..) |*g, i| {
            const c: Comp = .{ .flags = flag_args_xy | flag_scale, .glyph = @intCast(i + 1), .args = .{ 0, 0 }, .transform = &.{ 0x40, 0 } };
            const comps = try arena.dupe(Comp, &.{ c, c });
            g.* = .{ .kind = .composite, .contours = -1, .comps = comps, .pts = &.{ 0, 0, 0, 0 } };
        }
        glyphs[depth] = .{};
        var budget: u64 = 1000;
        var boxes: VarBoxes = .{ .glyphs = glyphs, .all = &set, .arena = arena, .budget = &budget };
        if (fits) {
            try testing.expectEqual(@as([4]i64, @splat(0)), try boxes.box(0, 0));
            try testing.expect(budget < 1000); // it was paid for
        } else try testing.expectError(error.Malformed, boxes.box(0, 0));
    }
}

test "a composite pays for the points it moves at every level" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    for (1..4) |g| _ = try set.add(gpa, @intCast(g));
    var glyphs: [4]VarGlyph = undefined;
    for (glyphs[0..3], 0..) |*g, i| {
        const c: Comp = .{ .flags = flag_args_xy | flag_scale, .glyph = @intCast(i + 1), .args = .{ 0, 0 }, .transform = &.{ 0x40, 0 } };
        g.* = .{ .kind = .composite, .contours = -1, .comps = try arena.dupe(Comp, &.{c}), .pts = &.{ 0, 0 } };
    }
    const points: [2000]f64 = @splat(0);
    glyphs[3] = .{ .kind = .simple, .contours = 1, .pts = &points };
    var budget: u64 = 1 << 20;
    var boxes: VarBoxes = .{ .glyphs = &glyphs, .all = &set, .arena = arena, .budget = &budget };
    var out: std.ArrayList(f64) = .empty;
    try boxes.flatten(0, 0, &out);
    // 1000 points drawn once, then moved by each of the 3 levels above
    try testing.expectEqual(1000 + 3 * (2 + 1000), (1 << 20) - budget);
}

test "sweep: format 12 groups that lie over each other are refused, not walked once each" {
    const gpa = testing.allocator;
    const groups = 40;
    var map: std.ArrayList(u8) = .empty;
    defer map.deinit(gpa);
    try map.appendSlice(gpa, &.{ 0, 0, 0, 1, 0, 3, 0, 10, 0, 0, 0, 12 });
    var head: [16]u8 = @splat(0);
    put(u16, &head, 0, 12);
    put(u32, &head, 4, 16 + groups * 12);
    put(u32, &head, 12, groups);
    try map.appendSlice(gpa, &head);
    for (0..groups) |_| { // each of 32 768 characters from U+10000 to glyph 1 on
        var g: [12]u8 = undefined;
        put(u32, &g, 0, 0x10000);
        put(u32, &g, 4, 0x10000 + 0x7fff);
        put(u32, &g, 8, 1);
        try map.appendSlice(gpa, &g);
    }
    var f: Font = try .parse(fixture, 0);
    f.cmap = (try pickCmap(map.items)).?;
    var set = try wholeSet(&f);
    defer set.deinit(gpa);
    try testing.expectError(error.Malformed, subset(gpa, &f, &set, .{ .cmap = true }));
}

test "desubroutinize: a global subroutine calls the local one of each glyph's own font dict" {
    const gpa = testing.allocator;
    // tools/make_fixtures.py: glyphs 8 (font dict 0) and 11 (font dict 1) call
    // global 2, which calls local 0 of the calling glyph's dict: two lines of a
    // triangle in dict 0, nothing in dict 1
    const tri = [_]u8{ 139, 247, 192, 5, 247, 192, 251, 192, 5 };
    const eight = [_]u8{ 219, 139, 21 } ++ tri ++ tri ++ [_]u8{14};
    const eleven = [_]u8{ 247, 2, 139, 21, 139, 247, 92, 5, 247, 92, 139, 5, 14 };
    for ([_][]const u21{ &.{ 0x4e08, 0x4e0b }, &.{ 0x4e0b, 0x4e08 } }) |text| {
        for ([_]bool{ true, false }) |hinting| {
            const out = try subsetText(fixture_cid, text, .{ .hinting = hinting, .desubroutinize = true });
            defer gpa.free(out);
            const f: Font = try .parse(out, 0);
            const c: cff.Cff = try .parse(f.cff.?);
            for (text, 1..) |cp, new| try testing.expectEqualSlices(u8, if (cp == 0x4e08) &eight else &eleven, try c.charstrings.get(new));
        }
    }
}

test "sweep: a visit and a component cost one step each" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var set: GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    for (1..4) |g| _ = try set.add(gpa, @intCast(g));
    const glyphs = try arena.alloc(VarGlyph, 4);
    for (glyphs[0..3], 0..) |*g, i| {
        const c: Comp = .{ .flags = flag_args_xy | flag_scale, .glyph = @intCast(i + 1), .args = .{ 0, 0 }, .transform = &.{ 0x40, 0 } };
        g.* = .{ .kind = .composite, .contours = -1, .comps = try arena.dupe(Comp, &.{ c, c }), .pts = &.{ 0, 0, 0, 0 } };
    }
    glyphs[3] = .{};
    // the empty glyph 1; above it 3 + 2 * 1, 3 + 2 * 5, 3 + 2 * 13
    for ([_]u64{ 29, 28 }, [_]bool{ true, false }) |steps, ok| {
        var budget = steps;
        glyphs[0].box = null;
        var boxes: VarBoxes = .{ .glyphs = glyphs, .all = &set, .arena = arena, .budget = &budget };
        if (ok) {
            _ = try boxes.box(0, 0);
            try testing.expectEqual(0, budget);
        } else try testing.expectError(error.Malformed, boxes.box(0, 0));
    }
}

test "sweep: format 12 groups may name 0x110000 characters together, not one more" {
    const gpa = testing.allocator;
    const cases = [_]struct { groups: []const [2]u32, ok: bool }{
        .{ .groups = &.{.{ 0, 0x10ffff }}, .ok = true },
        .{ .groups = &.{ .{ 0, 0x10ffff }, .{ 0x41, 0x41 } }, .ok = false },
        // a group that ends past U+10FFFF counts up to it
        .{ .groups = &.{ .{ 0, 0x10feff }, .{ 0x10ff00, 0xffffffff } }, .ok = true },
        .{ .groups = &.{ .{ 0, 0x10feff }, .{ 0x10feff, 0xffffffff } }, .ok = false },
    };
    for (cases) |case| {
        var map: std.ArrayList(u8) = .empty;
        defer map.deinit(gpa);
        try map.appendSlice(gpa, &.{ 0, 0, 0, 1, 0, 3, 0, 10, 0, 0, 0, 12 });
        var head: [16]u8 = @splat(0);
        put(u16, &head, 0, 12);
        put(u32, &head, 4, @intCast(16 + case.groups.len * 12));
        put(u32, &head, 12, @intCast(case.groups.len));
        try map.appendSlice(gpa, &head);
        for (case.groups) |g| {
            var r: [12]u8 = undefined;
            put(u32, &r, 0, g[0]);
            put(u32, &r, 4, g[1]);
            put(u32, &r, 8, 1);
            try map.appendSlice(gpa, &r);
        }
        var f: Font = try .parse(fixture, 0);
        f.cmap = (try pickCmap(map.items)).?;
        var set = try wholeSet(&f);
        defer set.deinit(gpa);
        const got = subset(gpa, &f, &set, .{ .cmap = true });
        if (case.ok) gpa.free(try got) else try testing.expectError(error.Malformed, got);
    }
}

test "a collection's face index far past the file is refused, on 32 bits too" {
    const ttc = [_]u8{ 't', 't', 'c', 'f', 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff };
    for ([_]u32{ 0x4000_0000, 0x3fff_fffd, 0xffff_fffe }) |index| try testing.expectError(error.Malformed, Font.parse(&ttc, index));
}
