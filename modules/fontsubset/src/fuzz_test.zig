// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`FONTSUBSET_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `fontsubset-damaged`).
//!
//! One of the fixture fonts (TrueType, name-keyed CFF with 1300 subroutines,
//! CID-keyed CFF with three font dicts, TrueType with GSUB, GPOS and GDEF of
//! every lookup type, half of its damage in those tables) with some bytes
//! changed, some offsets and counts replaced by values at their limits, or its
//! end cut off; the subset made for PDF or as a web font. Properties:
//!   - reading answers an `Error` or a font, never a crash;
//!   - any character and any glyph id can be asked for;
//!   - a subset is refused or is a font again: with every glyph asked for in
//!     its place, its advance kept, its sums right, and no more outline bytes
//!     than the source has (plus padding; a CFF one at most twice the source's
//!     and its new header); a CFF subset is CID-keyed and adds no glyphs;
//!   - a web font maps each character asked for to the glyph's new id; a
//!     subset for PDF has no map and no layout tables (its glyphs are the
//!     set's and their components: no closure);
//!   - a subset of the whole subset is the same file;
//!   - a web font packed as WOFF 1.0 unpacks to the same font file, as WOFF
//!     2.0 to the same tables and the same outlines (`woff_test.zig`'s
//!     decoder), or both refuse it as the font file does;
//!   - the variable fixture (half of its damage in fvar, gvar, avar, cvar,
//!     MVAR and HVAR) pinned at no axis, a named instance, values in, at and
//!     past each axis's ends, or an axis it does not have (refused by name):
//!     the instance is refused as damaged or is a static font, every glyph
//!     asked for in its place, and its subset again is the same file;
//!   - the variable layout fixture (GSUB with `FeatureVariations`, GDEF with
//!     an item variation store, variable anchors and values), a third of its
//!     damage in the `FeatureVariations`, a third in the variation store,
//!     pinned as the variable fixture: its instance's layout tables are
//!     refused as damaged or kept;
//!   - any font's web subset with the caller's features (the default list,
//!     all, or a random list, unknown tags too) and scripts (all, or a random
//!     list of scripts and languages): with no feature kept, the closure adds
//!     no glyph.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fs = @import("root.zig");
const cff = @import("cff.zig");
const woff_back = @import("woff_test.zig");
const fuzz_driver = testkit.fuzz.driver;

const fixtures = [_][]const u8{
    @embedFile("testdata/fixture.ttf"),
    @embedFile("testdata/fixture_cff.otf"),
    @embedFile("testdata/fixture_cid.otf"),
    @embedFile("testdata/fixture_layout.ttf"),
    @embedFile("testdata/fixture_var.ttf"),
    @embedFile("testdata/fixture_layout_var.ttf"),
};
const longest = @max(fixtures[0].len, fixtures[1].len, fixtures[2].len, fixtures[3].len, fixtures[4].len, fixtures[5].len);

/// Where variation table `k` of the variable fixture lies.
fn varTable(k: usize) struct { usize, usize } {
    const f = fixtures[4];
    const names = [_]*const [4]u8{ "fvar", "gvar", "avar", "cvar", "MVAR", "HVAR" };
    for (0..std.mem.readInt(u16, f[4..6], .big)) |i| {
        const rec = f[12 + i * 16 ..][0..16];
        if (std.mem.eql(u8, rec[0..4], names[k])) return .{ std.mem.readInt(u32, rec[8..12], .big), std.mem.readInt(u32, rec[12..16], .big) };
    }
    unreachable;
}

/// Where table `tag` of fixture `which` lies.
fn tableRange(which: usize, tag: *const [4]u8) struct { usize, usize } {
    const f = fixtures[which];
    for (0..std.mem.readInt(u16, f[4..6], .big)) |i| {
        const rec = f[12 + i * 16 ..][0..16];
        if (std.mem.eql(u8, rec[0..4], tag)) {
            const off = std.mem.readInt(u32, rec[8..12], .big);
            return .{ off, off + std.mem.readInt(u32, rec[12..16], .big) };
        }
    }
    unreachable;
}

/// Where the variable layout fixture's `FeatureVariations` (`k` 0, from its
/// offset in GSUB to the table's end) or GDEF's item variation store (1) lie.
fn layoutVarRange(k: usize) struct { usize, usize } {
    const f = fixtures[5];
    const lo, const hi = tableRange(5, if (k == 0) "GSUB" else "GDEF");
    const field: usize = if (k == 0) 10 else 14;
    return .{ lo + std.mem.readInt(u32, f[lo + field ..][0..4], .big), hi };
}

/// Where layout fixture `which`'s GDEF, GPOS and GSUB lie (they are written
/// together, in this order).
fn layoutRange(which: usize) struct { usize, usize } {
    const f = fixtures[which];
    var lo: usize = f.len;
    var hi: usize = 0;
    for (0..std.mem.readInt(u16, f[4..6], .big)) |i| {
        const rec = f[12 + i * 16 ..][0..16];
        if (!std.mem.eql(u8, rec[0..4], "GDEF") and !std.mem.eql(u8, rec[0..4], "GPOS") and !std.mem.eql(u8, rec[0..4], "GSUB")) continue;
        const off = std.mem.readInt(u32, rec[8..12], .big);
        lo = @min(lo, off);
        hi = @max(hi, off + std.mem.readInt(u32, rec[12..16], .big));
    }
    return .{ lo, hi };
}

const Label = enum { refused, parsed, cff_parsed, no_cmap, found, not_found, subset_refused, seac_refused, subset_made, cff_subset_made, web_font, components_added, woff_made, woff2_made, layout_damaged, layout_kept, layout_refused, var_damaged, var_parsed, var_named, var_values, axis_refused, var_refused, var_instanced, feature_variations_damaged, store_damaged, layout_var_refused, layout_var_kept, features_chosen, no_features, scripts_chosen, cff_dehinted, cff_desubroutinized };

const feature_pool = [_][4]u8{ "liga".*, "kern".*, "mark".*, "mkmk".*, "rvrn".*, "locl".*, "calt".*, "curs".*, "rlig".*, "init".*, "zzzz".* };
const script_pool = [_]fs.LayoutScript{
    .{ .tag = "latn".* },                   .{ .tag = "arab".* },
    .{ .tag = "DFLT".* },                   .{ .tag = "latn".*, .lang = "TRK ".* },
    .{ .tag = "latn".*, .lang = "dflt".* }, .{ .tag = "cyrl".* },
    .{ .tag = "latn".*, .lang = "ROM ".* },
};

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

pub fn fuzzDamaged(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const which = src.index(fixtures.len);
    const fixture = fixtures[which];
    var whole: [longest]u8 = undefined;
    const buf = whole[0..fixture.len];
    @memcpy(buf, fixture);
    const edges = [_]u16{ 0, 1, 0x7fff, 0x8000, 0xfffe, 0xffff, 0x20, 0x100 };
    const in_layout = (which == 3 or which == 5) and src.index(2) == 0;
    if (in_layout) mark(.layout_damaged);
    const in_var = which == 4 and src.index(2) == 0;
    if (in_var) mark(.var_damaged);
    // the variable layout fixture: a third of the damage in its
    // FeatureVariations, a third in its variation store
    const lo, const hi = if (in_layout and which == 5) switch (src.index(3)) {
        0 => blk: {
            mark(.feature_variations_damaged);
            break :blk layoutVarRange(0);
        },
        1 => blk: {
            mark(.store_damaged);
            break :blk layoutVarRange(1);
        },
        else => layoutRange(5),
    } else layoutRange(3);
    for (0..src.index(6)) |_| {
        const off = if (in_layout) lo + src.index(hi - lo - 1) else if (in_var) blk: {
            const at, const len = varTable(src.index(6));
            break :blk at + src.index(len - 1);
        } else src.index(buf.len - 1);
        switch (src.index(3)) {
            0 => buf[off] = src.value(u8),
            1 => buf[off] ^= @as(u8, 1) << @intCast(src.index(8)),
            else => std.mem.writeInt(u16, buf[off & ~@as(usize, 1) ..][0..2], edges[src.index(edges.len)], .big),
        }
    }
    const data: []const u8 = if (src.index(8) == 0) buf[0..src.index(buf.len)] else buf;

    const f = fs.Font.parse(data, 0) catch return mark(.refused);
    mark(.parsed);
    if (f.outlines == .cff) mark(.cff_parsed);
    if (f.cmap == null) mark(.no_cmap);
    var name: [63]u8 = undefined;
    _ = f.postscriptName(&name);

    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    const near = [_]u21{ 0x20, 0x41, 0x61, 0xb4, 0xc1, 0xbd, 0x1f9, 0x300, 0x391, 0x410, 0x628, 0x2200, 0x4e00, 0x1f5ff, 0x10ffff, 0x2d0, 0x1d00 };
    for (0..src.index(12)) |_| {
        const cp: u21 = @intCast(@min(0x10ffff, @as(u32, near[src.index(near.len)]) + @as(u32, @intCast(src.index(12)))));
        if (f.glyph(cp)) |g| {
            mark(.found);
            if (g == 0 or g >= f.glyph_count) return error.GlyphNotInTheFont;
            _ = try set.add(gpa, g);
        } else mark(.not_found);
    }
    _ = f.advance(src.value(u16));

    var opts: fs.Options = .{ .hinting = src.index(2) == 0, .ignore_embedding = src.index(4) != 0, .cmap = src.index(3) == 0, .desubroutinize = src.index(3) == 0 };
    if (opts.cmap) opts.flavor = switch (src.index(4)) {
        0 => .woff,
        1 => .woff2,
        else => .sfnt,
    };
    if (opts.flavor == .woff2) opts.woff2_hmtx = src.index(2) == 0;
    // the caller's features and scripts
    var features: [feature_pool.len][4]u8 = undefined;
    var scripts: [script_pool.len]fs.LayoutScript = undefined;
    switch (src.index(4)) {
        0 => {},
        1 => opts.layout_features = .all,
        else => {
            const n = src.index(4);
            for (features[0..n]) |*t| t.* = feature_pool[src.index(feature_pool.len)];
            opts.layout_features = .{ .only = features[0..n] };
            if (n == 0) mark(.no_features) else mark(.features_chosen);
        },
    }
    if (src.index(3) == 0) {
        const n = src.index(4);
        for (scripts[0..n]) |*x| x.* = script_pool[src.index(script_pool.len)];
        opts.layout_scripts = .{ .only = scripts[0..n] };
        mark(.scripts_chosen);
    }
    // a variable font: where to pin it
    var axes: [256]fs.AxisValue = undefined;
    var unknown_axis = false;
    if (f.variation != null) {
        mark(.var_parsed);
        const n = f.axisCount();
        if (n > axes.len) return error.TooManyAxes; // the fixture's 2400 bytes hold fewer
        switch (src.index(4)) {
            0 => {},
            1 => if (f.namedInstanceCount() > 0) {
                opts.axes = f.namedInstance(@intCast(src.index(f.namedInstanceCount())), &axes).?.axes;
                mark(.var_named);
            },
            2 => {
                for (axes[0..n], 0..) |*v, i| {
                    const a = f.axis(@intCast(i)).?;
                    const frac = @as(f64, @floatFromInt(src.index(1001))) / 1000;
                    v.* = .{ .tag = a.tag, .value = switch (src.index(5)) {
                        0 => a.min - 1,
                        1 => a.max + 1,
                        2 => a.default,
                        else => a.min + (a.max - a.min) * frac,
                    } };
                }
                opts.axes = axes[0..src.index(n + 1)];
                mark(.var_values);
            },
            else => {
                axes[0] = .{ .tag = "XXXX".*, .value = 1 };
                opts.axes = axes[0..1];
                unknown_axis = true;
            },
        }
    }
    const packed_out = fs.subset(gpa, &f, &set, opts) catch |err| switch (err) {
        error.OutOfMemory, error.NoSuchGlyph => return err,
        error.InvalidAxis => {
            if (!unknown_axis) return err;
            return mark(.axis_refused);
        },
        error.SeacGlyph => return mark(.seac_refused),
        error.Malformed => {
            if (which == 5 and in_layout) mark(.layout_var_refused);
            if (f.variation != null) return mark(.var_refused);
            // a damaged GSUB, GPOS or GDEF refuses the web font, not the font for PDF
            if (opts.cmap and f.directory.find("GSUB") catch null != null) {
                var pdf_opts = opts;
                pdf_opts.cmap = false;
                pdf_opts.flavor = .sfnt;
                var plain_opts = opts;
                plain_opts.layout = false;
                plain_opts.flavor = .sfnt;
                if (fs.subset(gpa, &f, &set, pdf_opts)) |pdf| {
                    gpa.free(pdf);
                    if (fs.subset(gpa, &f, &set, plain_opts)) |plain| {
                        gpa.free(plain);
                        return mark(.layout_refused);
                    } else |_| {}
                } else |_| {}
            }
            // the font file was made; only WOFF 2.0's transform refuses what it carries
            if (opts.flavor != .woff2) return mark(.subset_refused);
            var plain_opts = opts;
            plain_opts.flavor = .sfnt;
            // (rare from random damage: the unit tests refuse each such outline)
            const plain = fs.subset(gpa, &f, &set, plain_opts) catch return mark(.subset_refused);
            gpa.free(plain);
            return;
        },
        else => return mark(.subset_refused),
    };
    defer gpa.free(packed_out);
    if (unknown_axis) return error.UnknownAxisTaken;
    const instanced = f.variation != null;
    // a packed web font: unpacked, and compared with the font file
    const out = switch (opts.flavor) {
        .sfnt => packed_out,
        .woff => try woff_back.decodeWoff1(gpa, packed_out),
        .woff2 => try woff_back.decodeWoff2(gpa, packed_out),
    };
    defer if (opts.flavor != .sfnt) gpa.free(out);
    if (opts.flavor != .sfnt) {
        var plain_opts = opts;
        plain_opts.flavor = .sfnt;
        const plain = try fs.subset(gpa, &f, &set, plain_opts);
        defer gpa.free(plain);
        if (opts.flavor == .woff) {
            mark(.woff_made);
            if (!std.mem.eql(u8, plain, out)) return error.WoffNotTheFontFile;
        } else {
            mark(.woff2_made);
            try woff_back.expectSameFont(gpa, plain, out);
        }
    }
    mark(.subset_made);
    const s = try fs.Font.parse(out, 0);
    if (s.variation != null) return error.StillVariable;
    if (instanced) mark(.var_instanced);
    if (s.outlines != f.outlines) return error.OutlinesChanged;
    if (s.glyph_count < set.glyphs().len) return error.GlyphsLost;
    if (s.glyph_count > set.glyphs().len) mark(.components_added);
    // an instance's outlines are packed anew: at most 5 bytes a point, which
    // a source byte can repeat 256 times
    if (s.glyf.len > (if (instanced) f.glyf.len * 1280 else f.glyf.len) + s.glyph_count) return error.OutlinesGrew;
    const has_layout = s.directory.find("GSUB") catch null != null or s.directory.find("GPOS") catch null != null or s.directory.find("GDEF") catch null != null;
    if (has_layout) mark(.layout_kept);
    if (has_layout and which == 5 and in_layout) mark(.layout_var_kept);
    // no feature kept: no glyph the closure adds
    if (opts.cmap and opts.layout_features == .only and opts.layout_features.only.len == 0) {
        var off_opts = opts;
        off_opts.layout = false;
        off_opts.flavor = .sfnt;
        const off = try fs.subset(gpa, &f, &set, off_opts);
        defer gpa.free(off);
        if ((try fs.Font.parse(off, 0)).glyph_count != s.glyph_count) return error.ClosureWithoutFeatures;
    }
    if (!opts.cmap and has_layout) return error.LayoutInPdfSubset;
    if (f.outlines == .cff) {
        mark(.cff_subset_made);
        if (!opts.hinting) mark(.cff_dehinted);
        if (opts.desubroutinize) mark(.cff_desubroutinized);
        // no fixture of CFF outlines has GSUB: no closure adds glyphs
        if (s.glyph_count != set.glyphs().len) return error.CffGlyphsAdded;
        if (s.cff.?.len > 2 * f.cff.?.len + 256) return error.OutlinesGrew;
        const c: cff.Cff = try .parse(s.cff.?);
        if (!c.cid or c.charstrings.count != s.glyph_count) return error.NotCidKeyed;
    }
    if (opts.cmap) {
        mark(.web_font);
        for (near) |base| for (0..12) |d| {
            const cp: u21 = @intCast(@min(0x10ffff, @as(u32, base) + @as(u32, @intCast(d))));
            const want = if (f.glyph(cp)) |g| set.get(g) else null;
            if (want != s.glyph(cp)) return error.MapWrong;
        };
    } else if (s.cmap != null) return error.MapWithoutOption;
    if (!instanced) for (set.glyphs(), 0..) |old, new| if (f.advance(old) != s.advance(@intCast(new))) return error.AdvanceChanged;
    // WOFF 2.0: the decoder rebuilt glyf and loca, the sum is the file's it was made from
    if (opts.flavor == .woff2) return;
    var sum: u32 = 0;
    for (std.mem.bytesAsSlice([4]u8, out)) |w| sum +%= std.mem.readInt(u32, &w, .big);
    if (sum != 0xb1b0afba) return error.ChecksumWrong;

    var again: fs.GlyphSet = try .init(gpa);
    defer again.deinit(gpa);
    for (0..s.glyph_count) |g| _ = try again.add(gpa, @intCast(g));
    var again_opts = opts;
    again_opts.axes = &.{}; // a static font now
    const twice = try fs.subset(gpa, &s, &again, again_opts);
    defer gpa.free(twice);
    if (!std.mem.eql(u8, packed_out, twice)) return error.SecondSubsetDiffers;
}

fn fuzzDamagedSmith(_: void, smith: *testing.Smith) !void {
    try fuzzDamaged(testing.Smith, smith, testing.allocator);
}

test "fuzz: a damaged font" {
    try testing.fuzz({}, fuzzDamagedSmith, .{});
}

test "fuzz driver: FONTSUBSET_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzDamaged, .{ .prefix = "FONTSUBSET_FUZZ", .name = "fontsubset-damaged" } }});
}

test "fuzz harness: 3000 seeds reach every label" {
    counts = @splat(0);
    for (0..3000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzDamaged(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 3000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
