// SPDX-License-Identifier: MIT

//! Pair kerning of a run of glyphs, as OpenType lays it down: the lookups of
//! the `kern` feature of one script and language of `GPOS`, in the order of
//! the lookup list; of each, the pair subtables (type 2, formats 1 and 2)
//! and single ones (type 1), behind extension subtables too, the first that
//! covers the glyphs winning;
//! glyphs the lookup's flag ignores (by the classes of `GDEF`) stepped over.
//! Without a `kern` feature in `GPOS`, the old `kern` table, format 0.
//!
//! What a pair adjusts is the advance width only: placements, the vertical
//! direction and contextual positioning under `kern` are not read
//! (SPEC, "Kerning").

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const layout = @import("layout.zig");
const variation = @import("var.zig");
const root = @import("root.zig");
const limit = @import("limit.zig");

const at = layout.at;
const from = layout.from;
const bytes = layout.bytes;
const link = layout.link;
const need = layout.need;

/// Pair subtables one `Kerning` holds; a real font has a few dozen at most.
/// A lookup with none is dropped, so it bounds the lookups too, and with them
/// what a glyph can cost: at most this many passes over it and this many
/// subtable searches.
pub const max_subtables = 1024;
/// Regions one variation delta of a kerning value may read; more is
/// `Malformed`. Real fonts have some tens.
pub const max_var_regions = 1024;
/// Lookups times the regions of the largest item times the axes: what one pair
/// of glyphs may cost in variation deltas (each lookup applies one pair). More
/// is `Malformed`. A font of 13 axes, 4 kerning lookups and 500 regions has
/// 26 000.
pub const max_pair_cost = 1 << 16;

/// Glyphs read and subtables tried by this thread's walks. Counted by test
/// builds only.
pub threadlocal var test_steps: usize = 0;

fn countStep() void {
    if (builtin.is_test) test_steps += 1;
}

pub const Options = struct {
    /// OpenType script tag. A font without it answers from `DFLT`, then
    /// `latn`.
    script: [4]u8 = "latn".*,
    /// Language system tag (`"TRK "`); null, or one the script lacks, is the
    /// script's default.
    language: ?[4]u8 = null,
    /// The most memory `init` may hold (`root.Options.max_working_memory`).
    max_working_memory: usize = root.default_max_working_memory,
    /// The instance of a variable font, as `subset`'s `Options.axes`: values
    /// are the ones at that location, the default location when empty.
    axes: []const variation.AxisValue = &.{},
};

pub const InitError = root.Error || Allocator.Error || error{InvalidAxis};

const Pairs = struct {
    d: []const u8,
    format: u16,
    cov: layout.Coverage,
    vf1: u16,
    vf2: u16,
    class1: layout.ClassDef = .{},
    class2: layout.ClassDef = .{},
    class1_count: u16 = 0,
    class2_count: u16 = 0,
};

const Lookup = struct {
    /// Single positioning (type 1): an adjustment of one glyph.
    single: bool,
    flag: u16,
    /// The mark filtering set's coverage, for flag 0x10.
    marks: ?layout.Coverage = null,
    subtables: []const Pairs,
};

/// The kerning of one font, script, language and instance. It borrows the
/// font's bytes.
pub const Kerning = struct {
    arena: std.heap.ArenaAllocator,
    lookups: []const Lookup = &.{},
    glyph_classes: layout.ClassDef = .{},
    attach_classes: layout.ClassDef = .{},
    /// Format 0 subtables of the `kern` table, used when `GPOS` has no
    /// `kern` feature.
    old: []const OldTable = &.{},
    /// For the deltas of variation indices; null for a static font.
    store: ?variation.Ivs = null,
    location: variation.Location = undefined,
    variable: bool = false,

    const OldTable = struct { pairs: []const u8, override: bool };

    pub fn init(gpa: Allocator, font: *const root.Font, opts: Options) InitError!Kerning {
        var held: limit.Limit = .{ .child = gpa, .left = opts.max_working_memory };
        var k = initWithin(held.allocator(), font, opts) catch |e| return if (held.hit) error.Malformed else e;
        // `held` ends here; what it handed out is `gpa`'s
        k.arena.child_allocator = gpa;
        return k;
    }

    fn initWithin(gpa: Allocator, font: *const root.Font, opts: Options) InitError!Kerning {
        var k: Kerning = .{ .arena = .init(gpa) };
        errdefer k.arena.deinit();
        const arena = k.arena.allocator();
        if (font.variation) |*v| {
            k.location = try v.location(arena, opts.axes);
            k.variable = true;
        } else if (opts.axes.len != 0) return error.InvalidAxis;

        const gpos = try font.directory.find("GPOS");
        const has_feature = if (gpos) |t| try k.readGpos(arena, font, t, opts) else false;
        if (!has_feature) if (try font.directory.find("kern")) |t| {
            k.old = try readOld(arena, t);
        };
        return k;
    }

    pub fn deinit(k: *Kerning) void {
        k.arena.deinit();
        k.* = undefined;
    }

    /// Whether any pair of the font could be adjusted.
    pub fn isEmpty(k: *const Kerning) bool {
        return k.lookups.len == 0 and k.old.len == 0;
    }

    /// `GPOS`; false when the script and language have no `kern` feature.
    fn readGpos(k: *Kerning, arena: Allocator, font: *const root.Font, t: []const u8, opts: Options) InitError!bool {
        var cx: layout.Cx = .{ .arena = arena, .opts = .{ .location = if (k.variable) &k.location else null } };
        const header = try layout.Header.read(&cx, t, false);
        const script = find: {
            for ([_][4]u8{ opts.script, "DFLT".*, "latn".* }) |tag| for (header.scripts.items) |*s| {
                if (std.mem.eql(u8, &s.tag, &tag)) break :find s;
            };
            return false;
        };
        const lang = find: {
            if (opts.language) |tag| for (script.langs.items) |*l| {
                if (std.mem.eql(u8, &l.tag, &tag)) break :find l;
            };
            break :find &(script.default orelse return false);
        };

        const count = try layout.lookupCount(header.list);
        var wanted: std.DynamicBitSetUnmanaged = try .initEmpty(arena, count);
        var has_feature = false;
        const required: []const u16 = if (lang.req == 0xffff) &.{} else &.{lang.req};
        for ([_][]const u16{ required, lang.features.items }) |indices| for (indices) |fi| {
            const f = header.features.items[fi];
            if (!std.mem.eql(u8, &f.tag, "kern")) continue;
            has_feature = true;
            try cx.step(f.lookups.items.len);
            // A variation's alternate feature has its lookups checked here.
            for (f.lookups.items) |li| {
                if (li >= count) return error.Malformed;
                wanted.set(li);
            }
        };
        if (!has_feature) return false;

        var gdef: []const u8 = &.{};
        var mark_sets: ?[]const u8 = null;
        if (try font.directory.find("GDEF")) |d| {
            gdef = d;
            if (try at(u16, d, 0) != 1) return error.Malformed;
            k.glyph_classes = try layout.ClassDef.read(&cx, try link(d, 4));
            k.attach_classes = try layout.ClassDef.read(&cx, try link(d, 10));
            const minor = try at(u16, d, 2);
            if (minor >= 2) mark_sets = try link(d, 12);
            if (k.variable) {
                k.store = try layout.gdefStore(d, k.location.coords.len);
                if (k.store) |s| if (s.most_region_indices > max_var_regions) return error.Malformed;
            }
        }

        var lookups: std.ArrayList(Lookup) = .empty;
        var held: usize = 0;
        var it = wanted.iterator(.{});
        while (it.next()) |li| {
            const src = try layout.Lookup.read(&cx, header.list.?, li, false);
            // A lookup without subtables adjusts nothing and `held` would
            // not count it, yet every run would be walked for it.
            if (src.count == 0) continue;
            if (src.kind != 1 and src.kind != 2) continue;
            held += src.count;
            if (held > max_subtables) return error.Malformed;
            var l: Lookup = .{ .single = src.kind == 1, .flag = src.flag, .subtables = &.{} };
            if (src.mark_set) |set| {
                const sets = mark_sets orelse return error.Malformed;
                if (set >= try at(u16, sets, 2)) return error.Malformed;
                const off = try at(u32, sets, 4 + @as(usize, set) * 4);
                l.marks = try layout.Coverage.readSet(&cx, try from(sets, off));
            }
            const subtables = try arena.alloc(Pairs, src.count);
            for (subtables, 0..) |*p, i| {
                const d = try src.subtable(i);
                p.* = if (l.single) try readSingle(&cx, d) else try readPairs(&cx, d);
            }
            l.subtables = subtables;
            try lookups.append(arena, l);
        }
        if (k.store) |s| {
            const regions = lookups.items.len * @as(u64, s.most_region_indices);
            if (regions * @max(1, k.location.coords.len) > max_pair_cost) return error.Malformed;
        }
        k.lookups = lookups.items;
        return true;
    }

    /// A type 1 subtable, in the fields of a pair one.
    fn readSingle(cx: *layout.Cx, d: []const u8) layout.Error!Pairs {
        var p: Pairs = .{
            .d = d,
            .format = try at(u16, d, 0),
            .cov = undefined,
            .vf1 = try at(u16, d, 4),
            .vf2 = 0,
        };
        p.cov = try layout.Coverage.readAs(cx, try need(d, 2), p.format == 1);
        try layout.checkValueFormat(p.vf1);
        if (p.format != 1 and p.format != 2) return error.Malformed;
        return p;
    }

    fn readPairs(cx: *layout.Cx, d: []const u8) layout.Error!Pairs {
        var p: Pairs = .{
            .d = d,
            .format = try at(u16, d, 0),
            .cov = undefined,
            .vf1 = try at(u16, d, 4),
            .vf2 = try at(u16, d, 6),
        };
        p.cov = try layout.Coverage.readAs(cx, try need(d, 2), p.format == 2);
        try layout.checkValueFormat(p.vf1);
        try layout.checkValueFormat(p.vf2);
        switch (p.format) {
            1 => {},
            2 => {
                p.class1 = try layout.ClassDef.read(cx, try link(d, 8));
                p.class2 = try layout.ClassDef.read(cx, try link(d, 10));
                p.class1_count = try at(u16, d, 12);
                p.class2_count = try at(u16, d, 14);
                const rec = layout.valueSize(p.vf1) + layout.valueSize(p.vf2);
                _ = try bytes(d, 16, try layout.product(p.class1_count, p.class2_count, rec));
            },
            else => return error.Malformed,
        }
        return p;
    }

    fn readOld(arena: Allocator, t: []const u8) InitError![]const OldTable {
        // Version 0 (OpenType); Apple's version 1.0 table is not read.
        if (try at(u16, t, 0) != 0) return &.{};
        const n = try at(u16, t, 2);
        var out: std.ArrayList(OldTable) = .empty;
        var pos: usize = 4;
        for (0..n) |_| {
            if (pos >= t.len) break;
            const length = try at(u16, t, pos + 2);
            const coverage = try at(u16, t, pos + 4);
            // Horizontal kerning values only (not minima, not cross-stream).
            if (coverage >> 8 == 0 and coverage & 0b111 == 1) {
                const pairs = try at(u16, t, pos + 6);
                // By the count, not the 16-bit length, which a long table overflows.
                try out.append(arena, .{ .pairs = try bytes(t, pos + 14, @as(usize, pairs) * 6), .override = coverage & 8 != 0 });
                if (out.items.len > max_subtables) return error.Malformed;
            }
            if (length < 6) break;
            pos += length;
        }
        return out.items;
    }

    /// Writes into `out[i]` what kerning adds to the advance of `glyphs[i]`,
    /// in font units; 0 for most. `glyphs` are the font's glyph ids in the
    /// order of the text (left to right); `out` is as long.
    pub fn adjust(k: *const Kerning, glyphs: []const u16, out: []i32) error{Malformed}!void {
        std.debug.assert(out.len == glyphs.len);
        @memset(out, 0);
        // Nothing here allocates: the readers' one error is a bad table.
        k.walk(Slice{ .glyphs = glyphs }, PerGlyph{ .out = out }) catch return error.Malformed;
    }

    /// The sum of what `adjust` would write, for a width, without a buffer.
    /// `glyphs` is a value with `next() ?u16` that a copy restarts from the
    /// same place (it is read once per lookup).
    pub fn total(k: *const Kerning, glyphs: anytype) error{Malformed}!i64 {
        var sum: i64 = 0;
        k.walk(glyphs, Sum{ .sum = &sum }) catch return error.Malformed;
        return sum;
    }

    const Slice = struct {
        glyphs: []const u16,
        i: usize = 0,

        fn next(s: *Slice) ?u16 {
            if (s.i == s.glyphs.len) return null;
            defer s.i += 1;
            return s.glyphs[s.i];
        }
    };

    const PerGlyph = struct {
        out: []i32,

        fn add(s: PerGlyph, i: usize, v: i32) void {
            s.out[i] +|= v;
        }
    };

    const Sum = struct {
        sum: *i64,

        fn add(s: Sum, _: usize, v: i32) void {
            s.sum.* +|= v;
        }
    };

    /// A glyph and its place in the run.
    const At = struct { g: u16, i: usize };

    fn Cursor(comptime S: type) type {
        return struct {
            source: S,
            i: usize = 0,

            /// The next glyph the lookup does not ignore.
            fn next(c: *@This(), k: *const Kerning, l: ?*const Lookup) ?At {
                while (c.source.next()) |g| {
                    defer c.i += 1;
                    countStep();
                    if (l == null or !k.ignored(l.?, g)) return .{ .g = g, .i = c.i };
                }
                return null;
            }
        };
    }

    fn walk(k: *const Kerning, glyphs: anytype, sink: anytype) layout.Error!void {
        for (k.lookups) |*l| {
            var c: Cursor(@TypeOf(glyphs)) = .{ .source = glyphs };
            if (l.single) {
                while (c.next(k, l)) |a| for (l.subtables) |*p| {
                    countStep();
                    const index = p.cov.index(a.g) orelse continue;
                    var v: i32 = 0;
                    if (p.format == 1) {
                        try k.add(&v, p.d, 6, p.vf1);
                    } else {
                        if (index >= try at(u16, p.d, 6)) return error.Malformed;
                        try k.add(&v, p.d, 8 + @as(usize, index) * layout.valueSize(p.vf1), p.vf1);
                    }
                    sink.add(a.i, v);
                    break;
                };
                continue;
            }
            var first = c.next(k, l);
            while (first) |a| {
                const b = c.next(k, l) orelse break;
                first = b;
                for (l.subtables) |*p| {
                    countStep();
                    var va: i32 = 0;
                    var vb: i32 = 0;
                    if (!try k.apply(p, a.g, b.g, &va, &vb)) continue;
                    sink.add(a.i, va);
                    sink.add(b.i, vb);
                    // A pair that positions both glyphs uses up the second.
                    if (p.vf2 != 0) first = c.next(k, l);
                    break;
                }
            }
        }
        if (k.old.len == 0) return;
        var c: Cursor(@TypeOf(glyphs)) = .{ .source = glyphs };
        var first = c.next(k, null) orelse return;
        while (c.next(k, null)) |b| : (first = b) {
            const key = @as(u32, first.g) << 16 | b.g;
            var sum: i32 = 0;
            for (k.old) |table| if (oldValue(table.pairs, key)) |v| {
                sum = if (table.override) v else sum +| v;
            };
            sink.add(first.i, sum);
        }
    }

    /// The `lookupFlag`'s glyphs, by `GDEF`'s classes.
    fn ignored(k: *const Kerning, l: *const Lookup, g: u16) bool {
        return switch (k.glyph_classes.class(g)) {
            1 => l.flag & 0x2 != 0,
            2 => l.flag & 0x4 != 0,
            3 => l.flag & 0x8 != 0 or
                (if (l.marks) |m| m.index(g) == null else l.flag & 0xff00 != 0 and k.attach_classes.class(g) != l.flag >> 8),
            else => false,
        };
    }

    /// Whether the subtable covers the pair; its values are added.
    fn apply(k: *const Kerning, p: *const Pairs, first: u16, second: u16, a: *i32, b: *i32) layout.Error!bool {
        const index = p.cov.index(first) orelse return false;
        const s1 = layout.valueSize(p.vf1);
        const rec = s1 + layout.valueSize(p.vf2);
        if (p.format == 1) {
            if (index >= try at(u16, p.d, 8)) return error.Malformed;
            const set = try need(p.d, 10 + @as(usize, index) * 2);
            var lo: usize = 0;
            var hi: usize = try at(u16, set, 0);
            while (lo < hi) {
                const mid = (lo + hi) / 2;
                const off = 2 + mid * (2 + rec);
                const g = try at(u16, set, off);
                if (g < second) {
                    lo = mid + 1;
                } else if (g > second) {
                    hi = mid;
                } else {
                    try k.add(a, set, off + 2, p.vf1);
                    try k.add(b, set, off + 2 + s1, p.vf2);
                    return true;
                }
            }
            return false;
        }
        const c1 = p.class1.class(first);
        const c2 = p.class2.class(second);
        if (c1 >= p.class1_count or c2 >= p.class2_count) return false;
        const off = 16 + (@as(usize, c1) * p.class2_count + c2) * rec;
        try k.add(a, p.d, off, p.vf1);
        try k.add(b, p.d, off + s1, p.vf2);
        return true;
    }

    /// The x advance of the value record at `off`, with its variation delta.
    fn add(k: *const Kerning, to: *i32, table: []const u8, off: usize, format: u16) layout.Error!void {
        if (format & 0x4 != 0) to.* +|= try at(i16, table, off + layout.valueSize(format & 0x3));
        const store = k.store orelse return;
        if (format & 0x40 == 0) return;
        const link_at = off + layout.valueSize(format & 0x3f);
        const device = try link(table, link_at) orelse return;
        if (try at(u16, device, 4) != 0x8000) return; // a pixel-size table
        var scratch: [64]f64 = undefined;
        if (k.location.coords.len > scratch.len) return error.Malformed;
        const delta = store.delta(try at(u16, device, 0), try at(u16, device, 2), &k.location, &scratch) catch return error.Malformed;
        to.* +|= std.math.lossyCast(i32, variation.otRound(delta));
    }

    fn oldValue(pairs: []const u8, key: u32) ?i16 {
        var lo: usize = 0;
        var hi = pairs.len / 6;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            const here = std.mem.readInt(u32, pairs[mid * 6 ..][0..4], .big);
            if (here < key) {
                lo = mid + 1;
            } else if (here > key) {
                hi = mid;
            } else return std.mem.readInt(i16, pairs[mid * 6 + 4 ..][0..2], .big);
        }
        return null;
    }
};
