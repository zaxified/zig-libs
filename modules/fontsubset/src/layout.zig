// SPDX-License-Identifier: MIT

//! GSUB, GPOS and GDEF of a web font subset, as fontTools' subsetter makes
//! them (fontTools 4.61.1, `subset/__init__.py`, its default options):
//!
//!   - only the features of `default_features` are kept (fontTools'
//!     `layout_features` default, the features of HarfBuzz's shapers), all
//!     scripts and language systems;
//!   - `closure` adds every glyph those features' substitutions can make from
//!     the glyphs asked for, through contextual rules too, to a fixed point;
//!   - `subset` keeps of each lookup what touches only kept glyphs, drops the
//!     lookups, features, language systems and (in GPOS) scripts left empty
//!     and the lookups nothing refers to, renumbers classes as fontTools does,
//!     and writes the tables again for the new glyph ids.
//!
//! The tables are read where they lie, every offset and count checked;
//! coverage and class tables must be sorted (OpenType, OTS). A damaged table
//! is `error.Malformed`. Work is bounded (`budget_steps`, `max_nesting`), so a
//! small hostile table cannot make a subset cost much.

const std = @import("std");
const builtin = @import("builtin");
const keyedhash = @import("keyedhash");
const Allocator = std.mem.Allocator;
const Bits = std.DynamicBitSetUnmanaged;
const variation = @import("var.zig");

pub const Error = error{ Malformed, OutOfMemory };
const WriteError = Error || error{Overflow};

/// A glyph the layout tables do not keep, in a map from old to new ids.
pub const none: u16 = 0xffff;

/// fontTools' `layout_features` default (4.61.1): the groups of HarfBuzz's
/// shapers, common, fractions, horizontal, vertical, ltr, rtl, rand, justify,
/// private, east Asian spacing, Arabic, Hangul, Tibetan and Indic.
pub const default_features = [_]*const [4]u8{
    "rvrn", "ccmp", "liga", "locl", "mark", "mkmk", "rlig", "frac", "numr", "dnom", "calt", "clig", "curs",
    "kern", "rclt", "valt", "vert", "vkrn", "vpal", "vrt2", "ltra", "ltrm", "rtla", "rtlm", "rand", "jalt",
    "Harf", "HARF", "Buzz", "BUZZ", "chws", "vchw", "halt", "vhal", "init", "medi", "fina", "isol", "med2",
    "fin2", "fin3", "cswh", "mset", "stch", "ljmo", "vjmo", "tjmo", "abvs", "blws", "abvm", "blwm", "nukt",
    "akhn", "rphf", "rkrf", "pref", "blwf", "half", "abvf", "pstf", "cfar", "vatu", "cjct", "pres", "psts",
    "haln", "dist",
};

/// What a closure and a subset keep, and where.
pub const Options = struct {
    /// Pixel-size device tables and anchor points (fontTools' `hinting`).
    hinting: bool = true,
    /// The most octets `subset` may write of subtables, every pass counted.
    write_limit: usize = std.math.maxInt(usize),
    /// A variable font's instance: `FeatureVariations` applied there and the
    /// GDEF item variation store's deltas added to anchors, value records and
    /// ligature carets, as fontTools' instancer does with every axis pinned.
    /// Null for a static font: variation data is dropped.
    location: ?*const variation.Location = null,
    features: Features = .default,
    scripts: Scripts = .all,
};

/// The features kept (fontTools' `layout_features`).
pub const Features = union(enum) {
    /// `default_features`, fontTools' default list.
    default,
    /// Every feature of the font (fontTools' `*`).
    all,
    /// These tags.
    only: []const [4]u8,
};

/// A script kept (fontTools' `layout_scripts`, `latn` or `latn.TRK`): all its
/// language systems (`lang` null), or those named, `dflt` for its default.
pub const ScriptChoice = struct { tag: [4]u8, lang: ?[4]u8 = null };

pub const Scripts = union(enum) {
    /// Every script (fontTools' default, `*`).
    all,
    only: []const ScriptChoice,
};

/// Steps (coverage entries, class ranges, rules, records) one closure or one
/// subset may take; a real font's subset takes far fewer.
pub const budget_steps: usize = 1 << 26;
/// How deep contextual lookups may call each other in the closure.
pub const max_nesting = 64;
/// Feature indices all language systems of a table may list together, counted
/// each time a script names one: many may name the same list, and each is
/// kept, sorted and written. Real fonts list some thousands.
pub const max_lang_features = 1 << 18;
/// Lookup indices all features of a table may list together, those of the
/// feature variations included: many feature records may name one list, and
/// each is kept, gathered and sorted. Real fonts list some thousands.
pub const max_feature_lookups = 1 << 18;

// ── reading ────────────────────────────────────────────────────────────────

pub fn at(comptime T: type, d: []const u8, off: usize) Error!T {
    const n = @divExact(@bitSizeOf(T), 8);
    if (off > d.len or d.len - off < n) return error.Malformed;
    return std.mem.readInt(T, d[off..][0..n], .big);
}

pub fn from(d: []const u8, off: usize) Error![]const u8 {
    if (off > d.len) return error.Malformed;
    return d[off..];
}

/// A table a 32-bit offset that may not be null points to.
fn from32(d: []const u8, off: u32) Error![]const u8 {
    if (off == 0) return error.Malformed;
    return from(d, off);
}

/// `a * b * c` of counts the font gives; more than a `usize` holds (three
/// 16-bit ones can, where it has 32 bits) is `Malformed`.
pub fn product(a: usize, b: usize, c: usize) Error!usize {
    const ab = std.math.mul(usize, a, b) catch return error.Malformed;
    return std.math.mul(usize, ab, c) catch return error.Malformed;
}

pub fn bytes(d: []const u8, off: usize, len: usize) Error![]const u8 {
    if (off > d.len or d.len - off < len) return error.Malformed;
    return d[off..][0..len];
}

/// The table a 16-bit offset at `field` of `d` points to; null for 0.
pub fn link(d: []const u8, field: usize) Error!?[]const u8 {
    const off = try at(u16, d, field);
    return if (off == 0) null else try from(d, off);
}

pub fn need(d: []const u8, field: usize) Error![]const u8 {
    return try link(d, field) orelse error.Malformed;
}

/// The `i`th big-endian word of `b`, which holds it.
fn word(b: []const u8, i: usize) u16 {
    return std.mem.readInt(u16, b[i * 2 ..][0..2], .big);
}

fn isDefault(t: [4]u8) bool {
    for (default_features) |f| if (std.mem.eql(u8, f, &t)) return true;
    return false;
}

/// What one closure or subset works with.
pub const Cx = struct {
    arena: Allocator,
    /// Old glyph id → new id, `none` when not kept; empty in the closure.
    map: []const u16 = &.{},
    /// How many glyphs `map` keeps.
    kept_count: usize = 0,
    budget: usize = budget_steps,
    /// Octets the subtables may still write, all passes together (`Options.write_limit`).
    write_left: usize = std.math.maxInt(usize),
    /// Left for the variation deltas of device tables (`Ivs.cost`).
    delta_budget: u64 = variation.delta_budget_steps,
    opts: Options = .{},
    /// GDEF's item variation store, read for an instance.
    store: ?variation.Ivs = null,
    /// One factor per axis, for the store's deltas.
    scratch: []f64 = &.{},
    /// Lookup of the source → the index written, `none` when dropped.
    lookups: []const u16 = &.{},
    /// The lookups the kept rules call, as written, gathered when set.
    refs: ?*std.ArrayList(u16) = null,

    fn new(cx: *const Cx, g: u16) ?u16 {
        if (g >= cx.map.len or cx.map[g] == none) return null;
        return cx.map[g];
    }

    fn kept(cx: *const Cx, g: u16) bool {
        return cx.new(g) != null;
    }

    pub fn step(cx: *Cx, n: usize) Error!void {
        if (builtin.is_test) variation.test_work +|= n;
        if (cx.budget < n) return error.Malformed;
        cx.budget -= n;
    }
};

/// A coverage table: glyphs (format 1) or ranges (format 2), ascending.
pub const Coverage = struct {
    d: []const u8,
    ranges: bool,
    n: usize,
    /// How many glyphs it lists.
    glyphs: usize,
    /// Read by `readSet`: it may list a glyph twice and pairs no value with one.
    set: bool,

    const Entry = struct { glyph: u16, index: u16 };

    /// An array that pairs a value with each glyph has as many values as
    /// the coverage has glyphs (fontTools refuses the table otherwise).
    fn sameCount(c: Coverage, count: usize) Error!void {
        if (count != c.glyphs) return error.Malformed;
    }

    /// A coverage whose index picks a value: strictly ascending.
    pub fn read(cx: *Cx, d: []const u8) Error!Coverage {
        return readAs(cx, d, false);
    }

    /// A coverage that only says which glyphs: one may be named twice (ranges
    /// that touch), as fontTools and HarfBuzz take it. Real fonts have such
    /// coverages in their context rules. `iter` names each glyph once; what
    /// `index` answers says only that the glyph is in it.
    pub fn readSet(cx: *Cx, d: []const u8) Error!Coverage {
        return readAs(cx, d, true);
    }

    /// `readSet` when `set`, else `read`: for a subtable whose format decides.
    pub fn readAs(cx: *Cx, d: []const u8, set: bool) Error!Coverage {
        const format = try at(u16, d, 0);
        const n: usize = try at(u16, d, 2);
        try cx.step(n);
        var prev: i32 = -1;
        var prev_first: i32 = -1;
        var glyphs = n;
        switch (format) {
            1 => for (0..n) |i| {
                const g = try at(u16, d, 4 + i * 2);
                if (g < prev or (g == prev and !set)) return error.Malformed;
                prev = g;
            },
            2 => {
                var next_index: usize = 0;
                for (0..n) |i| {
                    const first = try at(u16, d, 4 + i * 6);
                    const last = try at(u16, d, 6 + i * 6);
                    const start = try at(u16, d, 8 + i * 6);
                    if (last < first) return error.Malformed;
                    if (set) {
                        // fontTools ignores the start indices and takes the ranges as they are
                        if (first < prev_first or last < prev) return error.Malformed;
                    } else if (first <= prev or start != next_index) return error.Malformed;
                    prev_first = first;
                    next_index += @as(usize, last) - first + 1;
                    prev = last;
                }
                glyphs = next_index;
            },
            else => return error.Malformed,
        }
        return .{ .d = d, .ranges = format == 2, .n = n, .glyphs = glyphs, .set = set };
    }

    pub fn index(c: Coverage, g: u16) ?u16 {
        const rec: usize = if (c.ranges) 6 else 2;
        var lo: usize = 0;
        var hi = c.n;
        while (lo < hi) { // the first record that ends at or after g
            const mid = (lo + hi) / 2;
            const end = if (c.ranges) word(c.d, 3 + mid * 3) else word(c.d, 2 + mid);
            if (end < g) lo = mid + 1 else hi = mid;
        }
        if (lo == c.n) return null;
        const first = word(c.d, (4 + lo * rec) / 2);
        if (!c.ranges) return if (first == g) @intCast(lo) else null;
        if (g < first) return null;
        if (c.set) return 0; // no index of its own, and the start indices are not checked
        return @intCast(word(c.d, (8 + lo * 6) / 2) + (g - first));
    }

    const Iter = struct {
        c: Coverage,
        rec: usize = 0,
        next_glyph: u32 = 1,
        last: u32 = 0,
        index: usize = 0,
        /// The lowest glyph not named yet: a set may name one twice.
        floor: u32 = 0,

        fn next(it: *Iter) ?Entry {
            if (!it.c.ranges) {
                while (it.rec < it.c.n) {
                    const g = word(it.c.d, 2 + it.rec);
                    it.rec += 1;
                    if (g < it.floor) continue;
                    it.floor = @as(u32, g) + 1;
                    return .{ .glyph = g, .index = @intCast(it.rec - 1) };
                }
                return null;
            }
            while (it.next_glyph > it.last) {
                if (it.rec == it.c.n) return null;
                it.next_glyph = @max(word(it.c.d, 2 + it.rec * 3), it.floor);
                it.last = word(it.c.d, 3 + it.rec * 3);
                it.floor = it.last + 1;
                it.rec += 1;
            }
            defer {
                it.next_glyph += 1;
                it.index += 1;
            }
            return .{ .glyph = @intCast(it.next_glyph), .index = @intCast(it.index) };
        }
    };

    fn iter(c: Coverage) Iter {
        return .{ .c = c };
    }
};

/// A class definition table; none at all gives every glyph class 0.
pub const ClassDef = struct {
    d: []const u8 = &.{},
    format: u16 = 0,
    n: usize = 0,
    start: u16 = 0,

    const Entry = struct { glyph: u16, class: u16 };

    pub fn read(cx: *Cx, table: ?[]const u8) Error!ClassDef {
        const d = table orelse return .{};
        const format = try at(u16, d, 0);
        switch (format) {
            1 => {
                const start = try at(u16, d, 2);
                const n: usize = try at(u16, d, 4);
                if (@as(usize, start) + n > 0x10000) return error.Malformed;
                _ = try bytes(d, 6, n * 2);
                try cx.step(1);
                return .{ .d = d, .format = 1, .n = n, .start = start };
            },
            2 => {
                const n: usize = try at(u16, d, 2);
                try cx.step(n);
                var prev: i32 = -1;
                for (0..n) |i| {
                    const first = try at(u16, d, 4 + i * 6);
                    const last = try at(u16, d, 6 + i * 6);
                    _ = try at(u16, d, 8 + i * 6);
                    if (first <= prev or last < first) return error.Malformed;
                    prev = last;
                }
                return .{ .d = d, .format = 2, .n = n };
            },
            else => return error.Malformed,
        }
    }

    pub fn class(c: ClassDef, g: u16) u16 {
        switch (c.format) {
            1 => return if (g >= c.start and g - c.start < c.n) word(c.d, 3 + (g - c.start)) else 0,
            2 => {
                var lo: usize = 0;
                var hi = c.n;
                while (lo < hi) {
                    const mid = (lo + hi) / 2;
                    if (word(c.d, 3 + mid * 3) < g) lo = mid + 1 else hi = mid;
                }
                if (lo == c.n or word(c.d, 2 + lo * 3) > g) return 0;
                return word(c.d, 4 + lo * 3);
            },
            else => return 0,
        }
    }

    /// Every glyph of a class other than 0, ascending.
    const Iter = struct {
        c: ClassDef,
        i: usize = 0,
        g: u32 = 1,
        last: u32 = 0,
        cls: u16 = 0,

        fn next(it: *Iter, cx: *Cx) Error!?Entry {
            while (true) {
                try cx.step(1);
                if (it.c.format == 1) {
                    if (it.i == it.c.n) return null;
                    defer it.i += 1;
                    const cls = word(it.c.d, 3 + it.i);
                    if (cls != 0) return .{ .glyph = @intCast(it.c.start + it.i), .class = cls };
                    continue;
                }
                if (it.g <= it.last) {
                    defer it.g += 1;
                    return .{ .glyph = @intCast(it.g), .class = it.cls };
                }
                if (it.i == it.c.n) return null;
                it.g = word(it.c.d, 2 + it.i * 3);
                it.last = word(it.c.d, 3 + it.i * 3);
                it.cls = word(it.c.d, 4 + it.i * 3);
                it.i += 1;
                if (it.cls == 0) it.g = it.last + 1;
            }
        }
    };

    fn iter(c: ClassDef) Iter {
        return .{ .c = c };
    }
};

/// What becomes of a device table.
pub const Device = union(enum) {
    /// Not written: a variation index with no store to read (a static font),
    /// or, without hinting, a pixel-size table.
    none,
    /// A pixel-size table, written as it is.
    keep: []const u8,
    /// A variation index, its delta at the instance's location, rounded:
    /// added to the value it varies, the table not written (fontTools'
    /// `MutatorMerger`).
    delta: i64,
};

pub fn device(cx: *Cx, d: []const u8, hinting: bool) Error!Device {
    const format = try at(u16, d, 4);
    if (format == 0x8000) {
        const store = cx.store orelse return .none;
        // many value records may name one large item
        const cost = store.cost(try at(u16, d, 0)) catch return error.Malformed;
        variation.spend(&cx.delta_budget, cost) catch return error.Malformed;
        const v = store.delta(try at(u16, d, 0), try at(u16, d, 2), cx.opts.location.?, cx.scratch) catch return error.Malformed;
        return .{ .delta = variation.roundInt(v) catch return error.Malformed };
    }
    if (format < 1 or format > 3) return error.Malformed;
    const first = try at(u16, d, 0);
    const last = try at(u16, d, 2);
    if (last < first) return error.Malformed;
    const bits = @as(usize, 1) << @intCast(format); // 2, 4 or 8 a size
    const len = 6 + ((@as(usize, last) - first + 1) * bits + 15) / 16 * 2;
    const all = try bytes(d, 0, len);
    // copied behind every record that names it, up to 64 KiB each time
    if (hinting) try cx.step(len);
    return if (hinting) .{ .keep = all } else .none;
}

/// A 16-bit signed coordinate or value moved by `delta`; one that leaves the
/// field's range is refused (fontTools fails to write it).
fn moved(v: u16, delta: i64) Error!u16 {
    const sum = @as(i64, @as(i16, @bitCast(v))) + delta;
    if (sum < std.math.minInt(i16) or sum > std.math.maxInt(i16)) return error.Malformed;
    return @bitCast(@as(i16, @intCast(sum)));
}

fn f2dot14(v: u16) f64 {
    return @as(f64, @floatFromInt(@as(i16, @bitCast(v)))) / 16384;
}

pub fn checkValueFormat(f: u16) Error!void {
    if (f > 0xff) return error.Malformed;
}

pub fn valueSize(f: u16) usize {
    return 2 * @as(usize, @popCount(f));
}

// ── writing ────────────────────────────────────────────────────────────────

/// A table written front to back as a tree: a parent's fixed part first, its
/// children behind it. Offsets are not filled in here but recorded (`links`);
/// `pack` lays the tables out again, equal ones once.
const W = struct {
    gpa: Allocator,
    buf: std.ArrayList(u8) = .empty,
    links: std.ArrayList(Link) = .empty,
    /// Tables whose coverage goes behind their other children (fontTools'
    /// `sortCoverageLast` of alternate and ligature substitution).
    coverage_last: std.ArrayList(usize) = .empty,

    const Mark = struct { buf: usize, links: usize, coverage_last: usize };

    fn pos(w: *const W) usize {
        return w.buf.items.len;
    }

    fn mark(w: *const W) Mark {
        return .{ .buf = w.buf.items.len, .links = w.links.items.len, .coverage_last = w.coverage_last.items.len };
    }

    /// Back to `m`: what was written since is gone.
    fn reset(w: *W, m: Mark) void {
        w.buf.shrinkRetainingCapacity(m.buf);
        w.links.shrinkRetainingCapacity(m.links);
        w.coverage_last.shrinkRetainingCapacity(m.coverage_last);
    }

    fn clear(w: *W) void {
        w.reset(.{ .buf = 0, .links = 0, .coverage_last = 0 });
    }

    fn int(w: *W, comptime T: type, v: T) Error!void {
        var b: [@divExact(@bitSizeOf(T), 8)]u8 = undefined;
        std.mem.writeInt(T, &b, v, .big);
        try w.buf.appendSlice(w.gpa, &b);
    }

    fn many(w: *W, vs: []const u16) Error!void {
        for (vs) |v| try w.int(u16, v);
    }

    /// `n` zero bytes; their position.
    fn hole(w: *W, n: usize) Error!usize {
        const p = w.pos();
        try w.buf.appendNTimes(w.gpa, 0, n);
        return p;
    }

    fn put(w: *W, comptime T: type, field: usize, v: T) void {
        std.mem.writeInt(T, w.buf.items[field..][0..@divExact(@bitSizeOf(T), 8)], v, .big);
    }

    /// The 16-bit offset at `field` of the table that starts at `base` points
    /// at what is written next.
    fn link(w: *W, field: usize, base: usize) Error!void {
        try w.links.append(w.gpa, .{ .field = field, .base = base, .target = w.pos(), .size = 2 });
    }

    fn link32(w: *W, field: usize, base: usize) Error!void {
        try w.links.append(w.gpa, .{ .field = field, .base = base, .target = w.pos(), .size = 4 });
    }

    /// An Extension subtable's 32-bit offset: what it points to is packed on
    /// its own, shared with nothing outside it (fontTools).
    fn extension(w: *W, field: usize, base: usize) Error!void {
        try w.links.append(w.gpa, .{ .field = field, .base = base, .target = w.pos(), .size = 4, .ext = true });
    }
};

// ── packing ────────────────────────────────────────────────────────────────

/// An offset of the tree `W` wrote: at `field` of the table starting at
/// `base`, to the table written at `target`.
const Link = struct { field: usize, base: usize, target: usize, size: u8, ext: bool = false };

/// A table of the packed graph: its own bytes (offsets zero), its offsets.
const Node = struct {
    own: []u8,
    edges: []Edge,
    coverage_last: bool,
    /// An Extension subtable: what it points to is packed apart.
    ext: bool,
};

const Edge = struct { at: usize, size: u8, child: u32 };

/// Where a table lands: `domain` 0 is the table, each Extension subtable's
/// child opens a domain of its own.
const Placed = struct { node: u32, domain: u32 };

/// Lays out the tree `w` wrote as fontTools' packer does (`otBase`
/// `OTTableWriter`, without HarfBuzz's repacker): tables with the same bytes
/// and the same children are written once and every offset to them points
/// there (`_doneWriting`), except the three lists under a GSUB or GPOS
/// header (`share_top` false: fontTools' `DontShare`) and across Extension
/// subtables; then each table comes before its children, a table named twice
/// after the last parent that names it (`_gatherTables`), a coverage of an
/// alternate or ligature substitution behind the subtable's other children.
/// `error.Overflow` when an offset does not fit its field.
fn pack(arena: Allocator, w: *const W, share_top: bool) WriteError![]u8 {
    const buf = w.buf.items;
    // the tables: the root and every target; each one's own bytes run up to
    // the next one's start (`W` writes a table's fixed part before its children)
    var starts: std.ArrayList(usize) = .empty;
    try starts.append(arena, 0);
    for (w.links.items) |l| try starts.append(arena, l.target);
    std.sort.pdq(usize, starts.items, {}, std.sort.asc(usize));
    const n = uniqSorted(usize, starts.items).len;
    const tables = starts.items[0..n];
    // by field: each table's offsets are then one run
    const links = try arena.dupe(Link, w.links.items);
    std.sort.pdq(Link, links, {}, struct {
        fn less(_: void, a: Link, b: Link) bool {
            return a.field < b.field;
        }
    }.less);
    const cov_last = try arena.dupe(usize, w.coverage_last.items);
    std.sort.pdq(usize, cov_last, {}, std.sort.asc(usize));
    // the tables the root points to
    var top_list: std.ArrayList(usize) = .empty;
    for (links) |l| if (l.base == 0) try top_list.append(arena, l.target);
    std.sort.pdq(usize, top_list.items, {}, std.sort.asc(usize));
    const top_tables = top_list.items;

    // children before parents (a child is written behind its parent): equal
    // tables get one node
    const canon = try arena.alloc(u32, n);
    var nodes: std.ArrayList(Node) = .empty;
    var interned: keyedhash.StringMap(u32) = .empty;
    var key: std.ArrayList(u8) = .empty;
    var run_end = links.len;
    var i = n;
    while (i > 0) {
        i -= 1;
        const start = tables[i];
        const end = if (i + 1 < n) tables[i + 1] else buf.len;
        var first = run_end;
        while (first > 0 and links[first - 1].field >= start) first -= 1;
        const own_links = links[first..run_end];
        run_end = first;
        const own = try arena.dupe(u8, buf[start..end]);
        const edges = try arena.alloc(Edge, own_links.len);
        var ext = false;
        var top = false;
        for (own_links, edges) |l, *e| {
            std.debug.assert(l.base == start and l.field + l.size <= end);
            @memset(own[l.field - start ..][0..l.size], 0);
            e.* = .{ .at = l.field - start, .size = l.size, .child = canon[indexOf(tables, l.target)] };
            ext = ext or l.ext;
        }
        if (!share_top) top = indexOfOpt(top_tables, start) != null;
        const node: Node = .{ .own = own, .edges = edges, .coverage_last = indexOfOpt(cov_last, start) != null, .ext = ext };
        if (top or i == 0) {
            canon[i] = @intCast(nodes.items.len);
            try nodes.append(arena, node);
            continue;
        }
        key.clearRetainingCapacity();
        try key.print(arena, "{d}:{d}:", .{ own.len, @intFromBool(node.coverage_last) });
        try key.appendSlice(arena, own);
        for (edges) |e| try key.print(arena, ",{d}/{d}/{d}", .{ e.at, e.size, e.child });
        const got = try interned.getOrPut(arena, key.items);
        if (!got.found_existing) {
            got.key_ptr.* = try arena.dupe(u8, key.items);
            got.value_ptr.* = @intCast(nodes.items.len);
            try nodes.append(arena, node);
        }
        canon[i] = got.value_ptr.*;
    }

    // the order, fontTools' `_gatherTables`: every table before its children
    var g: Gather = .{
        .arena = arena,
        .nodes = nodes.items,
        .main_done = try arena.alloc(bool, nodes.items.len),
        .ext_done = try arena.alloc(u32, nodes.items.len),
        .ext_domain = try arena.alloc(u32, nodes.items.len),
    };
    @memset(g.main_done, false);
    @memset(g.ext_done, 0);
    try g.gather(canon[0], 0);
    std.mem.reverse(Placed, g.main.items);
    std.mem.reverse(Placed, g.ext.items);

    var place_of: std.AutoHashMapUnmanaged(u64, usize) = .empty;
    var size: usize = 0;
    for ([_][]const Placed{ g.main.items, g.ext.items }) |list| for (list) |p| {
        try place_of.put(arena, placeKey(p), size);
        size += nodes.items[p.node].own.len;
    };
    var out = try arena.alloc(u8, size);
    var pos: usize = 0;
    for ([_][]const Placed{ g.main.items, g.ext.items }) |list| for (list) |p| {
        const node = nodes.items[p.node];
        @memcpy(out[pos..][0..node.own.len], node.own);
        for (node.edges) |e| {
            const domain = if (node.ext) g.ext_domain[p.node] else p.domain;
            const child = place_of.get(placeKey(.{ .node = e.child, .domain = domain })).?;
            if (child < pos) return error.Overflow;
            const off = child - pos;
            if (off > @as(u64, if (e.size == 2) 0xffff else 0xffffffff)) return error.Overflow;
            if (e.size == 2) {
                std.mem.writeInt(u16, out[pos + e.at ..][0..2], @intCast(off), .big);
            } else std.mem.writeInt(u32, out[pos + e.at ..][0..4], @intCast(off), .big);
        }
        pos += node.own.len;
    };
    return out;
}

fn placeKey(p: Placed) u64 {
    return @as(u64, p.domain) << 32 | p.node;
}

fn uniqSorted(comptime T: type, items: []T) []T {
    var k: usize = 0;
    for (items) |v| {
        if (k > 0 and items[k - 1] == v) continue;
        items[k] = v;
        k += 1;
    }
    return items[0..k];
}

fn indexOfOpt(sorted: []const usize, v: usize) ?usize {
    return std.sort.binarySearch(usize, sorted, v, struct {
        fn order(k: usize, x: usize) std.math.Order {
            return std.math.order(k, x);
        }
    }.order);
}

fn indexOf(sorted: []const usize, v: usize) usize {
    return indexOfOpt(sorted, v).?;
}

const Gather = struct {
    arena: Allocator,
    nodes: []const Node,
    main_done: []bool,
    /// The domain an Extension subtable's child was last gathered in.
    ext_done: []u32,
    /// The domain each Extension subtable opened.
    ext_domain: []u32,
    domains: u32 = 0,
    main: std.ArrayList(Placed) = .empty,
    ext: std.ArrayList(Placed) = .empty,

    fn done(g: *const Gather, node: u32, domain: u32) bool {
        return if (domain == 0) g.main_done[node] else g.ext_done[node] == domain;
    }

    /// A table after its children, these in reverse; the list is turned
    /// round at the end.
    fn gather(g: *Gather, node: u32, domain: u32) Error!void {
        if (domain == 0) g.main_done[node] = true else g.ext_done[node] = domain;
        const nd = g.nodes[node];
        var inner = domain;
        if (nd.ext) {
            g.domains += 1;
            inner = g.domains;
            g.ext_domain[node] = inner;
        }
        if (nd.coverage_last) for (nd.edges) |e| {
            if (e.at == 2 and !g.done(e.child, inner)) try g.gather(e.child, inner);
        };
        var k = nd.edges.len;
        while (k > 0) {
            k -= 1;
            const e = nd.edges[k];
            if (nd.coverage_last and e.at == 2) continue;
            if (!g.done(e.child, inner)) try g.gather(e.child, inner);
        }
        try (if (domain == 0) &g.main else &g.ext).append(g.arena, .{ .node = node, .domain = domain });
    }
};

/// A kept glyph: its new id, and where its data lies in the source.
const Ent = struct {
    g: u16,
    i: u32,

    fn less(_: void, a: Ent, b: Ent) bool {
        return a.g < b.g;
    }
};

fn sortEnts(e: []Ent) void {
    std.sort.pdq(Ent, e, {}, Ent.less);
}

fn glyphsOf(cx: *Cx, ents: []const Ent) Error![]u16 {
    const out = try cx.arena.alloc(u16, ents.len);
    for (ents, out) |e, *o| o.* = e.g;
    return out;
}

/// A coverage table of `glyphs` (ascending), in the shorter format.
fn writeCoverage(w: *W, glyphs: []const u16) Error!void {
    var ranges: usize = 0;
    for (glyphs, 0..) |g, i| {
        if (i == 0 or @as(u32, glyphs[i - 1]) + 1 != g) ranges += 1;
    }
    if (2 * glyphs.len <= 6 * ranges) {
        try w.int(u16, 1);
        try w.int(u16, @intCast(glyphs.len));
        return w.many(glyphs);
    }
    try w.int(u16, 2);
    try w.int(u16, @intCast(ranges));
    var i: usize = 0;
    while (i < glyphs.len) {
        var j = i + 1;
        while (j < glyphs.len and @as(u32, glyphs[j - 1]) + 1 == glyphs[j]) j += 1;
        try w.many(&.{ glyphs[i], glyphs[j - 1], @intCast(i) });
        i = j;
    }
}

/// A class definition of `ents` (new glyph, class; ascending), class 0 left
/// out, in the shorter format.
fn writeClassDef(w: *W, all: []const Ent) Error!void {
    var buf: std.ArrayList(Ent) = .empty;
    defer buf.deinit(w.gpa);
    for (all) |e| if (e.i != 0) try buf.append(w.gpa, e);
    const ents = buf.items;
    var ranges: usize = 0;
    for (ents, 0..) |e, i| {
        if (i == 0 or @as(u32, ents[i - 1].g) + 1 != e.g or ents[i - 1].i != e.i) ranges += 1;
    }
    const span: usize = if (ents.len == 0) 0 else @as(usize, ents[ents.len - 1].g) - ents[0].g + 1;
    if (ents.len > 0 and 6 + 2 * span < 4 + 6 * ranges) {
        try w.int(u16, 1);
        try w.int(u16, ents[0].g);
        try w.int(u16, @intCast(span));
        var next: u32 = ents[0].g;
        for (ents) |e| {
            while (next < e.g) : (next += 1) try w.int(u16, 0);
            try w.int(u16, @intCast(e.i));
            next += 1;
        }
        return;
    }
    try w.int(u16, 2);
    try w.int(u16, @intCast(ranges));
    var i: usize = 0;
    while (i < ents.len) {
        var j = i + 1;
        while (j < ents.len and @as(u32, ents[j - 1].g) + 1 == ents[j].g and ents[j].i == ents[i].i) j += 1;
        try w.many(&.{ ents[i].g, ents[j - 1].g, @intCast(ents[i].i) });
        i = j;
    }
}

/// A child written behind its parent's fixed part.
const Child = struct {
    field: usize,
    what: union(enum) { raw: []const u8, anchor: []const u8 },
};
const Later = std.ArrayList(Child);

/// Writes the children of the table that starts at `base`.
fn flush(cx: *Cx, w: *W, base: usize, later: *Later) Error!void {
    for (later.items) |c| {
        try w.link(c.field, base);
        switch (c.what) {
            .raw => |b| try w.buf.appendSlice(w.gpa, b),
            .anchor => |a| try writeAnchor(cx, w, a),
        }
    }
    later.clearRetainingCapacity();
}

/// A value record of format `f` at `off` of `src`, its devices (offsets from
/// `src_base`) left for `later`. A variation index's delta goes into the
/// value it varies when the format has that value; otherwise it is lost
/// (fontTools' instancer adds the value and widens the format, which no
/// font compiler needs: it writes a device only beside its value).
fn copyValue(cx: *Cx, w: *W, f: u16, src: []const u8, off: usize, src_base: []const u8, later: *Later) Error!void {
    var fields: [8]u16 = @splat(0);
    var p = off;
    for (0..8) |bit| if (f & (@as(u16, 1) << @intCast(bit)) != 0) {
        fields[bit] = try at(u16, src, p);
        p += 2;
    };
    var devs: [4]?[]const u8 = @splat(null);
    var deltas: [4]i64 = @splat(0);
    for (0..4) |k| if (fields[4 + k] != 0) switch (try device(cx, try from(src_base, fields[4 + k]), cx.opts.hinting)) {
        .none => {},
        .keep => |b| devs[k] = b,
        .delta => |d| deltas[k] = d,
    };
    for (0..4) |k| if (f & (@as(u16, 1) << @intCast(k)) != 0) try w.int(u16, try moved(fields[k], deltas[k]));
    for (0..4) |k| if (f & (@as(u16, 0x10) << @intCast(k)) != 0) {
        const field = try w.hole(2);
        if (devs[k]) |b| try later.append(cx.arena, .{ .field = field, .what = .{ .raw = b } });
    };
}

/// An anchor with its devices behind it. Without hinting a contour point
/// (format 2) and pixel-size devices go, as fontTools' `prune_hints`; a
/// variation index moves the coordinate it varies and goes (the instancer).
fn writeAnchor(cx: *Cx, w: *W, a: []const u8) Error!void {
    const format = try at(u16, a, 0);
    var x = try at(u16, a, 2);
    var y = try at(u16, a, 4);
    switch (format) {
        1 => try w.many(&.{ 1, x, y }),
        2 => if (cx.opts.hinting) try w.many(&.{ 2, x, y, try at(u16, a, 6) }) else try w.many(&.{ 1, x, y }),
        3 => {
            var devs: [2]?[]const u8 = .{ null, null };
            for (&devs, [2]*u16{ &x, &y }, 0..) |*dv, c, i| {
                if (try link(a, 6 + i * 2)) |t| switch (try device(cx, t, cx.opts.hinting)) {
                    .none => {},
                    .keep => |b| dv.* = b,
                    .delta => |d| c.* = try moved(c.*, d),
                };
            }
            if (devs[0] == null and devs[1] == null) return w.many(&.{ 1, x, y });
            const base = w.pos();
            try w.many(&.{ 3, x, y, 0, 0 });
            for (devs, 0..) |dv, i| if (dv) |b| {
                try w.link(base + 6 + i * 2, base);
                try w.buf.appendSlice(w.gpa, b);
            };
        },
        else => return error.Malformed,
    }
}

fn laterAnchor(cx: *Cx, later: *Later, field: usize, src: []const u8, off: u16) Error!void {
    if (off == 0) return;
    _ = try at(u16, src, off);
    try later.append(cx.arena, .{ .field = field, .what = .{ .anchor = src[off..] } });
}

/// The kept glyphs of a coverage, new ids ascending, each with its index.
fn keptOf(cx: *Cx, cov: Coverage, limit: usize) Error![]Ent {
    var out: std.ArrayList(Ent) = .empty;
    var it = cov.iter();
    while (it.next()) |e| {
        try cx.step(1);
        if (e.index >= limit) continue;
        if (cx.new(e.glyph)) |g| try out.append(cx.arena, .{ .g = g, .i = e.index });
    }
    sortEnts(out.items);
    return out.items;
}

/// fontTools' `ClassDef.subset(glyphs, remap=True)`: the classes of the kept
/// glyphs (of the coverage, when one is given), class 0 among them when a
/// kept glyph has none or `use0` says so, renumbered in that order.
const ClassMap = struct {
    /// Old classes, ascending; the new class is the position.
    classes: []u16,
    /// The new class definition: new glyph, new class; ascending.
    ents: []Ent,

    fn new(m: ClassMap, old: u16) ?u16 {
        const i = std.sort.binarySearch(u16, m.classes, old, struct {
            fn order(k: u16, x: u16) std.math.Order {
                return std.math.order(k, x);
            }
        }.order) orelse return null;
        return @intCast(i);
    }

    fn of(cx: *Cx, cd: ClassDef, only: ?Coverage, use0: bool) Error!ClassMap {
        var ents: std.ArrayList(Ent) = .empty;
        var olds: std.ArrayList(u16) = .empty;
        var it = cd.iter();
        while (try it.next(cx)) |e| {
            const g = cx.new(e.glyph) orelse continue;
            if (only) |c| if (c.index(e.glyph) == null) continue;
            try ents.append(cx.arena, .{ .g = g, .i = e.class });
            try olds.append(cx.arena, e.class);
        }
        var glyphs = cx.kept_count;
        if (only) |c| glyphs = (try keptOf(cx, c, std.math.maxInt(usize))).len;
        if (!use0 or ents.items.len < glyphs) try olds.append(cx.arena, 0);
        std.sort.pdq(u16, olds.items, {}, std.sort.asc(u16));
        var n: usize = 0;
        for (olds.items) |c| {
            if (n > 0 and olds.items[n - 1] == c) continue;
            olds.items[n] = c;
            n += 1;
        }
        const m: ClassMap = .{ .classes = olds.items[0..n], .ents = ents.items };
        for (m.ents) |*e| e.i = m.new(@intCast(e.i)).?;
        sortEnts(m.ents);
        return m;
    }
};

// ── GSUB subtables ─────────────────────────────────────────────────────────

fn singleSubst(cx: *Cx, d: []const u8, w: *W) Error!bool {
    const format = try at(u16, d, 0);
    if (format != 1 and format != 2) return error.Malformed;
    const cov = try Coverage.readAs(cx, try need(d, 2), format == 1);
    const field4 = try at(u16, d, 4);
    if (format == 2) try cov.sameCount(field4);
    var ents: std.ArrayList(Ent) = .empty;
    var it = cov.iter();
    while (it.next()) |e| {
        try cx.step(1);
        const v = if (format == 1) e.glyph +% field4 else try at(u16, d, 6 + @as(usize, e.index) * 2);
        const g = cx.new(e.glyph) orelse continue;
        try ents.append(cx.arena, .{ .g = g, .i = cx.new(v) orelse continue });
    }
    if (ents.items.len == 0) return false;
    sortEnts(ents.items);
    const base = w.pos();
    // format 1 when every glyph moves by the same delta, as fontTools'
    // `SingleSubst.preWrite` chooses
    const delta: u16 = @as(u16, @intCast(ents.items[0].i)) -% ents.items[0].g;
    const constant = for (ents.items) |e| {
        if (e.g +% delta != e.i) break false;
    } else true;
    if (constant) {
        try w.int(u16, 1);
        const cov_at = try w.hole(2);
        try w.int(u16, delta);
        try w.link(cov_at, base);
        try writeCoverage(w, try glyphsOf(cx, ents.items));
        return true;
    }
    try w.int(u16, 2);
    const cov_at = try w.hole(2);
    try w.int(u16, @intCast(ents.items.len));
    for (ents.items) |e| try w.int(u16, @intCast(e.i));
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents.items));
    return true;
}

/// Multiple (a glyph to a sequence: every glyph of it kept) and alternate
/// substitution (a glyph to a choice: the kept ones, at least one).
fn sequences(cx: *Cx, d: []const u8, w: *W, alternate: bool) Error!bool {
    if (try at(u16, d, 0) != 1) return error.Malformed;
    const cov = try Coverage.read(cx, try need(d, 2));
    const count = try at(u16, d, 4);
    // fontTools pairs a multiple substitution's sequences with the coverage
    // as far as both go, but refuses an alternate one whose counts differ
    if (alternate) try cov.sameCount(count);
    var ents: std.ArrayList(Ent) = .empty;
    for (try keptOf(cx, cov, count)) |e| {
        const seq = try need(d, 6 + e.i * 2);
        const n: usize = try at(u16, seq, 0);
        try cx.step(n);
        var any = false;
        var all = true;
        for (0..n) |k| {
            if (cx.kept(try at(u16, seq, 2 + k * 2))) any = true else all = false;
        }
        if (if (alternate) any else all) try ents.append(cx.arena, e);
    }
    if (ents.items.len == 0) return false;
    const base = w.pos();
    if (alternate) try w.coverage_last.append(w.gpa, base);
    try w.int(u16, 1);
    const cov_at = try w.hole(2);
    try w.int(u16, @intCast(ents.items.len));
    const offs = try w.hole(ents.items.len * 2);
    for (ents.items, 0..) |e, k| {
        try w.link(offs + k * 2, base);
        const seq = (try link(d, 6 + e.i * 2)).?;
        const n: usize = try at(u16, seq, 0);
        const count_at = try w.hole(2);
        var written: u16 = 0;
        for (0..n) |j| if (cx.new(try at(u16, seq, 2 + j * 2))) |g| {
            try w.int(u16, g);
            written += 1;
        };
        w.put(u16, count_at, written);
    }
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents.items));
    return true;
}

fn ligatureSubst(cx: *Cx, d: []const u8, w: *W) Error!bool {
    if (try at(u16, d, 0) != 1) return error.Malformed;
    const cov = try Coverage.read(cx, try need(d, 2));
    var ents: std.ArrayList(Ent) = .empty;
    var sets: std.ArrayList([]const []const u8) = .empty;
    try cov.sameCount(try at(u16, d, 4));
    for (try keptOf(cx, cov, std.math.maxInt(usize))) |e| {
        const set = try need(d, 6 + e.i * 2);
        const n: usize = try at(u16, set, 0);
        var ligs: std.ArrayList([]const u8) = .empty;
        for (0..n) |k| {
            const lig = try need(set, 2 + k * 2);
            const comps: usize = try at(u16, lig, 2);
            if (comps == 0) return error.Malformed;
            try cx.step(comps);
            var all = cx.kept(try at(u16, lig, 0));
            for (1..comps) |j| all = cx.kept(try at(u16, lig, 2 + j * 2)) and all;
            if (all) try ligs.append(cx.arena, lig);
        }
        if (ligs.items.len == 0) continue;
        try ents.append(cx.arena, .{ .g = e.g, .i = @intCast(sets.items.len) });
        try sets.append(cx.arena, ligs.items);
    }
    if (ents.items.len == 0) return false;
    const base = w.pos();
    try w.coverage_last.append(w.gpa, base);
    try w.int(u16, 1);
    const cov_at = try w.hole(2);
    try w.int(u16, @intCast(ents.items.len));
    const offs = try w.hole(ents.items.len * 2);
    for (ents.items, 0..) |e, k| {
        try w.link(offs + k * 2, base);
        const ligs = sets.items[e.i];
        const set_base = w.pos();
        try w.int(u16, @intCast(ligs.len));
        const lig_offs = try w.hole(ligs.len * 2);
        for (ligs, 0..) |lig, j| {
            try w.link(lig_offs + j * 2, set_base);
            const comps: usize = try at(u16, lig, 2);
            try w.int(u16, cx.new(try at(u16, lig, 0)).?);
            try w.int(u16, @intCast(comps));
            for (1..comps) |c| try w.int(u16, cx.new(try at(u16, lig, 2 + c * 2)).?);
        }
    }
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents.items));
    return true;
}

/// Reverse chaining single substitution (GSUB 8).
fn reverseSubst(cx: *Cx, d: []const u8, w: *W) Error!bool {
    if (try at(u16, d, 0) != 1) return error.Malformed;
    const cov = try Coverage.read(cx, try need(d, 2));
    const back: usize = try at(u16, d, 4);
    const ahead_at = 6 + back * 2;
    const ahead: usize = try at(u16, d, ahead_at);
    const subst_at = ahead_at + 2 + ahead * 2;
    try cov.sameCount(try at(u16, d, subst_at));
    var ents: std.ArrayList(Ent) = .empty;
    for (try keptOf(cx, cov, std.math.maxInt(usize))) |e| {
        const v = cx.new(try at(u16, d, subst_at + 2 + e.i * 2)) orelse continue;
        try ents.append(cx.arena, .{ .g = e.g, .i = v });
    }
    if (ents.items.len == 0) return false;
    var around: std.ArrayList([]u16) = .empty;
    for (0..back + ahead) |k| {
        const field = if (k < back) 6 + k * 2 else ahead_at + 2 + (k - back) * 2;
        const kept = try keptOf(cx, try Coverage.readSet(cx, try need(d, field)), std.math.maxInt(usize));
        if (kept.len == 0) return false;
        try around.append(cx.arena, try glyphsOf(cx, kept));
    }
    const base = w.pos();
    try w.int(u16, 1);
    const cov_at = try w.hole(2);
    try w.int(u16, @intCast(back));
    const back_at = try w.hole(back * 2);
    try w.int(u16, @intCast(ahead));
    const new_ahead_at = try w.hole(ahead * 2);
    try w.int(u16, @intCast(ents.items.len));
    for (ents.items) |e| try w.int(u16, @intCast(e.i));
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents.items));
    for (around.items, 0..) |glyphs, k| {
        try w.link(if (k < back) back_at + k * 2 else new_ahead_at + (k - back) * 2, base);
        try writeCoverage(w, glyphs);
    }
    return true;
}

// ── contextual subtables (GSUB 5, 6; GPOS 7, 8) ───────────────────────────

/// One rule: the glyphs or classes before the input, of the input after its
/// first, and after it (big-endian words), and its lookup records.
const Rule = struct {
    seqs: [3][]const u8,
    records: []const u8,

    fn read(r: []const u8, chain: bool) Error!Rule {
        var rule: Rule = .{ .seqs = .{ &.{}, &.{}, &.{} }, .records = &.{} };
        var p: usize = 0;
        if (chain) {
            const n: usize = try at(u16, r, 0);
            rule.seqs[0] = try bytes(r, 2, n * 2);
            p = 2 + n * 2;
        }
        const input: usize = try at(u16, r, p);
        if (input == 0) return error.Malformed;
        if (chain) {
            rule.seqs[1] = try bytes(r, p + 2, (input - 1) * 2);
            p += 2 + rule.seqs[1].len;
            const n: usize = try at(u16, r, p);
            rule.seqs[2] = try bytes(r, p + 2, n * 2);
            p += 2 + n * 2;
            const records: usize = try at(u16, r, p);
            rule.records = try bytes(r, p + 2, records * 4);
        } else {
            const records: usize = try at(u16, r, p + 2);
            rule.seqs[1] = try bytes(r, p + 4, (input - 1) * 2);
            rule.records = try bytes(r, p + 4 + rule.seqs[1].len, records * 4);
        }
        return rule;
    }

    /// What checking or writing the rule costs. Many rules of a set, and many
    /// sets, may name one long rule.
    fn steps(r: Rule) usize {
        return 1 + r.records.len / 4 + (r.seqs[0].len + r.seqs[1].len + r.seqs[2].len) / 2;
    }

    /// How many glyphs the input has, its first included.
    fn inputLen(r: Rule) usize {
        return r.seqs[1].len / 2 + 1;
    }
};

/// The lookup records of a kept rule: those whose lookup is kept, renumbered.
fn writeRecords(cx: *Cx, w: *W, records: []const u8, input_len: usize) Error!usize {
    var n: usize = 0;
    for (0..records.len / 4) |k| {
        if (word(records, k * 2) >= input_len) return error.Malformed; // a place past the input
        const li = word(records, k * 2 + 1);
        if (li >= cx.lookups.len or cx.lookups[li] == none) continue;
        try w.many(&.{ word(records, k * 2), cx.lookups[li] });
        if (cx.refs) |refs| try refs.append(cx.arena, cx.lookups[li]);
        n += 1;
    }
    return n;
}

/// A kept rule with its glyphs (`maps` null) or classes renumbered.
fn writeRule(cx: *Cx, w: *W, r: Rule, chain: bool, maps: ?*const [3]ClassMap) Error!void {
    var values: [3][]u16 = undefined;
    for (&values, r.seqs, 0..) |*v, s, k| {
        v.* = try cx.arena.alloc(u16, s.len / 2);
        for (v.*, 0..) |*x, i| x.* = if (maps) |m| m[k].new(word(s, i)).? else cx.new(word(s, i)).?;
    }
    if (chain) {
        try w.int(u16, @intCast(values[0].len));
        try w.many(values[0]);
        try w.int(u16, @intCast(values[1].len + 1));
        try w.many(values[1]);
        try w.int(u16, @intCast(values[2].len));
        try w.many(values[2]);
        const count_at = try w.hole(2);
        w.put(u16, count_at, @intCast(try writeRecords(cx, w, r.records, r.inputLen())));
    } else {
        try w.int(u16, @intCast(values[1].len + 1));
        const count_at = try w.hole(2);
        try w.many(values[1]);
        w.put(u16, count_at, @intCast(try writeRecords(cx, w, r.records, r.inputLen())));
    }
}

fn context(cx: *Cx, d: []const u8, w: *W, chain: bool) Error!bool {
    return switch (try at(u16, d, 0)) {
        1 => contextGlyphs(cx, d, w, chain),
        2 => contextClasses(cx, d, w, chain),
        3 => contextCoverages(cx, d, w, chain),
        else => error.Malformed,
    };
}

/// Writes rule sets (null ones as offset 0) behind the offsets at `offs`.
fn writeRuleSets(cx: *Cx, w: *W, base: usize, offs: usize, sets: []const ?[]const Rule, chain: bool, maps: ?*const [3]ClassMap) Error!void {
    for (sets, 0..) |set, k| {
        const rules = set orelse continue;
        try w.link(offs + k * 2, base);
        const set_base = w.pos();
        try w.int(u16, @intCast(rules.len));
        const rule_offs = try w.hole(rules.len * 2);
        for (rules, 0..) |r, j| {
            try w.link(rule_offs + j * 2, set_base);
            try writeRule(cx, w, r, chain, maps);
        }
    }
}

/// The rules of a rule set that `keep` keeps; null when none.
fn keptRules(cx: *Cx, set: []const u8, chain: bool, maps: ?*const [3]ClassMap) Error!?[]const Rule {
    const n: usize = try at(u16, set, 0);
    var rules: std.ArrayList(Rule) = .empty;
    try cx.step(n); // null offsets cost too, and many may name one set
    for (0..n) |k| {
        const r = try Rule.read(try link(set, 2 + k * 2) orelse continue, chain);
        try cx.step(r.steps());
        const all = all: for (r.seqs, 0..) |s, j| {
            for (0..s.len / 2) |i| {
                const v = word(s, i);
                if (!(if (maps) |m| m[j].new(v) != null else cx.kept(v))) break :all false;
            }
        } else true;
        if (all) try rules.append(cx.arena, r);
    }
    return if (rules.items.len == 0) null else rules.items;
}

fn contextGlyphs(cx: *Cx, d: []const u8, w: *W, chain: bool) Error!bool {
    const cov = try Coverage.read(cx, try need(d, 2));
    var ents: std.ArrayList(Ent) = .empty;
    var sets: std.ArrayList(?[]const Rule) = .empty;
    for (try keptOf(cx, cov, try at(u16, d, 4))) |e| {
        const set = try link(d, 6 + e.i * 2) orelse continue;
        const rules = try keptRules(cx, set, chain, null) orelse continue;
        try ents.append(cx.arena, e);
        try sets.append(cx.arena, rules);
    }
    if (ents.items.len == 0) return false;
    const base = w.pos();
    try w.int(u16, 1);
    const cov_at = try w.hole(2);
    try w.int(u16, @intCast(ents.items.len));
    const offs = try w.hole(ents.items.len * 2);
    try writeRuleSets(cx, w, base, offs, sets.items, chain, null);
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents.items));
    return true;
}

fn contextClasses(cx: *Cx, d: []const u8, w: *W, chain: bool) Error!bool {
    const cov = try Coverage.readSet(cx, try need(d, 2));
    const covered = try keptOf(cx, cov, std.math.maxInt(usize));
    if (covered.len == 0) return false;
    // backtrack, input, lookahead; a plain context has only the input's
    var tables: [3]?[]const u8 = .{ null, null, null };
    var defs: [3]ClassDef = .{ .{}, .{}, .{} };
    var maps: [3]ClassMap = undefined;
    for (0..3) |k| {
        if (chain or k == 1) tables[k] = try link(d, if (chain) 4 + k * 2 else 4);
        defs[k] = try ClassDef.read(cx, tables[k]);
        maps[k] = try ClassMap.of(cx, defs[k], null, true);
    }
    const count_at: usize = if (chain) 10 else 6;
    const set_count = try at(u16, d, count_at);
    // the classes a kept glyph of the coverage has, renumbered: the coverage walked once, a
    // step each (a walk of it for each kept glyph would be n^2 for a range of 65 535 glyphs)
    try cx.step(1 + 0x10000 / 64);
    var reach = try Bits.initEmpty(cx.arena, 0x10000);
    var it = cov.iter();
    while (it.next()) |e| {
        try cx.step(1);
        if (cx.kept(e.glyph)) reach.set(maps[1].new(defs[1].class(e.glyph)).?);
    }
    var sets: std.ArrayList(?[]const Rule) = .empty;
    for (maps[1].classes, 0..) |old, k| {
        if (old >= set_count) break;
        const set = if (reach.isSet(k)) try link(d, count_at + 2 + @as(usize, old) * 2) else null;
        try sets.append(cx.arena, if (set) |s| try keptRules(cx, s, chain, &maps) else null);
    }
    while (sets.items.len > 0 and sets.items[sets.items.len - 1] == null) sets.items.len -= 1;
    if (sets.items.len == 0) return false;
    const base = w.pos();
    try w.int(u16, 2);
    const cov_at = try w.hole(2);
    const defs_at = try w.hole(if (chain) 6 else 2);
    try w.int(u16, @intCast(sets.items.len));
    const offs = try w.hole(sets.items.len * 2);
    try writeRuleSets(cx, w, base, offs, sets.items, chain, &maps);
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, covered));
    for (0..3) |k| {
        if (tables[k] == null) continue;
        try w.link(defs_at + (if (chain) k * 2 else 0), base);
        try writeClassDef(w, maps[k].ents);
    }
    return true;
}

fn contextCoverages(cx: *Cx, d: []const u8, w: *W, chain: bool) Error!bool {
    var counts: [3]usize = .{ 0, 0, 0 };
    var fields: [3]usize = .{ 0, 0, 0 };
    var records: []const u8 = undefined;
    if (chain) {
        var p: usize = 2;
        for (0..3) |k| {
            counts[k] = try at(u16, d, p);
            fields[k] = p + 2;
            p += 2 + counts[k] * 2;
        }
        records = try bytes(d, p + 2, @as(usize, try at(u16, d, p)) * 4);
    } else {
        counts[1] = try at(u16, d, 2);
        fields[1] = 6;
        records = try bytes(d, 6 + counts[1] * 2, @as(usize, try at(u16, d, 4)) * 4);
    }
    if (counts[1] == 0) return error.Malformed;
    try cx.step(records.len / 4 + counts[0] + counts[1] + counts[2]);
    var kept: [3][][]u16 = undefined;
    for (0..3) |k| {
        kept[k] = try cx.arena.alloc([]u16, counts[k]);
        for (kept[k], 0..) |*g, i| {
            const t = try link(d, fields[k] + i * 2) orelse return false;
            g.* = try glyphsOf(cx, try keptOf(cx, try Coverage.readSet(cx, t), std.math.maxInt(usize)));
            if (g.len == 0) return false;
        }
    }
    const base = w.pos();
    try w.int(u16, 3);
    var holes: [3]usize = undefined;
    var count_at: usize = undefined;
    if (chain) {
        for (0..3) |k| {
            try w.int(u16, @intCast(counts[k]));
            holes[k] = try w.hole(counts[k] * 2);
        }
        count_at = try w.hole(2);
    } else {
        try w.int(u16, @intCast(counts[1]));
        count_at = try w.hole(2);
        holes[1] = try w.hole(counts[1] * 2);
    }
    w.put(u16, count_at, @intCast(try writeRecords(cx, w, records, counts[1])));
    for (0..3) |k| for (kept[k], 0..) |g, i| {
        try w.link(holes[k] + i * 2, base);
        try writeCoverage(w, g);
    };
    return true;
}

// ── GPOS subtables ─────────────────────────────────────────────────────────

fn singlePos(cx: *Cx, d: []const u8, w: *W) Error!bool {
    const format = try at(u16, d, 0);
    if (format != 1 and format != 2) return error.Malformed;
    const cov = try Coverage.readAs(cx, try need(d, 2), format == 1);
    const vf = try at(u16, d, 4);
    try checkValueFormat(vf);
    const size = valueSize(vf);
    const ents = try keptOf(cx, cov, if (format == 1) std.math.maxInt(usize) else try at(u16, d, 6));
    if (ents.len == 0) return false;
    var later: Later = .empty;
    const base = w.pos();
    try w.int(u16, format);
    const cov_at = try w.hole(2);
    try w.int(u16, vf);
    if (format == 1) {
        try copyValue(cx, w, vf, d, 6, d, &later);
    } else {
        try w.int(u16, @intCast(ents.len));
        for (ents) |e| try copyValue(cx, w, vf, d, 8 + e.i * size, d, &later);
    }
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents));
    try flush(cx, w, base, &later);
    return true;
}

fn pairPos(cx: *Cx, d: []const u8, w: *W) Error!bool {
    const format = try at(u16, d, 0);
    const cov = try Coverage.readAs(cx, try need(d, 2), format == 2);
    const vf1 = try at(u16, d, 4);
    const vf2 = try at(u16, d, 6);
    try checkValueFormat(vf1);
    try checkValueFormat(vf2);
    const s1 = valueSize(vf1);
    const rec = s1 + valueSize(vf2);
    var later: Later = .empty;
    switch (format) {
        1 => {
            var ents: std.ArrayList(Ent) = .empty;
            var sets: std.ArrayList([]Ent) = .empty;
            for (try keptOf(cx, cov, try at(u16, d, 8))) |e| {
                const set = try need(d, 10 + e.i * 2);
                const n: usize = try at(u16, set, 0);
                try cx.step(n);
                var pairs: std.ArrayList(Ent) = .empty;
                for (0..n) |k| {
                    const at_rec = 2 + k * (2 + rec);
                    _ = try bytes(set, at_rec, 2 + rec);
                    if (cx.new(try at(u16, set, at_rec))) |g| try pairs.append(cx.arena, .{ .g = g, .i = @intCast(at_rec) });
                }
                if (pairs.items.len == 0) continue;
                sortEnts(pairs.items);
                try ents.append(cx.arena, e);
                try sets.append(cx.arena, pairs.items);
            }
            if (ents.items.len == 0) return false;
            const base = w.pos();
            try w.int(u16, 1);
            const cov_at = try w.hole(2);
            try w.many(&.{ vf1, vf2, @intCast(ents.items.len) });
            const offs = try w.hole(ents.items.len * 2);
            for (ents.items, sets.items, 0..) |e, pairs, k| {
                try w.link(offs + k * 2, base);
                const set = (try link(d, 10 + e.i * 2)).?;
                const set_base = w.pos();
                try w.int(u16, @intCast(pairs.len));
                for (pairs) |p| {
                    try w.int(u16, p.g);
                    try copyValue(cx, w, vf1, set, p.i + 2, set, &later);
                    try copyValue(cx, w, vf2, set, p.i + 2 + s1, set, &later);
                }
                try flush(cx, w, set_base, &later);
            }
            try w.link(cov_at, base);
            try writeCoverage(w, try glyphsOf(cx, ents.items));
            return true;
        },
        2 => {
            const c1: usize = try at(u16, d, 12);
            const c2: usize = try at(u16, d, 14);
            _ = try bytes(d, 16, try product(c1, c2, rec));
            const covered = try keptOf(cx, cov, std.math.maxInt(usize));
            if (covered.len == 0) return false;
            const map1 = try ClassMap.of(cx, try ClassDef.read(cx, try link(d, 8)), cov, true);
            const map2 = try ClassMap.of(cx, try ClassDef.read(cx, try link(d, 10)), null, false);
            if (map1.classes[map1.classes.len - 1] >= c1 or map2.classes[map2.classes.len - 1] >= c2) return error.Malformed;
            if (map2.classes.len < 2) return false;
            try cx.step(map1.classes.len * map2.classes.len);
            const base = w.pos();
            try w.int(u16, 2);
            const cov_at = try w.hole(2);
            try w.many(&.{ vf1, vf2 });
            const defs_at = try w.hole(4);
            try w.many(&.{ @intCast(map1.classes.len), @intCast(map2.classes.len) });
            for (map1.classes) |a| for (map2.classes) |b| {
                const off = 16 + (@as(usize, a) * c2 + b) * rec;
                try copyValue(cx, w, vf1, d, off, d, &later);
                try copyValue(cx, w, vf2, d, off + s1, d, &later);
            };
            try w.link(cov_at, base);
            try writeCoverage(w, try glyphsOf(cx, covered));
            try w.link(defs_at, base);
            try writeClassDef(w, map1.ents);
            try w.link(defs_at + 2, base);
            try writeClassDef(w, map2.ents);
            try flush(cx, w, base, &later);
            return true;
        },
        else => return error.Malformed,
    }
}

fn cursivePos(cx: *Cx, d: []const u8, w: *W) Error!bool {
    if (try at(u16, d, 0) != 1) return error.Malformed;
    const cov = try Coverage.read(cx, try need(d, 2));
    const ents = try keptOf(cx, cov, try at(u16, d, 4));
    if (ents.len == 0) return false;
    var later: Later = .empty;
    const base = w.pos();
    try w.int(u16, 1);
    const cov_at = try w.hole(2);
    try w.int(u16, @intCast(ents.len));
    for (ents) |e| for (0..2) |k| {
        const field = try w.hole(2);
        try laterAnchor(cx, &later, field, d, try at(u16, d, 6 + e.i * 4 + k * 2));
    };
    try w.link(cov_at, base);
    try writeCoverage(w, try glyphsOf(cx, ents));
    try flush(cx, w, base, &later);
    return true;
}

const Attach = enum { base, ligature, mark };

/// Mark-to-base, mark-to-ligature and mark-to-mark: the kept marks, their
/// classes that are left renumbered, the kept bases (ligatures) that have an
/// anchor for one of them.
fn markPos(cx: *Cx, d: []const u8, w: *W, kind: Attach) Error!bool {
    if (try at(u16, d, 0) != 1) return error.Malformed;
    const mark_cov = try Coverage.read(cx, try need(d, 2));
    const base_cov = try Coverage.read(cx, try need(d, 4));
    const classes: usize = try at(u16, d, 6);
    const marks = try need(d, 8);
    const bases = try need(d, 10);
    const mark_ents = try keptOf(cx, mark_cov, try at(u16, marks, 0));
    var used: std.ArrayList(u16) = .empty;
    for (mark_ents) |e| {
        const c = try at(u16, marks, 2 + e.i * 4);
        if (c >= classes) return error.Malformed;
        try used.append(cx.arena, c);
    }
    used.items = uniq(used.items); // a search of the list for each mark would be n^2
    // a base, or a ligature's components, each a row of anchor offsets
    var ents: std.ArrayList(Ent) = .empty;
    for (try keptOf(cx, base_cov, try at(u16, bases, 0))) |e| {
        const rows, const table = if (kind == .ligature) blk: {
            const attach = try link(bases, 2 + e.i * 2) orelse continue;
            break :blk .{ @as(usize, try at(u16, attach, 0)), attach };
        } else .{ @as(usize, 1), bases };
        const first = if (kind == .ligature) 2 else 2 +| try product(e.i, classes, 2);
        _ = try bytes(table, first, try product(rows, classes, 2));
        // rows are walked even when no mark is kept
        try cx.step(rows * @max(1, used.items.len));
        const any = for (0..rows) |r| {
            if (for (used.items) |c| {
                if (word(table, first / 2 + r * classes + c) != 0) break true;
            } else false) break true;
        } else false;
        if (any) try ents.append(cx.arena, e);
    }
    if (ents.items.len == 0) return false;
    var later: Later = .empty;
    const base = w.pos();
    try w.int(u16, 1);
    const covs_at = try w.hole(4);
    try w.int(u16, @intCast(used.items.len));
    const arrays_at = try w.hole(4);
    // the marks
    try w.link(arrays_at, base);
    const ma = w.pos();
    try w.int(u16, @intCast(mark_ents.len));
    for (mark_ents) |e| {
        const c = try at(u16, marks, 2 + e.i * 4);
        try w.int(u16, @intCast(place(used.items, c).?));
        try laterAnchor(cx, &later, try w.hole(2), marks, try at(u16, marks, 4 + e.i * 4));
    }
    try flush(cx, w, ma, &later);
    // the bases or ligatures
    try w.link(arrays_at + 2, base);
    const ba = w.pos();
    try w.int(u16, @intCast(ents.items.len));
    if (kind == .ligature) {
        const offs = try w.hole(ents.items.len * 2);
        for (ents.items, 0..) |e, k| {
            try w.link(offs + k * 2, ba);
            const attach = (try link(bases, 2 + e.i * 2)).?;
            const rows: usize = try at(u16, attach, 0);
            const la = w.pos();
            try w.int(u16, @intCast(rows));
            for (0..rows) |r| for (used.items) |c| {
                try laterAnchor(cx, &later, try w.hole(2), attach, word(attach, 1 + r * classes + c));
            };
            try flush(cx, w, la, &later);
        }
    } else {
        for (ents.items) |e| for (used.items) |c| {
            try laterAnchor(cx, &later, try w.hole(2), bases, word(bases, 1 + e.i * classes + c));
        };
        try flush(cx, w, ba, &later);
    }
    try w.link(covs_at, base);
    try writeCoverage(w, try glyphsOf(cx, mark_ents));
    try w.link(covs_at + 2, base);
    try writeCoverage(w, try glyphsOf(cx, ents.items));
    return true;
}

// ── lookups ────────────────────────────────────────────────────────────────

pub const Lookup = struct {
    /// The type, an extension's unwrapped.
    kind: u16,
    flag: u16,
    mark_set: ?u16,
    table: []const u8,
    count: usize,
    extension: bool,

    /// Takes a step a subtable: an extension lookup reads all of them, and
    /// many lookups (or rules) may name one long list.
    pub fn read(cx: *Cx, list: []const u8, index: usize, gsub: bool) Error!Lookup {
        const t = try need(list, 2 + index * 2);
        var l: Lookup = .{
            .kind = try at(u16, t, 0),
            .flag = try at(u16, t, 2),
            .mark_set = null,
            .table = t,
            .count = try at(u16, t, 4),
            .extension = false,
        };
        try cx.step(1 + l.count);
        if (l.flag & 0x10 != 0) l.mark_set = try at(u16, t, 6 + l.count * 2);
        const ext: u16 = if (gsub) 7 else 9;
        if (l.kind == ext) {
            l.extension = true;
            l.kind = 0;
            for (0..l.count) |i| {
                const st = try need(t, 6 + i * 2);
                const kind = try at(u16, st, 2);
                if (try at(u16, st, 0) != 1 or kind == ext or (l.kind != 0 and kind != l.kind)) return error.Malformed;
                l.kind = kind;
            }
        }
        if (l.count > 0 and (l.kind == 0 or l.kind > @as(u16, if (gsub) 8 else 9) or (!gsub and l.kind == 9))) return error.Malformed;
        return l;
    }

    pub fn subtable(l: Lookup, i: usize) Error![]const u8 {
        const st = try need(l.table, 6 + i * 2);
        if (!l.extension) return st;
        return from(st, try at(u32, st, 4));
    }

    /// Multiple, ligature and contextual substitutions can change the
    /// number of glyphs (fontTools' `may_have_non_1to1`).
    fn changesLength(l: Lookup) bool {
        return switch (l.kind) {
            2, 4, 5, 6 => true,
            else => false,
        };
    }
};

pub fn lookupCount(list: ?[]const u8) Error!usize {
    return if (list) |l| try at(u16, l, 0) else 0;
}

/// Subsets one subtable into `w`; false (and nothing written) when nothing
/// of it is left.
fn subtable(cx: *Cx, gsub: bool, kind: u16, d: []const u8, w: *W) Error!bool {
    const start = w.mark();
    errdefer w.reset(start);
    const kept = if (gsub) switch (kind) {
        1 => try singleSubst(cx, d, w),
        2 => try sequences(cx, d, w, false),
        3 => try sequences(cx, d, w, true),
        4 => try ligatureSubst(cx, d, w),
        5 => try context(cx, d, w, false),
        6 => try context(cx, d, w, true),
        8 => try reverseSubst(cx, d, w),
        else => return error.Malformed,
    } else switch (kind) {
        1 => try singlePos(cx, d, w),
        2 => try pairPos(cx, d, w),
        3 => try cursivePos(cx, d, w),
        4 => try markPos(cx, d, w, .base),
        5 => try markPos(cx, d, w, .ligature),
        6 => try markPos(cx, d, w, .mark),
        7 => try context(cx, d, w, false),
        8 => try context(cx, d, w, true),
        else => return error.Malformed,
    };
    // what is written is bounded by the source, not by the steps alone: many
    // subtables of one run of bytes may each write all of it, and the result
    // is compressed for the web at a second a megabyte
    const written = if (kept) w.mark().buf - start.buf else 0;
    if (written > cx.write_left) return error.Malformed;
    cx.write_left -= written;
    if (builtin.is_test) variation.test_work +|= written;
    if (!kept) w.reset(start);
    return kept;
}

/// Every lookup the rules of a contextual subtable name, before subsetting.
fn rawRefs(cx: *Cx, d: []const u8, chain: bool, out: *std.ArrayList(u16)) Error!void {
    const format = try at(u16, d, 0);
    var records: []const u8 = &.{};
    switch (format) {
        1, 2 => {
            const count_at: usize = if (format == 2 and chain) 10 else if (format == 2) 6 else 4;
            const sets: usize = try at(u16, d, count_at);
            try cx.step(sets);
            for (0..sets) |k| {
                const set = try link(d, count_at + 2 + k * 2) orelse continue;
                const n: usize = try at(u16, set, 0);
                try cx.step(n);
                for (0..n) |j| {
                    const r = try Rule.read(try link(set, 2 + j * 2) orelse continue, chain);
                    try cx.step(r.records.len / 4);
                    for (0..r.records.len / 4) |i| try out.append(cx.arena, word(r.records, i * 2 + 1));
                }
            }
            return;
        },
        3 => if (chain) {
            var p: usize = 2;
            for (0..3) |_| p += 2 + @as(usize, try at(u16, d, p)) * 2;
            records = try bytes(d, p + 2, @as(usize, try at(u16, d, p)) * 4);
        } else {
            records = try bytes(d, 6 + @as(usize, try at(u16, d, 2)) * 2, @as(usize, try at(u16, d, 4)) * 4);
        },
        else => return error.Malformed,
    }
    try cx.step(records.len / 4);
    for (0..records.len / 4) |i| try out.append(cx.arena, word(records, i * 2 + 1));
}

// ── scripts and features ───────────────────────────────────────────────────

const no_feature: u16 = 0xffff;

const LangSys = struct {
    tag: [4]u8 = .{ 0, 0, 0, 0 },
    req: u16,
    features: std.ArrayList(u16),

    fn read(cx: *Cx, t: []const u8, feature_count: usize) Error!LangSys {
        var l: LangSys = .{ .req = try at(u16, t, 2), .features = .empty };
        if (l.req != no_feature and l.req >= feature_count) return error.Malformed;
        const n: usize = try at(u16, t, 4);
        // a language system takes memory of its own, and many scripts may name
        // the same ones; its features are subset, remapped, gathered, sorted
        // and written after, a few passes over each
        try cx.step(16 + 4 * n);
        for (0..n) |i| {
            const f = try at(u16, t, 6 + i * 2);
            if (f >= feature_count) return error.Malformed;
            try l.features.append(cx.arena, f);
        }
        return l;
    }

    /// fontTools' `LangSys.subset_features`: `keep` (ascending) are the
    /// features that stay, renumbered by their place in it.
    fn subset(l: *LangSys, keep: []const u16) bool {
        l.req = if (place(keep, l.req)) |p| p else no_feature;
        var n: usize = 0;
        for (l.features.items) |f| if (place(keep, f)) |p| {
            l.features.items[n] = p;
            n += 1;
        };
        l.features.items.len = n;
        return n > 0 or l.req != no_feature;
    }

    /// fontTools' `LangSys.prune_features` with an index map.
    fn remap(l: *LangSys, map: []const u16) bool {
        l.req = if (l.req != no_feature and map[l.req] != none) map[l.req] else no_feature;
        var n: usize = 0;
        for (l.features.items) |f| if (map[f] != none) {
            l.features.items[n] = map[f];
            n += 1;
        };
        l.features.items.len = n;
        return n > 0 or l.req != no_feature;
    }
};

fn place(list: []const u16, v: u16) ?u16 {
    const i = std.sort.binarySearch(u16, list, v, struct {
        fn order(k: u16, x: u16) std.math.Order {
            return std.math.order(k, x);
        }
    }.order) orelse return null;
    return @intCast(i);
}

const Script = struct {
    tag: [4]u8,
    default: ?LangSys,
    langs: std.ArrayList(LangSys),
};

const Feature = struct {
    tag: [4]u8,
    lookups: std.ArrayList(u16),

    /// Equal tag and lookups; a step, and one for each lookup compared: many
    /// features may name one long lookup list.
    fn same(a: Feature, cx: *Cx, b: Feature) Error!bool {
        try cx.step(1);
        if (!std.mem.eql(u8, &a.tag, &b.tag) or a.lookups.items.len != b.lookups.items.len) return false;
        try cx.step(a.lookups.items.len);
        return std.mem.eql(u16, a.lookups.items, b.lookups.items);
    }
};

/// A GSUB or GPOS table: its scripts and features decoded, its lookups as
/// the source's indices in the order of the list.
pub const Header = struct {
    gsub: bool,
    list: ?[]const u8,
    scripts: std.ArrayList(Script) = .empty,
    features: std.ArrayList(Feature) = .empty,
    lookups: std.ArrayList(u16) = .empty,

    pub fn read(cx: *Cx, t: []const u8, gsub: bool) Error!Header {
        if (try at(u16, t, 0) != 1) return error.Malformed;
        var h: Header = .{ .gsub = gsub, .list = try link(t, 8) };
        const lookups = try lookupCount(h.list);
        for (0..lookups) |i| try h.lookups.append(cx.arena, @intCast(i));
        var listed_lookups: usize = 0;
        if (try link(t, 6)) |fl| {
            const n: usize = try at(u16, fl, 0);
            for (0..n) |i| {
                const f = try need(fl, 6 + i * 6);
                var feature: Feature = .{ .tag = (try bytes(fl, 2 + i * 6, 4))[0..4].*, .lookups = .empty };
                const m: usize = try at(u16, f, 2);
                try cx.step(m + 1);
                listed_lookups += m;
                if (listed_lookups > max_feature_lookups) return error.Malformed;
                for (0..m) |k| {
                    const li = try at(u16, f, 4 + k * 2);
                    if (li >= lookups) return error.Malformed;
                    try feature.lookups.append(cx.arena, li);
                }
                try h.features.append(cx.arena, feature);
            }
        }
        if (cx.opts.location) |loc| try h.featureVariations(cx, t, loc, listed_lookups);
        if (try link(t, 4)) |sl| {
            const n: usize = try at(u16, sl, 0);
            var listed: usize = 0;
            for (0..n) |i| {
                const s = try need(sl, 6 + i * 6);
                var script: Script = .{ .tag = (try bytes(sl, 2 + i * 6, 4))[0..4].*, .default = null, .langs = .empty };
                if (try link(s, 0)) |l| {
                    script.default = try .read(cx, l, h.features.items.len);
                    listed += script.default.?.features.items.len;
                    if (listed > max_lang_features) return error.Malformed;
                }
                const m: usize = try at(u16, s, 2);
                try cx.step(m + 1);
                for (0..m) |k| {
                    var l: LangSys = try .read(cx, try need(s, 8 + k * 6), h.features.items.len);
                    l.tag = (try bytes(s, 4 + k * 6, 4))[0..4].*;
                    listed += l.features.items.len;
                    if (listed > max_lang_features) return error.Malformed;
                    try script.langs.append(cx.arena, l);
                }
                try h.scripts.append(cx.arena, script);
            }
        }
        return h;
    }

    /// fontTools' instancer with every axis pinned
    /// (`instantiateFeatureVariations`): the first record whose conditions
    /// all hold at `loc` puts its alternate features in place of the font's.
    /// A condition other than an axis range (formats 2 to 5) never holds
    /// there, as fontTools ignores it; each record's conditions are read up
    /// to the first that fails, as fontTools reads them (an axis past the
    /// font's refuses the table), and the chosen record's substitutions are
    /// read whole.
    fn featureVariations(h: *Header, cx: *Cx, t: []const u8, loc: *const variation.Location, listed: usize) Error!void {
        var listed_lookups = listed;
        if (try at(u16, t, 2) == 0) return; // version 1.0 has none
        const off = try at(u32, t, 10);
        if (off == 0) return;
        const fv = try from(t, off);
        const n = try at(u32, fv, 4);
        try cx.step(n);
        var chosen: ?[]const u8 = null;
        for (0..n) |i| {
            const rec = 8 + @as(usize, i) * 8;
            const set_off = try at(u32, fv, rec);
            const holds = if (set_off == 0) true else holds: {
                const set = try from(fv, set_off);
                const conditions = try at(u16, set, 0);
                try cx.step(conditions);
                var all = true;
                for (0..conditions) |k| {
                    const c = try from32(set, try at(u32, set, 2 + k * 4));
                    switch (try at(u16, c, 0)) {
                        1 => {
                            const axis = try at(u16, c, 2);
                            if (axis >= loc.coords.len) return error.Malformed;
                            const v = loc.coords[axis];
                            if (!(f2dot14(try at(u16, c, 4)) <= v and v <= f2dot14(try at(u16, c, 6)))) break :holds false;
                        },
                        2...5 => all = false,
                        else => return error.Malformed,
                    }
                }
                break :holds all;
            };
            if (holds and chosen == null) chosen = try from32(fv, try at(u32, fv, rec + 4));
        }
        const subst = chosen orelse return;
        if (try at(u32, subst, 0) != 0x00010000) return error.Malformed;
        const m: usize = try at(u16, subst, 4);
        for (0..m) |k| {
            const index = try at(u16, subst, 6 + k * 6);
            if (index >= h.features.items.len) return error.Malformed;
            const alt = try from32(subst, try at(u32, subst, 8 + k * 6));
            const count: usize = try at(u16, alt, 2);
            try cx.step(count + 1);
            listed_lookups += count;
            if (listed_lookups > max_feature_lookups) return error.Malformed;
            var lookups: std.ArrayList(u16) = .empty;
            for (0..count) |j| {
                const li = try at(u16, alt, 4 + j * 2);
                if (li >= h.lookups.items.len) return error.Malformed;
                try lookups.append(cx.arena, li);
            }
            h.features.items[index].lookups = lookups;
        }
    }

    /// GSUB keeps a script left without features (Firefox needs them).
    fn retainEmpty(h: *const Header) bool {
        return h.gsub;
    }

    /// fontTools' `FeatureList.subset_features` and
    /// `ScriptList.subset_features`: `keep` ascending.
    fn keepFeatures(h: *Header, keep: []const u16) void {
        var n: usize = 0;
        for (keep) |i| if (i < h.features.items.len) {
            h.features.items[n] = h.features.items[i];
            n += 1;
        };
        h.features.items.len = n;
        h.eachLangSys(.{ .keep = keep });
    }

    const Change = union(enum) { keep: []const u16, map: []const u16 };

    fn eachLangSys(h: *Header, change: Change) void {
        var n: usize = 0;
        for (h.scripts.items) |*s| {
            if (s.default) |*d| {
                const left = switch (change) {
                    .keep => |k| d.subset(k),
                    .map => |m| d.remap(m),
                };
                if (!left and !std.mem.eql(u8, &s.tag, "DFLT")) s.default = null;
            }
            var k: usize = 0;
            for (s.langs.items) |*l| {
                const left = switch (change) {
                    .keep => |keep| l.subset(keep),
                    .map => |m| l.remap(m),
                };
                if (!left) continue;
                s.langs.items[k] = l.*;
                k += 1;
            }
            s.langs.items.len = k;
            if (k == 0 and s.default == null and !h.retainEmpty()) continue;
            h.scripts.items[n] = s.*;
            n += 1;
        }
        h.scripts.items.len = n;
    }

    /// The features the scripts name, ascending.
    fn usedFeatures(h: *const Header, cx: *Cx) Error![]u16 {
        var out: std.ArrayList(u16) = .empty;
        for (h.scripts.items) |s| {
            for (s.langs.items) |l| try addLangSys(cx, &out, l);
            if (s.default) |d| try addLangSys(cx, &out, d);
        }
        return uniq(out.items);
    }

    fn addLangSys(cx: *Cx, out: *std.ArrayList(u16), l: LangSys) Error!void {
        try out.appendSlice(cx.arena, l.features.items);
        if (l.req != no_feature) try out.append(cx.arena, l.req);
    }

    /// The lookups of `features`, ascending.
    fn featureLookups(h: *const Header, cx: *Cx, features: []const u16) Error![]u16 {
        var out: std.ArrayList(u16) = .empty;
        for (features) |f| if (f < h.features.items.len) try out.appendSlice(cx.arena, h.features.items[f].lookups.items);
        return uniq(out.items);
    }

    /// fontTools' `subset_lookups`: the lookups at `keep` (ascending
    /// places) stay, renumbered; then the features left without lookups go
    /// (but `pref`), and with them language systems and scripts.
    fn keepLookups(h: *Header, cx: *Cx, keep: []const u16) Error!void {
        var n: usize = 0;
        for (keep) |i| if (i < h.lookups.items.len) {
            h.lookups.items[n] = h.lookups.items[i];
            n += 1;
        };
        h.lookups.items.len = n;
        var features: std.ArrayList(u16) = .empty;
        for (h.features.items, 0..) |*f, i| {
            var k: usize = 0;
            for (f.lookups.items) |l| if (place(keep, l)) |p| {
                f.lookups.items[k] = p;
                k += 1;
            };
            f.lookups.items.len = k;
            if (k > 0 or std.mem.eql(u8, &f.tag, "pref")) try features.append(cx.arena, @intCast(i));
        }
        h.keepFeatures(features.items);
    }

    /// fontTools' `prune_lookups`: the lookups the features reach, directly
    /// or through contextual rules (`refs`), ascending.
    fn reachable(h: *const Header, cx: *Cx, refs: []const []const u16) Error![]u16 {
        const count = h.lookups.items.len;
        const seen = try cx.arena.alloc(bool, count);
        @memset(seen, false);
        var work: std.ArrayList(u16) = .empty;
        for (try h.featureLookups(cx, try h.usedFeatures(cx))) |l| if (l < count and !seen[l]) {
            seen[l] = true;
            try work.append(cx.arena, l);
        };
        while (work.pop()) |l| for (refs[l]) |r| if (r < count and !seen[r]) {
            try cx.step(1);
            seen[r] = true;
            try work.append(cx.arena, r);
        };
        var out: std.ArrayList(u16) = .empty;
        for (seen, 0..) |s, i| if (s) try out.append(cx.arena, @intCast(i));
        return out.items;
    }

    /// fontTools' `remove_redundant_langsys`: a language system equal to
    /// its script's default goes.
    fn dropRedundantLangSys(h: *Header, cx: *Cx) Error!void {
        const fs = h.features.items;
        for (h.scripts.items) |*s| {
            const d = s.default orelse continue;
            var k: usize = 0;
            for (s.langs.items) |l| {
                const same = l.features.items.len == d.features.items.len and (l.req == no_feature) == (d.req == no_feature) and
                    (d.req == no_feature or try fs[d.req].same(cx, fs[l.req])) and for (l.features.items, d.features.items) |a, b|
                {
                    if (!try fs[a].same(cx, fs[b])) break false;
                } else true;
                if (same) continue;
                s.langs.items[k] = l;
                k += 1;
            }
            s.langs.items.len = k;
        }
    }

    /// fontTools' `prune_features`: the features no language system names
    /// go, a feature equal to an earlier one of its tag is replaced by it.
    fn pruneFeatures(h: *Header, cx: *Cx) Error!void {
        const used = try h.usedFeatures(cx);
        const map = try cx.arena.alloc(u16, h.features.items.len);
        @memset(map, none);
        var keep: std.ArrayList(u16) = .empty;
        for (used) |i| {
            const same = for (keep.items) |j| {
                if (try h.features.items[j].same(cx, h.features.items[i])) break j;
            } else null;
            if (same) |j| map[i] = map[j] else {
                map[i] = @intCast(keep.items.len);
                try keep.append(cx.arena, i);
            }
        }
        var n: usize = 0;
        for (keep.items) |i| {
            h.features.items[n] = h.features.items[i];
            n += 1;
        }
        h.features.items.len = n;
        h.eachLangSys(.{ .map = map });
    }

    /// fontTools' `prune_pre_subset`: the scripts asked for
    /// (`subset_script_tags`), then the features (`subset_feature_tags`,
    /// not called for `*`).
    fn choose(h: *Header, cx: *Cx) Error!void {
        switch (cx.opts.scripts) {
            .all => {},
            .only => |list| h.keepScripts(list),
        }
        var keep: std.ArrayList(u16) = .empty;
        for (h.features.items, 0..) |f, i| {
            const kept = switch (cx.opts.features) {
                .all => return,
                .default => isDefault(f.tag),
                .only => |tags| for (tags) |x| {
                    if (std.mem.eql(u8, &x, &f.tag)) break true;
                } else false,
            };
            if (kept) try keep.append(cx.arena, @intCast(i));
        }
        h.keepFeatures(keep.items);
    }

    /// fontTools' `subset_script_tags`: the scripts named; of a script named
    /// with languages, only those (its default with `dflt`).
    fn keepScripts(h: *Header, list: []const ScriptChoice) void {
        var n: usize = 0;
        for (h.scripts.items) |s| {
            var named = false;
            var every = false;
            for (list) |x| if (std.mem.eql(u8, &x.tag, &s.tag)) {
                named = true;
                every = every or x.lang == null;
            };
            if (!named) continue;
            var script = s;
            if (!every) {
                var k: usize = 0;
                for (script.langs.items) |l| if (langNamed(list, s.tag, l.tag)) {
                    script.langs.items[k] = l;
                    k += 1;
                };
                script.langs.items.len = k;
                if (!langNamed(list, s.tag, "dflt".*)) script.default = null;
            }
            h.scripts.items[n] = script;
            n += 1;
        }
        h.scripts.items.len = n;
    }

    fn langNamed(list: []const ScriptChoice, script: [4]u8, lang: [4]u8) bool {
        for (list) |x| if (std.mem.eql(u8, &x.tag, &script) and x.lang != null and std.mem.eql(u8, &x.lang.?, &lang)) return true;
        return false;
    }
};

fn uniq(items: []u16) []u16 {
    std.sort.pdq(u16, items, {}, std.sort.asc(u16));
    var n: usize = 0;
    for (items) |v| {
        if (n > 0 and items[n - 1] == v) continue;
        items[n] = v;
        n += 1;
    }
    return items[0..n];
}

// ── closure ────────────────────────────────────────────────────────────────

/// What a lookup is applied to: one glyph or a set of them.
const Cur = union(enum) {
    one: u16,
    set: *const Bits,

    fn has(c: Cur, g: u16) bool {
        return switch (c) {
            .one => |o| o == g,
            .set => |s| g < s.bit_length and s.isSet(g),
        };
    }
};

const Closure = struct {
    cx: Cx,
    gpa: Allocator,
    glyphs: *Bits,
    n: usize,
    list: ?[]const u8,
    memo: []Memo,
    depth: usize = 0,

    const Memo = struct { count: usize = std.math.maxInt(usize), covered: ?Bits = null };

    fn has(cl: *const Closure, g: u16) bool {
        return g < cl.glyphs.bit_length and cl.glyphs.isSet(g);
    }

    fn add(cl: *Closure, g: u16) void {
        if (g >= cl.glyphs.bit_length or cl.glyphs.isSet(g)) return;
        cl.glyphs.set(g);
        cl.n += 1;
    }

    // The set operations. Each costs the words of the set, taken from the
    // budget here so that no caller can forget it: a set of 65 535 glyphs is
    // 1024 of them, and a lookup visit does several.

    fn price(cl: *Closure, bit_length: usize) Error!void {
        try cl.cx.step(1 + bit_length / 64);
    }

    fn newSet(cl: *Closure, bit_length: usize) Error!Bits {
        try cl.price(bit_length);
        return Bits.initEmpty(cl.gpa, bit_length);
    }

    fn emptySet(cl: *Closure) Error!Bits {
        return cl.newSet(cl.glyphs.bit_length);
    }

    fn copySet(cl: *Closure, s: *const Bits) Error!Bits {
        try cl.price(s.bit_length);
        return s.clone(cl.gpa);
    }

    fn unite(cl: *Closure, into: *Bits, s: *const Bits) Error!void {
        try cl.price(s.bit_length);
        into.setUnion(s.*);
    }

    fn isSubset(cl: *Closure, s: *const Bits, of: *const Bits) Error!bool {
        try cl.price(s.bit_length);
        return s.subsetOf(of.*);
    }

    fn clearSet(cl: *Closure, s: *Bits) Error!void {
        try cl.price(s.bit_length);
        s.unsetAll();
    }

    /// fontTools' `Lookup.closure_glyphs`, its memo included: a lookup is
    /// not applied again to glyphs it has seen while the set stays as large.
    fn lookup(cl: *Closure, li: usize, cur: ?Cur) Error!void {
        if (li >= cl.memo.len) return;
        var snapshot: ?Bits = null;
        defer if (snapshot) |*s| s.deinit(cl.gpa);
        const c: Cur = cur orelse blk: {
            snapshot = try cl.copySet(cl.glyphs);
            break :blk .{ .set = &snapshot.? };
        };
        const memo = &cl.memo[li];
        if (memo.covered == null) memo.covered = try cl.emptySet();
        const covered = &memo.covered.?;
        if (memo.count != cl.n) {
            memo.count = cl.n;
            try cl.clearSet(covered);
        }
        switch (c) {
            .one => |g| {
                if (g >= covered.bit_length or covered.isSet(g)) return;
                covered.set(g);
            },
            .set => |s| {
                if (try cl.isSubset(s, covered)) return;
                try cl.unite(covered, s);
            },
        }
        if (cl.depth == max_nesting) return error.Malformed;
        cl.depth += 1;
        defer cl.depth -= 1;
        const l = try Lookup.read(&cl.cx, cl.list.?, li, true);
        for (0..l.count) |i| try cl.subtable(l.kind, try l.subtable(i), c);
    }

    /// The glyphs of a coverage that `cur` holds, with their indices.
    fn meet(cl: *Closure, cov: Coverage, cur: Cur) Error![]Coverage.Entry {
        var out: std.ArrayList(Coverage.Entry) = .empty;
        switch (cur) {
            .one => |g| if (cov.index(g)) |i| try out.append(cl.cx.arena, .{ .glyph = g, .index = i }),
            .set => |s| {
                var it = cov.iter();
                while (it.next()) |e| {
                    try cl.cx.step(1);
                    if (e.glyph < s.bit_length and s.isSet(e.glyph)) try out.append(cl.cx.arena, e);
                }
            },
        }
        return out.items;
    }

    fn subtable(cl: *Closure, kind: u16, d: []const u8, cur: Cur) Error!void {
        const cx = &cl.cx;
        switch (kind) {
            1 => {
                const format = try at(u16, d, 0);
                if (format != 1 and format != 2) return error.Malformed;
                const field4 = try at(u16, d, 4);
                const cov: Coverage = try .readAs(cx, try need(d, 2), format == 1);
                if (format == 2) try cov.sameCount(field4);
                for (try cl.meet(cov, cur)) |e| {
                    cl.add(if (format == 1) e.glyph +% field4 else try at(u16, d, 6 + @as(usize, e.index) * 2));
                }
            },
            2, 3 => {
                if (try at(u16, d, 0) != 1) return error.Malformed;
                const count = try at(u16, d, 4);
                const cov: Coverage = try .read(cx, try need(d, 2));
                if (kind == 3) try cov.sameCount(count);
                for (try cl.meet(cov, cur)) |e| {
                    if (e.index >= count) continue;
                    const seq = try need(d, 6 + @as(usize, e.index) * 2);
                    const n: usize = try at(u16, seq, 0);
                    try cx.step(n);
                    for (0..n) |k| cl.add(try at(u16, seq, 2 + k * 2));
                }
            },
            4 => {
                if (try at(u16, d, 0) != 1) return error.Malformed;
                const cov: Coverage = try .read(cx, try need(d, 2));
                try cov.sameCount(try at(u16, d, 4));
                for (try cl.meet(cov, cur)) |e| {
                    const set = try need(d, 6 + @as(usize, e.index) * 2);
                    const n: usize = try at(u16, set, 0);
                    for (0..n) |k| {
                        const lig = try need(set, 2 + k * 2);
                        const comps: usize = try at(u16, lig, 2);
                        if (comps == 0) return error.Malformed;
                        try cx.step(comps);
                        const all = for (1..comps) |j| {
                            if (!cl.has(try at(u16, lig, 2 + j * 2))) break false;
                        } else true;
                        if (all) cl.add(try at(u16, lig, 0));
                    }
                }
            },
            5, 6 => try cl.context(d, kind == 6, cur),
            8 => {
                if (try at(u16, d, 0) != 1) return error.Malformed;
                const cov: Coverage = try .read(cx, try need(d, 2));
                const back: usize = try at(u16, d, 4);
                const ahead_at = 6 + back * 2;
                const subst_at = ahead_at + 2 + @as(usize, try at(u16, d, ahead_at)) * 2;
                try cov.sameCount(try at(u16, d, subst_at));
                const hits = try cl.meet(cov, cur);
                if (hits.len == 0) return;
                const ahead: usize = try at(u16, d, ahead_at);
                for (0..back + ahead) |k| {
                    const field = if (k < back) 6 + k * 2 else ahead_at + 2 + (k - back) * 2;
                    if (!try cl.meetsGlyphs(try .readSet(cx, try need(d, field)))) return;
                }
                for (hits) |e| cl.add(try at(u16, d, subst_at + 2 + @as(usize, e.index) * 2));
            },
            else => return error.Malformed,
        }
    }

    fn meetsGlyphs(cl: *Closure, cov: Coverage) Error!bool {
        var it = cov.iter();
        while (it.next()) |e| {
            try cl.cx.step(1);
            if (cl.has(e.glyph)) return true;
        }
        return false;
    }

    /// Which classes of `cd` a glyph of the set has.
    fn presentClasses(cl: *Closure, cd: ClassDef) Error!Bits {
        var present = try cl.newSet(0x10000);
        errdefer present.deinit(cl.gpa);
        var classed: usize = 0;
        var it = cd.iter();
        while (try it.next(&cl.cx)) |e| if (cl.has(e.glyph)) {
            present.set(e.class);
            classed += 1;
        };
        if (classed < cl.n) present.set(0);
        return present;
    }

    /// The glyphs of `within` whose class is `class`.
    fn classMembers(cl: *Closure, cd: ClassDef, class: u16, within: Cur) Error!Bits {
        var out = try cl.emptySet();
        errdefer out.deinit(cl.gpa);
        if (class == 0) {
            switch (within) {
                .one => |g| if (g < out.bit_length) out.set(g),
                .set => |s| try cl.unite(&out, s),
            }
            var it = cd.iter();
            while (try it.next(&cl.cx)) |e| if (e.glyph < out.bit_length) out.unset(e.glyph);
        } else {
            var it = cd.iter();
            while (try it.next(&cl.cx)) |e| if (e.class == class and within.has(e.glyph)) out.set(e.glyph);
        }
        return out;
    }

    /// fontTools' `ContextSubst.closure_glyphs`.
    fn context(cl: *Closure, d: []const u8, chain: bool, cur: Cur) Error!void {
        const cx = &cl.cx;
        const format = try at(u16, d, 0);
        const first_cov = switch (format) {
            1, 2 => try need(d, 2),
            3 => if (chain) blk: {
                const back: usize = try at(u16, d, 2);
                if (try at(u16, d, 4 + back * 2) == 0) return error.Malformed;
                break :blk try need(d, 6 + back * 2);
            } else blk: {
                if (try at(u16, d, 2) == 0) return error.Malformed;
                break :blk try need(d, 6);
            },
            else => return error.Malformed,
        };
        const hits = try cl.meet(try .readAs(cx, first_cov, format != 1), cur);
        if (hits.len == 0) return;
        var hit_set = try cl.emptySet();
        defer hit_set.deinit(cl.gpa);
        for (hits) |e| hit_set.set(e.glyph);
        switch (format) {
            1 => {
                const sets = try at(u16, d, 4);
                for (hits) |e| {
                    if (e.index >= sets) continue;
                    const set = try link(d, 6 + @as(usize, e.index) * 2) orelse continue;
                    const n: usize = try at(u16, set, 0);
                    try cx.step(n);
                    for (0..n) |k| {
                        const r = try Rule.read(try link(set, 2 + k * 2) orelse continue, chain);
                        try cx.step(r.steps());
                        const all = for (r.seqs) |s| {
                            if (for (0..s.len / 2) |i| {
                                if (!cl.has(word(s, i))) break true;
                            } else false) break false;
                        } else true;
                        if (!all) continue;
                        try cl.nested(r.records, r.inputLen(), .{ .glyphs = .{ .first = e.glyph, .rest = r.seqs[1] } });
                    }
                }
            },
            2 => {
                var defs: [3]ClassDef = .{ .{}, .{}, .{} };
                for (0..3) |k| {
                    if (chain or k == 1) defs[k] = try ClassDef.read(cx, try link(d, if (chain) 4 + k * 2 else 4));
                }
                const count_at: usize = if (chain) 10 else 6;
                const sets = try at(u16, d, count_at);
                var present: [3]Bits = undefined;
                var made: usize = 0;
                defer for (present[0..made]) |*p| p.deinit(cl.gpa);
                for (0..3) |k| {
                    present[k] = try cl.presentClasses(defs[k]);
                    made += 1;
                }
                var classes: std.ArrayList(u16) = .empty;
                for (hits) |e| try classes.append(cx.arena, defs[1].class(e.glyph));
                for (uniq(classes.items)) |class| {
                    if (class >= sets) continue;
                    const set = try link(d, count_at + 2 + @as(usize, class) * 2) orelse continue;
                    const n: usize = try at(u16, set, 0);
                    try cx.step(n);
                    for (0..n) |k| {
                        const r = try Rule.read(try link(set, 2 + k * 2) orelse continue, chain);
                        try cx.step(r.steps());
                        const all = for (r.seqs, 0..) |s, j| {
                            if (for (0..s.len / 2) |i| {
                                if (!present[j].isSet(word(s, i))) break true;
                            } else false) break false;
                        } else true;
                        if (!all) continue;
                        try cl.nested(r.records, r.inputLen(), .{ .classes = .{ .def = defs[1], .first = class, .hits = &hit_set, .rest = r.seqs[1] } });
                    }
                }
            },
            3 => {
                var counts: [3]usize = .{ 0, 0, 0 };
                var fields: [3]usize = .{ 0, 0, 0 };
                var records: []const u8 = undefined;
                if (chain) {
                    var p: usize = 2;
                    for (0..3) |k| {
                        counts[k] = try at(u16, d, p);
                        fields[k] = p + 2;
                        p += 2 + counts[k] * 2;
                    }
                    records = try bytes(d, p + 2, @as(usize, try at(u16, d, p)) * 4);
                } else {
                    counts[1] = try at(u16, d, 2);
                    fields[1] = 6;
                    records = try bytes(d, 6 + counts[1] * 2, @as(usize, try at(u16, d, 4)) * 4);
                }
                try cx.step(counts[0] + counts[1] + counts[2]);
                var inputs = try cx.arena.alloc(Coverage, counts[1]);
                for (0..3) |k| for (0..counts[k]) |i| {
                    const cov: Coverage = try .readSet(cx, try link(d, fields[k] + i * 2) orelse return);
                    if (!try cl.meetsGlyphs(cov)) return;
                    if (k == 1) inputs[i] = cov;
                };
                try cl.nested(records, counts[1], .{ .coverages = .{ .inputs = inputs, .hits = &hit_set } });
            },
            else => unreachable,
        }
    }

    /// Where the glyphs of each place of a matched input come from.
    const Places = union(enum) {
        glyphs: struct { first: u16, rest: []const u8 },
        classes: struct { def: ClassDef, first: u16, hits: *const Bits, rest: []const u8 },
        coverages: struct { inputs: []const Coverage, hits: *const Bits },
    };

    /// The lookups of a matched rule, applied to the glyphs at their place;
    /// to every glyph once a lookup before may have moved the places
    /// (fontTools' "chaos").
    fn nested(cl: *Closure, records: []const u8, input_len: usize, places: Places) Error!void {
        // many rules and subtables may name the same records; what a record
        // does to a set of glyphs is priced by the set operations
        try cl.cx.step(records.len / 4);
        var chaos = try cl.newSet(input_len);
        defer chaos.deinit(cl.gpa);
        var chaos_from: usize = std.math.maxInt(usize);
        for (0..records.len / 4) |k| {
            const seq = word(records, k * 2);
            const li = word(records, k * 2 + 1);
            if (seq >= input_len) return error.Malformed; // fontTools: IndexError
            if (li >= cl.memo.len) continue;
            const l = try Lookup.read(&cl.cx, cl.list.?, li, true);
            const in_chaos = seq >= chaos_from or chaos.isSet(seq);
            var made: ?Bits = null;
            defer if (made) |*m| m.deinit(cl.gpa);
            var cur: ?Cur = null;
            if (!in_chaos) switch (places) {
                .glyphs => |p| cur = .{ .one = if (seq == 0) p.first else word(p.rest, seq - 1) },
                .classes => |p| {
                    if (seq == 0) {
                        made = try cl.classMembers(p.def, p.first, .{ .set = p.hits });
                    } else {
                        made = try cl.classMembers(p.def, word(p.rest, seq - 1), .{ .set = cl.glyphs });
                    }
                    cur = .{ .set = &made.? };
                },
                .coverages => |p| {
                    if (seq == 0) {
                        cur = .{ .set = p.hits };
                    } else {
                        made = try cl.emptySet();
                        // the records of a set passed over, and the glyphs below
                        try cl.cx.step(p.inputs[seq].n);
                        var it = p.inputs[seq].iter();
                        while (it.next()) |e| {
                            try cl.cx.step(1);
                            if (cl.has(e.glyph)) made.?.set(e.glyph);
                        }
                        cur = .{ .set = &made.? };
                    }
                },
            };
            chaos.set(seq);
            if (l.changesLength()) chaos_from = @min(chaos_from, seq);
            try cl.lookup(li, cur);
        }
    }
};

/// Adds to `glyphs` (a bit for each glyph of the font) every glyph that the
/// kept features' substitutions can make of them, through contextual rules
/// too, until no more come (fontTools' GSUB closure).
pub fn closure(gpa: Allocator, gsub: []const u8, glyphs: *Bits, opts: Options) Error!void {
    return closureBudget(gpa, gsub, glyphs, opts, budget_steps);
}

/// `closure` with `budget` steps (tests: the limit).
pub fn closureBudget(gpa: Allocator, gsub: []const u8, glyphs: *Bits, opts: Options, budget: usize) Error!void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var reader: Cx = .{ .arena = arena_state.allocator(), .opts = opts };
    var h = try Header.read(&reader, gsub, true);
    var cl: Closure = .{
        .cx = .{ .arena = arena_state.allocator(), .budget = budget, .opts = opts },
        .gpa = gpa,
        .glyphs = glyphs,
        .n = glyphs.count(),
        .list = h.list,
        .memo = try arena_state.allocator().alloc(Closure.Memo, h.lookups.items.len),
    };
    @memset(cl.memo, .{});
    defer for (cl.memo) |*m| if (m.covered) |*c| c.deinit(gpa);
    try h.choose(&cl.cx);
    const lookups = try h.featureLookups(&cl.cx, try h.usedFeatures(&cl.cx));
    while (true) {
        const before = cl.n;
        for (lookups) |li| try cl.lookup(li, null);
        if (cl.n == before) break;
    }
}

// ── subset ─────────────────────────────────────────────────────────────────

pub const Tables = struct {
    gsub: ?[]const u8 = null,
    gpos: ?[]const u8 = null,
    gdef: ?[]const u8 = null,
};

/// The tables of the subset, each null when nothing of it is left; the
/// caller frees them.
pub const Subset = struct {
    gsub: ?[]u8 = null,
    gpos: ?[]u8 = null,
    gdef: ?[]u8 = null,

    pub fn deinit(s: *Subset, gpa: Allocator) void {
        for ([_]?[]u8{ s.gsub, s.gpos, s.gdef }) |t| if (t) |b| gpa.free(b);
        s.* = undefined;
    }
};

/// GSUB, GPOS and GDEF for the glyphs `map` keeps (old id → new id, `none`
/// for a glyph not kept): what the closure kept, not the components of
/// composite glyphs (fontTools subsets them with the closure's set).
pub fn subset(gpa: Allocator, t: Tables, map: []const u16, opts: Options) Error!Subset {
    return subsetBudget(gpa, t, map, opts, budget_steps);
}

/// `subset` with `budget` steps (tests: the limit).
pub fn subsetBudget(gpa: Allocator, t: Tables, map: []const u16, opts: Options, budget: usize) Error!Subset {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var cx: Cx = .{ .arena = arena, .map = map, .opts = opts, .budget = budget, .write_left = opts.write_limit };
    for (map) |n| cx.kept_count += @intFromBool(n != none);
    if (opts.location) |loc| if (t.gdef) |d| {
        cx.store = try gdefStore(d, loc.coords.len);
        cx.scratch = try arena.alloc(f64, loc.coords.len);
    };

    var out: Subset = .{};
    errdefer out.deinit(gpa);
    var used_sets: std.ArrayList(u16) = .empty;
    if (t.gdef) |d| {
        const gdef = gdefSubset(&cx, d, &used_sets) catch |e| switch (e) {
            error.Overflow => null, // too large for its offsets: left out
            else => |other| return other,
        };
        if (gdef) |b| out.gdef = try gpa.dupe(u8, b);
    }
    if (t.gsub) |d| if (try tableSubset(&cx, d, true, used_sets.items)) |b| {
        out.gsub = try gpa.dupe(u8, b);
    };
    if (t.gpos) |d| if (try tableSubset(&cx, d, false, used_sets.items)) |b| {
        out.gpos = try gpa.dupe(u8, b);
    };
    return out;
}

/// fontTools' pipeline for GSUB or GPOS: features chosen, lookups nothing
/// reaches neutered, subtables subset, empty lookups and features dropped,
/// lookups reached again, language systems and features pruned; then written.
fn tableSubset(cx: *Cx, t: []const u8, gsub: bool, used_sets: []const u16) Error!?[]const u8 {
    var h = try Header.read(cx, t, gsub);
    const count = h.lookups.items.len;
    try h.choose(cx);

    // the lookups the features reach through the source's rules
    const raw = try cx.arena.alloc([]const u16, count);
    for (raw, 0..) |*r, li| {
        var refs: std.ArrayList(u16) = .empty;
        const l = try Lookup.read(cx, h.list.?, li, gsub);
        const contextual: [2]u16 = if (gsub) .{ 5, 6 } else .{ 7, 8 };
        if (l.kind == contextual[0] or l.kind == contextual[1]) {
            for (0..l.count) |i| try rawRefs(cx, try l.subtable(i), l.kind == contextual[1], &refs);
        }
        r.* = refs.items;
    }
    const alive = try h.reachable(cx, raw);

    // each lookup's subtables that keep something
    var scratch: W = .{ .gpa = cx.arena };
    const all_lookups = try cx.arena.alloc(u16, count);
    for (all_lookups, 0..) |*l, i| l.* = @intCast(i);
    cx.lookups = all_lookups;
    const kept_subtables = try cx.arena.alloc([]u16, count);
    var nonempty: std.ArrayList(u16) = .empty;
    for (alive) |li| {
        const l = try Lookup.read(cx, h.list.?, li, gsub);
        var kept: std.ArrayList(u16) = .empty;
        for (0..l.count) |i| {
            scratch.clear();
            const left = try subtable(cx, gsub, l.kind, try l.subtable(i), &scratch);
            if (left) try kept.append(cx.arena, @intCast(i));
        }
        kept_subtables[li] = kept.items;
        if (kept.items.len > 0) try nonempty.append(cx.arena, li);
    }
    try h.keepLookups(cx, nonempty.items);

    // reached again, through the rules that are left
    const by_source = try cx.arena.alloc(u16, count);
    @memset(by_source, none);
    for (h.lookups.items, 0..) |li, p| by_source[li] = @intCast(p);
    cx.lookups = by_source;
    const refs = try cx.arena.alloc([]const u16, h.lookups.items.len);
    for (h.lookups.items, refs) |li, *r| {
        var list: std.ArrayList(u16) = .empty;
        cx.refs = &list;
        defer cx.refs = null;
        const l = try Lookup.read(cx, h.list.?, li, gsub);
        for (kept_subtables[li]) |i| {
            scratch.clear();
            _ = try subtable(cx, gsub, l.kind, try l.subtable(i), &scratch);
        }
        r.* = list.items;
    }
    try h.keepLookups(cx, try h.reachable(cx, refs));
    try h.dropRedundantLangSys(cx);
    try h.pruneFeatures(cx);

    @memset(by_source, none);
    for (h.lookups.items, 0..) |li, p| by_source[li] = @intCast(p);
    for ([_]bool{ false, true }) |extension| {
        var w: W = .{ .gpa = cx.arena };
        try writeTable(cx, &w, &h, kept_subtables, used_sets, extension);
        return pack(cx.arena, &w, false) catch |e| switch (e) {
            error.Overflow => continue,
            else => |other| return other,
        };
    }
    return null; // one subtable alone is too large for its offsets: the table is left out
}

fn writeTable(cx: *Cx, w: *W, h: *const Header, kept_subtables: []const []const u16, used_sets: []const u16, extension: bool) Error!void {
    try w.int(u32, 0x00010000);
    const lists = try w.hole(6);

    try w.link(lists, 0);
    const sl = w.pos();
    try w.int(u16, @intCast(h.scripts.items.len));
    const script_recs = try w.hole(h.scripts.items.len * 6);
    for (h.scripts.items, 0..) |s, i| {
        w.buf.items[script_recs + i * 6 ..][0..4].* = s.tag;
        try w.link(script_recs + i * 6 + 4, sl);
        const sb = w.pos();
        const default_at = try w.hole(2);
        try w.int(u16, @intCast(s.langs.items.len));
        const lang_recs = try w.hole(s.langs.items.len * 6);
        if (s.default) |d| {
            try w.link(default_at, sb);
            try writeLangSys(w, d);
        }
        for (s.langs.items, 0..) |l, k| {
            w.buf.items[lang_recs + k * 6 ..][0..4].* = l.tag;
            try w.link(lang_recs + k * 6 + 4, sb);
            try writeLangSys(w, l);
        }
    }

    try w.link(lists + 2, 0);
    const fl = w.pos();
    try w.int(u16, @intCast(h.features.items.len));
    const feature_recs = try w.hole(h.features.items.len * 6);
    for (h.features.items, 0..) |f, i| {
        w.buf.items[feature_recs + i * 6 ..][0..4].* = f.tag;
        try w.link(feature_recs + i * 6 + 4, fl);
        try w.int(u16, 0); // no feature parameters: no default feature has them
        try w.int(u16, @intCast(f.lookups.items.len));
        try w.many(f.lookups.items);
    }

    try w.link(lists + 4, 0);
    const ll = w.pos();
    try w.int(u16, @intCast(h.lookups.items.len));
    const lookup_offs = try w.hole(h.lookups.items.len * 2);
    const Stub = struct { at: usize, kind: u16, table: []const u8 };
    var stubs: std.ArrayList(Stub) = .empty;
    for (h.lookups.items, 0..) |li, p| {
        const l = try Lookup.read(cx, h.list.?, li, h.gsub);
        const kept = kept_subtables[li];
        try w.link(lookup_offs + p * 2, ll);
        const lb = w.pos();
        var flag = l.flag;
        var mark_set: ?u16 = null;
        if (l.mark_set) |m| {
            if (place(used_sets, m)) |n| mark_set = n else flag = (flag & ~@as(u16, 0x10)) | 0x08;
        } else if (flag & 0x10 != 0) flag &= ~@as(u16, 0x10);
        try w.int(u16, if (extension) (if (h.gsub) 7 else 9) else l.kind);
        try w.int(u16, flag);
        try w.int(u16, @intCast(kept.len));
        const sub_offs = try w.hole(kept.len * 2);
        if (mark_set) |m| try w.int(u16, m);
        for (kept, 0..) |i, k| {
            try w.link(sub_offs + k * 2, lb);
            if (extension) {
                try stubs.append(cx.arena, .{ .at = w.pos(), .kind = l.kind, .table = try l.subtable(i) });
                try w.many(&.{ 1, l.kind });
                _ = try w.hole(4);
            } else if (!try subtable(cx, h.gsub, l.kind, try l.subtable(i), w)) return error.Malformed;
        }
    }
    for (stubs.items) |s| {
        try w.extension(s.at + 4, s.at);
        if (!try subtable(cx, h.gsub, s.kind, s.table, w)) return error.Malformed;
    }
}

fn writeLangSys(w: *W, l: LangSys) Error!void {
    try w.many(&.{ 0, l.req, @intCast(l.features.items.len) });
    try w.many(l.features.items);
}

// ── GDEF ───────────────────────────────────────────────────────────────────

/// GDEF's item variation store (version 1.3), read for an instance; null
/// when there is none.
pub fn gdefStore(d: []const u8, axis_count: usize) Error!?variation.Ivs {
    if (try at(u16, d, 0) != 1 or try at(u16, d, 2) < 3) return null;
    const off = try at(u32, d, 14);
    if (off == 0) return null;
    return variation.Ivs.read(try from(d, off), @intCast(axis_count)) catch error.Malformed;
}

/// fontTools' GDEF subset: glyph classes, attachment points, ligature carets
/// and mark attachment classes of the kept glyphs; the mark glyph sets that
/// keep a glyph (`used_sets`: their old indices, in order). Null when nothing
/// is left. A variation store is not kept.
fn gdefSubset(cx: *Cx, d: []const u8, used_sets: *std.ArrayList(u16)) WriteError!?[]const u8 {
    if (try at(u16, d, 0) != 1) return error.Malformed;
    const minor = try at(u16, d, 2);
    var classes: [2][]Ent = undefined;
    for (&classes, [_]usize{ 4, 10 }) |*c, field| {
        var ents: std.ArrayList(Ent) = .empty;
        var it = (try ClassDef.read(cx, try link(d, field))).iter();
        while (try it.next(cx)) |e| if (cx.new(e.glyph)) |g| try ents.append(cx.arena, .{ .g = g, .i = e.class });
        sortEnts(ents.items);
        c.* = ents.items;
    }
    // attachment points and ligature carets: a coverage and a list of offsets
    var lists: [2][]Ent = .{ &.{}, &.{} };
    var list_tables: [2][]const u8 = .{ &.{}, &.{} };
    for (&lists, &list_tables, [_]usize{ 6, 8 }) |*l, *lt, field| {
        const t = try link(d, field) orelse continue;
        lt.* = t;
        l.* = try keptOf(cx, try Coverage.read(cx, try need(t, 0)), try at(u16, t, 2));
    }
    var sets: std.ArrayList([]u16) = .empty;
    if (minor >= 2) if (try link(d, 12)) |m| {
        if (try at(u16, m, 0) != 1) return error.Malformed;
        const n: usize = try at(u16, m, 2);
        for (0..n) |i| {
            const glyphs = try glyphsOf(cx, try keptOf(cx, try Coverage.readSet(cx, try from(m, try at(u32, m, 4 + i * 4))), std.math.maxInt(usize)));
            if (glyphs.len == 0) continue;
            try used_sets.append(cx.arena, @intCast(i));
            try sets.append(cx.arena, glyphs);
        }
    };
    if (classes[0].len == 0 and classes[1].len == 0 and lists[0].len == 0 and lists[1].len == 0 and sets.items.len == 0) return null;

    var w: W = .{ .gpa = cx.arena };
    try w.int(u32, if (sets.items.len > 0) 0x00010002 else 0x00010000);
    const fields = try w.hole(if (sets.items.len > 0) 10 else 8);
    for (classes, [_]usize{ 0, 6 }) |c, f| if (c.len > 0) {
        try w.link(fields + f, 0);
        try writeClassDef(&w, c);
    };
    for (lists, list_tables, [_]usize{ 2, 4 }) |l, t, f| if (l.len > 0) {
        try w.link(fields + f, 0);
        const base = w.pos();
        const cov_at = try w.hole(2);
        try w.int(u16, @intCast(l.len));
        const offs = try w.hole(l.len * 2);
        for (l, 0..) |e, k| {
            const item = try link(t, 4 + e.i * 2) orelse continue;
            try w.link(offs + k * 2, base);
            const n: usize = try at(u16, item, 0);
            try cx.step(n);
            if (f == 2) { // attachment points: contour point indices
                try w.buf.appendSlice(w.gpa, try bytes(item, 0, 2 + n * 2));
                continue;
            }
            const lb = w.pos();
            try w.int(u16, @intCast(n));
            const carets = try w.hole(n * 2);
            for (0..n) |j| {
                const cv = try need(item, 2 + j * 2);
                try w.link(carets + j * 2, lb);
                const format = try at(u16, cv, 0);
                switch (format) {
                    1, 2 => try w.buf.appendSlice(w.gpa, try bytes(cv, 0, 4)),
                    3 => {
                        // without its device table (a variation index, its
                        // delta added at an instance) the caret is a plain
                        // coordinate, as fontTools' instancer writes it: a
                        // format 3 with a null offset is refused by OTS
                        const coordinate = try at(u16, cv, 2);
                        const dev: Device = if (try link(cv, 4)) |dt| try device(cx, dt, true) else .none;
                        switch (dev) {
                            .keep => |b| {
                                const cb = w.pos();
                                try w.many(&.{ 3, coordinate, 0 });
                                try w.link(cb + 4, cb);
                                try w.buf.appendSlice(w.gpa, b);
                            },
                            .none => try w.many(&.{ 1, coordinate }),
                            .delta => |delta| try w.many(&.{ 1, try moved(coordinate, delta) }),
                        }
                    },
                    else => return error.Malformed,
                }
            }
        }
        try w.link(cov_at, base);
        try writeCoverage(&w, try glyphsOf(cx, l));
    };
    if (sets.items.len > 0) {
        try w.link(fields + 8, 0);
        const base = w.pos();
        try w.many(&.{ 1, @intCast(sets.items.len) });
        const offs = try w.hole(sets.items.len * 4);
        for (sets.items, 0..) |s, k| {
            try w.link32(offs + k * 4, base);
            try writeCoverage(&w, s);
        }
    }
    return try pack(cx.arena, &w, true);
}

// The products of these three tests pass 2^32: before they were checked, a
// 32-bit build panicked on them (run them with -Dtarget=x86-linux).
test "pair classes by the thousand in a short table are refused, on 32 bits too" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var cx: Cx = .{ .arena = arena.allocator() };
    var w: W = .{ .gpa = arena.allocator() };
    // format 2, coverage at 16, valueFormat1 4, classes 0xFFFF x 0xFFFF
    const d = [_]u8{ 0, 2, 0, 16, 0, 4, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 1, 0, 0 };
    try std.testing.expectError(error.Malformed, pairPos(&cx, &d, &w));
}

test "ligature anchor rows times classes past 32 bits are refused" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const map = [_]u16{ 0, 1 };
    var cx: Cx = .{ .arena = arena.allocator(), .map = &map, .kept_count = 2 };
    var w: W = .{ .gpa = arena.allocator() };
    // MarkLigPos: no marks, one ligature (glyph 1) of 0xFFFF components,
    // 0xFFFF mark classes.
    const d = [_]u8{
        0, 1, 0, 12, 0, 16, 0xff, 0xff, 0, 22, 0, 24, // header
        0, 1, 0, 0, // mark coverage: empty
        0, 1, 0, 1, 0, 1, // ligature coverage: glyph 1
        0, 0, // mark array: none
        0, 1, 0, 4, // ligature array: one, at 4
        0xff, 0xff, // its component count
    };
    try std.testing.expectError(error.Malformed, markPos(&cx, &d, &w, .ligature));
}

test "a coverage answers each glyph's index, of a list and of ranges" {
    // glyphs 3, 7..9, 20..21, 30: as a list and as four ranges
    const list = [_]u8{ 0, 1, 0, 7, 0, 3, 0, 7, 0, 8, 0, 9, 0, 20, 0, 21, 0, 30 };
    const ranges = [_]u8{ 0, 2, 0, 4, 0, 3, 0, 3, 0, 0, 0, 7, 0, 9, 0, 1, 0, 20, 0, 21, 0, 4, 0, 30, 0, 30, 0, 6 };
    for ([_]Coverage{ .{ .d = &list, .ranges = false, .n = 7, .glyphs = 7, .set = false }, .{ .d = &ranges, .ranges = true, .n = 4, .glyphs = 7, .set = false } }) |c| {
        var it = c.iter();
        var want: [32]?u16 = @splat(null);
        var n: u16 = 0;
        while (it.next()) |e| : (n += 1) {
            try std.testing.expectEqual(n, e.index);
            want[e.glyph] = e.index;
        }
        try std.testing.expectEqual(@as(u16, 7), n);
        for (want, 0..) |w, g| try std.testing.expectEqual(w, c.index(@intCast(g)));
        try std.testing.expectEqual(@as(?u16, null), c.index(0xffff));
    }
}

// `pack` writes equal tables once and finds them by their bytes, which come
// from the font file.
test "hash flooding: layout tables that collide do not make packing quadratic" {
    const n = 2000;
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var w: W = .{ .gpa = arena.allocator() };
    const root = try w.hole(4 * n);
    for (0..n) |i| {
        try w.link32(root + 4 * i, root);
        // 32 octets whose `std.hash.Wyhash` is one value under every seed, as
        // the key `pack` makes of them: eight of them equal a constant of the
        // algorithm where a 16-octet block of the key starts.
        var table: [32]u8 = @splat('t');
        std.mem.writeInt(u32, table[0..4], @intCast(i), .little);
        std.mem.writeInt(u64, table[11..19], 0xe7037ed1a0b428db, .little);
        try w.buf.appendSlice(w.gpa, &table);
    }
    keyedhash.test_compares = 0;
    const out = try pack(arena.allocator(), &w, true);
    try std.testing.expectEqual(4 * n + 32 * n, out.len);
    // Next to none with a keyed table; n^2 / 2 = 2 000 000 in one chain.
    try std.testing.expect(keyedhash.test_compares < 4 * n);
}

test "rules and offsets that many name are steps each time" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const gpa = std.testing.allocator;
    const n = 2000;
    // a rule set whose offsets all name one rule of `n` input glyphs
    const rule = 2 + n * 2;
    const set = try gpa.alloc(u8, rule + 4 + (n - 1) * 2);
    defer gpa.free(set);
    @memset(set, 0);
    std.mem.writeInt(u16, set[0..2], n, .big);
    for (0..n) |k| std.mem.writeInt(u16, set[2 + k * 2 ..][0..2], rule, .big);
    std.mem.writeInt(u16, set[rule..][0..2], n, .big);
    var cx: Cx = .{ .arena = arena_state.allocator(), .map = &.{0}, .budget = 1 << 20 };
    try std.testing.expectError(error.Malformed, keptRules(&cx, set, false, null));
    // null offsets: nothing to read, and still a step each
    @memset(set[2..], 0);
    cx.budget = 1 << 20;
    try std.testing.expectEqual(null, try keptRules(&cx, set, false, null));
    try std.testing.expectEqual(@as(usize, (1 << 20) - n), cx.budget);
}

test "an extension lookup takes a step a subtable each time it is read" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const n = 100;
    // a list of one lookup of type 7 whose offsets all name one subtable
    const ext = 6 + n * 2;
    var list: [4 + ext + 8]u8 = @splat(0);
    std.mem.writeInt(u16, list[0..2], 1, .big);
    std.mem.writeInt(u16, list[2..4], 4, .big);
    std.mem.writeInt(u16, list[4..6], 7, .big);
    std.mem.writeInt(u16, list[8..10], n, .big);
    for (0..n) |k| std.mem.writeInt(u16, list[10 + k * 2 ..][0..2], ext, .big);
    std.mem.writeInt(u16, list[4 + ext ..][0..2], 1, .big);
    std.mem.writeInt(u16, list[4 + ext + 2 ..][0..2], 1, .big);
    var cx: Cx = .{ .arena = arena_state.allocator(), .budget = 1000 };
    for (0..9) |_| _ = try Lookup.read(&cx, &list, 0, true);
    try std.testing.expectError(error.Malformed, Lookup.read(&cx, &list, 0, true));
}

test "features that name long equal lookup lists take a step a lookup compared" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var a: [500]u16 = @splat(0);
    var b: [500]u16 = @splat(0);
    const x: Feature = .{ .tag = "kern".*, .lookups = .fromOwnedSlice(&a) };
    const y: Feature = .{ .tag = "kern".*, .lookups = .fromOwnedSlice(&b) };
    var cx: Cx = .{ .arena = arena_state.allocator(), .budget = 1000 };
    try std.testing.expect(try x.same(&cx, y));
    try std.testing.expectError(error.Malformed, x.same(&cx, y));
}

test "the deltas and the device tables of value records come from budgets" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    // a pixel-size table of 65 536 sizes of 8 bits
    var dev: [6 + 65536]u8 = @splat(0);
    std.mem.writeInt(u16, dev[2..4], 0xffff, .big);
    std.mem.writeInt(u16, dev[4..6], 3, .big);
    var cx: Cx = .{ .arena = arena_state.allocator(), .budget = 100_000 };
    _ = try device(&cx, &dev, true);
    try std.testing.expectError(error.Malformed, device(&cx, &dev, true));
    // a variation index under an item of 1000 region indices
    var store: [28 + 2000]u8 = @splat(0);
    store[1] = 1; // format
    store[5] = 12; // the region list
    store[7] = 1; // one VarData
    store[11] = 22;
    store[13] = 1; // one axis
    store[15] = 1; // one region
    store[23] = 1; // one item of no words
    std.mem.writeInt(u16, store[26..28], 1000, .big);
    var items: [28 + 2000 + 1000]u8 = @splat(0);
    @memcpy(items[0..store.len], &store);
    const index = [_]u8{ 0, 0, 0, 0, 0x80, 0 };
    var coords = [_]f64{0};
    var order = [_]u16{0};
    var scratch: [1]f64 = undefined;
    cx.store = try variation.Ivs.read(&items, 1);
    cx.scratch = &scratch;
    const loc: variation.Location = .{ .coords = &coords, .order = &order, .user = &coords };
    cx.opts.location = &loc;
    cx.delta_budget = 1999;
    _ = try device(&cx, &index, true);
    try std.testing.expectError(error.Malformed, device(&cx, &index, true));
}

test "a set coverage may name a glyph twice; one with a value a glyph may not" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var cx: Cx = .{ .arena = arena_state.allocator() };
    const list = [_]u8{ 0, 1, 0, 4, 0, 0, 0, 3, 0, 3, 0, 9 }; // 0, 3, 3, 9
    // 0..2, 2..6 and 4..4 would descend at its end: 0..2, 2..6, with start indices of no use
    const ranges = [_]u8{ 0, 2, 0, 3, 0, 0, 0, 2, 0, 0, 0, 2, 0, 6, 0, 0, 0, 6, 0, 6, 0xff, 0xff };
    for ([_][]const u8{ &list, &ranges }, [_][]const u16{ &.{ 0, 3, 9 }, &.{ 0, 1, 2, 3, 4, 5, 6 } }) |d, want| {
        try std.testing.expectError(error.Malformed, Coverage.read(&cx, d));
        const c = try Coverage.readSet(&cx, d);
        var it = c.iter();
        for (want) |g| try std.testing.expectEqual(g, it.next().?.glyph);
        try std.testing.expectEqual(null, it.next());
        for (0..12) |g| try std.testing.expectEqual(
            std.mem.findScalar(u16, want, @intCast(g)) != null,
            c.index(@intCast(g)) != null,
        );
    }
    // a range whose end or start goes back is refused all the same
    const back = [_]u8{ 0, 2, 0, 2, 0, 0, 0, 9, 0, 0, 0, 1, 0, 2, 0, 0 };
    try std.testing.expectError(error.Malformed, Coverage.readSet(&cx, &back));
}

test "a context rule whose input coverage names a glyph twice is subset" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    // chaining context format 3: one input coverage of 1, 2, 2, nothing else
    const d = [_]u8{ 0, 3, 0, 0, 0, 1, 0, 12, 0, 0, 0, 0 } ++ [_]u8{ 0, 1, 0, 3, 0, 1, 0, 2, 0, 2 };
    var cx: Cx = .{ .arena = arena_state.allocator(), .map = &.{ 0, 1, 2 } };
    var w: W = .{ .gpa = cx.arena };
    try std.testing.expect(try subtable(&cx, true, 6, &d, &w));
    // the coverage written names each once
    try std.testing.expect(std.mem.endsWith(u8, w.buf.items, &.{ 0, 1, 0, 2, 0, 1, 0, 2 }));
}
