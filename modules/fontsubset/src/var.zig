// SPDX-License-Identifier: MIT

//! The variation tables of a TrueType variable font, read to pin every axis
//! to one location as fontTools' instancer (`fontTools.varLib.instancer`,
//! a full instance) does: `fvar` (axes, named instances), `avar` (version 1
//! segment maps), `gvar` and `cvar` (tuple variation stores: shared and
//! private point numbers, packed deltas, intermediate regions, the inferred
//! deltas of untouched points) and `MVAR` (an item variation store).
//!
//! The arithmetic is fontTools' step for step, in doubles, so that its
//! rounding (`otRound`, half up) lands on the same integers: a location is
//! normalized, mapped by `avar` and quantized to F2Dot14; each tuple's deltas
//! are multiplied by one factor per axis in the order of the axes' tags, the
//! missing ones inferred per contour, and the tuples summed in their order.
//! `HVAR` is not read: a full instance takes its advances from `gvar`'s
//! phantom points, as fontTools' does (it drops `HVAR` when every axis is
//! pinned).

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// A table ends early, or an offset or count in it is impossible.
    Malformed,
    /// A variable font this module cannot pin: `avar` version 2 with its
    /// own variation store.
    VariableFont,
};

/// The most axes a font may have (a real one has a dozen at most).
pub const max_axes = 1024;

/// An axis of the font's `fvar`, in its own units (wght 100 to 900, …).
pub const Axis = struct {
    tag: [4]u8,
    min: f64,
    default: f64,
    max: f64,
    /// The `name` table's id of the axis's name.
    name_id: u16,
    /// Not meant to be shown to a user (flag 1).
    hidden: bool,
};

/// One axis pinned to a value, in the axis's own units.
pub const AxisValue = struct { tag: [4]u8, value: f64 };

/// A named instance of `fvar` ("Bold", "Condensed Light"…).
pub const NamedInstance = struct {
    /// The `name` table's id of its subfamily name.
    subfamily_name_id: u16,
    postscript_name_id: ?u16,
    /// Every axis, in `fvar`'s order; a slice of the caller's buffer.
    axes: []AxisValue,
};

/// A location: each axis normalized (-1 to 1, `avar` applied, F2Dot14), the
/// axes' order by tag, and the user values each axis was pinned to (clamped
/// to its range).
pub const Location = struct {
    coords: []const f64,
    order: []const u16,
    user: []const f64,
};

/// The variation tables of a font, their headers checked.
pub const Tables = struct {
    fvar: []const u8,
    axis_count: u16,
    axis_size: u16,
    instance_count: u16,
    instance_size: u16,
    axes_at: usize,
    gvar: ?Gvar,
    /// Version 1 segment maps (or version 2 without a variation store).
    avar: ?[]const u8,
    cvar: ?[]const u8,
    mvar: ?Mvar,

    pub fn read(fvar: []const u8, gvar: ?[]const u8, avar: ?[]const u8, cvar: ?[]const u8, mvar: ?[]const u8, glyph_count: u16) Error!Tables {
        if (try at(u16, fvar, 0) != 1) return error.Malformed;
        var t: Tables = .{
            .fvar = fvar,
            .axes_at = try at(u16, fvar, 4),
            .axis_count = try at(u16, fvar, 8),
            .axis_size = try at(u16, fvar, 10),
            .instance_count = try at(u16, fvar, 12),
            .instance_size = try at(u16, fvar, 14),
            .gvar = null,
            .avar = null,
            .cvar = null,
            .mvar = null,
        };
        if (t.axis_size < 20 or t.instance_size < 4 + 4 * @as(usize, t.axis_count)) return error.Malformed;
        // the checks of the axes below, and the location's sort and `avar` walk, are a square
        // of their number: 65 535 axes of a megabyte of `fvar` would cost minutes
        if (t.axis_count > max_axes) return error.Malformed;
        // in 64 bits: the sum passes a 32-bit usize
        const end = t.axes_at + @as(u64, t.axis_count) * t.axis_size + @as(u64, t.instance_count) * t.instance_size;
        if (end > fvar.len) return error.Malformed;
        for (0..t.axis_count) |i| {
            const a = t.axis(@intCast(i));
            // fontTools' normalization refuses an axis whose default is not inside
            if (!(a.min <= a.default and a.default <= a.max)) return error.Malformed;
            for (0..i) |j| if (std.mem.eql(u8, &a.tag, &t.axis(@intCast(j)).tag)) return error.Malformed;
        }
        if (gvar) |g| t.gvar = try .read(g, t.axis_count, glyph_count);
        if (avar) |a| t.avar = try readAvar(a, t.axis_count);
        if (cvar) |c| {
            if (try at(u16, c, 0) != 1 or c.len < 8) return error.Malformed;
            t.cvar = c;
        }
        if (mvar) |m| t.mvar = try .read(m, t.axis_count);
        return t;
    }

    pub fn axis(t: *const Tables, i: u16) Axis {
        const rec = t.axes_at + @as(usize, i) * t.axis_size;
        const f = t.fvar;
        return .{
            .tag = f[rec..][0..4].*,
            .min = fixed(f, rec + 4),
            .default = fixed(f, rec + 8),
            .max = fixed(f, rec + 12),
            .hidden = word(f, rec + 16) & 1 != 0,
            .name_id = word(f, rec + 18),
        };
    }

    /// Named instance `i`; its axes go into `buf`, which holds at least
    /// `axis_count` values.
    pub fn instance(t: *const Tables, i: u16, buf: []AxisValue) NamedInstance {
        std.debug.assert(i < t.instance_count and buf.len >= t.axis_count);
        const rec = t.axes_at + @as(usize, t.axis_count) * t.axis_size + @as(usize, i) * t.instance_size;
        for (buf[0..t.axis_count], 0..) |*v, a| v.* = .{ .tag = t.axis(@intCast(a)).tag, .value = fixed(t.fvar, rec + 4 + a * 4) };
        const ps_at = rec + 4 + @as(usize, t.axis_count) * 4;
        return .{
            .subfamily_name_id = word(t.fvar, rec),
            .postscript_name_id = if (t.instance_size >= 6 + 4 * @as(usize, t.axis_count)) word(t.fvar, ps_at) else null,
            .axes = buf[0..t.axis_count],
        };
    }

    /// The location of `user`'s values: an axis not named keeps its default,
    /// a value outside the axis's range is clamped to it (fontTools). A tag
    /// the font has no axis of, a tag named twice or a value that is not a
    /// number is `InvalidAxis`.
    pub fn location(t: *const Tables, arena: Allocator, user: []const AxisValue) (Allocator.Error || error{InvalidAxis})!Location {
        const n = t.axis_count;
        const coords = try arena.alloc(f64, n);
        const pinned = try arena.alloc(f64, n);
        const order = try arena.alloc(u16, n);
        for (0..n) |i| {
            pinned[i] = t.axis(@intCast(i)).default;
            order[i] = @intCast(i);
        }
        for (user, 0..) |u, k| {
            if (std.math.isNan(u.value)) return error.InvalidAxis;
            for (user[0..k]) |v| if (std.mem.eql(u8, &u.tag, &v.tag)) return error.InvalidAxis;
            const i = for (0..n) |i| {
                if (std.mem.eql(u8, &u.tag, &t.axis(@intCast(i)).tag)) break i;
            } else return error.InvalidAxis;
            const a = t.axis(@intCast(i));
            pinned[i] = @max(a.min, @min(a.max, u.value));
        }
        for (0..n) |i| {
            const a = t.axis(@intCast(i));
            var v = normalizeValue(pinned[i], a.min, a.default, a.max);
            if (t.avar) |seg| v = mapAvar(segmentOf(seg, i), v);
            coords[i] = quantize(v);
        }
        std.sort.insertion(u16, order, t, struct {
            fn less(tt: *const Tables, x: u16, y: u16) bool {
                return std.mem.order(u8, &tt.axis(x).tag, &tt.axis(y).tag) == .lt;
            }
        }.less);
        return .{ .coords = coords, .order = order, .user = pinned };
    }
};

/// fontTools' `normalizeValue`: -1 at the minimum, 0 at the default, 1 at
/// the maximum, linear between.
pub fn normalizeValue(value: f64, lower: f64, default: f64, upper: f64) f64 {
    const v = @max(@min(value, upper), lower);
    if (v == default or lower == upper) return 0;
    if ((v < default and lower != default) or (v > default and upper == default)) return (v - default) / (default - lower);
    return (v - default) / (upper - default);
}

/// To the nearest F2Dot14 value, halves up (fontTools' `floatToFixedToFloat`).
pub fn quantize(v: f64) f64 {
    return @floor(v * 16384 + 0.5) / 16384;
}

/// fontTools' `otRound`: halves go up.
pub fn otRound(v: f64) f64 {
    return @floor(v + 0.5);
}

/// How many region indices the `VarData` of a store may share between them,
/// over what fits its bytes when none is shared.
pub const max_shared_region_indices = 1 << 16;
/// What the deltas of one table's records may cost (`Ivs.cost`).
pub const delta_budget_steps: u64 = 1 << 28;
/// Steps a call took from all its budgets (test builds; `cost_search_test.zig`).
pub threadlocal var test_work: u64 = 0;
/// Region indices `Ivs.read` walked (tests).
pub threadlocal var test_steps: usize = 0;

// ── avar ────────────────────────────────────────────────────────────────────

/// The segment maps, checked: one per axis, version 2 only without a
/// variation store.
fn readAvar(a: []const u8, axis_count: u16) Error![]const u8 {
    const major = try at(u16, a, 0);
    if (major != 1 and major != 2) return error.Malformed;
    if (try at(u16, a, 6) != axis_count) return error.Malformed;
    var pos: usize = 8;
    for (0..axis_count) |_| {
        const pairs: usize = try at(u16, a, pos);
        pos += 2 + pairs * 4;
        if (pos > a.len) return error.Malformed;
    }
    if (major == 2 and try at(u32, a, pos + 4) != 0) return error.VariableFont;
    return a;
}

/// The pairs of axis `i` (`readAvar` checked them).
fn segmentOf(a: []const u8, i: usize) []const u8 {
    var pos: usize = 8;
    for (0..i) |_| pos += 2 + @as(usize, word(a, pos)) * 4;
    return a[pos + 2 ..][0 .. @as(usize, word(a, pos)) * 4];
}

fn f2dot14(d: []const u8, off: usize) f64 {
    return @as(f64, @floatFromInt(@as(i16, @bitCast(word(d, off))))) / 16384;
}

/// fontTools' `piecewiseLinearMap` over a segment map; a key given twice
/// maps as its last pair says.
pub fn mapAvar(pairs: []const u8, v: f64) f64 {
    const n = pairs.len / 4;
    if (n == 0) return v;
    var lo_k: f64 = std.math.inf(f64);
    var hi_k: f64 = -std.math.inf(f64);
    var below: f64 = -std.math.inf(f64); // the greatest key under v
    var above: f64 = std.math.inf(f64); // the least key over v
    for (0..n) |i| {
        const k = f2dot14(pairs, i * 4);
        if (k == v) return valueOf(pairs, k);
        lo_k = @min(lo_k, k);
        hi_k = @max(hi_k, k);
        if (k < v) below = @max(below, k);
        if (k > v) above = @min(above, k);
    }
    if (v < lo_k) return v + valueOf(pairs, lo_k) - lo_k;
    if (v > hi_k) return v + valueOf(pairs, hi_k) - hi_k;
    const va = valueOf(pairs, below);
    const vb = valueOf(pairs, above);
    return va + (vb - va) * (v - below) / (above - below);
}

fn valueOf(pairs: []const u8, k: f64) f64 {
    var i = pairs.len / 4;
    while (i > 0) {
        i -= 1;
        if (f2dot14(pairs, i * 4) == k) return f2dot14(pairs, i * 4 + 2);
    }
    unreachable; // only keys of the map are asked for
}

// ── regions ─────────────────────────────────────────────────────────────────

/// The factors a tuple's deltas are multiplied by at `loc`, one per axis in
/// the order of the tags (1 left out), as fontTools' instancer pins one axis
/// after another; null when the tuple does nothing there (outside its region,
/// or a region fontTools drops: start above peak, peak above end, or a start
/// below 0 with an end above).
fn factors(loc: *const Location, region: anytype, out: []f64) ?[]f64 {
    var n: usize = 0;
    for (loc.order) |a| {
        const lower, const peak, const upper = region.get(a);
        if (peak == 0) continue;
        if (!(lower <= peak and peak <= upper) or (lower < 0 and upper > 0)) return null;
        const v = loc.coords[a];
        if (v == peak) continue;
        if (v <= lower or upper <= v) return null;
        const s = if (v < peak) (v - lower) / (peak - lower) else (upper - v) / (upper - peak);
        if (s == 1.0) continue;
        out[n] = s;
        n += 1;
    }
    return out[0..n];
}

/// A tuple's region: its peak (embedded or shared) and, when intermediate,
/// its start and end; else from 0 to the peak.
const TupleRegion = struct {
    peak: []const u8,
    inter: ?[]const u8,
    axes: usize,

    fn get(r: TupleRegion, a: u16) [3]f64 {
        const p = f2dot14(r.peak, @as(usize, a) * 2);
        if (r.inter) |i| return .{ f2dot14(i, @as(usize, a) * 2), p, f2dot14(i, (r.axes + a) * 2) };
        return .{ @min(p, 0), p, @max(p, 0) };
    }
};

// ── tuple variation stores (gvar, cvar) ────────────────────────────────────

pub const Gvar = struct {
    data: []const u8,
    axis_count: u16,
    shared: []const u8,
    glyph_count: u16,
    long: bool,
    array_at: usize,

    fn read(d: []const u8, axis_count: u16, font_glyphs: u16) Error!Gvar {
        if (try at(u16, d, 0) != 1 or try at(u16, d, 4) != axis_count) return error.Malformed;
        const shared_count: usize = try at(u16, d, 6);
        const shared_at: usize = try at(u32, d, 8);
        const shared_len = @as(u64, shared_count) * axis_count * 2; // in 64 bits: a 32-bit usize overflows
        if (shared_at > d.len or d.len - shared_at < shared_len) return error.Malformed;
        const g: Gvar = .{
            .data = d,
            .axis_count = axis_count,
            .shared = d[shared_at..][0..@intCast(shared_len)],
            .glyph_count = try at(u16, d, 12),
            .long = try at(u16, d, 14) & 1 != 0,
            .array_at = try at(u32, d, 16),
        };
        // fontTools reads a name for each of gvar's glyphs
        if (g.glyph_count > font_glyphs) return error.Malformed;
        if (20 + (@as(usize, g.glyph_count) + 1) * @as(usize, if (g.long) 4 else 2) > d.len) return error.Malformed;
        return g;
    }

    /// The glyph's variation data; empty when it has none.
    pub fn glyph(g: *const Gvar, gid: u16) Error![]const u8 {
        if (gid >= g.glyph_count) return &.{};
        const i: usize = gid;
        const from: usize, const to: usize = if (g.long)
            .{ try at(u32, g.data, 20 + i * 4), try at(u32, g.data, 24 + i * 4) }
        else
            .{ @as(usize, try at(u16, g.data, 20 + i * 2)) * 2, @as(usize, try at(u16, g.data, 22 + i * 2)) * 2 };
        if (from > to or g.array_at > g.data.len or to > g.data.len - g.array_at) return error.Malformed;
        return g.data[g.array_at + from .. g.array_at + to];
    }
};

const shared_points: u16 = 0x8000;
const embedded_peak: u16 = 0x8000;
const intermediate: u16 = 0x4000;
const private_points: u16 = 0x2000;

/// Where a store's tuples lie.
pub const Store = struct {
    data: []const u8,
    count: u16,
    headers: usize,
    serialized: usize,

    /// A glyph's store in `gvar` (`Gvar.glyph`); null when it has none.
    pub fn ofGlyph(d: []const u8) Error!?Store {
        if (d.len < 4) return null; // fontTools: no variations
        return .{ .data = d, .count = word(d, 0), .headers = 4, .serialized = word(d, 2) };
    }

    /// `cvar` (its header checked by `Tables.read`).
    pub fn ofCvar(d: []const u8) Store {
        return .{ .data = d, .count = word(d, 4), .headers = 8, .serialized = word(d, 6) };
    }
};

/// What a store is applied to: `point_count` points of `width` values each
/// (2 for `gvar`, 1 for `cvar`). With `orig` (gvar) the points a tuple does
/// not move get inferred deltas, contour by contour (`ends`, the last point of
/// each, phantom points included as contours of one point). The caller's
/// `ends` do not go back and the last is `point_count - 1` (`readSimple`
/// refuses end points that go back; the phantom points end the list).
pub const Target = struct {
    point_count: usize,
    width: u2,
    orig: ?[]const i32 = null,
    ends: []const usize = &.{},
};

/// The axes whose factors a tuple of `apply` gets without paying.
pub const free_axes = 64;

/// Adds every tuple's deltas at `loc` to `acc` (`point_count` × `width`
/// values), in the tuples' order. `budget` is what is left of the points the
/// caller lets it work on; a store that needs more is `Malformed` (a few
/// bytes of tuples must not cost seconds).
pub fn apply(arena: Allocator, store: Store, shared_tuples: ?[]const u8, axis_count: u16, loc: *const Location, target: Target, acc: []f64, budget: *u64) (Error || Allocator.Error)!void {
    const d = store.data;
    const n = target.point_count;
    const w: usize = target.width;
    std.debug.assert(acc.len == n * w);
    var data_pos: usize = store.serialized;
    var shared: std.ArrayList(u32) = .empty;
    var shared_all = false;
    if (store.count & shared_points != 0) shared_all = try readPoints(arena, d, &data_pos, &shared, budget);
    const deltas = try arena.alloc(f64, n * w);
    const touched = try arena.alloc(bool, n);
    var private: std.ArrayList(u32) = .empty;
    var raw: std.ArrayList(i32) = .empty;
    const scratch = try arena.alloc(f64, axis_count);
    var pos = store.headers;
    for (0..store.count & 0x0fff) |_| {
        // every tuple costs something before anything in it is known: its header
        // and the factors of its region, one an axis, even when it lists no point
        // or its region lacks the location
        try spend(budget, 1 + axis_count / 8);
        const size: usize = try at(u16, d, pos);
        const flags = try at(u16, d, pos + 2);
        pos += 4;
        const coord_len = @as(usize, axis_count) * 2;
        const peak = if (flags & embedded_peak != 0) blk: {
            const p = try bytes(d, pos, coord_len);
            pos += coord_len;
            break :blk p;
        } else blk: {
            const all = shared_tuples orelse return error.Malformed; // cvar has no shared tuples
            const i: usize = flags & 0x0fff;
            if ((i + 1) * coord_len > all.len) return error.Malformed;
            break :blk all[i * coord_len ..][0..coord_len];
        };
        const inter = if (flags & intermediate != 0) blk: {
            const r = try bytes(d, pos, 2 * coord_len);
            pos += 2 * coord_len;
            break :blk r;
        } else null;
        const tuple = try bytes(d, data_pos, size);
        data_pos += size;

        // the points and their deltas, read whether the tuple counts here or not
        var tp: usize = 0;
        var all = shared_all;
        var points = shared.items;
        if (flags & private_points != 0) {
            private.clearRetainingCapacity();
            all = try readPoints(arena, tuple, &tp, &private, budget);
            points = private.items;
        } else if (store.count & shared_points == 0) points = &.{}; // fontTools: no points
        const listed = if (all) n else points.len;
        // reading costs as much as applying, whether the tuple counts here or not: zeros
        // take a byte for 64 of them, and 4095 tuples a glyph can name one run of them
        // and its factors are one an axis, a tuple of a shared peak taking four bytes:
        // the axes past what any real font has are paid for too
        // `readPoints` has taken a step a listed point of the tuple's own list
        const paid: u64 = if (flags & private_points != 0 and !all) listed else 0;
        try spend(budget, @as(u64, listed) * w - paid + (axis_count -| free_axes));
        raw.clearRetainingCapacity();
        for (0..w) |_| try readDeltas(arena, tuple, &tp, listed, &raw);

        const f = factors(loc, TupleRegion{ .peak = peak, .inter = inter, .axes = axis_count }, scratch) orelse continue;
        // the points, and the contours the untouched ones are inferred by: a glyph
        // may have 32 767 of them for one point
        // a contour is a walk of its own, worth some points
        try spend(budget, n + if (target.orig != null) 4 * target.ends.len else 0);
        @memset(touched, false);
        for (0..listed) |k| {
            const p: usize = if (all) k else points[k];
            if (p >= n) continue; // fontTools ignores it
            touched[p] = true;
            for (0..w) |c| {
                var v: f64 = @floatFromInt(raw.items[c * listed + k]);
                for (f) |s| v *= s;
                deltas[p * w + c] = v;
            }
        }
        if (target.orig) |orig| {
            var start: usize = 0;
            for (target.ends) |last| {
                std.debug.assert(last + 1 >= start and last < n);
                iupContour(deltas[start * 2 .. (last + 1) * 2], touched[start .. last + 1], orig[start * 2 .. (last + 1) * 2]);
                start = last + 1;
            }
            std.debug.assert(start == n);
            for (acc, deltas) |*a, v| a.* += v;
        } else for (touched, 0..) |t, p| if (t) {
            for (0..w) |c| acc[p * w + c] += deltas[p * w + c];
        };
    }
}

/// Takes `n` steps from `budget`; `Malformed` when it does not hold them.
pub fn spend(budget: *u64, n: u64) Error!void {
    if (builtin.is_test) test_work +|= n;
    if (n > budget.*) return error.Malformed;
    budget.* -= n;
}

/// Packed point numbers; true for "all points". A step a number: a glyph's
/// shared list is read for each glyph that names its bytes.
fn readPoints(gpa: Allocator, d: []const u8, pos: *usize, out: *std.ArrayList(u32), budget: *u64) (Error || Allocator.Error)!bool {
    var count: usize = try at(u8, d, pos.*);
    pos.* += 1;
    if (count & 0x80 != 0) {
        count = (count & 0x7f) << 8 | try at(u8, d, pos.*);
        pos.* += 1;
    }
    if (count == 0) return true;
    var current: u32 = 0;
    // a run may pass the count; fontTools keeps the whole run
    while (out.items.len < count) {
        const head = try at(u8, d, pos.*);
        pos.* += 1;
        const run: usize = (head & 0x7f) + 1;
        const words = head & 0x80 != 0;
        // the run may pass the count: the steps are those of the numbers up to it
        try spend(budget, @min(run, count - out.items.len));
        try out.ensureUnusedCapacity(gpa, run);
        for (0..run) |_| {
            const step: u32 = if (words) try at(u16, d, pos.*) else try at(u8, d, pos.*);
            pos.* += if (words) 2 else 1;
            current +%= step;
            out.appendAssumeCapacity(current);
        }
    }
    return false;
}

/// `count` packed deltas: zeros, bytes, words or (0xC0) longs. Exactly
/// `count`: a run that passes it is refused, as fontTools refuses it.
fn readDeltas(gpa: Allocator, d: []const u8, pos: *usize, count: usize, out: *std.ArrayList(i32)) (Error || Allocator.Error)!void {
    var left = count;
    try out.ensureUnusedCapacity(gpa, count);
    while (left > 0) {
        const head = try at(u8, d, pos.*);
        pos.* += 1;
        const run: usize = (head & 0x3f) + 1;
        if (run > left) return error.Malformed;
        left -= run;
        for (0..run) |_| {
            const v: i32 = switch (head & 0xc0) {
                0x80 => 0,
                0x40 => try at(i16, d, pos.*),
                0xc0 => try at(i32, d, pos.*),
                else => try at(i8, d, pos.*),
            };
            pos.* += switch (head & 0xc0) {
                0x80 => 0,
                0x40 => 2,
                0xc0 => 4,
                else => 1,
            };
            out.appendAssumeCapacity(v);
        }
    }
}

/// fontTools' `iup_contour`: the deltas of the points not touched, from
/// the touched ones before and after them (the contour is a ring).
/// `deltas` and `orig` hold x and y of each point.
pub fn iupContour(deltas: []f64, touched: []const bool, orig: []const i32) void {
    const n = touched.len;
    var first: ?usize = null;
    var last: usize = 0;
    for (touched, 0..) |t, i| if (t) {
        if (first == null) first = i;
        last = i;
    };
    const f = first orelse return @memset(deltas, 0);
    var prev = last;
    var i = f;
    var done: usize = 0;
    // each run of untouched points between two touched ones, around the ring
    while (done < n) : (done += 1) {
        if (touched[i]) {
            prev = i;
        } else {
            var next = i;
            while (!touched[next]) next = (next + 1) % n;
            for (0..2) |j| {
                var x1: f64 = @floatFromInt(orig[prev * 2 + j]);
                var x2: f64 = @floatFromInt(orig[next * 2 + j]);
                var d1 = deltas[prev * 2 + j];
                var d2 = deltas[next * 2 + j];
                if (x1 > x2) {
                    std.mem.swap(f64, &x1, &x2);
                    std.mem.swap(f64, &d1, &d2);
                }
                const scale = if (x1 == x2) 0 else (d2 - d1) / (x2 - x1);
                var k = i;
                while (k != next) : (k = (k + 1) % n) {
                    const x: f64 = @floatFromInt(orig[k * 2 + j]);
                    deltas[k * 2 + j] = if (x1 == x2)
                        (if (d1 == d2) d1 else 0)
                    else if (x <= x1) d1 else if (x >= x2) d2 else d1 + (x - x1) * scale;
                }
            }
            // the run is filled: go on from the touched point behind it
            const run = (next + n - i) % n;
            done += run - 1;
            i = next;
            continue;
        }
        i = (i + 1) % n;
    }
}

// ── item variation store (MVAR) ────────────────────────────────────────────

pub const Ivs = struct {
    data: []const u8,
    regions: []const u8,
    region_count: u16,
    axis_count: u16,
    var_data_count: u16,
    /// The most regions one delta of the store reads.
    most_region_indices: u16 = 0,

    pub fn read(d: []const u8, axis_count: u16) Error!Ivs {
        if (try at(u16, d, 0) != 1) return error.Malformed;
        const list = try from32(d, try at(u32, d, 2));
        if (try at(u16, list, 0) != axis_count) return error.Malformed;
        const region_count = try at(u16, list, 2);
        const regions_len = @as(u64, region_count) * axis_count * 6; // in 64 bits: a 32-bit usize overflows
        if (regions_len > list.len) return error.Malformed;
        const regions = try bytes(list, 4, @intCast(regions_len));
        const s: Ivs = .{ .data = d, .regions = regions, .region_count = region_count, .axis_count = axis_count, .var_data_count = try at(u16, d, 6) };
        // Every VarData is read, as fontTools reads them. Many offsets may
        // name one large VarData, so the region indices are summed up before
        // they are walked: without sharing each takes two bytes of the table.
        var out = s;
        var sum: u64 = 0;
        const limit = d.len / 2 + max_shared_region_indices;
        for (0..s.var_data_count) |i| {
            const v = try s.varData(@intCast(i));
            sum += v.region_indices;
            if (sum > limit) return error.Malformed;
            for (0..v.region_indices) |k| {
                if (builtin.is_test) test_steps += 1;
                if (try at(u16, v.d, 6 + k * 2) >= s.region_count) return error.Malformed;
            }
            out.most_region_indices = @max(out.most_region_indices, v.region_indices);
        }
        return out;
    }

    /// What `delta` of an item under `outer` costs: a factor for each axis of
    /// each region it reads. The caller takes it from a budget, as many
    /// records of a font may ask for the same large item.
    pub fn cost(s: *const Ivs, outer: u16) Error!u64 {
        if (outer >= s.var_data_count) return 1;
        const n = @max(1, (try s.varData(outer)).region_indices);
        return @as(u64, n) * @max(1, s.axis_count);
    }

    const VarData = struct {
        d: []const u8,
        items: u16,
        words: usize,
        long: bool,
        region_indices: u16,
        row: usize,
    };

    fn varData(s: *const Ivs, i: u16) Error!VarData {
        const d = try from32(s.data, try at(u32, s.data, 8 + @as(usize, i) * 4));
        const words_field = try at(u16, d, 2);
        const v: VarData = .{
            .d = d,
            .items = try at(u16, d, 0),
            .words = words_field & 0x7fff,
            .long = words_field & 0x8000 != 0,
            .region_indices = try at(u16, d, 4),
            .row = 0,
        };
        if (v.words > v.region_indices) return error.Malformed;
        var out = v;
        out.row = if (v.long) v.words * 4 + (@as(usize, v.region_indices) - v.words) * 2 else v.words * 2 + (v.region_indices - v.words);
        const rows = std.math.mul(usize, out.row, v.items) catch return error.Malformed; // 32-bit: overflows
        _ = try bytes(d, 6 + @as(usize, v.region_indices) * 2, rows);
        return out;
    }

    const IvsRegion = struct {
        r: []const u8,
        fn get(x: IvsRegion, a: u16) [3]f64 {
            return .{ f2dot14(x.r, @as(usize, a) * 6), f2dot14(x.r, @as(usize, a) * 6 + 2), f2dot14(x.r, @as(usize, a) * 6 + 4) };
        }
    };

    /// The delta of item (`outer`, `inner`) at `loc`, unrounded; 0 for the
    /// index 0xFFFF/0xFFFF ("no variation").
    pub fn delta(s: *const Ivs, outer: u16, inner: u16, loc: *const Location, scratch: []f64) Error!f64 {
        if (outer == 0xffff and inner == 0xffff) return 0;
        if (outer >= s.var_data_count) return error.Malformed;
        const v = try s.varData(outer);
        if (inner >= v.items) return error.Malformed;
        const row = 6 + @as(usize, v.region_indices) * 2 + @as(usize, inner) * v.row;
        var sum: f64 = 0;
        var pos = row;
        for (0..v.region_indices) |k| {
            const value: i32 = if (k < v.words)
                (if (v.long) try at(i32, v.d, pos) else try at(i16, v.d, pos))
            else
                (if (v.long) try at(i16, v.d, pos) else try at(i8, v.d, pos));
            pos += if (k < v.words) @as(usize, if (v.long) 4 else 2) else @as(usize, if (v.long) 2 else 1);
            const r = word(v.d, 6 + k * 2);
            const region: IvsRegion = .{ .r = s.regions[@as(usize, r) * s.axis_count * 6 ..][0 .. @as(usize, s.axis_count) * 6] };
            const f = factors(loc, region, scratch) orelse continue;
            var x: f64 = @floatFromInt(value);
            for (f) |m| x *= m;
            sum += x;
        }
        return sum;
    }
};

pub const Mvar = struct {
    data: []const u8,
    record_size: u16,
    count: u16,
    store: ?Ivs,

    fn read(d: []const u8, axis_count: u16) Error!Mvar {
        if (try at(u16, d, 0) != 1) return error.Malformed;
        const store_at = try at(u16, d, 10);
        const m: Mvar = .{
            .data = d,
            .record_size = try at(u16, d, 6),
            .count = try at(u16, d, 8),
            .store = if (store_at == 0) null else try Ivs.read(try from32(d, store_at), axis_count),
        };
        if (m.record_size < 8 or 12 + @as(usize, m.count) * m.record_size > d.len) return error.Malformed;
        if (m.count > 0 and m.store == null) return error.Malformed;
        return m;
    }

    /// The tag of record `i`.
    pub fn tag(m: *const Mvar, i: u16) [4]u8 {
        return m.data[12 + @as(usize, i) * m.record_size ..][0..4].*;
    }

    /// What `delta` of record `i` costs (`Ivs.cost`).
    pub fn cost(m: *const Mvar, i: u16) Error!u64 {
        return m.store.?.cost(word(m.data, 12 + @as(usize, i) * m.record_size + 4));
    }

    /// The delta of record `i` at `loc`, rounded (fontTools: `otRound`).
    pub fn delta(m: *const Mvar, i: u16, loc: *const Location, scratch: []f64) Error!i64 {
        const rec = 12 + @as(usize, i) * m.record_size;
        const d = try m.store.?.delta(word(m.data, rec + 4), word(m.data, rec + 6), loc, scratch);
        return roundInt(d);
    }
};

/// `otRound` to an integer; `Malformed` past what any table could hold.
pub fn roundInt(v: f64) Error!i64 {
    const r = otRound(v);
    if (!(r >= -0x1p40 and r <= 0x1p40)) return error.Malformed;
    return @intFromFloat(r);
}

/// Where an MVAR tag lands in the static font (fontTools' `MVAR_ENTRIES`),
/// for the tables written here; vhea and gasp are not.
pub const MvarField = struct { table: enum { os2, post, hhea }, offset: u8, unsigned: bool = false };

pub fn mvarField(tag: [4]u8) ?MvarField {
    const entries = [_]struct { *const [4]u8, MvarField }{
        .{ "hasc", .{ .table = .os2, .offset = 68 } },
        .{ "hdsc", .{ .table = .os2, .offset = 70 } },
        .{ "hlgp", .{ .table = .os2, .offset = 72 } },
        .{ "hcla", .{ .table = .os2, .offset = 74, .unsigned = true } },
        .{ "hcld", .{ .table = .os2, .offset = 76, .unsigned = true } },
        .{ "xhgt", .{ .table = .os2, .offset = 86 } },
        .{ "cpht", .{ .table = .os2, .offset = 88 } },
        .{ "sbxs", .{ .table = .os2, .offset = 10 } },
        .{ "sbys", .{ .table = .os2, .offset = 12 } },
        .{ "sbxo", .{ .table = .os2, .offset = 14 } },
        .{ "sbyo", .{ .table = .os2, .offset = 16 } },
        .{ "spxs", .{ .table = .os2, .offset = 18 } },
        .{ "spys", .{ .table = .os2, .offset = 20 } },
        .{ "spxo", .{ .table = .os2, .offset = 22 } },
        .{ "spyo", .{ .table = .os2, .offset = 24 } },
        .{ "strs", .{ .table = .os2, .offset = 26 } },
        .{ "stro", .{ .table = .os2, .offset = 28 } },
        .{ "unds", .{ .table = .post, .offset = 10 } },
        .{ "undo", .{ .table = .post, .offset = 8 } },
        .{ "hcrs", .{ .table = .hhea, .offset = 18 } },
        .{ "hcrn", .{ .table = .hhea, .offset = 20 } },
        .{ "hcof", .{ .table = .hhea, .offset = 22 } },
    };
    for (entries) |e| if (std.mem.eql(u8, e[0], &tag)) return e[1];
    return null;
}

// ── bytes ───────────────────────────────────────────────────────────────────

fn at(comptime T: type, d: []const u8, off: usize) error{Malformed}!T {
    const n = @divExact(@bitSizeOf(T), 8);
    if (off > d.len or d.len - off < n) return error.Malformed;
    return std.mem.readInt(T, d[off..][0..n], .big);
}

fn word(d: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, d[off..][0..2], .big);
}

fn fixed(d: []const u8, off: usize) f64 {
    return @as(f64, @floatFromInt(std.mem.readInt(i32, d[off..][0..4], .big))) / 65536;
}

fn bytes(d: []const u8, off: usize, len: usize) error{Malformed}![]const u8 {
    if (off > d.len or d.len - off < len) return error.Malformed;
    return d[off..][0..len];
}

fn from32(d: []const u8, off: usize) error{Malformed}![]const u8 {
    if (off == 0 or off >= d.len) return error.Malformed;
    return d[off..];
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn f2(v: f64) [2]u8 {
    var b: [2]u8 = undefined;
    std.mem.writeInt(i16, &b, @intFromFloat(v * 16384), .big);
    return b;
}

fn loc1(coords: []const f64) Location {
    const S = struct {
        const order = [_]u16{ 0, 1, 2, 3 };
    };
    return .{ .coords = coords, .order = S.order[0..coords.len], .user = coords };
}

test "a variation store whose rows times items pass 32 bits is refused" {
    const n = 0xffff; // region indices, all 0; 0x7fff of them long words
    const head = [_]u8{
        0, 1, 0, 0, 0, 12, 0, 1, // format, region list at 12, one VarData
        0, 0, 0, 22, // VarData at 22
        0, 1, 0, 1, // one axis, one region
        0, 0, 0, 0, 0, 0, // the region
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // items, long | 0x7fff words, n
    };
    const d = try std.testing.allocator.alloc(u8, head.len + n * 2);
    defer std.testing.allocator.free(d);
    @memset(d, 0);
    @memcpy(d[0..head.len], &head);
    try std.testing.expectError(error.Malformed, Ivs.read(d, 1));
}

test "inferred deltas: one point touched, two, none, equal coordinates, around the end" {
    // a contour of five points on x: 0 100 200 300 400, y all 0
    const orig = [_]i32{ 0, 0, 100, 0, 200, 0, 300, 0, 400, 0 };
    var d: [10]f64 = undefined;
    // one touched point moves all with it
    d = @splat(99);
    d[4], d[5] = .{ 10, -4 };
    iupContour(&d, &.{ false, false, true, false, false }, &orig);
    try testing.expectEqualSlices(f64, &.{ 10, -4, 10, -4, 10, -4, 10, -4, 10, -4 }, &d);
    // between two: linear on the coordinate; past both: the nearer one's
    d = @splat(99);
    d[2], d[3] = .{ 10, 0 };
    d[6], d[7] = .{ 30, 8 };
    iupContour(&d, &.{ false, true, false, true, false }, &orig);
    // on y the two lie on one coordinate with different deltas: no delta
    // (fontTools); the run around the end (points 4 and 0) takes the nearer
    try testing.expectEqualSlices(f64, &.{ 10, 0, 10, 0, 20, 0, 30, 8, 30, 0 }, &d);
    // none touched: nothing moves
    d = @splat(99);
    iupContour(&d, &.{ false, false, false, false, false }, &orig);
    try testing.expectEqualSlices(f64, &@as([10]f64, @splat(0)), &d);
    // the references on one coordinate: their delta if equal, else none (here on y)
    d = @splat(99);
    d[0], d[1] = .{ 1, 5 };
    d[8], d[9] = .{ 3, 7 };
    iupContour(&d, &.{ true, false, false, false, true }, &orig);
    try testing.expectEqualSlices(f64, &.{ 1, 5, 1.5, 0, 2, 0, 2.5, 0, 3, 7 }, &d);
    d = @splat(99);
    d[0], d[1] = .{ 1, 5 };
    d[8], d[9] = .{ 3, 5 };
    iupContour(&d, &.{ true, false, false, false, true }, &orig);
    try testing.expectEqualSlices(f64, &.{ 1, 5, 1.5, 5, 2, 5, 2.5, 5, 3, 5 }, &d);
    // references in falling order: the same interpolation
    const back = [_]i32{ 400, 0, 300, 0, 200, 0, 100, 0, 0, 0 };
    d = @splat(99);
    d[0], d[8] = .{ 8, 0 };
    d[1], d[9] = .{ 0, 0 };
    iupContour(&d, &.{ true, false, false, false, true }, &back);
    try testing.expectEqualSlices(f64, &.{ 8, 0, 6, 0, 4, 0, 2, 0, 0, 0 }, &d);
    // all touched: as given
    d = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    iupContour(&d, &.{ true, true, true, true, true }, &orig);
    try testing.expectEqualSlices(f64, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }, &d);
}

/// A store of `tuples` (header bytes, data bytes), with `shared` points before them.
fn storeOf(buf: []u8, shared: ?[]const u8, tuples: []const [2][]const u8) Store {
    var headers: usize = 4;
    for (tuples) |t| headers += t[0].len;
    var pos: usize = 4;
    var data = headers;
    if (shared) |s| {
        @memcpy(buf[data..][0..s.len], s);
        data += s.len;
    }
    for (tuples) |t| {
        @memcpy(buf[pos..][0..t[0].len], t[0]);
        std.mem.writeInt(u16, buf[pos..][0..2], @intCast(t[1].len), .big);
        pos += t[0].len;
        @memcpy(buf[data..][0..t[1].len], t[1]);
        data += t[1].len;
    }
    std.mem.writeInt(u16, buf[0..2], @as(u16, @intCast(tuples.len)) | @as(u16, if (shared != null) shared_points else 0), .big);
    std.mem.writeInt(u16, buf[2..4], @intCast(headers), .big);
    return .{ .data = buf[0..data], .count = std.mem.readInt(u16, buf[0..2], .big), .headers = 4, .serialized = headers };
}

test "shared and private point numbers, packed deltas, a store of one value per point" {
    var buf: [256]u8 = undefined;
    // one axis; tuple 1 peaks at 1 and uses the shared points 1 and 3, tuple 2
    // peaks at -1 with its own points (all of them), tuple 3 at 1 with points 0
    // and 2 as words and deltas as words, zeros and longs
    const peak_hi = f2(1);
    const peak_lo = f2(-1);
    const store = storeOf(&buf, &.{ 2, 0x01, 1, 2 }, &.{
        .{ &(.{ 0, 0, 0x80, 0 } ++ peak_hi), &.{ 0x01, 5, 0xfb } },
        .{ &(.{ 0, 0, 0xa0, 0 } ++ peak_lo), &.{ 0, 0x03, 1, 2, 3, 4 } },
        .{ &(.{ 0, 0, 0xa0, 0 } ++ peak_hi), &.{ 2, 0x81, 0, 0, 0, 2, 0x40, 0x01, 0x00, 0xc0, 0xff, 0xff, 0xff, 0xf0 } },
    });
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var acc: [4]f64 = @splat(0);
    var budget: u64 = 100;
    // at 1: tuples 1 and 3; at -0.5: tuple 2, halved
    try apply(arena_state.allocator(), store, null, 1, &loc1(&.{1}), .{ .point_count = 4, .width = 1 }, &acc, &budget);
    try testing.expectEqualSlices(f64, &.{ 256, 5, -16, -5 }, &acc);
    acc = @splat(0);
    try apply(arena_state.allocator(), store, null, 1, &loc1(&.{-0.5}), .{ .point_count = 4, .width = 1 }, &acc, &budget);
    try testing.expectEqualSlices(f64, &.{ 0.5, 1, 1.5, 2 }, &acc);
    // the budget: the second tuple of four points does not fit in seven
    budget = 7;
    try testing.expectError(error.Malformed, apply(arena_state.allocator(), store, null, 1, &loc1(&.{1}), .{ .point_count = 4, .width = 1 }, &acc, &budget));
    // a peak from the shared tuples needs them
    const shared_peak = storeOf(&buf, null, &.{.{ &.{ 0, 0, 0x20, 1 }, &.{ 0, 0x01, 7, 0 } }});
    budget = 100;
    try testing.expectError(error.Malformed, apply(arena_state.allocator(), shared_peak, null, 1, &loc1(&.{1}), .{ .point_count = 2, .width = 1 }, acc[0..2], &budget));
    acc = @splat(0);
    try apply(arena_state.allocator(), shared_peak, &(peak_lo ++ peak_hi), 1, &loc1(&.{1}), .{ .point_count = 2, .width = 1 }, acc[0..2], &budget);
    try testing.expectEqualSlices(f64, &.{ 7, 0 }, acc[0..2]);
}

test "points and deltas: counts in two bytes, runs past the count, points past the glyph, damage" {
    var steps: u64 = 1 << 20;
    const gpa = testing.allocator;
    var pts: std.ArrayList(u32) = .empty;
    defer pts.deinit(gpa);
    // 130 points in one byte each, as two runs: the count takes two bytes
    var b: [140]u8 = undefined;
    b[0], b[1] = .{ 0x80, 130 };
    b[2] = 0x7f;
    @memset(b[3..131], 1);
    b[131] = 0x01;
    b[132], b[133] = .{ 1, 1 };
    var pos: usize = 0;
    try testing.expect(!try readPoints(gpa, &b, &pos, &pts, &steps));
    try testing.expectEqual(130, pts.items.len);
    try testing.expectEqual(130, pts.items[129]);
    try testing.expectEqual(134, pos);
    // a run passes the count: kept whole, as fontTools keeps it
    pts.clearRetainingCapacity();
    pos = 0;
    try testing.expect(!try readPoints(gpa, &.{ 1, 0x02, 4, 1, 1 }, &pos, &pts, &steps));
    try testing.expectEqualSlices(u32, &.{ 4, 5, 6 }, pts.items);
    pos = 0;
    try testing.expect(try readPoints(gpa, &.{0}, &pos, &pts, &steps));
    pos = 0;
    pts.clearRetainingCapacity();
    try testing.expectError(error.Malformed, readPoints(gpa, &.{ 2, 0x01, 4 }, &pos, &pts, &steps));
    // deltas: a run past the count, too few bytes
    var ds: std.ArrayList(i32) = .empty;
    defer ds.deinit(gpa);
    pos = 0;
    try testing.expectError(error.Malformed, readDeltas(gpa, &.{ 0x82, 0 }, &pos, 2, &ds));
    pos = 0;
    try testing.expectError(error.Malformed, readDeltas(gpa, &.{ 0x41, 0, 1, 0 }, &pos, 2, &ds));
    // a point past the glyph is left out
    var buf: [64]u8 = undefined;
    const store = storeOf(&buf, null, &.{.{ &(.{ 0, 0, 0xa0, 0 } ++ f2(1)), &.{ 2, 0x01, 1, 9, 0x01, 3, 4 } }});
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var acc: [2]f64 = @splat(0);
    var budget: u64 = 100;
    try apply(arena_state.allocator(), store, null, 1, &loc1(&.{1}), .{ .point_count = 2, .width = 1 }, &acc, &budget);
    try testing.expectEqualSlices(f64, &.{ 0, 3 }, &acc);
    // the point just past the glyph too
    const just = storeOf(&buf, null, &.{.{ &(.{ 0, 0, 0xa0, 0 } ++ f2(1)), &.{ 2, 0x01, 1, 1, 0x01, 3, 4 } }});
    acc = @splat(0);
    try apply(arena_state.allocator(), just, null, 1, &loc1(&.{1}), .{ .point_count = 2, .width = 1 }, &acc, &budget);
    try testing.expectEqualSlices(f64, &.{ 0, 3 }, &acc);
    // the budget holds exactly what it was given
    var b3: u64 = 3;
    try spend(&b3, 3);
    try testing.expectEqual(0, b3);
    try testing.expectError(error.Malformed, spend(&b3, 1));
    // a glyph's data shorter than a store's header has no variations
    try testing.expectEqual(null, try Store.ofGlyph(&.{ 0, 1, 0 }));
    // a sum past what any table holds
    try testing.expectError(error.Malformed, roundInt(0x1p41));
    try testing.expectEqual(-2, try roundInt(-2.5));
}

test "regions: intermediate, implied, dropped, and the order of the factors" {
    const R = struct {
        s: [3]f64,
        fn get(r: @This(), a: u16) [3]f64 {
            _ = a;
            return r.s;
        }
    };
    var scratch: [4]f64 = undefined;
    const at_ = struct {
        fn f(r: [3]f64, v: f64, s: []f64) ?f64 {
            const l = loc1(&.{v});
            const fs = factors(&l, R{ .s = r }, s) orelse return null;
            var x: f64 = 1;
            for (fs) |y| x *= y;
            return x;
        }
    }.f;
    // intermediate 0.25..0.5..1
    try testing.expectEqual(@as(?f64, null), at_(.{ 0.25, 0.5, 1 }, 0.25, &scratch));
    try testing.expectEqual(@as(?f64, 0.5), at_(.{ 0.25, 0.5, 1 }, 0.375, &scratch));
    try testing.expectEqual(@as(?f64, 1), at_(.{ 0.25, 0.5, 1 }, 0.5, &scratch));
    try testing.expectEqual(@as(?f64, 0.5), at_(.{ 0.25, 0.5, 1 }, 0.75, &scratch));
    try testing.expectEqual(@as(?f64, null), at_(.{ 0.25, 0.5, 1 }, 1, &scratch));
    try testing.expectEqual(@as(?f64, null), at_(.{ 0.25, 0.5, 1 }, 0, &scratch));
    // negative
    try testing.expectEqual(@as(?f64, 0.25), at_(.{ -1, -1, 0 }, -0.25, &scratch));
    try testing.expectEqual(@as(?f64, null), at_(.{ -1, -1, 0 }, 0.25, &scratch));
    // a peak of 0 leaves the axis out; regions fontTools drops
    try testing.expectEqual(@as(?f64, 1), at_(.{ -1, 0, 1 }, 0.7, &scratch));
    try testing.expectEqual(@as(?f64, null), at_(.{ -0.5, 0.5, 1 }, 0.5, &scratch));
    try testing.expectEqual(@as(?f64, null), at_(.{ 0.6, 0.5, 1 }, 0.5, &scratch));
    try testing.expectEqual(@as(?f64, null), at_(.{ 0, 0.5, 0.4 }, 0.5, &scratch));
    // an implied region runs from 0 to the peak
    const peak = f2(0.5);
    const r: TupleRegion = .{ .peak = &peak, .inter = null, .axes = 1 };
    try testing.expectEqual([3]f64{ 0, 0.5, 0.5 }, r.get(0));
    const neg = f2(-0.5);
    try testing.expectEqual([3]f64{ -0.5, -0.5, 0 }, (TupleRegion{ .peak = &neg, .inter = null, .axes = 1 }).get(0));
    // two axes: factors in the order of the tags, not of the axes
    const T = struct {
        fn get(_: @This(), a: u16) [3]f64 {
            return if (a == 0) .{ 0, 1, 1 } else .{ 0, 0.5, 1 };
        }
    };
    const two: Location = .{ .coords = &.{ 0.25, 0.25 }, .order = &.{ 1, 0 }, .user = &.{ 0, 0 } };
    try testing.expectEqualSlices(f64, &.{ 0.5, 0.25 }, factors(&two, T{}, &scratch).?);
}

test "normalization, avar and quantization" {
    try testing.expectEqual(@as(f64, 0), normalizeValue(400, 100, 400, 900));
    try testing.expectEqual(@as(f64, -1), normalizeValue(100, 100, 400, 900));
    try testing.expectEqual(@as(f64, 0.5), normalizeValue(650, 100, 400, 900));
    try testing.expectEqual(@as(f64, 1), normalizeValue(5000, 100, 400, 900));
    try testing.expectEqual(@as(f64, -1), normalizeValue(-5, 100, 400, 900));
    try testing.expectEqual(@as(f64, 0), normalizeValue(5, 100, 100, 100));
    try testing.expectEqual(@as(f64, 0), normalizeValue(50, 100, 100, 900)); // clamped to the default
    try testing.expectEqual(@as(f64, 0), normalizeValue(400, 100, 400, 400)); // the default is the maximum
    // F2Dot14, halves up
    try testing.expectEqual(@as(f64, 1.0 / 16384.0), quantize(0.5 / 16384.0));
    try testing.expectEqual(@as(f64, 0), quantize(-0.5 / 16384.0));
    try testing.expectEqual(@as(f64, 2), otRound(1.5));
    try testing.expectEqual(@as(f64, -1), otRound(-1.5));
    // a map: -1 -1, -0.5 -0.75, 0 0, 0.5 0.3, 1 1, and 0.5 again to 0.25 (the last pair counts)
    var m: [24]u8 = undefined;
    for ([_][2]f64{ .{ -1, -1 }, .{ -0.5, -0.75 }, .{ 0, 0 }, .{ 0.5, 0.3 }, .{ 1, 1 }, .{ 0.5, 0.25 } }, 0..) |p, i| {
        m[i * 4 ..][0..2].* = f2(p[0]);
        m[i * 4 + 2 ..][0..2].* = f2(p[1]);
    }
    try testing.expectEqual(f2dot14(&m, 22), mapAvar(&m, 0.5));
    try testing.expectEqual(@as(f64, -0.75), mapAvar(&m, -0.5));
    try testing.expectEqual(@as(f64, -0.875), mapAvar(&m, -0.75));
    try testing.expectEqual(f2dot14(&m, 22) / 2, mapAvar(&m, 0.25));
    try testing.expectEqual(@as(f64, 0.25), mapAvar(m[0..0], 0.25));
    // a key given twice in a row: the second pair counts
    const twice = f2(-1) ++ f2(-1) ++ f2(0) ++ f2(0) ++ f2(0) ++ f2(0.5) ++ f2(1) ++ f2(1);
    try testing.expectEqual(@as(f64, 0.5), mapAvar(&twice, 0));
    // keys that do not reach the ends: shifted by the nearest pair
    const short = f2(-0.5) ++ f2(-0.25) ++ f2(0.5) ++ f2(0.75);
    try testing.expectEqual(@as(f64, -0.75), mapAvar(&short, -1));
    try testing.expectEqual(@as(f64, 1.25), mapAvar(&short, 1));
}

/// A font's fvar with axes wght 100..400..900 and wdth 75..100..125, and its avar.
fn testTables(avar: ?[]const u8) !Tables {
    const S = struct {
        var fvar: [16 + 40]u8 = undefined;
    };
    const fv = &S.fvar;
    @memset(fv, 0);
    std.mem.writeInt(u16, fv[0..2], 1, .big);
    std.mem.writeInt(u16, fv[4..6], 16, .big);
    std.mem.writeInt(u16, fv[8..10], 2, .big);
    std.mem.writeInt(u16, fv[10..12], 20, .big);
    std.mem.writeInt(u16, fv[14..16], 12, .big);
    for ([_]struct { *const [4]u8, [3]i32 }{ .{ "wght", .{ 100, 400, 900 } }, .{ "wdth", .{ 75, 100, 125 } } }, 0..) |a, i| {
        const rec = fv[16 + i * 20 ..][0..20];
        rec[0..4].* = a[0].*;
        for (a[1], 0..) |v, k| std.mem.writeInt(i32, rec[4 + k * 4 ..][0..4], v << 16, .big);
    }
    return .read(fv, null, avar, null, null, 1);
}

test "a location: defaults, clamping, refusals, the order of the tags, avar" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = try testTables(null);
    const l = try t.location(arena, &.{.{ .tag = "wght".*, .value = 1000 }});
    try testing.expectEqualSlices(f64, &.{ 1, 0 }, l.coords);
    try testing.expectEqualSlices(f64, &.{ 900, 100 }, l.user);
    try testing.expectEqualSlices(u16, &.{ 1, 0 }, l.order); // wdth before wght
    const m = try t.location(arena, &.{ .{ .tag = "wdth".*, .value = 80 }, .{ .tag = "wght".*, .value = 250 } });
    try testing.expectEqualSlices(f64, &.{ -0.5, quantize(-0.8) }, m.coords);
    try testing.expectError(error.InvalidAxis, t.location(arena, &.{.{ .tag = "opsz".*, .value = 1 }}));
    try testing.expectError(error.InvalidAxis, t.location(arena, &.{ .{ .tag = "wght".*, .value = 1 }, .{ .tag = "wght".*, .value = 1 } }));
    try testing.expectError(error.InvalidAxis, t.location(arena, &.{.{ .tag = "wght".*, .value = std.math.nan(f64) }}));
    // avar: wght's map bends 0.5 to 0.25, wdth has none; quantized after the map
    const avar = [_]u8{ 0, 1, 0, 0, 0, 0, 0, 2, 0, 3 } ++ f2(-1) ++ f2(-1) ++ f2(0) ++ f2(0) ++ f2(1) ++ f2(0.5) ++ [_]u8{ 0, 0 };
    const ta = try testTables(&avar);
    const n = try ta.location(arena, &.{ .{ .tag = "wght".*, .value = 650 }, .{ .tag = "wdth".*, .value = 112.5 } });
    try testing.expectEqualSlices(f64, &.{ 0.25, 0.5 }, n.coords);
    const q = try ta.location(arena, &.{.{ .tag = "wght".*, .value = 400 + 500.0 / 3.0 }});
    try testing.expectEqual(quantize(1.0 / 6.0), q.coords[0]);
    // avar's axes must be fvar's; version 2 with a store is refused, without one read
    var v2: [avar.len + 8]u8 = undefined;
    @memcpy(v2[0..avar.len], &avar);
    @memset(v2[avar.len..], 0);
    v2[1] = 2;
    _ = try testTables(&v2);
    v2[v2.len - 1] = 1;
    try testing.expectError(error.VariableFont, testTables(&v2));
    var three = avar;
    three[7] = 3;
    try testing.expectError(error.Malformed, testTables(&three));
    try testing.expectError(error.Malformed, testTables(avar[0 .. avar.len - 1]));
    // the last axis's pairs one byte short
    const last_short = [_]u8{ 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 3 } ++ f2(-1) ++ f2(-1) ++ f2(0) ++ f2(0) ++ f2(1) ++ f2(1);
    try testing.expectError(error.Malformed, testTables(last_short[0 .. last_short.len - 1]));
}

test "fvar, cvar and gvar headers: sizes, lengths, ranges" {
    const t = try testTables(null);
    var fv: [56]u8 = t.fvar[0..56].*;
    // one byte short of its records
    try testing.expectError(error.Malformed, Tables.read(fv[0..55], null, null, null, null, 1));
    // a minimum equal to the default is a range
    std.mem.writeInt(i32, fv[16 + 4 ..][0..4], 400 << 16, .big);
    const min_default = try Tables.read(&fv, null, null, null, null, 1);
    try testing.expectEqual(@as(f64, 400), min_default.axis(0).min);
    // records of 16 bytes: shorter than an axis
    var one: [32]u8 = fv[0..32].*;
    std.mem.writeInt(u16, one[8..10], 1, .big);
    std.mem.writeInt(u16, one[10..12], 16, .big);
    std.mem.writeInt(u16, one[14..16], 8, .big);
    try testing.expectError(error.Malformed, Tables.read(&one, null, null, null, null, 1));
    // cvar: a header of eight bytes
    try testing.expectError(error.Malformed, Tables.read(t.fvar, null, null, &.{ 0, 1, 0, 0, 0, 0, 0 }, null, 1));
    _ = try Tables.read(t.fvar, null, null, &.{ 0, 1, 0, 0, 0, 0, 0, 8 }, null, 1);
    // gvar: two glyphs need three offsets; offsets that fall or pass the table
    var g: [32]u8 = @splat(0);
    std.mem.writeInt(u16, g[0..2], 1, .big);
    std.mem.writeInt(u16, g[4..6], 2, .big);
    std.mem.writeInt(u16, g[12..14], 2, .big);
    try testing.expectError(error.Malformed, Gvar.read(g[0..25], 2, 2));
    std.mem.writeInt(u32, g[16..20], 26, .big);
    for ([_][3]u16{ .{ 0, 2, 1 }, .{ 0, 2, 4 } }) |offs| {
        for (offs, 0..) |o, k| std.mem.writeInt(u16, g[20 + k * 2 ..][0..2], o, .big);
        const gv = try Gvar.read(&g, 2, 2);
        try testing.expectEqual(4, (try gv.glyph(0)).len);
        try testing.expectError(error.Malformed, gv.glyph(1));
    }
}

test "an item variation store's delta" {
    // two axes; regions: wght 0..1..1, wdth -1..-1..0; one VarData of two items,
    // a word column (region 0) and a byte column (region 1)
    var d: [64]u8 = @splat(0);
    std.mem.writeInt(u16, d[0..2], 1, .big);
    std.mem.writeInt(u32, d[2..6], 12, .big); // region list
    std.mem.writeInt(u16, d[6..8], 1, .big);
    std.mem.writeInt(u32, d[8..12], 40, .big); // VarData
    std.mem.writeInt(u16, d[12..14], 2, .big);
    std.mem.writeInt(u16, d[14..16], 2, .big);
    const regions = f2(0) ++ f2(1) ++ f2(1) ++ f2(0) ++ f2(0) ++ f2(0) ++ f2(0) ++ f2(0) ++ f2(0) ++ f2(-1) ++ f2(-1) ++ f2(0);
    @memcpy(d[16..40], &regions);
    // items 2, words 1, region indices 0 1; rows: (300, -4) (-2, 100)
    const vd = [_]u8{ 0, 2, 0, 1, 0, 2, 0, 0, 0, 1, 0x01, 0x2c, 0xfc, 0xff, 0xfe, 100 };
    @memcpy(d[40..][0..vd.len], &vd);
    const s = try Ivs.read(d[0 .. 40 + vd.len], 2);
    var scratch: [2]f64 = undefined;
    const l: Location = .{ .coords = &.{ 0.5, -0.5 }, .order = &.{ 1, 0 }, .user = &.{ 0, 0 } };
    try testing.expectEqual(@as(f64, 150 - 2), try s.delta(0, 0, &l, &scratch));
    try testing.expectEqual(@as(f64, -1 + 50), try s.delta(0, 1, &l, &scratch));
    try testing.expectEqual(@as(f64, 0), try s.delta(0xffff, 0xffff, &l, &scratch));
    try testing.expectError(error.Malformed, s.delta(0, 2, &l, &scratch));
    try testing.expectError(error.Malformed, s.delta(1, 0, &l, &scratch));
    // a region index past the list, more words than columns, rows past the end
    var bad = d;
    bad[40 + 7] = 2;
    try testing.expectError(error.Malformed, Ivs.read(bad[0 .. 40 + vd.len], 2));
    bad = d;
    bad[40 + 3] = 3;
    try testing.expectError(error.Malformed, Ivs.read(bad[0 .. 40 + vd.len], 2));
    try testing.expectError(error.Malformed, Ivs.read(d[0 .. 40 + vd.len - 1], 2));
    try testing.expectError(error.Malformed, Ivs.read(d[0 .. 40 + vd.len], 3));
    // a format other than 1
    bad = d;
    bad[1] = 2;
    try testing.expectError(error.Malformed, Ivs.read(bad[0 .. 40 + vd.len], 2));
    // a region list at offset 0 (no VarData to need its regions)
    try testing.expectError(error.Malformed, Ivs.read(&.{ 0, 1, 0, 0, 0, 0, 0, 0 }, 1));
    // an item and a VarData just past the last, with bytes behind them
    // (region list at 16, a second offset at 12 that the count leaves out)
    var e: [72]u8 = @splat(0);
    std.mem.writeInt(u16, e[0..2], 1, .big);
    std.mem.writeInt(u32, e[2..6], 16, .big);
    std.mem.writeInt(u16, e[6..8], 1, .big);
    std.mem.writeInt(u32, e[8..12], 44, .big);
    std.mem.writeInt(u32, e[12..16], 44, .big);
    std.mem.writeInt(u16, e[16..18], 2, .big);
    std.mem.writeInt(u16, e[18..20], 2, .big);
    @memcpy(e[20..44], &regions);
    @memcpy(e[44..][0..vd.len], &vd);
    const es = try Ivs.read(&e, 2);
    try testing.expectEqual(@as(f64, 150 - 2), try es.delta(0, 0, &l, &scratch));
    try testing.expectError(error.Malformed, es.delta(0, 2, &l, &scratch));
    try testing.expectError(error.Malformed, es.delta(1, 0, &l, &scratch));
}

test "MVAR's tags and where they land" {
    try testing.expectEqual(MvarField{ .table = .os2, .offset = 86 }, mvarField("xhgt".*).?);
    try testing.expectEqual(MvarField{ .table = .os2, .offset = 74, .unsigned = true }, mvarField("hcla".*).?);
    try testing.expectEqual(MvarField{ .table = .post, .offset = 8 }, mvarField("undo".*).?);
    try testing.expectEqual(MvarField{ .table = .hhea, .offset = 22 }, mvarField("hcof".*).?);
    try testing.expectEqual(null, mvarField("vasc".*));
    try testing.expectEqual(null, mvarField("zzzz".*));
}

test "sweep: tuples that do not count at the location are paid for from the budget too" {
    var buf: [128]u8 = undefined;
    // peak 1 with the axis at 0: outside its region; all four points, as zeros in one byte
    const tuple: [2][]const u8 = .{ &(.{ 0, 0, 0xa0, 0 } ++ f2(1)), &.{ 0, 0x83 } };
    const store = storeOf(&buf, null, &.{ tuple, tuple, tuple });
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var acc: [4]f64 = @splat(0);
    // three tuples of four points: a step a tuple and four a tuple, read and skipped
    var budget: u64 = 14;
    try testing.expectError(error.Malformed, apply(arena_state.allocator(), store, null, 1, &loc1(&.{0}), .{ .point_count = 4, .width = 1 }, &acc, &budget));
    budget = 15;
    try apply(arena_state.allocator(), store, null, 1, &loc1(&.{0}), .{ .point_count = 4, .width = 1 }, &acc, &budget);
    try testing.expectEqual(0, budget);
    try testing.expectEqualSlices(f64, &.{ 0, 0, 0, 0 }, &acc);
}

test "sweep: more axes than a font has are refused, not compared with each other" {
    var fvar: [16 + 1025 * 20]u8 = @splat(0);
    std.mem.writeInt(u16, fvar[0..2], 1, .big);
    std.mem.writeInt(u16, fvar[4..6], 16, .big);
    std.mem.writeInt(u16, fvar[6..8], 2, .big);
    std.mem.writeInt(u16, fvar[10..12], 20, .big);
    for ([_]u16{ max_axes, max_axes + 1 }, [_]bool{ true, false }) |count, ok| {
        std.mem.writeInt(u16, fvar[8..10], count, .big);
        std.mem.writeInt(u16, fvar[14..16], 4 + 4 * count, .big);
        for (0..count) |i| std.mem.writeInt(u16, fvar[16 + i * 20 ..][0..2], @intCast(i), .big); // distinct tags
        if (ok) _ = try Tables.read(&fvar, null, null, null, null, 1) else try testing.expectError(error.Malformed, Tables.read(&fvar, null, null, null, null, 1));
    }
}

test "sweep: a tuple's own points are paid for, a step a point and value" {
    var buf: [128]u8 = undefined;
    // private points 0 and 1, two values each, outside the region at 0
    const tuple: [2][]const u8 = .{ &(.{ 0, 0, 0xa0, 0 } ++ f2(1)), &.{ 2, 0x01, 0, 1, 0x81, 0x81 } };
    const store = storeOf(&buf, null, &.{ tuple, tuple });
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var acc: [8]f64 = @splat(0);
    // two tuples: a step each, and two points of two values each
    for ([_]u64{ 10, 9 }, [_]bool{ true, false }) |steps, ok| {
        var budget = steps;
        const got = apply(arena_state.allocator(), store, null, 1, &loc1(&.{0}), .{ .point_count = 4, .width = 2 }, &acc, &budget);
        if (ok) {
            try got;
            try testing.expectEqual(0, budget);
        } else try testing.expectError(error.Malformed, got);
    }
}

test "sweep: an fvar whose axes and instances sum past 32 bits is refused" {
    var fvar: [16 + 20]u8 = @splat(0);
    std.mem.writeInt(u16, fvar[0..2], 1, .big);
    std.mem.writeInt(u16, fvar[4..6], 16, .big);
    std.mem.writeInt(u16, fvar[6..8], 2, .big);
    std.mem.writeInt(u16, fvar[8..10], max_axes, .big);
    std.mem.writeInt(u16, fvar[10..12], 0xffff, .big); // axis size
    std.mem.writeInt(u16, fvar[12..14], 0xffff, .big); // instances
    std.mem.writeInt(u16, fvar[14..16], 0xffff, .big); // instance size
    try testing.expectError(error.Malformed, Tables.read(&fvar, null, null, null, null, 1));
}

/// A store of `count` offsets that all name one `VarData` of `indices` region
/// indices.
fn sharedStore(count: u16, indices: u16) ![]u8 {
    const list = 8 + @as(usize, count) * 4;
    const data = list + 10;
    const d = try std.testing.allocator.alloc(u8, data + 6 + @as(usize, indices) * 2);
    @memset(d, 0);
    std.mem.writeInt(u16, d[0..2], 1, .big);
    std.mem.writeInt(u32, d[2..6], @intCast(list), .big);
    std.mem.writeInt(u16, d[6..8], count, .big);
    for (0..count) |i| std.mem.writeInt(u32, d[8 + i * 4 ..][0..4], @intCast(data), .big);
    std.mem.writeInt(u16, d[list..][0..2], 1, .big); // axes
    std.mem.writeInt(u16, d[list + 2 ..][0..2], 1, .big); // regions
    std.mem.writeInt(u16, d[data + 4 ..][0..2], indices, .big);
    return d;
}

test "a store whose VarData all name one large list is refused before it is walked" {
    // 4.3e9 region indices to walk from a table of 400 KiB
    const d = try sharedStore(0xffff, 0xffff);
    defer std.testing.allocator.free(d);
    const before = test_steps;
    try std.testing.expectError(error.Malformed, Ivs.read(d, 1));
    try std.testing.expect(test_steps - before <= d.len / 2 + max_shared_region_indices);
}

test "a store may share a VarData, and says what a delta costs" {
    const d = try sharedStore(64, 1000);
    defer std.testing.allocator.free(d);
    const before = test_steps;
    const s = try Ivs.read(d, 1);
    try std.testing.expectEqual(@as(usize, 64 * 1000), test_steps - before);
    try std.testing.expectEqual(@as(u16, 1000), s.most_region_indices);
    try std.testing.expectEqual(@as(u64, 1000), try s.cost(63));
    try std.testing.expectEqual(@as(u64, 1), try s.cost(0xffff));
}

test "a tuple takes a step for each axis past the free ones, one that moves nothing too" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const axes = 200;
    const tuples = 100;
    // no points, no data: tuples of a shared peak, four bytes each
    var d: [4 + tuples * 4]u8 = @splat(0);
    std.mem.writeInt(u16, d[0..2], tuples, .big);
    std.mem.writeInt(u16, d[2..4], d.len, .big);
    const shared: [axes * 2]u8 = @splat(0);
    var coords: [axes]f64 = @splat(0);
    var order: [axes]u16 = undefined;
    for (&order, 0..) |*o, i| o.* = @intCast(i);
    const loc: Location = .{ .coords = &coords, .order = &order, .user = &coords };
    var acc: [8]f64 = @splat(0);
    var budget: u64 = 1 << 20;
    const store = (try Store.ofGlyph(&d)).?;
    try apply(arena_state.allocator(), store, &shared, axes, &loc, .{ .point_count = 4, .width = 2 }, &acc, &budget);
    try std.testing.expect((1 << 20) - budget >= (axes - free_axes) * tuples);
    budget = (axes - free_axes) * tuples - 1;
    try std.testing.expectError(error.Malformed, apply(arena_state.allocator(), store, &shared, axes, &loc, .{ .point_count = 4, .width = 2 }, &acc, &budget));
}
