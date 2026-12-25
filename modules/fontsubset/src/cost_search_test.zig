// SPDX-License-Identifier: MIT

//! A search for work nobody pays for (`FONTSUBSET_COST=<runs>[,<seed>]`,
//! testkit's driver; ReleaseSafe).
//!
//! Every loop whose bound comes from the font must take steps from a budget,
//! or be linear in the octets read or written. So a call's CPU time divided
//! by (steps taken + octets of the font + octets of the result) is a few
//! nanoseconds, whatever the font. The search builds fonts of the hostile
//! shapes (offsets many records share, counts at their limits, tuples that do
//! nothing, composites in composites, one subtable repeated, long lists many
//! records name) and fails on a call far above that: `Unpriced`, with the
//! seed. The limit is `limit_ns`; the largest of 2767 real fonts is well
//! below it (SPEC, "Cost").
//!
//! Not searched: WOFF and WOFF 2.0 packing (linear in the font file, whose
//! size `subset` bounds) and `Kerning.adjust` (linear in the text).

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const testkit = @import("testkit");
const fs = @import("root.zig");
const variation = @import("var.zig");
const fuzz_driver = testkit.fuzz.driver;

/// Nanoseconds of CPU per step or octet above which a call is a finding.
const limit_ns = 80;
/// Calls shorter than this are not judged: their time is set-up and noise.
const floor_ns = 30 * std.time.ns_per_ms;

const Bytes = std.ArrayList(u8);

/// An arena and the few writers the shapes need.
const B = struct {
    a: std.mem.Allocator,

    fn u(b: B, out: *Bytes, values: []const usize) !void {
        for (values) |v| try out.appendSlice(b.a, &.{ @truncate(v >> 8), @truncate(v) });
    }
    fn l(b: B, out: *Bytes, values: []const usize) !void {
        for (values) |v| try b.u(out, &.{ v >> 16, v & 0xffff });
    }
    fn raw(b: B, out: *Bytes, s: []const u8) !void {
        try out.appendSlice(b.a, s);
    }
    fn zeros(b: B, out: *Bytes, n: usize) !void {
        try out.appendNTimes(b.a, 0, n);
    }
};

const Table = struct { tag: *const [4]u8, data: []const u8 };

/// An sfnt of `glyphs` glyphs, `outlines[g]` the glyf data of glyph g (empty
/// past the list), and the tables of `extra`; CFF outlines when `cff` is
/// among them.
fn sfnt(b: B, glyphs: usize, outlines: []const []const u8, extra: []const Table) ![]u8 {
    var glyf: Bytes = .empty;
    var loca: Bytes = .empty;
    try b.l(&loca, &.{0});
    for (0..glyphs) |g| {
        if (g < outlines.len) {
            try b.raw(&glyf, outlines[g]);
            if (outlines[g].len % 2 != 0) try b.zeros(&glyf, 1);
        }
        try b.l(&loca, &.{glyf.items.len});
    }
    if (glyf.items.len == 0) try b.zeros(&glyf, 2);
    var head: Bytes = .empty;
    try b.zeros(&head, 54);
    head.items[18] = 3;
    head.items[19] = 0xe8;
    head.items[51] = 1; // long loca
    var hhea: Bytes = .empty;
    try b.zeros(&hhea, 36);
    hhea.items[35] = 1;
    var maxp: Bytes = .empty;
    try b.u(&maxp, &.{ 1, 0, glyphs });
    var hmtx: Bytes = .empty;
    try b.zeros(&hmtx, 4 + (glyphs - 1) * 2);

    var tables: std.ArrayList(Table) = .empty;
    const is_cff = for (extra) |t| {
        if (std.mem.eql(u8, t.tag, "CFF ")) break true;
    } else false;
    try tables.appendSlice(b.a, &.{
        .{ .tag = "head", .data = head.items }, .{ .tag = "hhea", .data = hhea.items },
        .{ .tag = "hmtx", .data = hmtx.items }, .{ .tag = "maxp", .data = maxp.items },
    });
    if (!is_cff) try tables.appendSlice(b.a, &.{ .{ .tag = "glyf", .data = glyf.items }, .{ .tag = "loca", .data = loca.items } });
    try tables.appendSlice(b.a, extra);
    std.mem.sort(Table, tables.items, {}, struct {
        fn less(_: void, x: Table, y: Table) bool {
            return std.mem.lessThan(u8, x.tag, y.tag);
        }
    }.less);
    var out: Bytes = .empty;
    try b.l(&out, &.{if (is_cff) 0x4f54544f else 0x00010000});
    try b.u(&out, &.{ tables.items.len, 0, 0, 0 });
    var at: usize = 12 + 16 * tables.items.len;
    for (tables.items) |t| {
        try b.raw(&out, t.tag);
        try b.l(&out, &.{ 0, at, t.data.len });
        at += std.mem.alignForward(usize, t.data.len, 4);
    }
    for (tables.items) |t| {
        try b.raw(&out, t.data);
        try b.zeros(&out, std.mem.alignForward(usize, t.data.len, 4) - t.data.len);
    }
    return out.items;
}

fn pick(comptime S: type, src: *S, values: []const usize) usize {
    return values[src.index(values.len)];
}

/// A count: its largest half of the time, or no shape would meet two at once.
fn most(comptime S: type, src: *S, values: []const usize) usize {
    return if (src.index(2) == 0) values[values.len - 1] else pick(S, src, values);
}

/// What a shape asks of the module.
const Case = struct {
    font: []const u8,
    /// Glyphs asked for: `first`, `first + stride`, ... below `below`.
    first: usize = 1,
    stride: usize = 1,
    below: usize = 2,
    opts: fs.Options = .{ .cmap = true },
    kerning: bool = false,
};

fn fvar(b: B, axes: usize) ![]u8 {
    var out: Bytes = .empty;
    try b.u(&out, &.{ 1, 0, 16, 2, axes, 20, 0, 4 + 4 * axes });
    for (0..axes) |i| {
        try b.raw(&out, &.{ 'a', 'a' + @as(u8, @intCast(i / 676)), 'a' + @as(u8, @intCast(i / 26 % 26)), 'a' + @as(u8, @intCast(i % 26)) });
        try b.l(&out, &.{ 100 << 16, 400 << 16, 900 << 16 });
        try b.u(&out, &.{ 0, 256 });
    }
    return out.items;
}

/// Variable TrueType: tuples that apply, do nothing or list nothing, on
/// glyphs of many contours or none, many of them naming the same bytes.
fn gvarCase(comptime S: type, src: *S, b: B) !Case {
    const axes = pick(S, src, &.{ 1, 2, 16, 64, 65, 300 });
    const glyphs = most(S, src, &.{ 16, 64, 256, 1024 });
    const tuples = most(S, src, &.{ 0, 1, 32, 512, 4095 });
    const flags: usize = pick(S, src, &.{ 0, 0, 0x8000, 0x4000, 0x2000 });
    const peak = pick(S, src, &.{ 0, 1, 2, 3 }); // zero, last axis, first axis, every axis
    const shared_points = pick(S, src, &.{ 0, 0, 1, 127, 8000 });
    const contours = most(S, src, &.{ 0, 0, 1, 64, 8000 });

    var outline: Bytes = .empty;
    if (contours > 0) {
        try b.u(&outline, &.{ contours, 0, 0, 0, 0 });
        try b.zeros(&outline, contours * 2); // every contour ends at point 0
        try b.u(&outline, &.{0});
        try b.raw(&outline, &.{0x31});
    }
    const drawn = @min(glyphs / 2, pick(S, src, &.{ 1, 4, 16 }));
    const outlines = try b.a.alloc([]const u8, drawn * 2);
    for (outlines, 0..) |*o, i| o.* = if (i % 2 == 0) outline.items else "";

    var coords: Bytes = .empty; // the peak of a tuple
    for (0..axes) |i| {
        const set = peak == 3 or (peak == 1 and i == axes - 1) or (peak == 2 and i == 0);
        try b.u(&coords, &.{if (set) 0x4000 else 0});
    }
    var data: Bytes = .empty;
    var body: Bytes = .empty; // one tuple's serialized data
    if (flags & 0x2000 != 0) try b.raw(&body, &.{ 1, 0, 0, 0x80 | 1 }) else {}
    var headers: Bytes = .empty;
    var n: usize = 0;
    while (n < tuples) : (n += 1) {
        const size = 4 + (if (flags & 0x8000 != 0) axes * 2 else 0) + (if (flags & 0x4000 != 0) axes * 4 else 0);
        if (headers.items.len + size + (n + 1) * body.items.len > 60000) break;
        try b.u(&headers, &.{ body.items.len, flags });
        if (flags & 0x8000 != 0) try b.raw(&headers, coords.items);
        if (flags & 0x4000 != 0) {
            try b.zeros(&headers, axes * 2);
            try b.raw(&headers, coords.items);
        }
    }
    var shared: Bytes = .empty;
    if (shared_points > 0) {
        try b.u(&shared, &.{0x8000 | shared_points});
        var left = shared_points;
        while (left > 0) {
            const run: usize = @min(128, left);
            try b.raw(&shared, &.{@intCast(run - 1)});
            try shared.appendNTimes(b.a, 1, run);
            left -= run;
        }
        // the deltas of the listed points, for tuples that use them: zeros
        if (flags & 0x2000 == 0) for (0..2) |_| {
            var left_d = shared_points;
            while (left_d > 0) {
                const run: usize = @min(64, left_d);
                try b.raw(&body, &.{@intCast(0x80 | (run - 1))});
                left_d -= run;
            }
        };
    }
    // with shared points every tuple names the same run of zeros
    if (shared_points > 0 and flags & 0x2000 == 0) {
        var at: usize = 0;
        for (0..n) |_| {
            std.mem.writeInt(u16, headers.items[at..][0..2], @intCast(body.items.len), .big);
            at += 4 + (if (flags & 0x8000 != 0) axes * 2 else 0) + (if (flags & 0x4000 != 0) axes * 4 else 0);
        }
    }
    try b.u(&data, &.{ n | (if (shared_points > 0) @as(usize, 0x8000) else 0), 4 + headers.items.len });
    try b.raw(&data, headers.items);
    try b.raw(&data, shared.items);
    const each = @min(n, if (body.items.len == 0) n else (65000 -| data.items.len) / body.items.len);
    for (0..each) |_| try b.raw(&data, body.items);
    if (data.items.len % 2 != 0) try b.zeros(&data, 1);

    // offsets 0, X, 0, X, ...: every even glyph names the whole block
    var offs: Bytes = .empty;
    for (0..glyphs + 1) |i| try b.l(&offs, &.{if (i % 2 == 0) 0 else data.items.len});
    var gvar: Bytes = .empty;
    const at_shared = 20 + offs.items.len;
    try b.u(&gvar, &.{ 1, 0, axes, 1 });
    try b.l(&gvar, &.{at_shared});
    try b.u(&gvar, &.{ glyphs, 1 });
    try b.l(&gvar, &.{at_shared + coords.items.len});
    try b.raw(&gvar, offs.items);
    try b.raw(&gvar, coords.items);
    try b.raw(&gvar, data.items);

    return .{
        .font = try sfnt(b, glyphs, outlines, &.{ .{ .tag = "fvar", .data = try fvar(b, axes) }, .{ .tag = "gvar", .data = gvar.items } }),
        .first = 2,
        .stride = 2,
        .below = pick(S, src, &.{ glyphs / 4, glyphs }),
    };
}

/// Composites in composites over a glyph of many points.
fn compositeCase(comptime S: type, src: *S, b: B) !Case {
    const depth = most(S, src, &.{ 1, 2, 8, 30, 63 });
    const points = most(S, src, &.{ 1, 100, 4000, 65535 });
    const parts = most(S, src, &.{ 1, 4, 64, 400 });
    const tops = most(S, src, &.{ 1, 1, 8, 64 });
    // how a part is placed: moved, scaled, a matrix, by points
    const how = src.index(4);

    var leaf: Bytes = .empty;
    try b.u(&leaf, &.{ 1, 0, 0, 0, 0, points - 1, 0 });
    var left = points;
    while (left > 0) {
        const run: usize = @min(256, left);
        try b.raw(&leaf, &.{ 0x39, @intCast(run - 1) });
        left -= run;
    }
    const composite = struct {
        fn of(bb: B, h: usize, child: usize, count: usize) ![]const u8 {
            var out: Bytes = .empty;
            try bb.u(&out, &.{ 0xffff, 0, 0, 0, 0 });
            for (0..count) |i| {
                const more: usize = if (i + 1 < count) 0x20 else 0;
                switch (h) {
                    0 => try bb.u(&out, &.{ 2 | more, child, 0x0101 }),
                    1 => try bb.u(&out, &.{ 2 | 8 | more, child, 0, 0x4000 }),
                    2 => try bb.u(&out, &.{ 2 | 0x80 | more, child, 0, 0x4000, 0x100, 0x100, 0x4000 }),
                    else => try bb.u(&out, &.{ more, child, 0 }),
                }
            }
            return out.items;
        }
    };
    const outlines = try b.a.alloc([]const u8, depth + 1 + tops);
    outlines[0] = "";
    // glyphs 1..depth-1 hold the next, glyph depth is the leaf
    for (1..depth) |g| outlines[g] = try composite.of(b, how, g + 1, 1);
    outlines[depth] = leaf.items;
    for (depth + 1..depth + 1 + tops) |g| outlines[g] = try composite.of(b, how, 1, parts);
    return .{
        .font = try sfnt(b, outlines.len, outlines, &.{.{ .tag = "fvar", .data = try fvar(b, 1) }}),
        .first = depth + 1,
        .below = outlines.len,
        .opts = .{},
    };
}

/// A GSUB or GPOS: `scripts` records of one language system listing
/// `listed` features, `features` records of one feature listing `per`
/// lookups, `lookups` records, all but the last naming one lookup.
fn layoutTable(b: B, scripts: usize, listed: usize, features: usize, per: usize, lookups: usize, first: []const u8, last: []const u8) ![]u8 {
    var sl: Bytes = .empty;
    try b.u(&sl, &.{scripts});
    for (0..scripts) |i| {
        try b.raw(&sl, if (i == 0) "DFLT" else "latn");
        try b.u(&sl, &.{2 + 6 * scripts});
    }
    try b.u(&sl, &.{ 4, 0, 0, 0xffff, listed });
    for (0..listed) |i| try b.u(&sl, &.{i % features});
    var fl: Bytes = .empty;
    try b.u(&fl, &.{features});
    for (0..features) |_| {
        try b.raw(&fl, "kern");
        try b.u(&fl, &.{2 + 6 * features});
    }
    try b.u(&fl, &.{ 0, per });
    for (0..per) |i| try b.u(&fl, &.{(lookups - 1 -| i) % lookups});
    var ll: Bytes = .empty;
    try b.u(&ll, &.{lookups});
    const at = 2 + 2 * lookups;
    for (0..lookups) |i| try b.u(&ll, &.{if (i + 1 == lookups) at + first.len else at});
    try b.raw(&ll, first);
    try b.raw(&ll, last);

    // the longest last, so the header's offsets fit
    var parts = [_][]const u8{ sl.items, fl.items, ll.items };
    var which = [_]usize{ 0, 1, 2 };
    for (0..3) |i| for (i + 1..3) |j| if (parts[j].len < parts[i].len) {
        std.mem.swap([]const u8, &parts[i], &parts[j]);
        std.mem.swap(usize, &which[i], &which[j]);
    };
    var offs: [3]usize = undefined;
    var o: usize = 10;
    for (parts, which) |p, w| {
        offs[w] = o;
        o += p.len;
    }
    if (offs[0] > 0xffff or offs[1] > 0xffff or offs[2] > 0xffff) return error.TooBig;
    var out: Bytes = .empty;
    try b.l(&out, &.{0x00010000});
    try b.u(&out, &offs);
    for (parts) |p| try b.raw(&out, p);
    return out.items;
}

/// A lookup of `count` subtables, all naming `subtable` or each a copy.
fn lookupOf(b: B, kind: usize, count: usize, subtable: []const u8, shared: bool) ![]u8 {
    var out: Bytes = .empty;
    try b.u(&out, &.{ kind, 0, count });
    const head = 6 + 2 * count;
    for (0..count) |i| try b.u(&out, &.{head + (if (shared) 0 else i * subtable.len)});
    for (0..if (shared) 1 else count) |_| try b.raw(&out, subtable);
    if (out.items.len > 0xfff0) return error.TooBig;
    return out.items;
}

/// Coverage of the glyphs 1 to `last`.
fn coverage(b: B, last: usize) ![]u8 {
    var out: Bytes = .empty;
    try b.u(&out, &.{ 2, 1, 1, last, 0 });
    return out.items;
}

fn layoutCase(comptime S: type, src: *S, b: B) !Case {
    const glyphs = most(S, src, &.{ 64, 512, 4096, 30000 });
    const covered = @min(glyphs - 1, most(S, src, &.{ 1, 16, 180, 2000, 30000 }));
    const scripts = most(S, src, &.{ 1, 1, 64, 1000 });
    const listed = most(S, src, &.{ 1, 1, 256, 4000, 30000 });
    const features = most(S, src, &.{ 1, 1, 100, 5000 });
    const per = most(S, src, &.{ 1, 1, 300, 3000, 20000 });
    const lookups = most(S, src, &.{ 1, 1, 100, 3000, 20000 });
    const subtables = most(S, src, &.{ 1, 1, 16, 400 });
    const shared = src.index(2) == 0;
    const cov = try coverage(b, covered);
    const kind = src.index(8);
    var st: Bytes = .empty;
    var table: *const [4]u8 = "GSUB";
    var lookup_type: usize = 1;
    switch (kind) {
        0 => { // single substitution, a delta of 1
            try b.u(&st, &.{ 1, 6, 1 });
            try b.raw(&st, cov);
        },
        1 => { // ligature: every covered glyph names one set of one ligature
            lookup_type = 4;
            const n: usize = @min(covered, 1000);
            try b.u(&st, &.{ 1, 6 + 2 * n, n });
            for (0..n) |_| try b.u(&st, &.{6 + 2 * n + 10});
            try b.raw(&st, try coverage(b, n));
            try b.u(&st, &.{ 1, 4, 1, 2, 1 });
        },
        2 => { // context by glyphs, its records back into the same lookup
            lookup_type = 5;
            try b.u(&st, &.{ 1, 8, 1, 18 });
            try b.raw(&st, try coverage(b, 1));
            const rules = most(S, src, &.{ 1, 64, 2000 });
            try b.u(&st, &.{rules});
            for (0..rules) |_| try b.u(&st, &.{2 + 2 * rules});
            try b.u(&st, &.{ 1, 1, 0, 0 });
        },
        3 => { // context by classes
            lookup_type = 5;
            try b.u(&st, &.{ 2, 8, 18, 1, 24 });
            try b.raw(&st, try coverage(b, covered));
            try b.u(&st, &.{ 1, 1, 0 });
            const rules = most(S, src, &.{ 1, 64, 2000 });
            try b.u(&st, &.{rules});
            for (0..rules) |_| try b.u(&st, &.{2 + 2 * rules});
            try b.u(&st, &.{ 1, 1, 0, 0 });
        },
        4 => { // context by coverages
            lookup_type = 5;
            const inputs = most(S, src, &.{ 1, 64, 2000 });
            try b.u(&st, &.{ 3, inputs, 1 });
            for (0..inputs) |_| try b.u(&st, &.{6 + 2 * inputs + 4});
            try b.u(&st, &.{ 0, 0 });
            try b.raw(&st, cov);
        },
        5 => { // single positioning
            table = "GPOS";
            try b.u(&st, &.{ 1, 8, 4, 10 });
            try b.raw(&st, cov);
        },
        6 => { // pair positioning by class: a matrix of c by c
            table = "GPOS";
            lookup_type = 2;
            const c = pick(S, src, &.{ 2, 40, 180 });
            const cd_at = 16 + c * c * 2;
            try b.u(&st, &.{ 2, cd_at + 6 + 2 * c, 4, 0, cd_at, cd_at, c, c });
            try b.zeros(&st, c * c * 2);
            try b.u(&st, &.{ 1, 1, c });
            for (0..c) |i| try b.u(&st, &.{i});
            try b.raw(&st, try coverage(b, @min(c, covered)));
        },
        else => { // pair positioning by glyphs: every glyph names one set
            table = "GPOS";
            lookup_type = 2;
            const n: usize = @min(covered, 1000);
            const pairs = most(S, src, &.{ 1, 64, 2000 });
            const head = 10 + 2 * n;
            try b.u(&st, &.{ 1, head + 2 + pairs * 4, 4, 0, n });
            for (0..n) |_| try b.u(&st, &.{head});
            try b.u(&st, &.{pairs});
            for (0..pairs) |i| try b.u(&st, &.{ i + 1, 5 });
            try b.raw(&st, try coverage(b, n));
        },
    }
    if (st.items.len > 0xfff0) return error.TooBig;
    const first = try lookupOf(b, lookup_type, subtables, st.items, shared);
    // the last lookup: empty, or a single substitution that adds a glyph a round
    var step: Bytes = .empty;
    try b.u(&step, &.{ 1, 6, 1 });
    try b.raw(&step, cov);
    const last = if (table[1] == 'S' and src.index(2) == 0) try lookupOf(b, 1, 1, step.items, true) else try lookupOf(b, lookup_type, 0, st.items, true);
    const empty_first = src.index(3) == 0;
    const t = try layoutTable(b, scripts, listed, features, per, lookups, if (empty_first) try lookupOf(b, lookup_type, 0, st.items, true) else first, if (empty_first) first else last);
    const font = try sfnt(b, glyphs, &.{}, &.{.{ .tag = table, .data = t }});
    return .{
        .font = font,
        .below = 1 + @min(glyphs - 1, pick(S, src, &.{ 1, 16, 180, 2000, 30000 })),
        .kerning = table[1] == 'P' and src.index(2) == 0,
    };
}

/// An OpenType font of CFF outlines: the charstrings of `chars` and the
/// global subroutines of `subrs`.
fn cffFont(b: B, chars: []const []const u8, subrs: []const []const u8) ![]u8 {
    const index = struct {
        fn of(bb: B, items: []const []const u8) ![]u8 {
            var out: Bytes = .empty;
            try bb.u(&out, &.{items.len});
            if (items.len == 0) return out.items;
            try bb.raw(&out, &.{4});
            var at: usize = 1;
            try bb.l(&out, &.{at});
            for (items) |it| {
                at += it.len;
                try bb.l(&out, &.{at});
            }
            for (items) |it| try bb.raw(&out, it);
            return out.items;
        }
    };
    const charstrings = try index.of(b, chars);
    const gsubrs = try index.of(b, subrs);
    const name = try index.of(b, &.{"F"});

    // Top DICT: CharStrings and Private, both as five-byte integers
    var top: Bytes = .empty;
    const top_len = 6 + 11;
    const top_index_len = 2 + 1 + 8 + top_len;
    const charstrings_at = 4 + name.len + top_index_len + 2 + gsubrs.len;
    try b.raw(&top, &.{29});
    try b.l(&top, &.{charstrings_at});
    try b.raw(&top, &.{17});
    try b.raw(&top, &.{29});
    try b.l(&top, &.{0});
    try b.raw(&top, &.{29});
    try b.l(&top, &.{charstrings_at + charstrings.len});
    try b.raw(&top, &.{18});
    var cff_table: Bytes = .empty;
    try b.raw(&cff_table, &.{ 1, 0, 4, 4 });
    try b.raw(&cff_table, name);
    try b.raw(&cff_table, try index.of(b, &.{top.items}));
    try b.u(&cff_table, &.{0}); // strings
    try b.raw(&cff_table, gsubrs);
    try b.raw(&cff_table, charstrings);
    try b.zeros(&cff_table, 2);
    return sfnt(b, chars.len, &.{}, &.{.{ .tag = "CFF ", .data = cff_table.items }});
}

/// A CID-keyed or name-keyed CFF: glyphs calling subroutines that call others,
/// with hints or without, kept or desubroutinized.
fn cffCase(comptime S: type, src: *S, b: B) !Case {
    const glyphs = most(S, src, &.{ 2, 64, 1024, 8000 });
    const calls = most(S, src, &.{ 1, 4, 16, 64 });
    const body = most(S, src, &.{ 1, 64, 1000, 30000 });
    const depth = most(S, src, &.{ 1, 2, 9 });
    const token = src.index(5); // what the innermost subroutine holds
    const shared_chars = src.index(2) == 0;

    const call = struct {
        fn to(bb: B, out: *Bytes, i: usize) !void {
            // operand i - 107 (the bias of fewer than 1240 subrs), callgsubr
            try bb.raw(out, &.{ @intCast(139 - 107 + i), 29 });
        }
    };
    var subrs: std.ArrayList([]const u8) = .empty;
    for (0..depth) |d| {
        var s: Bytes = .empty;
        if (d + 1 < depth) {
            const n = pick(S, src, &.{ 1, 2, 8 });
            for (0..n) |_| try call.to(b, &s, d + 1);
        } else {
            for (0..body) |_| switch (token) {
                0 => try b.raw(&s, &.{ 140, 140, 1 }), // hstem
                1 => try b.raw(&s, &.{ 140, 140, 21 }), // rmoveto
                2 => try b.raw(&s, &.{19}), // hintmask with no stems
                3 => try b.raw(&s, &.{ 140, 140, 5 }),
                else => try call.to(b, &s, depth),
            };
        }
        try b.raw(&s, &.{11});
        try subrs.append(b.a, s.items);
    }
    var hint: Bytes = .empty; // a subroutine of hints only
    try b.raw(&hint, &.{ 140, 140, 1, 11 });
    try subrs.append(b.a, hint.items);

    var glyph: Bytes = .empty;
    try b.raw(&glyph, &.{ 140, 140, 1 });
    for (0..calls) |_| try call.to(b, &glyph, 0);
    try b.raw(&glyph, &.{14});

    const chars = try b.a.alloc([]const u8, glyphs);
    for (chars, 0..) |*c, i| c.* = if (i == 0 or (!shared_chars and i > 16)) &.{14} else glyph.items;
    return .{
        .font = try cffFont(b, chars, subrs.items),
        .below = @min(glyphs, pick(S, src, &.{ 2, 64, 8000 })),
        .opts = .{ .hinting = src.index(2) == 0, .desubroutinize = src.index(2) == 0 },
    };
}

/// The last judged call, for the driver's report.
var reached: struct { font: usize = 0, ok: usize = 0 } = .{};

fn cpuNs() u64 {
    return @intCast(std.Io.Clock.cpu_thread.now(testing.io).nanoseconds);
}

fn judge(family: []const u8, ns: u64, units: u64) !void {
    if (ns < floor_ns) return;
    fuzz_driver.hit("judged");
    if (ns / @max(1, units) <= limit_ns) return;
    std.debug.print("unpriced work: {s}, {d} ms, {d} steps and octets, {d} ns each\n", .{ family, ns / std.time.ns_per_ms, units, ns / @max(1, units) });
    return error.Unpriced;
}

pub fn costSearch(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const b: B = .{ .a = arena.allocator() };
    const family = src.index(4);
    const name = ([_][]const u8{ "gvar", "composite", "layout", "cff" })[family];
    const built: anyerror!Case = switch (family) {
        0 => gvarCase(S, src, b),
        1 => compositeCase(S, src, b),
        2 => layoutCase(S, src, b),
        else => cffCase(S, src, b),
    };
    const case = built catch |e| switch (e) {
        error.TooBig => return,
        else => return e,
    };
    // the fonts of interest are small
    if (case.font.len > 600 * 1024) return;
    const font = fs.Font.parse(case.font, 0) catch |e| {
        std.debug.print("{s}: parse {t}\n", .{ name, e });
        return error.ShapeNotAFont;
    };
    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    var g = case.first;
    while (g < case.below) : (g += case.stride) _ = try set.add(gpa, @intCast(g));

    // memory the run holds is the allocator's own cost: not the debug one's
    const fast = if (builtin.single_threaded) std.heap.page_allocator else std.heap.smp_allocator; // global-alloc-ok: test file, called by its tests only
    variation.test_work = 0;
    const t0 = cpuNs();
    const out = fs.subset(fast, &font, &set, case.opts);
    const ns = cpuNs() - t0;
    var units: u64 = variation.test_work + case.font.len;
    if (out) |o| {
        units += o.len;
        fast.free(o);
        fuzz_driver.hit("taken");
    } else |e| switch (e) {
        error.Malformed => fuzz_driver.hit("refused"),
        else => return e,
    }
    switch (family) {
        0 => fuzz_driver.hit("gvar"),
        1 => fuzz_driver.hit("composite"),
        2 => fuzz_driver.hit("layout"),
        else => fuzz_driver.hit("cff"),
    }
    try judge(name, ns, units);
    if (!case.kerning) return;
    variation.test_work = 0;
    const k0 = cpuNs();
    var k = fs.Kerning.init(fast, &font, .{}) catch |e| switch (e) {
        error.Malformed => return judge("kerning", cpuNs() - k0, variation.test_work + case.font.len),
        else => return e,
    };
    k.deinit();
    fuzz_driver.hit("kerning");
    try judge("kerning", cpuNs() - k0, variation.test_work + case.font.len);
}

test "cost search: FONTSUBSET_COST" {
    try fuzz_driver.runAll(.{.{ costSearch, .{ .prefix = "FONTSUBSET_COST", .name = "fontsubset-cost", .default_limit_ms = 30_000 } }});
}

test "cost search: its fonts are fonts, and no call of 200 seeds is unpriced" {
    // Debug is far slower than the limit's measure
    if (builtin.mode == .debug) return error.SkipZigTest;
    for (0..200) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        costSearch(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
}

test "outlines many times their source are not packed as WOFF" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const b: B = .{ .a = arena.allocator() };
    var subr: Bytes = .empty;
    for (0..1000) |_| try b.raw(&subr, &.{ 140, 140, 21 }); // rmoveto
    try b.raw(&subr, &.{11});
    var glyph: Bytes = .empty;
    for (0..8) |_| try b.raw(&glyph, &.{ 139 - 107, 29 }); // call it
    try b.raw(&glyph, &.{14});
    var chars: [64][]const u8 = @splat(glyph.items);
    chars[0] = &.{14};
    const bytes = try cffFont(b, &chars, &.{subr.items});
    const font: fs.Font = try .parse(bytes, 0);
    var set: fs.GlyphSet = try .init(testing.allocator);
    defer set.deinit(testing.allocator);
    for (1..64) |g| _ = try set.add(testing.allocator, @intCast(g));
    const out = try fs.subset(testing.allocator, &font, &set, .{ .desubroutinize = true });
    defer testing.allocator.free(out);
    try testing.expect(out.len > 4 * bytes.len + (1 << 20));
    try testing.expectError(error.Malformed, fs.subset(testing.allocator, &font, &set, .{ .desubroutinize = true, .flavor = .woff }));
}
