// SPDX-License-Identifier: MIT
//! The candlestick patterns whose conditions on candle averages are joined without branches
//! (`candles_a.zig`, `candles_b.zig`) against the same patterns in their former short-circuit form
//! (`candles_ref_a_test.zig`, `candles_ref_b_test.zig`): the same outputs, bar for bar, on the oracle's
//! candle generator (`candle_gen_test.zig`: single-bar shapes and multi-bar motifs, a 0.25 price
//! grid for exact ties, a 1e-9 scale) under TA-Lib's settings and four presets that move every setting.
//! The former form is the one the TA-Lib oracle passed; this test keeps the joins to it.
//!
//! A second test probes the neighbourhood of every firing window: the generator forms a pattern with all its
//! conditions true, and a join that dropped one condition (a colour, a gap, a boundary) still agrees with the
//! former form on every window where the others fail. Each field of each bar of a firing window is moved
//! onto, and past, every field of the window's bars (ties and near misses), and each bar is
//! flipped in colour or made a doji, and both forms are asked again.

const std = @import("std");
const testing = std.testing;
const cc = @import("candles_core.zig");
const gen = @import("candle_gen_test.zig");
const na = @import("candles_a.zig");
const nb = @import("candles_b.zig");
const candles = @import("candles.zig");
const ra = @import("candles_ref_a_test.zig");
const rb = @import("candles_ref_b_test.zig");

const n_bars = 3000;
const seeds = 2;

const Series = struct { o: [n_bars]f64, h: [n_bars]f64, l: [n_bars]f64, c: [n_bars]f64 };

/// Runs `New` and `Old` over every series and settings preset; returns how many bars the old form fires on.
fn diffPattern(comptime New: type, comptime Old: type, series: []const Series, sets: []const cc.CandleSettings) !usize {
    var on: [n_bars]i32 = undefined;
    var orf: [n_bars]i32 = undefined;
    var fires: usize = 0;
    for (series) |*s| {
        for (sets) |set| {
            const lbn = try cc.Op(New).run(f64, &s.o, &s.h, &s.l, &s.c, &on, .{ .settings = set });
            const lbr = try cc.Op(Old).run(f64, &s.o, &s.h, &s.l, &s.c, &orf, .{ .settings = set });
            try testing.expectEqual(lbr, lbn);
            try testing.expectEqualSlices(i32, &orf, &on);
            for (orf) |v| fires += @intFromBool(v != 0);
        }
    }
    return fires;
}

fn diffAll(series: []const Series, sets: []const cc.CandleSettings) !void {
    inline for (candles.names) |name| {
        const decl = "Cdl" ++ name;
        const in_a = @hasDecl(na, decl);
        const New = if (in_a) @field(na, decl) else @field(nb, decl);
        const Old = if (in_a) @field(ra, decl) else @field(rb, decl);
        if (@hasDecl(New, "eval")) {
            const fires = try diffPattern(New, Old, series, sets);
            // a pattern the generator never forms would be compared on zeros only
            if (fires == 0) {
                std.debug.print("candles diff: {s} never fires on the generated bars\n", .{name});
                return error.PatternNeverFires;
            }
        }
    }
}

test "candle patterns: the branch-free joins give the former short-circuit form's output on the oracle's generator" {
    const series = try testing.allocator.alloc(Series, seeds * 3);
    defer testing.allocator.free(series);
    for (series, 0..) |*s, i| gen.genCandles(i / 3 + 1, @intCast(i % 3), &s.o, &s.h, &s.l, &s.c);
    try diffAll(series, &allSettings());
}

const nwin = 25; // bars of a probed slice: the pattern's window (up to 6 bars) and history for the averages
const near = 6; // the last bars of the slice the probes touch
// the fraction of the way from a field's value to the field it is probed against: 1 is onto it (a tie), 0.99 and
// 1.01 are the near misses on either side, 0.5 half way, 2 past it
const reach = [_]f64{ 1.0, 0.99, 1.01, 0.5, 2.0 };

const Slice = [4][nwin]f64; // o, h, l, c

fn agree(comptime New: type, comptime Old: type, b: *const Slice, set: cc.CandleSettings) !void {
    try agreeN(nwin, New, Old, b, set);
}

fn agreeN(comptime n: usize, comptime New: type, comptime Old: type, b: *const [4][n]f64, set: cc.CandleSettings) !void {
    var on: [n]i32 = undefined;
    var orf: [n]i32 = undefined;
    const lbn = try cc.Op(New).run(f64, &b[0], &b[1], &b[2], &b[3], &on, .{ .settings = set });
    const lbr = try cc.Op(Old).run(f64, &b[0], &b[1], &b[2], &b[3], &orf, .{ .settings = set });
    try testing.expectEqual(lbr, lbn);
    try testing.expectEqualSlices(i32, &orf, &on);
}

/// A valid candle again after a field of bar `j` moved: the shadows reach the body.
fn mend(v: *Slice, j: usize) void {
    v[1][j] = @max(v[1][j], @max(v[0][j], v[3][j]));
    v[2][j] = @min(v[2][j], @min(v[0][j], v[3][j]));
}

fn probeWindow(comptime New: type, comptime Old: type, base: *const Slice, set: cc.CandleSettings) !void {
    for (nwin - near..nwin) |j| {
        var v = base.*;
        std.mem.swap(f64, &v[0][j], &v[3][j]); // the opposite colour
        try agree(New, Old, &v, set);
        v = base.*;
        v[3][j] = v[0][j]; // a doji at the open
        try agree(New, Old, &v, set);
        v = base.*;
        v[0][j] = v[3][j]; // a doji at the close
        try agree(New, Old, &v, set);
        for (0..4) |f| {
            for (nwin - near..nwin) |m| {
                for (0..4) |g| {
                    if (m == j and g == f) continue;
                    const target = base[g][m];
                    for (reach) |t| {
                        v = base.*;
                        v[f][j] = base[f][j] + (target - base[f][j]) * t;
                        mend(&v, j);
                        try agree(New, Old, &v, set);
                    }
                }
            }
        }
    }
}

/// Compound moves: one to three fields of the window's last bars moved at once (a colour flipped, a field taken
/// part of the way to, onto or past another), so that a condition false in one place is probed with the others true.
fn probeRandom(comptime New: type, comptime Old: type, base: *const Slice, set: cc.CandleSettings, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    for (0..compound) |_| {
        var v = base.*;
        var touched: [3]usize = undefined;
        const k = r.intRangeAtMost(usize, 1, 3);
        for (touched[0..k]) |*tj| {
            const j = nwin - 1 - r.uintLessThan(usize, near);
            tj.* = j;
            if (r.uintLessThan(u32, 4) == 0) {
                std.mem.swap(f64, &v[0][j], &v[3][j]);
                continue;
            }
            const f = r.uintLessThan(usize, 4);
            const m = nwin - 1 - r.uintLessThan(usize, near);
            const g = r.uintLessThan(usize, 4);
            const t: f64 = if (r.boolean()) reach[r.uintLessThan(usize, reach.len)] else 0.5 + r.float(f64);
            v[f][j] += (base[g][m] - base[f][j]) * t;
        }
        for (touched[0..k]) |j| mend(&v, j);
        try agree(New, Old, &v, set);
    }
}

const compound = 600; // compound moves per firing window

fn probePattern(comptime New: type, comptime Old: type, series: []const Series, sets: []const cc.CandleSettings, max_fire: usize) !void {
    var orf: [n_bars]i32 = undefined;
    for (series) |*s| {
        for (sets) |set| {
            _ = try cc.Op(Old).run(f64, &s.o, &s.h, &s.l, &s.c, &orf, .{ .settings = set });
            var found: usize = 0;
            var t: usize = nwin;
            while (t < n_bars and found < max_fire) : (t += 1) {
                if (orf[t] == 0) continue;
                found += 1;
                var base: Slice = undefined;
                const from = t + 1 - nwin;
                @memcpy(&base[0], s.o[from .. t + 1]);
                @memcpy(&base[1], s.h[from .. t + 1]);
                @memcpy(&base[2], s.l[from .. t + 1]);
                @memcpy(&base[3], s.c[from .. t + 1]);
                try probeWindow(New, Old, &base, set);
                try probeRandom(New, Old, &base, set, @as(u64, t) *% 0x9E37_79B9 +% found);
                t += 50; // spread the probed windows over the series
            }
        }
    }
}

/// Every preset of the oracle, the two extremes of `scaled`, one with wide near / far / equal, and eight settings tables whose eleven entries are each
/// scaled to a tenth of the table's or fifty times it: the tests on averages come out true or false per setting.
fn allSettings() [16]cc.CandleSettings {
    var sets: [16]cc.CandleSettings = undefined;
    for (sets[0..5], 0..) |*s, k| s.* = gen.presetSettings(@intCast(k));
    sets[5] = scaled(50.0);
    sets[6] = scaled(0.02);
    sets[7] = gen.presetSettings(0); // "near", "far" and "equal" wide, the rest as TA-Lib has them
    sets[7].near.factor *= 50.0;
    sets[7].far.factor *= 50.0;
    sets[7].equal.factor *= 50.0;
    var prng = std.Random.DefaultPrng.init(0x5E77_1465);
    const r = prng.random();
    for (sets[8..]) |*s| {
        s.* = gen.presetSettings(0);
        inline for (std.enums.values(cc.SetId)) |id| @field(s, @tagName(id)).factor *= switch (r.uintLessThan(u32, 3)) {
            0 => 0.02,
            1 => 1.0,
            else => 50.0,
        };
    }
    return sets;
}

fn scaled(k: f64) cc.CandleSettings {
    var s = gen.presetSettings(0);
    inline for (std.enums.values(cc.SetId)) |id| @field(s, @tagName(id)).factor *= k;
    return s;
}

test "candle patterns: every field of a firing window moved onto, and just beside, the others gives the former form's output" {
    const series = try testing.allocator.alloc(Series, 3);
    defer testing.allocator.free(series);
    for (series, 0..) |*s, i| gen.genCandles(100 + i, @intCast(i), &s.o, &s.h, &s.l, &s.c);
    // TA-Lib's table, and every factor scaled up (each `<` test on an average holds) and down (each `>` test holds):
    // the tests on averages are decided by the settings, so the conditions on prices are what the probes can flip.
    const sets = [_]cc.CandleSettings{ gen.presetSettings(0), scaled(50.0), scaled(0.02) };
    inline for (candles.names) |name| {
        const decl = "Cdl" ++ name;
        const in_a = @hasDecl(na, decl);
        const New = if (in_a) @field(na, decl) else @field(nb, decl);
        const Old = if (in_a) @field(ra, decl) else @field(rb, decl);
        if (@hasDecl(New, "eval")) try probePattern(New, Old, series, &sets, 4);
    }
}

/// Windows (oldest bar first) in which all the conditions on prices but one hold, found by searching order
/// relations of the bars' prices; the conditions on averages are left to the settings tables.
const windows = [_][]const [4]f64{
    // 3STARSINSOUTH with the second bar opening above the first one's high
    &.{ .{ 120, 122, 80, 100 }, .{ 123, 123, 95, 110 }, .{ 107, 107, 105.5, 105.5 } },
    // 3WHITESOLDIERS with a black middle bar (near and far wide enough)
    &.{ .{ 100, 110, 100, 110 }, .{ 111, 111, 110.5, 110.5 }, .{ 112, 120, 112, 120 } },
    // MATHOLD with a black first bar
    &.{ .{ 120, 121, 99, 100 }, .{ 126, 127, 123, 124 }, .{ 98, 99, 94, 95 }, .{ 96.5, 97, 93, 94 }, .{ 95, 131, 94, 130 } },
    // MATHOLD with the fourth bar's body not short
    &.{ .{ 100, 121, 99, 120 }, .{ 135, 136, 124, 125 }, .{ 118, 122, 117, 121 }, .{ 119.5, 121, 119, 120.5 }, .{ 121, 141, 120.5, 140 } },
    // MATHOLD with the second bar not below the first bar's close
    &.{ .{ 100, 121, 99, 120 }, .{ 130, 131, 127, 128 }, .{ 118, 122, 117, 121 }, .{ 120.2, 121, 120, 120.8 }, .{ 121, 134, 120.5, 133 } },
    &.{ .{ 104, 104, 98, 102 }, .{ 114, 116, 100, 104 }, .{ 114, 114, 110, 112 } },
    &.{ .{ 106, 106, 98, 102 }, .{ 114, 118, 98, 102 }, .{ 114, 114, 102, 102 } },
    &.{ .{ 100, 110, 96, 106 }, .{ 110, 114, 108, 108 }, .{ 112, 116, 112, 112 } },
    &.{ .{ 100, 104, 98, 100 }, .{ 106, 108, 98, 102 }, .{ 108, 108, 108, 108 } },
    &.{ .{ 100, 104, 100, 100 }, .{ 106, 106, 102, 106 }, .{ 112, 112, 108, 110 } },
    &.{ .{ 100, 104, 98, 102 }, .{ 104, 110, 100, 108 }, .{ 112, 114, 106, 110 } },
    &.{ .{ 106, 106, 104, 104 }, .{ 114, 114, 110, 110 } },
    &.{ .{ 102, 106, 98, 100 }, .{ 114, 116, 108, 112 } },
    &.{ .{ 100, 104, 100, 100 }, .{ 106, 110, 106, 108 } },
    &.{ .{ 100, 104, 98, 100 }, .{ 106, 116, 102, 114 } },
    &.{ .{ 110, 110, 110, 110 }, .{ 104, 106, 104, 104 } },
    &.{ .{ 110, 116, 106, 114 }, .{ 102, 106, 100, 102 } },
    &.{ .{ 112, 112, 106, 108 }, .{ 104, 106, 98, 102 } },
    &.{ .{ 112, 116, 108, 108 }, .{ 104, 108, 98, 102 } },
    &.{ .{ 104, 104, 102, 102 }, .{ 114, 114, 108, 110 }, .{ 110, 114, 100, 100 }, .{ 106, 106, 96, 100 }, .{ 104, 116, 104, 112 } },
    &.{ .{ 110, 110, 104, 104 }, .{ 114, 116, 108, 112 }, .{ 100, 110, 96, 108 }, .{ 100, 104, 96, 100 }, .{ 102, 114, 98, 112 } },
    &.{ .{ 106, 110, 104, 106 }, .{ 112, 114, 104, 108 }, .{ 110, 112, 102, 102 }, .{ 108, 112, 106, 108 }, .{ 110, 114, 106, 110 } },
    &.{ .{ 102, 102, 98, 102 }, .{ 114, 118, 112, 112 }, .{ 100, 108, 96, 106 }, .{ 104, 104, 102, 102 }, .{ 104, 112, 104, 112 } },
    &.{ .{ 100, 102, 98, 100 }, .{ 110, 112, 108, 108 }, .{ 100, 112, 100, 112 } },
    &.{ .{ 102, 108, 100, 104 }, .{ 110, 114, 102, 106 }, .{ 102, 108, 100, 108 } },
    &.{ .{ 112, 112, 106, 108 }, .{ 104, 106, 98, 102 } },
    &.{ .{ 112, 116, 108, 108 }, .{ 104, 108, 98, 102 } },
};

const total = 40; // a window behind 35 or more padding bars, so every setting's average is defined

test "candle patterns: windows that satisfy all but one of a pattern's conditions on prices, under every settings table" {
    const sets = allSettings();
    for (windows) |win| {
        for ([_]bool{ false, true }) |mirror| {
            var b: [4][total]f64 = undefined;
            const pad = total - win.len;
            for (0..pad) |i| {
                // calm bars of a body of 4 and shadows of 2, alternating colour
                const up = i % 2 == 0;
                b[0][i] = if (up) 100.0 else 104.0;
                b[3][i] = if (up) 104.0 else 100.0;
                b[1][i] = 106.0;
                b[2][i] = 98.0;
            }
            for (win, pad..) |bar, i| {
                if (mirror) {
                    b[0][i] = 300.0 - bar[0];
                    b[1][i] = 300.0 - bar[2];
                    b[2][i] = 300.0 - bar[1];
                    b[3][i] = 300.0 - bar[3];
                } else {
                    b[0][i] = bar[0];
                    b[1][i] = bar[1];
                    b[2][i] = bar[2];
                    b[3][i] = bar[3];
                }
            }
            for (sets) |set| {
                inline for (candles.names) |name| {
                    const decl = "Cdl" ++ name;
                    const in_a = @hasDecl(na, decl);
                    const New = if (in_a) @field(na, decl) else @field(nb, decl);
                    const Old = if (in_a) @field(ra, decl) else @field(rb, decl);
                    if (@hasDecl(New, "eval")) try agreeN(total, New, Old, &b, set);
                }
            }
        }
    }
}
