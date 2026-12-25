// SPDX-License-Identifier: MIT

//! Small hostile fonts that once cost seconds or gigabytes. Each is refused by
//! a count, not by a clock: the steps of the module end them, and the caller's
//! allocator here holds 64 MiB and is never asked for more.

const std = @import("std");
const testing = std.testing;
const fs = @import("root.zig");
const limit = @import("limit.zig");

const gpa = testing.allocator;
const Bytes = std.ArrayList(u8);

fn u16s(out: *Bytes, values: []const u16) !void {
    for (values) |v| try out.appendSlice(gpa, &.{ @intCast(v >> 8), @truncate(v) });
}

fn u32s(out: *Bytes, values: []const u32) !void {
    for (values) |v| try u16s(out, &.{ @intCast(v >> 16), @truncate(v) });
}

const Table = struct { tag: *const [4]u8, data: []const u8 };

/// A TrueType font of `glyphs` glyphs: the first `drawn` even ones drawn by
/// `outline`, the rest empty; and the tables of `extra`.
fn build(glyphs: u16, outline: []const u8, drawn: u16, extra: []const Table) ![]u8 {
    var glyf: Bytes = .empty;
    defer glyf.deinit(gpa);
    var loca: Bytes = .empty;
    defer loca.deinit(gpa);
    try u32s(&loca, &.{0});
    for (0..glyphs) |g| {
        if (g % 2 == 0 and g / 2 < drawn) try glyf.appendSlice(gpa, outline);
        try u32s(&loca, &.{@intCast(glyf.items.len)});
    }
    if (glyf.items.len == 0) try glyf.appendNTimes(gpa, 0, 2);
    var head: [54]u8 = @splat(0);
    head[18] = 3; // unitsPerEm
    head[19] = 0xe8;
    head[51] = 1; // long loca
    var hhea: [36]u8 = @splat(0);
    hhea[35] = 1;
    const maxp = [_]u8{ 0, 1, 0, 0, @intCast(glyphs >> 8), @truncate(glyphs) };
    const hmtx = try gpa.alloc(u8, 4 + (@as(usize, glyphs) - 1) * 2);
    defer gpa.free(hmtx);
    @memset(hmtx, 0);

    var tables: std.ArrayList(Table) = .empty;
    defer tables.deinit(gpa);
    try tables.appendSlice(gpa, &.{
        .{ .tag = "glyf", .data = glyf.items }, .{ .tag = "head", .data = &head },
        .{ .tag = "hhea", .data = &hhea },      .{ .tag = "hmtx", .data = hmtx },
        .{ .tag = "loca", .data = loca.items }, .{ .tag = "maxp", .data = &maxp },
    });
    try tables.appendSlice(gpa, extra);
    std.mem.sort(Table, tables.items, {}, struct {
        fn less(_: void, a: Table, b: Table) bool {
            return std.mem.lessThan(u8, a.tag, b.tag);
        }
    }.less);
    var out: Bytes = .empty;
    errdefer out.deinit(gpa);
    try u32s(&out, &.{0x00010000});
    try u16s(&out, &.{ @intCast(tables.items.len), 0, 0, 0 });
    var at: usize = 12 + 16 * tables.items.len;
    for (tables.items) |t| {
        try out.appendSlice(gpa, t.tag);
        try u32s(&out, &.{ 0, @intCast(at), @intCast(t.data.len) });
        at += std.mem.alignForward(usize, t.data.len, 4);
    }
    for (tables.items) |t| {
        try out.appendSlice(gpa, t.data);
        try out.appendNTimes(gpa, 0, std.mem.alignForward(usize, t.data.len, 4) - t.data.len);
    }
    return out.toOwnedSlice(gpa);
}

/// Subsets the glyphs `first`, `first + 2`, ... below `below` as a web font.
fn refused(font_bytes: []const u8, first: u16, below: u16) !void {
    const font: fs.Font = try .parse(font_bytes, 0);
    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    var g = first;
    while (g < below) : (g += 2) _ = try set.add(gpa, g);
    var held: limit.Limit = .{ .child = gpa, .left = 64 << 20 };
    try testing.expectError(error.Malformed, fs.subset(held.allocator(), &font, &set, .{ .cmap = true }));
    try testing.expect(!held.hit);
}

/// A GSUB of one script list, one feature of `lookups` and a lookup list.
fn gsub(script_list: []const u8, lookups: []const u16, lookup_list: []const u8) ![]u8 {
    var features: Bytes = .empty;
    defer features.deinit(gpa);
    try u16s(&features, &.{1});
    try features.appendSlice(gpa, "liga");
    try u16s(&features, &.{ 8, 0, @intCast(lookups.len) });
    try u16s(&features, lookups);
    // the long list last, so the header's 16-bit offsets fit
    var out: Bytes = .empty;
    errdefer out.deinit(gpa);
    const scripts_long = script_list.len > lookup_list.len;
    const first: []const u8 = if (scripts_long) lookup_list else script_list;
    const last: []const u8 = if (scripts_long) script_list else lookup_list;
    const at_first: u16 = 10;
    const at_features: u16 = at_first + @as(u16, @intCast(first.len));
    const at_last: u16 = at_features + @as(u16, @intCast(features.items.len));
    try u32s(&out, &.{0x00010000});
    try u16s(&out, &.{ if (scripts_long) at_last else at_first, at_features, if (scripts_long) at_first else at_last });
    try out.appendSlice(gpa, first);
    try out.appendSlice(gpa, features.items);
    try out.appendSlice(gpa, last);
    return out.toOwnedSlice(gpa);
}

/// A script list of `records` records naming one script of one language
/// system, of the features `feature_indices`.
fn oneScript(records: u16, feature_indices: []const u16) ![]u8 {
    var out: Bytes = .empty;
    errdefer out.deinit(gpa);
    try u16s(&out, &.{records});
    for (0..records) |i| {
        try out.appendSlice(gpa, if (i == 0) "DFLT" else "latn");
        try u16s(&out, &.{2 + 6 * records});
    }
    try u16s(&out, &.{ 4, 0, 0, 0xffff, @intCast(feature_indices.len) });
    try u16s(&out, feature_indices);
    return out.toOwnedSlice(gpa);
}

/// A single substitution of one glyph on by a delta of 1, as a lookup.
const step_lookup = [_]u16{ 1, 0, 1, 8, 1, 6, 1, 1, 1, 1 };

test "a language system of 65535 features that 1000 scripts name" {
    const zeros: [0xffff]u16 = @splat(0);
    const scripts = try oneScript(1000, &zeros);
    defer gpa.free(scripts);
    var lookup_list: Bytes = .empty;
    defer lookup_list.deinit(gpa);
    try u16s(&lookup_list, &.{ 1, 4 });
    try u16s(&lookup_list, &step_lookup);
    const table = try gsub(scripts, &.{0}, lookup_list.items);
    defer gpa.free(table);
    const bytes = try build(4, &.{}, 0, &.{.{ .tag = "GSUB", .data = table }});
    defer gpa.free(bytes);
    try refused(bytes, 1, 2);
}

test "30000 empty lookups applied again while one glyph a round is added" {
    const lookups = 30000;
    const scripts = try oneScript(1, &.{0});
    defer gpa.free(scripts);
    var indices: [lookups]u16 = undefined;
    for (&indices, 0..) |*x, i| x.* = @intCast(i);
    // every lookup but the last is one empty lookup
    var lookup_list: Bytes = .empty;
    defer lookup_list.deinit(gpa);
    const empty = 2 + 2 * lookups;
    try u16s(&lookup_list, &.{lookups});
    for (0..lookups - 1) |_| try u16s(&lookup_list, &.{empty});
    try u16s(&lookup_list, &.{ empty + 6, 1, 0, 0 });
    try u16s(&lookup_list, &.{ 1, 0, 1, 8, 1, 6, 1, 2, 1, 1, 2500, 0 });
    const table = try gsub(scripts, &indices, lookup_list.items);
    defer gpa.free(table);
    const bytes = try build(16000, &.{}, 0, &.{.{ .tag = "GSUB", .data = table }});
    defer gpa.free(bytes);
    try refused(bytes, 1, 2);
}

const fvar = [_]u8{ 0, 1, 0, 0, 0, 16, 0, 2, 0, 1, 0, 20, 0, 0, 0, 8 } ++ "wght".* ++
    [_]u8{ 0, 100, 0, 0, 1, 0x90, 0, 0, 3, 0x84, 0, 0, 0, 0, 1, 0 };

/// A `gvar` whose even glyphs all name `data` (offsets 0, X, 0, X).
fn gvar(glyphs: u16, data: []const u8) ![]u8 {
    var out: Bytes = .empty;
    errdefer out.deinit(gpa);
    const len: u16 = @intCast(data.len + data.len % 2);
    const at: u32 = 20 + (@as(u32, glyphs) + 1) * 2;
    try u16s(&out, &.{ 1, 0, 1, 1 }); // version, one axis, one shared tuple
    try u32s(&out, &.{at});
    try u16s(&out, &.{ glyphs, 0 });
    try u32s(&out, &.{at + 2});
    for (0..@as(usize, glyphs) + 1) |i| try u16s(&out, &.{if (i % 2 == 0) 0 else len / 2});
    try u16s(&out, &.{0}); // the shared tuple's peak
    try out.appendSlice(gpa, data);
    try out.appendNTimes(gpa, 0, data.len % 2);
    return out.toOwnedSlice(gpa);
}

test "4095 four-byte tuples on a glyph of 32767 contours" {
    const contours = 32767;
    var glyph: Bytes = .empty;
    defer glyph.deinit(gpa);
    try u16s(&glyph, &.{ contours, 0, 0, 0, 0 });
    try glyph.appendNTimes(gpa, 0, 2 * contours); // every contour ends at point 0
    try u16s(&glyph, &.{0}); // no instructions
    try glyph.appendSlice(gpa, &.{ 0x31, 0 });
    var data: Bytes = .empty;
    defer data.deinit(gpa);
    try u16s(&data, &.{ 4095, 4 + 4 * 4095 });
    try data.appendNTimes(gpa, 0, 4 * 4095);
    const var_table = try gvar(8, data.items);
    defer gpa.free(var_table);
    const bytes = try build(8, glyph.items, 4, &.{ .{ .tag = "fvar", .data = &fvar }, .{ .tag = "gvar", .data = var_table } });
    defer gpa.free(bytes);
    try refused(bytes, 2, 8);
}

test "16000 glyphs naming one list of 32767 shared points" {
    var data: Bytes = .empty;
    defer data.deinit(gpa);
    try u16s(&data, &.{ 0x8000, 4 }); // shared points, no tuples
    try u16s(&data, &.{0x8000 | 32767});
    var left: usize = 32767;
    while (left > 0) {
        const run = @min(128, left);
        try data.append(gpa, @intCast(run - 1));
        try data.appendNTimes(gpa, 1, run);
        left -= run;
    }
    const var_table = try gvar(16000, data.items);
    defer gpa.free(var_table);
    const bytes = try build(16000, &.{}, 0, &.{ .{ .tag = "fvar", .data = &fvar }, .{ .tag = "gvar", .data = var_table } });
    defer gpa.free(bytes);
    try refused(bytes, 2, 16000);
}

test "a call that would hold more than its limit is Malformed, not OutOfMemory" {
    const bytes = try build(4, &.{}, 0, &.{});
    defer gpa.free(bytes);
    const font: fs.Font = try .parse(bytes, 0);
    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    _ = try set.add(gpa, 1);
    try testing.expectError(error.Malformed, fs.subset(gpa, &font, &set, .{ .max_working_memory = 64 }));
    gpa.free(try fs.subset(gpa, &font, &set, .{ .max_working_memory = 1 << 20 }));
}

test "4095 tuples that list no points, on 8000 glyphs" {
    var data: Bytes = .empty;
    defer data.deinit(gpa);
    try u16s(&data, &.{ 4095, 4 + 4 * 4095 });
    try data.appendNTimes(gpa, 0, 4 * 4095);
    const var_table = try gvar(8000, data.items);
    defer gpa.free(var_table);
    const bytes = try build(8000, &.{}, 0, &.{ .{ .tag = "fvar", .data = &fvar }, .{ .tag = "gvar", .data = var_table } });
    defer gpa.free(bytes);
    try refused(bytes, 2, 8000);
}

test "100 features that name one list of 3000 lookups" {
    for ([_]u16{ 80, 100 }, [_]bool{ true, false }) |records, fits| {
        const scripts = try oneScript(1, &.{0});
        defer gpa.free(scripts);
        var features: Bytes = .empty;
        defer features.deinit(gpa);
        try u16s(&features, &.{records});
        for (0..records) |_| {
            try features.appendSlice(gpa, "liga");
            try u16s(&features, &.{2 + 6 * records});
        }
        const lookups: [3000]u16 = @splat(0);
        try u16s(&features, &.{ 0, lookups.len });
        try u16s(&features, &lookups);
        var table: Bytes = .empty;
        defer table.deinit(gpa);
        try u32s(&table, &.{0x00010000});
        const at_features: u16 = @intCast(10 + scripts.len);
        try u16s(&table, &.{ 10, at_features, at_features + @as(u16, @intCast(features.items.len)) });
        try table.appendSlice(gpa, scripts);
        try table.appendSlice(gpa, features.items);
        try u16s(&table, &.{ 1, 4 });
        try u16s(&table, &step_lookup);
        const bytes = try build(4, &.{}, 0, &.{.{ .tag = "GSUB", .data = table.items }});
        defer gpa.free(bytes);
        if (fits) {
            const font: fs.Font = try .parse(bytes, 0);
            var set: fs.GlyphSet = try .init(gpa);
            defer set.deinit(gpa);
            _ = try set.add(gpa, 1);
            gpa.free(try fs.subset(gpa, &font, &set, .{ .cmap = true }));
        } else try refused(bytes, 1, 2);
    }
}

/// A font of 1024 glyphs whose GSUB has one lookup of `subtables` multiple
/// substitutions of 30 glyphs, each to its own stretch of one run of numbers:
/// about 50 KB to write for a subtable of 66 bytes, and no two alike.
fn wideSubst(subtables: u16) ![]u8 {
    var lookup_list: Bytes = .empty;
    defer lookup_list.deinit(gpa);
    const head = 6 + 2 * subtables;
    try u16s(&lookup_list, &.{ 1, 4, 2, 0, subtables });
    // every subtable is 6 bytes of header and 60 of offsets, then the shared rest
    const each = 6 + 2 * 30;
    for (0..subtables) |i| try u16s(&lookup_list, &.{@intCast(head + i * each)});
    for (0..subtables) |i| {
        const shared: u16 = @intCast((subtables - i) * each);
        try u16s(&lookup_list, &.{ 1, shared, 30 });
        // the sequence at place `p` of the run takes its count from there
        for (0..30) |j| try u16s(&lookup_list, &.{@intCast(shared + 10 + 2 * ((i * 30 + j) % 1000))});
    }
    try u16s(&lookup_list, &.{ 2, 1, 1, 30, 0 }); // coverage: glyphs 1 to 30
    var prng: std.Random.DefaultPrng = .init(0);
    for (0..2000) |_| try u16s(&lookup_list, &.{prng.random().intRangeLessThan(u16, 700, 1000)});
    const scripts = try oneScript(1, &.{0});
    defer gpa.free(scripts);
    const table = try gsub(scripts, &.{0}, lookup_list.items);
    defer gpa.free(table);
    return build(1024, &.{}, 0, &.{.{ .tag = "GSUB", .data = table }});
}

test "layout tables far larger than their source are not written" {
    for ([_]u16{ 4, 200 }, [_]bool{ true, false }) |subtables, fits| {
        const bytes = try wideSubst(subtables);
        defer gpa.free(bytes);
        const font: fs.Font = try .parse(bytes, 0);
        var set: fs.GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        for (1..31) |g| _ = try set.add(gpa, @intCast(g));
        if (fits) {
            const out = try fs.subset(gpa, &font, &set, .{ .cmap = true });
            defer gpa.free(out);
            try testing.expect(out.len > 100_000);
        } else try testing.expectError(error.Malformed, fs.subset(gpa, &font, &set, .{ .cmap = true }));
    }
}
