// SPDX-License-Identifier: MIT

//! The layout tables of web font subsets against fontTools' subsetter: the
//! fixture `testdata/fixture_layout.ttf` (every lookup type of GSUB and GPOS,
//! GDEF with classes, attachment points, carets and mark glyph sets) subset
//! for the glyph requests of `testdata/layout_goldens.txt`, its GSUB closure
//! and its GSUB, GPOS and GDEF written out as `tools/layout_dump.py` writes
//! fontTools' own subset of the same glyphs. Then damage, limits and the
//! writer's edges.

const std = @import("std");
const testing = std.testing;
const fs = @import("root.zig");
const layout = @import("layout.zig");

const fixture = @embedFile("testdata/fixture_layout.ttf");
const goldens = @embedFile("testdata/layout_goldens.txt");
const synthetic = @embedFile("testdata/layout_synthetic.txt");

fn rd(b: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, b[off..][0..2], .big);
}

fn rdi(b: []const u8, off: usize) i16 {
    return std.mem.readInt(i16, b[off..][0..2], .big);
}

fn sub(b: []const u8, field: usize) ?[]const u8 {
    const off = rd(b, field);
    return if (off == 0) null else b[off..];
}

/// Writes a subset's layout tables as `tools/layout_dump.py` does, in the
/// source's glyph ids (`old[new]`).
const Dumper = struct {
    gpa: std.mem.Allocator,
    out: std.Io.Writer.Allocating,
    old: []const u16,

    fn w(d: *Dumper) *std.Io.Writer {
        return &d.out.writer;
    }

    fn g(d: *Dumper, new: u16) u16 {
        return d.old[new];
    }

    /// The glyphs of a coverage table: new ids in coverage order.
    fn coverage(d: *Dumper, c: []const u8) ![]u16 {
        var list: std.ArrayList(u16) = .empty;
        const n = rd(c, 2);
        switch (rd(c, 0)) {
            1 => for (0..n) |i| try list.append(d.gpa, rd(c, 4 + i * 2)),
            2 => for (0..n) |i| {
                var x: u32 = rd(c, 4 + i * 6);
                while (x <= rd(c, 6 + i * 6)) : (x += 1) try list.append(d.gpa, @intCast(x));
            },
            else => return error.BadCoverage,
        }
        // the shorter format (a list on a tie, as fontTools), glyphs ascending,
        // range indices consecutive
        var ranges: usize = 0;
        for (list.items, 0..) |x, i| {
            if (i > 0 and list.items[i - 1] >= x) return error.CoverageNotAscending;
            if (i == 0 or list.items[i - 1] + 1 != x) ranges += 1;
        }
        if ((rd(c, 0) == 1) != (2 * list.items.len <= 6 * ranges)) return error.CoverageNotShortest;
        if (rd(c, 0) == 2) {
            var index: usize = 0;
            for (0..n) |i| {
                if (rd(c, 8 + i * 6) != index) return error.CoverageIndex;
                index += @as(usize, rd(c, 6 + i * 6)) - rd(c, 4 + i * 6) + 1;
            }
        }
        return list.toOwnedSlice(d.gpa);
    }

    /// A class definition as the module writes it: no class 0 written, format
    /// 1 only when strictly shorter than the ranges of format 2.
    fn checkClassDef(c: ?[]const u8) !void {
        const t = c orelse return;
        if (rd(t, 0) == 1) {
            const n = rd(t, 4);
            if (n == 0 or rd(t, 6) == 0 or rd(t, 6 + (n - 1) * 2) == 0) return error.ClassDefEdge;
            var ranges: usize = 0;
            var prev: u16 = 0;
            for (0..n) |i| {
                const cls = rd(t, 6 + i * 2);
                if (cls != 0 and (i == 0 or prev != cls)) ranges += 1;
                prev = cls;
            }
            if (!(6 + 2 * @as(usize, n) < 4 + 6 * ranges)) return error.ClassDefNotShortest;
            return;
        }
        const n = rd(t, 2);
        for (0..n) |i| {
            if (rd(t, 8 + i * 6) == 0) return error.ClassZeroWritten;
            if (i > 0 and rd(t, 4 + i * 6) <= rd(t, 6 + (i - 1) * 6)) return error.ClassDefNotAscending;
            // adjacent ranges of one class are one range
            if (i > 0 and rd(t, 4 + i * 6) == rd(t, 6 + (i - 1) * 6) + 1 and rd(t, 8 + i * 6) == rd(t, 8 + (i - 1) * 6)) return error.ClassDefSplit;
        }
        // format 1 would have been strictly shorter
        if (n > 0) {
            const span = @as(usize, rd(t, 6 + (n - 1) * 6)) - rd(t, 4) + 1;
            if (6 + 2 * span < 4 + 6 * @as(usize, n)) return error.ClassDefNotShortest;
        }
    }

    fn covText(d: *Dumper, c: ?[]const u8) !void {
        const t = c orelse return;
        const glyphs = try d.coverage(t);
        defer d.gpa.free(glyphs);
        for (glyphs) |*x| x.* = d.g(x.*);
        std.sort.pdq(u16, glyphs, {}, std.sort.asc(u16));
        for (glyphs, 0..) |x, i| try d.w().print("{s}{d}", .{ if (i == 0) "" else ",", x });
    }

    fn classOf(c: ?[]const u8, glyph: u16) u16 {
        const t = c orelse return 0;
        if (rd(t, 0) == 1) {
            const start = rd(t, 2);
            return if (glyph >= start and glyph - start < rd(t, 4)) rd(t, 6 + (glyph - start) * 2) else 0;
        }
        for (0..rd(t, 2)) |i| if (glyph >= rd(t, 4 + i * 6) and glyph <= rd(t, 6 + i * 6)) return rd(t, 8 + i * 6);
        return 0;
    }

    fn classText(d: *Dumper, c: ?[]const u8) !void {
        try checkClassDef(c);
        const Pair = struct { g: u16, c: u16 };
        var list: std.ArrayList(Pair) = .empty;
        defer list.deinit(d.gpa);
        for (0..d.old.len) |new| {
            const cls = classOf(c, @intCast(new));
            if (cls != 0) try list.append(d.gpa, .{ .g = d.g(@intCast(new)), .c = cls });
        }
        std.sort.pdq(Pair, list.items, {}, struct {
            fn less(_: void, a: Pair, b: Pair) bool {
                return a.g < b.g;
            }
        }.less);
        for (list.items, 0..) |p, i| try d.w().print("{s}{d}={d}", .{ if (i == 0) "" else ",", p.g, p.c });
    }

    fn device(d: *Dumper, t: ?[]const u8) !?[]u8 {
        const dev = t orelse return null;
        const format = rd(dev, 4);
        if (format == 0x8000) return null;
        var s: std.Io.Writer.Allocating = .init(d.gpa);
        const first = rd(dev, 0);
        const last = rd(dev, 2);
        try s.writer.print("{d}:{d}-{d}:", .{ format, first, last });
        const bits: u4 = @intCast(@as(u8, 1) << @intCast(format));
        for (0..@as(usize, last) - first + 1) |i| {
            const bit = i * bits;
            const word = rd(dev, 6 + bit / 16 * 2);
            const shift: u4 = @intCast(16 - @as(usize, bits) - bit % 16);
            const raw: u16 = (word >> shift) & ((@as(u16, 1) << bits) - 1);
            const v: i32 = if (raw >= @as(u16, 1) << (bits - 1)) @as(i32, raw) - (@as(i32, 1) << bits) else raw;
            try s.writer.print("{s}{d}", .{ if (i == 0) "" else ",", v });
        }
        return try s.toOwnedSlice();
    }

    fn value(d: *Dumper, s: *std.Io.Writer, format: u16, rec: []const u8, base: []const u8) !void {
        var fields: [8]u16 = @splat(0);
        var p: usize = 0;
        for (0..8) |bit| if (format & (@as(u16, 1) << @intCast(bit)) != 0) {
            fields[bit] = rd(rec, p);
            p += 2;
        };
        try s.print("{d},{d},{d},{d}", .{ @as(i16, @bitCast(fields[0])), @as(i16, @bitCast(fields[1])), @as(i16, @bitCast(fields[2])), @as(i16, @bitCast(fields[3])) });
        var devs: [4]?[]u8 = .{ null, null, null, null };
        defer for (devs) |x| if (x) |b| d.gpa.free(b);
        for (&devs, 4..) |*x, i| if (fields[i] != 0) {
            x.* = try d.device(base[fields[i]..]);
        };
        if (devs[0] == null and devs[1] == null and devs[2] == null and devs[3] == null) return;
        try s.writeAll("{");
        for (devs, 0..) |x, i| try s.print("{s}{s}", .{ if (i == 0) "" else ";", x orelse "-" });
        try s.writeAll("}");
    }

    fn anchor(d: *Dumper, s: *std.Io.Writer, a: ?[]const u8) !void {
        const t = a orelse return s.writeAll("-");
        const x = rdi(t, 2);
        const y = rdi(t, 4);
        switch (rd(t, 0)) {
            2 => return s.print("({d},{d},p{d})", .{ x, y, rd(t, 6) }),
            3 => {
                const dx = try d.device(sub(t, 6));
                defer if (dx) |b| d.gpa.free(b);
                const dy = try d.device(sub(t, 8));
                defer if (dy) |b| d.gpa.free(b);
                if (dx != null or dy != null) return s.print("({d},{d},{s},{s})", .{ x, y, dx orelse "-", dy orelse "-" });
                return error.AnchorFormat3WithoutDevices; // written as format 1
            },
            else => {},
        }
        try s.print("({d},{d})", .{ x, y });
    }

    /// Lines sorted by the glyph ids that lead them, then as text.
    const Line = struct {
        key: [2]u16,
        text: []u8,

        fn less(_: void, a: Line, b: Line) bool {
            if (a.key[0] != b.key[0]) return a.key[0] < b.key[0];
            if (a.key[1] != b.key[1]) return a.key[1] < b.key[1];
            return std.mem.order(u8, a.text, b.text) == .lt;
        }
    };

    const Lines = struct {
        list: std.ArrayList(Line) = .empty,

        fn add(l: *Lines, d: *Dumper, key: [2]u16, comptime f: []const u8, args: anytype) !void {
            try l.list.append(d.gpa, .{ .key = key, .text = try std.fmt.allocPrint(d.gpa, f, args) });
        }

        fn flush(l: *Lines, d: *Dumper, sorted: bool) !void {
            if (sorted) std.sort.pdq(Line, l.list.items, {}, Line.less);
            for (l.list.items) |x| {
                try d.w().print("{s}\n", .{x.text});
                d.gpa.free(x.text);
            }
            l.list.deinit(d.gpa);
        }
    };

    fn glyphList(d: *Dumper, s: *std.Io.Writer, b: []const u8, n: usize, at: usize) !void {
        for (0..n) |i| try s.print("{s}{d}", .{ if (i == 0) "" else ",", d.g(rd(b, at + i * 2)) });
    }

    fn numList(s: *std.Io.Writer, b: []const u8, n: usize, at: usize) !void {
        for (0..n) |i| try s.print("{s}{d}", .{ if (i == 0) "" else ",", rd(b, at + i * 2) });
    }

    fn records(s: *std.Io.Writer, b: []const u8, n: usize, at: usize) !void {
        for (0..n) |i| try s.print("{s}{d}:{d}", .{ if (i == 0) "" else ",", rd(b, at + i * 4), rd(b, at + i * 4 + 2) });
    }

    /// A contextual rule: b=, i=, a=, l=.
    fn rule(d: *Dumper, s: *std.Io.Writer, r: []const u8, chain: bool, classes: bool) !void {
        const list = if (classes) &numListGlyph else &glyphListD;
        if (chain) {
            const nb = rd(r, 0);
            try s.writeAll("b=");
            try list(d, s, r, nb, 2);
            var p: usize = 2 + nb * 2;
            const ni = rd(r, p) - 1;
            try s.writeAll(" i=");
            try list(d, s, r, ni, p + 2);
            p += 2 + ni * 2;
            const na = rd(r, p);
            try s.writeAll(" a=");
            try list(d, s, r, na, p + 2);
            p += 2 + na * 2;
            try s.writeAll(" l=");
            try records(s, r, rd(r, p), p + 2);
        } else {
            const ni = rd(r, 0) - 1;
            try s.writeAll("b= i=");
            try list(d, s, r, ni, 4);
            try s.writeAll(" a= l=");
            try records(s, r, rd(r, 2), 4 + ni * 2);
        }
    }

    fn glyphListD(d: *Dumper, s: *std.Io.Writer, b: []const u8, n: usize, at: usize) anyerror!void {
        return d.glyphList(s, b, n, at);
    }

    fn numListGlyph(_: *Dumper, s: *std.Io.Writer, b: []const u8, n: usize, at: usize) anyerror!void {
        return numList(s, b, n, at);
    }

    fn context(d: *Dumper, st: []const u8, chain: bool) !void {
        const format = rd(st, 0);
        try d.w().print("T {d}\n", .{format});
        switch (format) {
            1 => {
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                var lines: Lines = .{};
                for (cov, 0..) |first, i| {
                    const set = sub(st, 6 + i * 2) orelse continue;
                    for (0..rd(set, 0)) |k| {
                        var s: std.Io.Writer.Allocating = .init(d.gpa);
                        defer s.deinit();
                        try s.writer.print("R {d} ", .{d.g(first)});
                        try d.rule(&s.writer, sub(set, 2 + k * 2).?, chain, false);
                        // fontTools sorts the sets, not the rules: the rule's place keeps them in order
                        try lines.add(d, .{ d.g(first), @intCast(k) }, "{s}", .{s.written()});
                    }
                }
                try lines.flush(d, true);
            },
            2 => {
                try d.w().writeAll("C ");
                try d.covText(sub(st, 2));
                try d.w().writeAll("\n");
                const names = [_][]const u8{ "B", "I", "A" };
                for (0..3) |k| {
                    if (!chain and k != 1) continue;
                    try d.w().print("{s} ", .{names[k]});
                    try d.classText(sub(st, if (chain) 4 + k * 2 else 4));
                    try d.w().writeAll("\n");
                }
                const count_at: usize = if (chain) 10 else 6;
                for (0..rd(st, count_at)) |i| {
                    const set = sub(st, count_at + 2 + i * 2) orelse continue;
                    for (0..rd(set, 0)) |k| {
                        try d.w().print("R {d} ", .{i});
                        try d.rule(d.w(), sub(set, 2 + k * 2).?, chain, true);
                        try d.w().writeAll("\n");
                    }
                }
            },
            3 => {
                var counts: [3]usize = .{ 0, 0, 0 };
                var fields: [3]usize = .{ 0, 0, 0 };
                var rec_at: usize = 0;
                if (chain) {
                    var p: usize = 2;
                    for (0..3) |k| {
                        counts[k] = rd(st, p);
                        fields[k] = p + 2;
                        p += 2 + counts[k] * 2;
                    }
                    rec_at = p;
                } else {
                    counts[1] = rd(st, 2);
                    fields[1] = 6;
                    rec_at = 4;
                }
                try d.w().writeAll("Q");
                for ([_][]const u8{ " b=", " i=", " a=" }, 0..) |name, k| {
                    try d.w().writeAll(name);
                    for (0..counts[k]) |i| {
                        if (i > 0) try d.w().writeAll("|");
                        try d.covText(sub(st, fields[k] + i * 2));
                    }
                }
                try d.w().writeAll(" l=");
                const n = rd(st, rec_at);
                try records(d.w(), st, n, if (chain) rec_at + 2 else 6 + counts[1] * 2);
                try d.w().writeAll("\n");
            },
            else => return error.BadFormat,
        }
    }

    fn subtable(d: *Dumper, gsub: bool, kind: u16, st: []const u8) !void {
        var lines: Lines = .{};
        if (gsub) switch (kind) {
            1 => {
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                for (cov, 0..) |x, i| {
                    const v = if (rd(st, 0) == 1) x +% rd(st, 4) else rd(st, 6 + i * 2);
                    try lines.add(d, .{ d.g(x), d.g(v) }, "{d}>{d}", .{ d.g(x), d.g(v) });
                }
            },
            2, 3 => {
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                for (cov, 0..) |x, i| {
                    const seq = sub(st, 6 + i * 2).?;
                    var s: std.Io.Writer.Allocating = .init(d.gpa);
                    defer s.deinit();
                    try d.glyphList(&s.writer, seq, rd(seq, 0), 2);
                    try lines.add(d, .{ d.g(x), 0 }, "{d}>{s}", .{ d.g(x), s.written() });
                }
            },
            4 => {
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                for (cov, 0..) |x, i| {
                    const set = sub(st, 6 + i * 2).?;
                    for (0..rd(set, 0)) |k| {
                        const lig = sub(set, 2 + k * 2).?;
                        var s: std.Io.Writer.Allocating = .init(d.gpa);
                        defer s.deinit();
                        try d.glyphList(&s.writer, lig, rd(lig, 2) - 1, 4);
                        try lines.add(d, .{ d.g(x), @intCast(k) }, "{d}:{s}>{d}", .{ d.g(x), s.written(), d.g(rd(lig, 0)) });
                    }
                }
            },
            5, 6 => return d.context(st, kind == 6),
            8 => {
                const nb = rd(st, 4);
                const ahead_at = 6 + nb * 2;
                const na = rd(st, ahead_at);
                try d.w().writeAll("C b=");
                for (0..nb) |i| {
                    if (i > 0) try d.w().writeAll("|");
                    try d.covText(sub(st, 6 + i * 2));
                }
                try d.w().writeAll(" a=");
                for (0..na) |i| {
                    if (i > 0) try d.w().writeAll("|");
                    try d.covText(sub(st, ahead_at + 2 + i * 2));
                }
                try d.w().writeAll("\n");
                const subst_at = ahead_at + 2 + na * 2;
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                for (cov, 0..) |x, i| {
                    const v = rd(st, subst_at + 2 + i * 2);
                    try lines.add(d, .{ d.g(x), d.g(v) }, "{d}>{d}", .{ d.g(x), d.g(v) });
                }
            },
            else => return error.BadKind,
        } else switch (kind) {
            1 => {
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                const vf = rd(st, 4);
                const size = 2 * @as(usize, @popCount(vf));
                for (cov, 0..) |x, i| {
                    var s: std.Io.Writer.Allocating = .init(d.gpa);
                    defer s.deinit();
                    try d.value(&s.writer, vf, st[if (rd(st, 0) == 1) 6 else 8 + i * size..], st);
                    try lines.add(d, .{ d.g(x), 0 }, "{d}={s}", .{ d.g(x), s.written() });
                }
            },
            2 => {
                const vf1 = rd(st, 4);
                const vf2 = rd(st, 6);
                const s1 = 2 * @as(usize, @popCount(vf1));
                const rec = s1 + 2 * @as(usize, @popCount(vf2));
                if (rd(st, 0) == 1) {
                    try d.w().writeAll("T 1\n");
                    const cov = try d.coverage(sub(st, 2).?);
                    defer d.gpa.free(cov);
                    for (cov, 0..) |x, i| {
                        const set = sub(st, 10 + i * 2).?;
                        for (0..rd(set, 0)) |k| {
                            const at = 2 + k * (2 + rec);
                            var s: std.Io.Writer.Allocating = .init(d.gpa);
                            defer s.deinit();
                            try d.value(&s.writer, vf1, set[at + 2 ..], set);
                            try s.writer.writeAll("/");
                            try d.value(&s.writer, vf2, set[at + 2 + s1 ..], set);
                            try lines.add(d, .{ d.g(x), d.g(rd(set, at)) }, "{d},{d}={s}", .{ d.g(x), d.g(rd(set, at)), s.written() });
                        }
                    }
                } else {
                    try d.w().writeAll("T 2\nC ");
                    try d.covText(sub(st, 2));
                    try d.w().writeAll("\n1 ");
                    try d.classText(sub(st, 8));
                    try d.w().writeAll("\n2 ");
                    try d.classText(sub(st, 10));
                    const c1 = rd(st, 12);
                    const c2 = rd(st, 14);
                    try d.w().print("\nM {d}x{d}\n", .{ c1, c2 });
                    for (0..c1) |a| {
                        try d.w().print("r{d}", .{a});
                        for (0..c2) |b| {
                            const off = 16 + (a * c2 + b) * rec;
                            try d.w().writeAll(" ");
                            try d.value(d.w(), vf1, st[off..], st);
                            try d.w().writeAll("/");
                            try d.value(d.w(), vf2, st[off + s1 ..], st);
                        }
                        try d.w().writeAll("\n");
                    }
                }
            },
            3 => {
                const cov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(cov);
                for (cov, 0..) |x, i| {
                    var s: std.Io.Writer.Allocating = .init(d.gpa);
                    defer s.deinit();
                    try d.anchor(&s.writer, sub(st, 6 + i * 4));
                    try s.writer.writeAll("/");
                    try d.anchor(&s.writer, sub(st, 8 + i * 4));
                    try lines.add(d, .{ d.g(x), 0 }, "{d}={s}", .{ d.g(x), s.written() });
                }
            },
            4, 5, 6 => {
                const classes = rd(st, 6);
                try d.w().print("N {d}\n", .{classes});
                const marks = sub(st, 8).?;
                const mcov = try d.coverage(sub(st, 2).?);
                defer d.gpa.free(mcov);
                for (mcov, 0..) |x, i| {
                    var s: std.Io.Writer.Allocating = .init(d.gpa);
                    defer s.deinit();
                    try d.anchor(&s.writer, sub(marks, 4 + i * 4));
                    try lines.add(d, .{ d.g(x), 0 }, "m {d}={d}{s}", .{ d.g(x), rd(marks, 2 + i * 4), s.written() });
                }
                try lines.flush(d, true);
                lines = .{};
                const bases = sub(st, 10).?;
                const bcov = try d.coverage(sub(st, 4).?);
                defer d.gpa.free(bcov);
                for (bcov, 0..) |x, i| {
                    var s: std.Io.Writer.Allocating = .init(d.gpa);
                    defer s.deinit();
                    if (kind == 5) {
                        const attach = sub(bases, 2 + i * 2).?;
                        for (0..rd(attach, 0)) |r| {
                            if (r > 0) try s.writer.writeAll("|");
                            for (0..classes) |c| {
                                if (c > 0) try s.writer.writeAll(",");
                                try d.anchor(&s.writer, sub(attach, 2 + (r * classes + c) * 2));
                            }
                        }
                    } else for (0..classes) |c| {
                        if (c > 0) try s.writer.writeAll(",");
                        try d.anchor(&s.writer, sub(bases, 2 + (i * classes + c) * 2));
                    }
                    try lines.add(d, .{ d.g(x), 0 }, "b {d}={s}", .{ d.g(x), s.written() });
                }
            },
            7, 8 => return d.context(st, kind == 8),
            else => return error.BadKind,
        }
        try lines.flush(d, true);
    }

    fn langSys(d: *Dumper, l: []const u8) !void {
        const req = rd(l, 2);
        if (req == 0xffff) try d.w().writeAll("- ") else try d.w().print("{d} ", .{req});
        try numList(d.w(), l, rd(l, 4), 6);
        try d.w().writeAll("\n");
    }

    fn table(d: *Dumper, tag: []const u8, t: []const u8) !void {
        const gsub = std.mem.eql(u8, tag, "GSUB");
        try d.w().print("{s}\n", .{tag});
        const sl = sub(t, 4).?;
        for (0..rd(sl, 0)) |i| {
            const s = sub(sl, 6 + i * 6).?;
            try d.w().print("S {s}\n", .{sl[2 + i * 6 ..][0..4]});
            if (sub(s, 0)) |l| {
                try d.w().writeAll("D ");
                try d.langSys(l);
            }
            for (0..rd(s, 2)) |k| {
                try d.w().print("L {s} ", .{s[4 + k * 6 ..][0..4]});
                try d.langSys(sub(s, 8 + k * 6).?);
            }
        }
        const fl = sub(t, 6).?;
        for (0..rd(fl, 0)) |i| {
            const f = sub(fl, 6 + i * 6).?;
            try d.w().print("F {s} ", .{fl[2 + i * 6 ..][0..4]});
            try numList(d.w(), f, rd(f, 2), 4);
            try d.w().writeAll("\n");
        }
        const ll = sub(t, 8).?;
        for (0..rd(ll, 0)) |i| {
            const l = sub(ll, 2 + i * 2).?;
            var kind = rd(l, 0);
            const flag = rd(l, 2);
            const n = rd(l, 4);
            const ext = kind == @as(u16, if (gsub) 7 else 9);
            if (ext) kind = rd(sub(l, 6).?, 2);
            try d.w().print("K {d} {d} ", .{ kind, flag });
            if (flag & 0x10 != 0) try d.w().print("{d}\n", .{rd(l, 6 + n * 2)}) else try d.w().writeAll("-\n");
            for (0..n) |k| {
                var st = sub(l, 6 + k * 2).?;
                if (ext) st = st[std.mem.readInt(u32, st[4..8], .big)..];
                try d.w().writeAll("U\n");
                try d.subtable(gsub, kind, st);
            }
        }
    }

    fn gdef(d: *Dumper, t: []const u8) !void {
        try d.w().writeAll("GDEF\nG ");
        try d.classText(sub(t, 4));
        try d.w().writeAll("\nM ");
        try d.classText(sub(t, 10));
        try d.w().writeAll("\n");
        for ([_]usize{ 6, 8 }) |field| {
            const list = sub(t, field) orelse continue;
            const cov = try d.coverage(sub(list, 0).?);
            defer d.gpa.free(cov);
            var lines: Lines = .{};
            for (cov, 0..) |x, i| {
                const item = sub(list, 4 + i * 2).?;
                var s: std.Io.Writer.Allocating = .init(d.gpa);
                defer s.deinit();
                if (field == 6) try numList(&s.writer, item, rd(item, 0), 2) else for (0..rd(item, 0)) |k| {
                    if (k > 0) try s.writer.writeAll(",");
                    const cv = sub(item, 2 + k * 2).?;
                    switch (rd(cv, 0)) {
                        1 => try s.writer.print("1:{d}", .{rdi(cv, 2)}),
                        2 => try s.writer.print("2:{d}", .{rd(cv, 2)}),
                        else => {
                            const dev = try d.device(sub(cv, 4));
                            defer if (dev) |b| d.gpa.free(b);
                            // as `tools/layout_dump.py`: without a device a
                            // format 3 caret is a plain coordinate
                            if (dev) |b|
                                try s.writer.print("3:{d}:{s}", .{ rdi(cv, 2), b })
                            else
                                try s.writer.print("1:{d}", .{rdi(cv, 2)});
                        },
                    }
                }
                try lines.add(d, .{ d.g(x), 0 }, "{s} {d}={s}", .{ if (field == 6) "P" else "C", d.g(x), s.written() });
            }
            try lines.flush(d, true);
        }
        if (rd(t, 2) >= 2) if (sub(t, 12)) |sets| {
            for (0..rd(sets, 2)) |i| {
                try d.w().writeAll("S ");
                try d.covText(sets[std.mem.readInt(u32, sets[4 + i * 4 ..][0..4], .big)..]);
                try d.w().writeAll("\n");
            }
        };
    }
};

/// The layout tables of a subset written out; `old[new]` is the source's id.
fn dumpSubset(gpa: std.mem.Allocator, font: []const u8, old: []const u16) ![]u8 {
    const f: fs.Font = try .parse(font, 0);
    var d: Dumper = .{ .gpa = gpa, .out = .init(gpa), .old = old };
    errdefer d.out.deinit();
    for ([_]*const [4]u8{ "GDEF", "GSUB", "GPOS" }) |tag| {
        const t = try f.directory.find(tag) orelse {
            try d.w().print("no {s}\n", .{tag});
            continue;
        };
        if (tag[0] == 'G' and tag[1] == 'D') try d.gdef(t) else try d.table(tag, t);
    }
    return d.out.toOwnedSlice();
}

fn parseIds(gpa: std.mem.Allocator, line: []const u8) ![]u16 {
    var list: std.ArrayList(u16) = .empty;
    var it = std.mem.tokenizeScalar(u8, line, ',');
    while (it.next()) |x| try list.append(gpa, try std.fmt.parseInt(u16, x, 10));
    return list.toOwnedSlice(gpa);
}

/// The ids of a subset in order: the set's, then the closure's ascending.
fn subsetOrder(gpa: std.mem.Allocator, request: []const u16, closure: []const u16) ![]u16 {
    var list: std.ArrayList(u16) = .empty;
    try list.appendSlice(gpa, request);
    for (closure) |x| if (std.mem.findScalar(u16, request, x) == null) try list.append(gpa, x);
    return list.toOwnedSlice(gpa);
}

test "the layout tables of subsets are fontTools' (closure, GSUB, GPOS, GDEF)" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(fixture, 0);
    var cases = std.mem.splitSequence(u8, goldens, "case ");
    _ = cases.next();
    var n: usize = 0;
    while (cases.next()) |case| : (n += 1) {
        var lines = std.mem.splitScalar(u8, case, '\n');
        const name = lines.next().?;
        const hinting = std.mem.eql(u8, lines.next().?, "hinting 1");
        const request = try parseIds(gpa, lines.next().?["request ".len..]);
        defer gpa.free(request);
        const want_closure = try parseIds(gpa, lines.next().?["closure ".len..]);
        defer gpa.free(want_closure);
        const want = lines.rest()[0..std.mem.find(u8, lines.rest(), "end\n").?];

        // the closure
        var reached: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, font.glyph_count);
        defer reached.deinit(gpa);
        for (request) |g| reached.set(g);
        try layout.closure(gpa, (try font.directory.find("GSUB")).?, &reached, .{});
        var got_closure: std.ArrayList(u16) = .empty;
        defer got_closure.deinit(gpa);
        var it = reached.iterator(.{});
        while (it.next()) |g| try got_closure.append(gpa, @intCast(g));
        testing.expectEqualSlices(u16, want_closure, got_closure.items) catch |e| {
            std.debug.print("case {s}: closure differs\n", .{name});
            return e;
        };

        // the tables
        var set: fs.GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        for (request) |g| _ = try set.add(gpa, g);
        const out = try fs.subset(gpa, &font, &set, .{ .cmap = true, .hinting = hinting });
        defer gpa.free(out);
        const order = try subsetOrder(gpa, request, want_closure);
        defer gpa.free(order);
        const got = try dumpSubset(gpa, out, order);
        defer gpa.free(got);
        testing.expectEqualStrings(want, got) catch |e| {
            std.debug.print("case {s}: layout tables differ\n", .{name});
            return e;
        };

        // a subset of the whole subset is the same file
        const again_font: fs.Font = try .parse(out, 0);
        var all: fs.GlyphSet = try .init(gpa);
        defer all.deinit(gpa);
        for (0..again_font.glyph_count) |g| _ = try all.add(gpa, @intCast(g));
        const again = try fs.subset(gpa, &again_font, &all, .{ .cmap = true, .hinting = hinting });
        defer gpa.free(again);
        try testing.expectEqualSlices(u8, out, again);
    }
    try testing.expectEqual(38, n);
}

fn fiSet(gpa: std.mem.Allocator, font: *const fs.Font) !fs.GlyphSet {
    var set: fs.GlyphSet = try .init(gpa);
    errdefer set.deinit(gpa);
    for ("fi") |c| _ = try set.add(gpa, font.glyph(c).?);
    return set;
}

fn hasTable(out: []const u8, tag: *const [4]u8) !bool {
    const f: fs.Font = try .parse(out, 0);
    return try f.directory.find(tag) != null;
}

test "layout off, and a subset for PDF, have no layout table and no closure" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(fixture, 0);
    var set = try fiSet(gpa, &font);
    defer set.deinit(gpa);
    const web = try fs.subset(gpa, &font, &set, .{ .cmap = true });
    defer gpa.free(web);
    const off = try fs.subset(gpa, &font, &set, .{ .cmap = true, .layout = false });
    defer gpa.free(off);
    const pdf = try fs.subset(gpa, &font, &set, .{});
    defer gpa.free(pdf);
    const pdf_off = try fs.subset(gpa, &font, &set, .{ .layout = false });
    defer gpa.free(pdf_off);
    try testing.expectEqualSlices(u8, pdf, pdf_off);
    for ([_]*const [4]u8{ "GSUB", "GPOS", "GDEF" }) |tag| {
        try testing.expect(try hasTable(web, tag));
        try testing.expect(!try hasTable(off, tag));
        try testing.expect(!try hasTable(pdf, tag));
    }
    // .notdef, f, i; the web font adds what the closure reaches (the ligature f_i among it)
    const n_web = (try fs.Font.parse(web, 0)).glyph_count;
    try testing.expectEqual(@as(u16, 3), (try fs.Font.parse(off, 0)).glyph_count);
    try testing.expectEqual(@as(u16, 3), (try fs.Font.parse(pdf, 0)).glyph_count);
    try testing.expect(n_web > 3);
    // the same with WOFF: the layout tables come along
    const woff = try fs.subset(gpa, &font, &set, .{ .flavor = .woff });
    defer gpa.free(woff);
    const woff_off = try fs.subset(gpa, &font, &set, .{ .flavor = .woff, .layout = false });
    defer gpa.free(woff_off);
    try testing.expect(woff.len > woff_off.len);
}

fn offsetOf(table: []const u8) usize {
    return @intFromPtr(table.ptr) - @intFromPtr(fixture.ptr);
}

test "a damaged layout table refuses the web font, not the font without layout or for PDF" {
    const gpa = testing.allocator;
    const good: fs.Font = try .parse(fixture, 0);
    const Damage = struct { tag: *const [4]u8, at: usize, value: u16 };
    const damages = [_]Damage{
        .{ .tag = "GSUB", .at = 0, .value = 2 }, // major version
        .{ .tag = "GPOS", .at = 0, .value = 0 },
        .{ .tag = "GDEF", .at = 0, .value = 2 },
        .{ .tag = "GSUB", .at = 8, .value = 0xfff0 }, // lookup list past the end
        .{ .tag = "GPOS", .at = 6, .value = 0xfff0 }, // feature list past the end
        .{ .tag = "GSUB", .at = 4, .value = 0xfff0 }, // script list past the end
        .{ .tag = "GDEF", .at = 4, .value = 0xfff0 }, // glyph classes past the end
    };
    for (damages) |d| {
        const bytes = try gpa.dupe(u8, fixture);
        defer gpa.free(bytes);
        const at = offsetOf((try good.directory.find(d.tag)).?) + d.at;
        std.mem.writeInt(u16, bytes[at..][0..2], d.value, .big);
        const font: fs.Font = try .parse(bytes, 0);
        var set = try fiSet(gpa, &font);
        defer set.deinit(gpa);
        testing.expectError(error.Malformed, fs.subset(gpa, &font, &set, .{ .cmap = true })) catch |e| {
            std.debug.print("{s} +{d} = {d} not refused\n", .{ d.tag, d.at, d.value });
            return e;
        };
        for ([_]fs.Options{ .{ .cmap = true, .layout = false }, .{} }) |opts| gpa.free(try fs.subset(gpa, &font, &set, opts));
    }
}

fn webSubsetOfFi(gpa: std.mem.Allocator) !void {
    const font: fs.Font = try .parse(fixture, 0);
    var set = try fiSet(gpa, &font);
    defer set.deinit(gpa);
    gpa.free(try fs.subset(gpa, &font, &set, .{ .cmap = true }));
}

test "out of memory in the layout tables frees everything" {
    try testing.checkAllAllocationFailures(testing.allocator, webSubsetOfFi, .{});
}

// ── damage, limits and the writer's edges ─────────────────────────────────

fn wr(b: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, b[off..][0..2], v, .big);
}

/// The lookups a default feature of the fixture reaches (nested ones
/// included), as fontTools counts them: the goldens' `reachable` lines.
fn reachable(tag: []const u8, li: usize) bool {
    var lines = std.mem.splitScalar(u8, goldens, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "reachable ") or !std.mem.eql(u8, line[10..14], tag)) continue;
        var ids = std.mem.splitScalar(u8, line[15..], ',');
        while (ids.next()) |id| if (std.fmt.parseInt(usize, id, 10) catch unreachable == li) return true;
    }
    return false;
}

/// Every subtable of a table of the fixture (extensions unwrapped): its
/// lookup, type and offset in the font file.
const Place = struct { lookup: usize, kind: u16, at: usize };

fn subtablesOf(gpa: std.mem.Allocator, table_at: usize, gsub: bool) ![]Place {
    var out: std.ArrayList(Place) = .empty;
    errdefer out.deinit(gpa);
    const t = fixture[table_at..];
    const ll = rd(t, 8);
    for (0..rd(t, ll)) |i| {
        const lk = ll + rd(t, ll + 2 + i * 2);
        for (0..rd(t, lk + 4)) |j| {
            var st: usize = lk + rd(t, lk + 6 + j * 2);
            var kind = rd(t, lk);
            if (kind == @as(u16, if (gsub) 7 else 9)) {
                kind = rd(t, st + 2);
                st += std.mem.readInt(u32, t[st + 4 ..][0..4], .big);
            }
            try out.append(gpa, .{ .lookup = i, .kind = kind, .at = table_at + st });
        }
    }
    return out.toOwnedSlice(gpa);
}

/// The closure and the subset of every glyph of a (damaged) copy of the
/// fixture, called directly: the closure does not stand before the subset.
fn closeAndSubset(gpa: std.mem.Allocator, bytes: []const u8, which: enum { both, closure, subset }) !void {
    const font: fs.Font = try .parse(bytes, 0);
    const gsub = (try font.directory.find("GSUB")).?;
    var all: std.DynamicBitSetUnmanaged = try .initFull(gpa, font.glyph_count);
    defer all.deinit(gpa);
    if (which != .subset) try layout.closure(gpa, gsub, &all, .{});
    if (which == .closure) return;
    const map = try gpa.alloc(u16, font.glyph_count);
    defer gpa.free(map);
    for (map, 0..) |*m, i| m.* = @intCast(i);
    var out = try layout.subset(gpa, .{ .gsub = gsub, .gpos = (try font.directory.find("GPOS")).?, .gdef = (try font.directory.find("GDEF")).? }, map, .{});
    out.deinit(gpa);
}

test "every subtable a default feature reaches is checked: its format, its coverage, a glyph past the font" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(fixture, 0);
    var refused: usize = 0;
    var ignored: usize = 0;
    for ([_]*const [4]u8{ "GSUB", "GPOS" }) |tag| {
        const gsub = tag[1] == 'S';
        const places = try subtablesOf(gpa, offsetOf((try font.directory.find(tag)).?), gsub);
        defer gpa.free(places);
        for (places) |p| {
            if (!reachable(tag, p.lookup)) continue;
            const format = rd(fixture, p.at);
            const context = if (gsub) p.kind == 5 or p.kind == 6 else p.kind == 7 or p.kind == 8;
            const bytes = try gpa.dupe(u8, fixture);
            defer gpa.free(bytes);
            const Damage = enum { format, coverage, far_glyph };
            for ([_]Damage{ .format, .coverage, .far_glyph }) |damage| {
                @memcpy(bytes, fixture);
                const cov = p.at + rd(fixture, p.at + 2);
                switch (damage) {
                    .format => wr(bytes, p.at, 9),
                    .coverage, .far_glyph => {
                        if (context and format == 3) continue;
                        const n = rd(fixture, cov + 2);
                        if (rd(fixture, cov) == 1) {
                            if (damage == .coverage) {
                                if (n < 2) continue;
                                wr(bytes, cov + 6, rd(fixture, cov + 4)); // a glyph twice
                            } else wr(bytes, cov + 2 + n * 2, @intCast(font.glyph_count)); // the first glyph past the font
                        } else {
                            if (damage == .far_glyph) continue;
                            wr(bytes, cov + 8, 1); // the first range does not start at index 0
                        }
                    },
                }
                const result = closeAndSubset(gpa, bytes, .both);
                if (damage == .far_glyph) {
                    result catch |e| {
                        std.debug.print("{s} lookup {d} type {d}: a glyph past the font gives {t}\n", .{ tag, p.lookup, p.kind, e });
                        return e;
                    };
                    ignored += 1;
                    continue;
                }
                // a coverage that only says which glyphs may name one twice
                // (`Coverage.readSet`); its start indices say nothing
                const set = (context and format == 2) or (p.kind == 1 and format == 1) or (!gsub and p.kind == 2 and format == 2);
                if (damage == .coverage and set) {
                    // the table may be shared with a subtable whose index picks a value
                    result catch |e| try testing.expectEqual(error.Malformed, e);
                    continue;
                }
                testing.expectError(error.Malformed, result) catch |e| {
                    std.debug.print("{s} lookup {d} type {d} format {d}: damaged {t} not refused\n", .{ tag, p.lookup, p.kind, format, damage });
                    return e;
                };
                // the closure alone refuses a damaged GSUB, the subset alone either table
                if (gsub) try testing.expectError(error.Malformed, closeAndSubset(gpa, bytes, .closure));
                try testing.expectError(error.Malformed, closeAndSubset(gpa, bytes, .subset));
                refused += 1;
            }
        }
    }
    try testing.expect(refused > 40);
    try testing.expect(ignored > 10);
}

test "the step budget and the depth of nested lookups are limits" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(fixture, 0);
    const gsub = (try font.directory.find("GSUB")).?;
    var all: std.DynamicBitSetUnmanaged = try .initFull(gpa, font.glyph_count);
    defer all.deinit(gpa);
    try testing.expectError(error.Malformed, layout.closureBudget(gpa, gsub, &all, .{}, 0));
    try testing.expectError(error.Malformed, layout.closureBudget(gpa, gsub, &all, .{}, 10));
    const map = try gpa.alloc(u16, font.glyph_count);
    defer gpa.free(map);
    for (map, 0..) |*m, i| m.* = @intCast(i);
    const t: layout.Tables = .{ .gsub = gsub, .gpos = (try font.directory.find("GPOS")).? };
    try testing.expectError(error.Malformed, layout.subsetBudget(gpa, t, map, .{}, 0));
    try testing.expectError(error.Malformed, layout.subsetBudget(gpa, t, map, .{}, 50));
    var out = try layout.subset(gpa, t, map, .{});
    out.deinit(gpa);

    // contexts nested `depth` deep, each calling the next on glyph 1; the last
    // turns glyph 1 into glyph 2
    for ([_]usize{ layout.max_nesting, layout.max_nesting + 1 }) |depth| {
        var subs: std.ArrayList([]const u8) = .empty;
        defer {
            for (subs.items) |b| gpa.free(b);
            subs.deinit(gpa);
        }
        var kinds: std.ArrayList(u16) = .empty;
        defer kinds.deinit(gpa);
        for (0..depth) |k| {
            if (k + 1 < depth) {
                // context format 3: one position (coverage {1}), calling lookup k + 1
                try subs.append(gpa, try wordsAlloc(gpa, &.{ 3, 1, 1, 12, 0, @intCast(k + 1), 1, 1, 1 }));
                try kinds.append(gpa, 5);
            } else {
                try subs.append(gpa, try wordsAlloc(gpa, &.{ 1, 6, 1, 1, 1, 1 })); // single format 1, +1
                try kinds.append(gpa, 1);
            }
        }
        const table = try buildGsub(gpa, kinds.items, subs.items, 1);
        defer gpa.free(table);
        var set: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, 3);
        defer set.deinit(gpa);
        set.set(1);
        const r = layout.closure(gpa, table, &set, .{});
        if (depth > layout.max_nesting) {
            try testing.expectError(error.Malformed, r);
        } else {
            try r;
            try testing.expect(set.isSet(2));
        }
    }
}

fn wordsAlloc(gpa: std.mem.Allocator, ws: []const u16) ![]u8 {
    const out = try gpa.alloc(u8, ws.len * 2);
    for (ws, 0..) |v, i| wr(out, i * 2, v);
    return out;
}

fn be(comptime words: []const u16) [words.len * 2]u8 {
    var out: [words.len * 2]u8 = undefined;
    for (words, 0..) |v, i| std.mem.writeInt(u16, out[i * 2 ..][0..2], v, .big);
    return out;
}

/// A GSUB whose lookups each hold one subtable (`kinds[i]`, `subs[i]`),
/// every one behind an Extension subtable so that any size fits; script
/// DFLT, its default language with one feature `ccmp` of the first `direct`
/// lookups.
fn buildGsub(gpa: std.mem.Allocator, kinds: []const u16, subs: []const []const u8, direct: usize) ![]u8 {
    return buildTable(gpa, 7, kinds, subs, direct);
}

/// `buildGsub` for GSUB (`ext` 7) or GPOS (`ext` 9).
fn buildTable(gpa: std.mem.Allocator, ext_kind: u16, kinds: []const u16, subs: []const []const u8, direct: usize) ![]u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    defer w.deinit();
    const o = &w.writer;
    const n = subs.len;
    const fl: usize = 10 + 20;
    const ll = fl + 12 + 2 * direct;
    for ([_]u16{ 1, 0, 10, @intCast(fl), @intCast(ll) }) |v| try o.writeInt(u16, v, .big);
    // ScriptList: DFLT → Script (default language at +4) → LangSys with feature 0
    try o.writeAll(&be(&.{1}));
    try o.writeAll("DFLT");
    for ([_]u16{ 8, 4, 0, 0, 0xffff, 1, 0 }) |v| try o.writeInt(u16, v, .big);
    // FeatureList: ccmp → Feature
    try o.writeAll(&be(&.{1}));
    try o.writeAll("ccmp");
    for ([_]u16{ 8, 0, @intCast(direct) }) |v| try o.writeInt(u16, v, .big);
    for (0..direct) |i| try o.writeInt(u16, @intCast(i), .big);
    // LookupList: N lookups of 16 bytes (the lookup, its Extension subtable)
    try o.writeInt(u16, @intCast(n), .big);
    for (0..n) |i| try o.writeInt(u16, @intCast(2 + 2 * n + 16 * i), .big);
    var behind: usize = ll + 2 + 18 * n;
    for (0..n) |i| {
        const ext = ll + 2 + 2 * n + 16 * i + 8;
        for ([_]u16{ ext_kind, 0, 1, 8, 1, kinds[i] }) |v| try o.writeInt(u16, v, .big);
        try o.writeInt(u32, @intCast(behind - ext), .big);
        behind += subs[i].len;
    }
    for (subs) |b| try o.writeAll(b);
    return w.toOwnedSlice();
}

test "a table too large for 16-bit offsets is written with Extension lookups" {
    const gpa = testing.allocator;
    const glyphs = 3000;
    for ([_]usize{ 2, 12 }) |n| {
        var subs: std.ArrayList([]const u8) = .empty;
        defer {
            for (subs.items) |b| gpa.free(b);
            subs.deinit(gpa);
        }
        const kinds = try gpa.alloc(u16, n);
        defer gpa.free(kinds);
        @memset(kinds, 1);
        // single substitution format 2 of glyphs 1..3000, reversed, to
        // 6001 + lookup - glyph (no constant delta: format 2 again when written)
        for (0..n) |k| {
            var b: std.ArrayList(u8) = .empty;
            defer b.deinit(gpa);
            const words = 3 + glyphs + 2 + glyphs;
            try b.resize(gpa, words * 2);
            wr(b.items, 0, 2);
            wr(b.items, 2, 6 + 2 * glyphs);
            wr(b.items, 4, glyphs);
            for (0..glyphs) |g| wr(b.items, 6 + g * 2, @intCast(2 * glyphs + k - g));
            const cov = 6 + 2 * glyphs;
            wr(b.items, cov, 1);
            wr(b.items, cov + 2, glyphs);
            for (0..glyphs) |g| wr(b.items, cov + 4 + g * 2, @intCast(1 + g));
            try subs.append(gpa, try b.toOwnedSlice(gpa));
        }
        const table = try buildGsub(gpa, kinds, subs.items, n);
        defer gpa.free(table);
        const count = 2 * glyphs + n + 1;
        const map = try gpa.alloc(u16, count);
        defer gpa.free(map);
        for (map, 0..) |*m, i| m.* = @intCast(i);
        var out = try layout.subset(gpa, .{ .gsub = table }, map, .{});
        defer out.deinit(gpa);
        const got = out.gsub.?;
        const ll = rd(got, 8);
        try testing.expectEqual(n, rd(got, ll));
        for (0..n) |i| {
            const kind = rd(got, ll + rd(got, ll + 2 + i * 2));
            // two lookups fit plainly (the source's extensions unwrapped); twelve (6 KB each) do not
            try testing.expectEqual(@as(u16, if (n == 12) 7 else 1), kind);
        }
        // every lookup's coverage is glyphs 1..3000: one table for both lookups
        // written plainly, one per Extension subtable (fontTools shares nothing
        // across Extension subtables, whose offsets may be far apart)
        const first_cov = coverageAt(got, 0);
        for (1..n) |i| {
            if (n == 12) try testing.expect(coverageAt(got, i) != first_cov) else try testing.expectEqual(first_cov, coverageAt(got, i));
        }
        // the written table subsets to itself, its closure the source's
        var again = try layout.subset(gpa, .{ .gsub = got }, map, .{});
        defer again.deinit(gpa);
        try testing.expectEqualSlices(u8, got, again.gsub.?);
        for ([_][]const u8{ table, got }) |t| {
            var set: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, count);
            defer set.deinit(gpa);
            set.set(5);
            try layout.closure(gpa, t, &set, .{});
            try testing.expectEqual(1 + n, set.count());
            for (0..n) |k| try testing.expect(set.isSet(2 * glyphs + k - 4));
        }
    }
}

test "a single substitution whose glyphs all move by one delta is written in format 1, as fontTools" {
    const gpa = testing.allocator;
    // format 2 of glyphs 1..4: to 6..9 (delta 5), or to 9, 8, 7, 6 (none)
    for ([_]struct { [4]u16, u16 }{ .{ .{ 6, 7, 8, 9 }, 1 }, .{ .{ 9, 8, 7, 6 }, 2 } }) |c| {
        const single = try wordsAlloc(gpa, &.{ 2, 14, 4, c[0][0], c[0][1], c[0][2], c[0][3], 1, 4, 1, 2, 3, 4 });
        defer gpa.free(single);
        const table = try buildGsub(gpa, &.{1}, &.{single}, 1);
        defer gpa.free(table);
        var map: [10]u16 = undefined;
        for (&map, 0..) |*m, g| m.* = @intCast(g);
        var out = try layout.subset(gpa, .{ .gsub = table }, &map, .{});
        defer out.deinit(gpa);
        const got = out.gsub.?;
        const st = subtableAt(got, 0, 0);
        try testing.expectEqual(c[1], rd(got, st));
        if (c[1] == 1) try testing.expectEqual(@as(u16, 5), rd(got, st + 4));
        // the same glyphs reached from the written table
        var set: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, 10);
        defer set.deinit(gpa);
        set.set(2);
        try layout.closure(gpa, got, &set, .{});
        try testing.expectEqual(2, set.count());
        try testing.expect(set.isSet(c[0][1]));
    }
}

/// Where subtable `k` of lookup `i` of a written GSUB or GPOS starts, an
/// Extension subtable unwrapped.
fn subtableAt(o: []const u8, i: usize, k: usize) usize {
    const ll = rd(o, 8);
    const lk = @as(usize, ll) + rd(o, ll + 2 + i * 2);
    var st = lk + rd(o, lk + 6 + k * 2);
    if (rd(o, lk) == 7 or rd(o, lk) == 9) st += std.mem.readInt(u32, o[st + 4 ..][0..4], .big);
    return st;
}

/// Where the coverage of lookup `i`'s first subtable starts (a single
/// substitution, or a context of coverages: its first).
fn coverageAt(o: []const u8, i: usize) usize {
    const st = subtableAt(o, i, 0);
    return st + rd(o, st + @as(usize, if (rd(o, st) == 3) 6 else 2));
}

test "a table that fits 16-bit offsets only when its equal subtables are written once is written plainly" {
    const gpa = testing.allocator;
    const n = 12;
    const glyphs = 3000;
    // context format 3, each calling the next lookup at its one place, all on
    // one coverage of every other glyph (6 KB): 72 KB written as a tree
    var subs: std.ArrayList([]const u8) = .empty;
    defer {
        for (subs.items) |b| gpa.free(b);
        subs.deinit(gpa);
    }
    var words: std.ArrayList(u16) = .empty;
    defer words.deinit(gpa);
    for (0..n) |k| {
        words.clearRetainingCapacity();
        try words.appendSlice(gpa, &.{ 3, 1, 1, 12, 0, @intCast((k + 1) % n), 1, glyphs });
        for (0..glyphs) |j| try words.append(gpa, @intCast(1 + 2 * j));
        try subs.append(gpa, try wordsAlloc(gpa, words.items));
    }
    const kinds: [n]u16 = @splat(5);
    const table = try buildGsub(gpa, &kinds, subs.items, n);
    defer gpa.free(table);
    try testing.expect(table.len > 0x10000);
    const count = 2 * glyphs + 1;
    const map = try gpa.alloc(u16, count);
    defer gpa.free(map);
    for (map, 0..) |*m, i| m.* = @intCast(i);
    var out = try layout.subset(gpa, .{ .gsub = table }, map, .{});
    defer out.deinit(gpa);
    const got = out.gsub.?;
    try testing.expect(got.len < 0x10000);
    const ll = rd(got, 8);
    try testing.expectEqual(n, rd(got, ll));
    const cov = coverageAt(got, 0);
    try testing.expectEqual(@as(u16, glyphs), rd(got, cov + 2));
    for (0..n) |i| {
        const st = subtableAt(got, i, 0);
        try testing.expectEqual(@as(u16, 5), rd(got, ll + rd(got, ll + 2 + i * 2))); // not behind an Extension
        try testing.expectEqual(cov, coverageAt(got, i));
        try testing.expectEqual(@as(u16, @intCast((i + 1) % n)), rd(got, st + 10)); // its own lookup record
    }
    // the written table subsets to itself
    var again = try layout.subset(gpa, .{ .gsub = got }, map, .{});
    defer again.deinit(gpa);
    try testing.expectEqualSlices(u8, got, again.gsub.?);
}

fn numbers(gpa: std.mem.Allocator, text: []const u8) ![]u16 {
    var out: std.ArrayList(u16) = .empty;
    errdefer out.deinit(gpa);
    var it = std.mem.tokenizeScalar(u8, text, ',');
    while (it.next()) |v| try out.append(gpa, try std.fmt.parseInt(u16, v, 10));
    return out.toOwnedSlice(gpa);
}

// Small GSUBs built here, one branch of the closure each (class 0, the memo, a
// nested lookup at its place or everywhere after a length change, counts that
// disagree, a record past the input), and the set fontTools' closure gives
// for them (tools/make_layout_fixture.py); then the subset of the closure (or
// of the glyphs a case keeps) closes to the same set.
test "synthetic GSUBs close as fontTools closes them, and so do their subsets" {
    const gpa = testing.allocator;
    var cases: usize = 0;
    var blocks = std.mem.splitSequence(u8, synthetic, "end\n");
    while (blocks.next()) |block| {
        if (std.mem.trim(u8, block, "\n").len == 0) continue;
        var name: []const u8 = "";
        var glyphs: usize = 0;
        var start: []u16 = &.{};
        var keep: ?[]u16 = null;
        var direct: usize = 0;
        var want: ?[]u16 = null;
        var kinds: std.ArrayList(u16) = .empty;
        var subs: std.ArrayList([]const u8) = .empty;
        defer {
            gpa.free(start);
            if (keep) |k| gpa.free(k);
            if (want) |k| gpa.free(k);
            kinds.deinit(gpa);
            for (subs.items) |b| gpa.free(b);
            subs.deinit(gpa);
        }
        var lines = std.mem.tokenizeScalar(u8, block, '\n');
        while (lines.next()) |line| {
            const sp = std.mem.findScalar(u8, line, ' ').?;
            const key = line[0..sp];
            const value = line[sp + 1 ..];
            if (std.mem.eql(u8, key, "synth")) {
                name = value;
            } else if (std.mem.eql(u8, key, "glyphs")) {
                glyphs = try std.fmt.parseInt(usize, value, 10);
            } else if (std.mem.eql(u8, key, "start")) {
                start = try numbers(gpa, value);
            } else if (std.mem.eql(u8, key, "keep")) {
                if (!std.mem.eql(u8, value, "all")) keep = try numbers(gpa, value);
            } else if (std.mem.eql(u8, key, "direct")) {
                direct = try std.fmt.parseInt(usize, value, 10);
            } else if (std.mem.eql(u8, key, "lookup")) {
                const ksp = std.mem.findScalar(u8, value, ' ').?;
                try kinds.append(gpa, try std.fmt.parseInt(u16, value[0..ksp], 10));
                const ws = try numbers(gpa, value[ksp + 1 ..]);
                defer gpa.free(ws);
                try subs.append(gpa, try wordsAlloc(gpa, ws));
            } else if (std.mem.eql(u8, key, "want")) {
                if (!std.mem.startsWith(u8, value, "malformed")) want = try numbers(gpa, value);
            } else return error.TestUnexpectedResult;
        }
        cases += 1;
        const table = try buildGsub(gpa, kinds.items, subs.items, direct);
        defer gpa.free(table);
        var set: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, glyphs);
        defer set.deinit(gpa);
        for (start) |g| set.set(g);
        const map = try gpa.alloc(u16, glyphs);
        defer gpa.free(map);
        var next: u16 = 0;
        for (map, 0..) |*m, g| {
            const kept = if (keep) |k| std.mem.findScalar(u16, k, @intCast(g)) != null else true;
            m.* = if (kept) next else layout.none;
            next += @intFromBool(kept);
        }
        const result = layout.closure(gpa, table, &set, .{});
        const expected = want orelse {
            // fontTools refuses it; so do the closure and the subset
            testing.expectError(error.Malformed, result) catch |e| {
                std.debug.print("synthetic {s}: closure not refused\n", .{name});
                return e;
            };
            testing.expectError(error.Malformed, layout.subset(gpa, .{ .gsub = table }, map, .{})) catch |e| {
                std.debug.print("synthetic {s}: subset not refused\n", .{name});
                return e;
            };
            continue;
        };
        try result;
        var got: std.ArrayList(u16) = .empty;
        defer got.deinit(gpa);
        var it = set.iterator(.{});
        while (it.next()) |g| try got.append(gpa, @intCast(g));
        testing.expectEqualSlices(u16, expected, got.items) catch |e| {
            std.debug.print("synthetic {s}: closure differs from fontTools'\n", .{name});
            return e;
        };
        var out = try layout.subset(gpa, .{ .gsub = table }, map, .{});
        defer out.deinit(gpa);
        var again: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, next);
        defer again.deinit(gpa);
        for (start) |g| if (map[g] != layout.none) again.set(map[g]);
        if (out.gsub) |o| try layout.closure(gpa, o, &again, .{});
        var want_again: usize = 0;
        for (expected) |g| if (map[g] != layout.none) {
            want_again += 1;
            testing.expect(again.isSet(map[g])) catch |e| {
                std.debug.print("synthetic {s}: the subset's closure lacks glyph {d}\n", .{ name, g });
                return e;
            };
        };
        try testing.expectEqual(want_again, again.count());
    }
    try testing.expectEqual(21, cases);
}

/// The first subtable of the first lookup of a written GSUB or GPOS.
fn firstSubtable(o: []const u8) []const u8 {
    const ll = rd(o, 8);
    const lk = @as(usize, ll) + rd(o, ll + 2);
    var st = lk + rd(o, lk + 6);
    if (rd(o, lk) == 7 or rd(o, lk) == 9) st += std.mem.readInt(u32, o[st + 4 ..][0..4], .big);
    return o[st..];
}

/// The default language system of a written GSUB or GPOS's first script.
fn defaultLangSys(o: []const u8) []const u8 {
    const sl = rd(o, 4);
    const script = @as(usize, sl) + rd(o, sl + 6);
    return o[script + rd(o, script) ..];
}

// One damaged (or odd but valid) subtable or header field per row, in a table
// of one lookup built by `buildTable` (GSUB, GPOS) or given whole (GDEF).
// `patch` writes words of the built table: the lookup's type at 48, its
// Extension subtable's format at 56 and type at 58 (with `second`, a lookup no
// feature reaches: 66, 74, 76); the default language's required feature at
// 24, its feature count at 26 and first feature at 28; the feature's lookup
// at 42. `drop` is a glyph the subset does not keep (nor the closure start
// with); `check` a word of the written table.
test "damaged subtables and headers, one row each, refuse; odd valid ones do not" {
    const gpa = testing.allocator;
    const Check = union(enum) {
        none,
        /// a word of the first subtable: offset, value
        word: [2]u16,
        /// the glyph count of a coverage of the first subtable: the offset's offset, count
        coverage: [2]u16,
        /// the lookup count
        lookups: u16,
        /// the default language's required feature
        required: u16,
        /// the feature count
        features: u16,
        /// words of the written table: offset, value
        at: []const [2]u16,
    };
    const glyphs = 16;
    const Row = struct {
        what: []const u8,
        table: enum { gsub, gpos, gdef },
        kind: u16 = 0,
        words: []const u16,
        /// `words` is the whole table, not a subtable
        whole: bool = false,
        second: bool = false,
        /// the damage is in a lookup no feature reaches: the closure never reads it
        unreached: bool = false,
        patch: []const [2]u16 = &.{},
        drop: ?u16 = null,
        ok: bool = false,
        check: Check = .none,
    };
    const single = [_]u16{ 1, 6, 1, 1, 1, 1 }; // GSUB single format 1: glyph 1 → 2
    const device = [_]u16{ 1, 8, 0x10, 14, 1, 1, 1 }; // GPOS single: glyph 1, x placement device at 14
    // mark to base: class 1 of one, though each base has anchors for two
    const marks = [_]u16{ 1, 12, 18, 1, 24, 36, 1, 1, 1, 1, 1, 2, 1, 1, 6, 1, 0, 0, 1, 6, 6, 1, 0, 0 };
    // mark to ligature: ligatures 2 and 3, the second's one component without anchor
    const mark_lig = [_]u16{ 1, 12, 18, 1, 26, 38, 1, 1, 1, 1, 2, 2, 3, 1, 0, 6, 1, 0, 0, 2, 6, 16, 1, 4, 1, 5, 5, 1, 0, 9 };
    // pair format 2: glyph 1 covered, class def 1 {1: 1, 2: 2}, class def 2 {3: 1}
    const pair_classes = [_]u16{ 2, 28, 4, 0, 34, 44, 3, 2, 1, 2, 3, 4, 5, 6, 1, 1, 1, 1, 1, 2, 1, 2, 1, 3, 1, 1 };
    const pair2 = [_]u16{ 2, 20, 4, 0, 26, 34, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1 };
    const class_values: [32]u16 = @splat(1);
    // DFLT's default language lists features 0 and 1, both `ccmp` of lookup 0
    const dup_features = [_]u16{ 1, 0, 10, 32, 58, 1, 0x4446, 0x4c54, 8, 4, 0, 0, 0xffff, 2, 0, 1, 2, 0x6363, 0x6d70, 14, 0x6363, 0x6d70, 20, 0, 1, 0, 0, 1, 0, 1, 4, 1, 0, 1, 8, 1, 6, 1, 1, 1, 1 };
    const rows = [_]Row{
        .{ .what = "GDEF class def format 1 past glyph 65535", .table = .gdef, .words = &([_]u16{ 1, 0, 12, 0, 0, 0, 1, 0xfff0, 0x20 } ++ class_values) },
        .{ .what = "GDEF class def format 2 ranges overlap", .table = .gdef, .words = &.{ 1, 0, 12, 0, 0, 0, 2, 2, 5, 9, 1, 7, 12, 2 } },
        .{ .what = "GDEF 1.2 mark glyph sets format 2", .table = .gdef, .words = &.{ 1, 2, 0, 0, 0, 0, 14, 2, 0 } },
        .{ .what = "device of one size", .table = .gpos, .kind = 1, .words = &(device ++ [_]u16{ 12, 12, 1, 0 }), .ok = true },
        .{ .what = "variation index device", .table = .gpos, .kind = 1, .words = &(device ++ [_]u16{ 0, 0, 0x8000 }), .ok = true },
        .{ .what = "device format 4", .table = .gpos, .kind = 1, .words = &(device ++ [_]u16{ 12, 12, 4, 0 }) },
        .{ .what = "device ends before it starts", .table = .gpos, .kind = 1, .words = &(device ++ [_]u16{ 13, 12, 1, 0 }) },
        .{ .what = "value format with a reserved bit", .table = .gpos, .kind = 1, .words = &.{ 1, 6, 0x100, 1, 1, 1 } },
        .{ .what = "pair class 1 past the class count", .table = .gpos, .kind = 2, .words = &pair2 },
        .{ .what = "mark class past the class count", .table = .gpos, .kind = 4, .words = &marks },
        .{ .what = "ligature of no components", .table = .gsub, .kind = 4, .words = &.{ 1, 16, 1, 8, 1, 4, 3, 0, 1, 1, 1 } },
        .{ .what = "context format 3 of no glyphs", .table = .gsub, .kind = 5, .words = &.{ 3, 0, 0 } },
        .{ .what = "chained context format 3 of no input", .table = .gsub, .kind = 6, .words = &.{ 3, 0, 0, 0, 0 } },
        .{ .what = "nested lookup past the lookup list", .table = .gsub, .kind = 5, .words = &.{ 3, 1, 1, 12, 0, 1, 1, 1, 1 }, .ok = true },
        .{ .what = "lookup type 9 in GSUB", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 48, 9 }} },
        .{ .what = "extension format 2", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 56, 2 }} },
        .{ .what = "extension of an extension", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 58, 7 }} },
        .{ .what = "extension of type 0", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 58, 0 }} },
        .{ .what = "GPOS extension of an extension", .table = .gpos, .kind = 1, .words = &(device ++ [_]u16{ 12, 12, 1, 0 }), .patch = &.{.{ 58, 9 }} },
        .{ .what = "GPOS extension of type 10", .table = .gpos, .kind = 1, .words = &(device ++ [_]u16{ 12, 12, 1, 0 }), .patch = &.{.{ 58, 10 }} },
        .{ .what = "unreached lookup of type 9 in GSUB", .table = .gsub, .kind = 1, .words = &single, .second = true, .unreached = true, .patch = &.{.{ 66, 9 }} },
        .{ .what = "unreached extension of type 0", .table = .gsub, .kind = 1, .words = &single, .second = true, .unreached = true, .patch = &.{.{ 76, 0 }} },
        .{ .what = "required feature", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 24, 0 }}, .ok = true, .check = .{ .required = 0 } },
        .{ .what = "required feature alone", .table = .gsub, .kind = 1, .words = &single, .patch = &.{ .{ 24, 0 }, .{ 26, 0 } }, .ok = true, .check = .{ .lookups = 1 } },
        .{ .what = "required feature alone, kept", .table = .gsub, .kind = 1, .words = &single, .patch = &.{ .{ 24, 0 }, .{ 26, 0 } }, .ok = true, .check = .{ .required = 0 } },
        .{ .what = "required feature past the feature list", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 24, 1 }} },
        .{ .what = "language's feature past the feature list", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 28, 1 }} },
        .{ .what = "feature's lookup past the lookup list", .table = .gsub, .kind = 1, .words = &single, .patch = &.{.{ 42, 1 }} },
        .{ .what = "context format 1 rule of no glyphs", .table = .gsub, .kind = 5, .words = &.{ 1, 16, 1, 8, 1, 4, 0, 0, 1, 1, 1 } },
        .{ .what = "context classes nothing kept meets: their class def unread", .table = .gsub, .kind = 5, .words = &.{ 2, 8, 0xfff0, 0, 1, 1, 1 }, .drop = 1, .ok = true },
        .{ .what = "pair classes of covered glyphs only", .table = .gpos, .kind = 2, .words = &pair_classes, .ok = true, .check = .{ .word = .{ 12, 1 } } },
        .{ .what = "pair second classes with class 0", .table = .gpos, .kind = 2, .words = &pair_classes, .ok = true, .check = .{ .word = .{ 14, 2 } } },
        .{ .what = "a ligature without anchors for the marks kept is dropped", .table = .gpos, .kind = 5, .words = &mark_lig, .ok = true, .check = .{ .coverage = .{ 4, 1 } } },
        .{ .what = "two equal features of one tag become one", .table = .gsub, .whole = true, .words = &dup_features, .ok = true, .check = .{ .features = 1 } },
        .{ .what = "a substitute just past the font", .table = .gsub, .kind = 1, .words = &.{ 1, 6, glyphs - 1, 1, 1, 1 }, .ok = true },
        .{ .what = "reverse chaining nothing kept meets: its backtrack unread", .table = .gsub, .kind = 8, .words = &.{ 1, 14, 1, 0xfff0, 0, 1, 2, 1, 1, 1 }, .drop = 1, .ok = true },
        .{ .what = "context coverages nothing kept meets: the rest unread", .table = .gsub, .kind = 5, .words = &.{ 3, 2, 0, 10, 0xfff0, 1, 1, 1 }, .drop = 1, .ok = true },
        .{ .what = "class 0 of a class def naming a glyph past the font", .table = .gsub, .kind = 5, .words = &.{ 2, 22, 28, 1, 10, 1, 4, 1, 1, 0, 1, 1, 1, 1, 1, 20, 1, 1 }, .second = true, .ok = true },
        .{ .what = "context format 3 of no glyphs, a coverage behind", .table = .gsub, .kind = 5, .words = &.{ 3, 0, 0, 8, 1, 1, 1 } },
        .{ .what = "chained context format 3 of no input, lookahead read as its coverage", .table = .gsub, .kind = 6, .words = &.{ 3, 0, 0, 10, 30, 1, 1, 1, 30, 30, 30, 30, 30, 30, 0, 1, 1, 5 }, .drop = 5 },
        // a ligature caret list of glyph 1, one format 3 caret at 300: with a
        // variation index it is written as format 1, with a device kept as
        // format 3 and its device behind it; laid out as fontTools lays them
        // (the list, its coverage, the glyph's carets, the caret)
        .{ .what = "GDEF caret of a variation index becomes format 1", .table = .gdef, .words = &.{ 1, 0, 0, 0, 12, 0, 22, 1, 6, 1, 4, 3, 300, 6, 0, 0, 0x8000, 1, 1, 1 }, .ok = true, .check = .{ .at = &.{ .{ 8, 12 }, .{ 12, 6 }, .{ 14, 1 }, .{ 16, 12 }, .{ 18, 1 }, .{ 20, 1 }, .{ 22, 1 }, .{ 24, 1 }, .{ 26, 4 }, .{ 28, 1 }, .{ 30, 300 } } } },
        .{ .what = "GDEF caret with a device stays format 3", .table = .gdef, .words = &.{ 1, 0, 0, 0, 12, 0, 24, 1, 6, 1, 4, 3, 300, 6, 12, 12, 1, 0x4000, 1, 1, 1 }, .ok = true, .check = .{ .at = &.{ .{ 8, 12 }, .{ 12, 6 }, .{ 16, 12 }, .{ 22, 1 }, .{ 24, 1 }, .{ 26, 4 }, .{ 28, 3 }, .{ 30, 300 }, .{ 32, 6 }, .{ 34, 12 }, .{ 36, 12 }, .{ 38, 1 }, .{ 40, 0x4000 } } } },
        .{ .what = "GDEF of glyph classes only", .table = .gdef, .words = &.{ 1, 0, 12, 0, 0, 0, 1, 1, 1, 1 }, .ok = true, .check = .{ .at = &.{ .{ 0, 1 }, .{ 2, 0 }, .{ 4, 12 }, .{ 6, 0 }, .{ 8, 0 }, .{ 10, 0 }, .{ 12, 1 } } } },
    };
    for (rows) |row| {
        var map: [glyphs]u16 = undefined;
        var next: u16 = 0;
        for (&map, 0..) |*m, i| {
            m.* = if (row.drop != null and row.drop.? == i) layout.none else next;
            next += @intFromBool(m.* != layout.none);
        }
        const subtable = try wordsAlloc(gpa, row.words);
        defer gpa.free(subtable);
        const table = switch (row.table) {
            .gdef => try gpa.dupe(u8, subtable),
            .gsub, .gpos => if (row.whole)
                try gpa.dupe(u8, subtable)
            else if (row.second)
                try buildTable(gpa, if (row.table == .gsub) 7 else 9, &.{ row.kind, 1 }, &.{ subtable, &be(&single) }, 1)
            else
                try buildTable(gpa, if (row.table == .gsub) 7 else 9, &.{row.kind}, &.{subtable}, 1),
        };
        defer gpa.free(table);
        for (row.patch) |p| wr(table, p[0], p[1]);
        const t: layout.Tables = switch (row.table) {
            .gsub => .{ .gsub = table },
            .gpos => .{ .gpos = table },
            .gdef => .{ .gdef = table },
        };
        var all: std.DynamicBitSetUnmanaged = try .initFull(gpa, glyphs);
        defer all.deinit(gpa);
        if (row.drop) |g| all.unset(g);
        const closed = if (row.table == .gsub) layout.closure(gpa, table, &all, .{}) else {};
        const result = layout.subset(gpa, t, &map, .{});
        if (row.ok) {
            closed catch |e| {
                std.debug.print("row \"{s}\": closure gives {t}\n", .{ row.what, e });
                return e;
            };
            var out = result catch |e| {
                std.debug.print("row \"{s}\": subset gives {t}\n", .{ row.what, e });
                return e;
            };
            defer out.deinit(gpa);
            const o = switch (row.table) {
                .gsub => out.gsub,
                .gpos => out.gpos,
                .gdef => out.gdef,
            };
            const got: ?u16, const want: u16 = switch (row.check) {
                .none => continue,
                .word => |c| .{ rd(firstSubtable(o.?), c[0]), c[1] },
                .coverage => |c| blk: {
                    const st = firstSubtable(o.?);
                    break :blk .{ rd(st, @as(usize, rd(st, c[0])) + 2), c[1] };
                },
                .lookups => |n| .{ rd(o.?, rd(o.?, 8)), n },
                .required => |f| .{ rd(defaultLangSys(o.?), 2), f },
                .features => |n| .{ rd(o.?, rd(o.?, 6)), n },
                .at => |words| {
                    for (words) |ww| testing.expectEqual(ww[1], rd(o.?, ww[0])) catch |e| {
                        std.debug.print("row \"{s}\": word at {d} is {d}, not {d}\n", .{ row.what, ww[0], rd(o.?, ww[0]), ww[1] });
                        return e;
                    };
                    continue;
                },
            };
            testing.expectEqual(want, got.?) catch |e| {
                std.debug.print("row \"{s}\": written {any}, not {d}\n", .{ row.what, got, want });
                return e;
            };
            continue;
        }
        if (result) |out| {
            var o = out;
            o.deinit(gpa);
            std.debug.print("row \"{s}\": subset not refused\n", .{row.what});
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.Malformed, e);
        if (row.table == .gsub and !row.unreached) testing.expectError(error.Malformed, closed) catch |e| {
            std.debug.print("row \"{s}\": closure not refused\n", .{row.what});
            return e;
        };
    }
}

const var_fixture = @embedFile("testdata/fixture_layout_var.ttf");
const var_goldens = @embedFile("testdata/layout_var_goldens.txt");

fn parseAxes(gpa: std.mem.Allocator, line: []const u8) ![]fs.AxisValue {
    var list: std.ArrayList(fs.AxisValue) = .empty;
    errdefer list.deinit(gpa);
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    while (it.next()) |kv| {
        const eq = std.mem.findScalar(u8, kv, '=').?;
        try list.append(gpa, .{ .tag = kv[0..4].*, .value = try std.fmt.parseFloat(f64, kv[eq + 1 ..]) });
    }
    return list.toOwnedSlice(gpa);
}

test "the layout tables of instances are fontTools' instancer's (FeatureVariations, variation deltas)" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(var_fixture, 0);
    var cases = std.mem.splitSequence(u8, var_goldens, "case ");
    _ = cases.next();
    var n: usize = 0;
    while (cases.next()) |case| : (n += 1) {
        var lines = std.mem.splitScalar(u8, case, '\n');
        const name = lines.next().?;
        const axes = try parseAxes(gpa, lines.next().?["location".len..]);
        defer gpa.free(axes);
        const request = try parseIds(gpa, lines.next().?["request ".len..]);
        defer gpa.free(request);
        const want_closure = try parseIds(gpa, lines.next().?["closure ".len..]);
        defer gpa.free(want_closure);
        const want = lines.rest()[0..std.mem.find(u8, lines.rest(), "end\n").?];

        var set: fs.GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        for (request) |g| _ = try set.add(gpa, g);
        const out = try fs.subset(gpa, &font, &set, .{ .cmap = true, .axes = axes });
        defer gpa.free(out);
        const order = try subsetOrder(gpa, request, want_closure);
        defer gpa.free(order);
        const out_font: fs.Font = try .parse(out, 0);
        testing.expectEqual(order.len, out_font.glyph_count) catch |e| {
            std.debug.print("case {s}: closure differs\n", .{name});
            return e;
        };
        const got = try dumpSubset(gpa, out, order);
        defer gpa.free(got);
        testing.expectEqualStrings(want, got) catch |e| {
            std.debug.print("case {s}: layout tables differ\n", .{name});
            return e;
        };

        // the instance is a static font: a subset of all of it is itself
        var all: fs.GlyphSet = try .init(gpa);
        defer all.deinit(gpa);
        for (0..out_font.glyph_count) |g| _ = try all.add(gpa, @intCast(g));
        const again = try fs.subset(gpa, &out_font, &all, .{ .cmap = true });
        defer gpa.free(again);
        try testing.expectEqualSlices(u8, out, again);
    }
    try testing.expectEqual(9, n);
}

/// The fixture's GSUB closed from `a` (id 4) at normalized `coords`
/// (wght, wdth): whether `a.alt` (5) and `a.alt2` (6) are reached.
fn varClosure(coords: []const f64) ![2]bool {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(var_fixture, 0);
    var reached: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, font.glyph_count);
    defer reached.deinit(gpa);
    reached.set(4);
    const loc: @import("var.zig").Location = .{ .coords = coords, .order = &.{ 0, 1 }, .user = &.{ 0, 0 } };
    try layout.closure(gpa, (try font.directory.find("GSUB")).?, &reached, .{ .location = &loc });
    return .{ reached.isSet(5), reached.isSet(6) };
}

test "a FeatureVariations record is chosen where its conditions hold, the first that holds" {
    // record 0: wght 0.6..1 and wdth -1..-0.5 (a → a.alt2, after a → a.alt);
    // record 1: wght 0.5..1 (a → a.alt)
    try testing.expectEqual([2]bool{ false, false }, try varClosure(&.{ 0, 0 }));
    try testing.expectEqual([2]bool{ false, false }, try varClosure(&.{ 0.49993896484375, 0 }));
    try testing.expectEqual([2]bool{ true, false }, try varClosure(&.{ 0.5, 0 }));
    try testing.expectEqual([2]bool{ true, false }, try varClosure(&.{ 1, 0 }));
    try testing.expectEqual([2]bool{ true, false }, try varClosure(&.{ 0.6, -0.4 }));
    try testing.expectEqual([2]bool{ true, true }, try varClosure(&.{ 0.6, -0.5 }));
    try testing.expectEqual([2]bool{ false, false }, try varClosure(&.{ 0.4, -1 }));
}

test "an anchor and a value with a variation index move by the delta at the instance" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(var_fixture, 0);
    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    for ([_]u16{ 0, 10 }) |g| _ = try set.add(gpa, g);
    // the mark's anchor: x 150 at the default, +20 at wght 900
    for ([_]struct { f64, []const u8 }{ .{ 400, "m 10=0(150,500)" }, .{ 900, "m 10=0(170,500)" }, .{ 100, "m 10=0(" } }) |c| {
        const out = try fs.subset(gpa, &font, &set, .{ .cmap = true, .axes = &.{.{ .tag = "wght".*, .value = c[0] }} });
        defer gpa.free(out);
        const got = try dumpSubset(gpa, out, &.{ 0, 10 });
        defer gpa.free(got);
        testing.expect(std.mem.find(u8, got, c[1]) != null) catch |e| {
            std.debug.print("wght {d}: no {s} in\n{s}\n", .{ c[0], c[1], got });
            return e;
        };
        // no variation index is written: the instance has no variation store
        const f: fs.Font = try .parse(out, 0);
        const gdef = (try f.directory.find("GDEF")) orelse continue;
        try testing.expect(rd(gdef, 2) < 3);
    }
}

test "the features and scripts kept are the caller's" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(fixture, 0);
    const gsub = (try font.directory.find("GSUB")).?;
    const Want = struct { opts: layout.Options, f_i: bool, ffi: bool };
    for ([_]Want{
        .{ .opts = .{}, .f_i = true, .ffi = true },
        .{ .opts = .{ .features = .all }, .f_i = true, .ffi = true },
        .{ .opts = .{ .features = .{ .only = &.{ "locl".*, "kern".* } } }, .f_i = false, .ffi = false },
        .{ .opts = .{ .features = .{ .only = &.{} } }, .f_i = false, .ffi = false },
        .{ .opts = .{ .scripts = .{ .only = &.{.{ .tag = "cyrl".* }} } }, .f_i = false, .ffi = false },
    }) |w| {
        var reached: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, font.glyph_count);
        defer reached.deinit(gpa);
        for ([_]u16{ 0, 10, 11, 15 }) |g| reached.set(g);
        try layout.closure(gpa, gsub, &reached, w.opts);
        try testing.expectEqual(w.f_i, reached.isSet(16));
        try testing.expectEqual(w.ffi, reached.isSet(18));
    }

    // the web font: liga left out, and one script with one language
    var set = try fiSet(gpa, &font);
    defer set.deinit(gpa);
    const out = try fs.subset(gpa, &font, &set, .{
        .cmap = true,
        .layout_features = .{ .only = &.{ "locl".*, "kern".*, "mark".* } },
        .layout_scripts = .{ .only = &.{.{ .tag = "latn".*, .lang = "TRK ".* }} },
    });
    defer gpa.free(out);
    const old = try gpa.alloc(u16, font.glyph_count);
    defer gpa.free(old);
    for (old, 0..) |*o, i| o.* = @intCast(i);
    const got = try dumpSubset(gpa, out, old[0..(try fs.Font.parse(out, 0)).glyph_count]);
    defer gpa.free(got);
    for ([_][]const u8{ "F liga", "S DFLT", "S arab", "S grek", "L ROM ", "D - " }) |gone|
        testing.expect(std.mem.find(u8, got, gone) == null) catch |e| {
            std.debug.print("{s} kept:\n{s}\n", .{ gone, got });
            return e;
        };
    for ([_][]const u8{ "S latn", "L TRK ", "F locl" }) |kept| try testing.expect(std.mem.find(u8, got, kept) != null);

    // the script's default language goes unless `dflt` is named, also when
    // its features stay
    const turkish = try fs.subset(gpa, &font, &set, .{ .cmap = true, .layout_scripts = .{ .only = &.{.{ .tag = "latn".*, .lang = "TRK ".* }} } });
    defer gpa.free(turkish);
    const t_dump = try dumpSubset(gpa, turkish, old[0..(try fs.Font.parse(turkish, 0)).glyph_count]);
    defer gpa.free(t_dump);
    try testing.expect(std.mem.find(u8, t_dump, "D - ") == null);
    try testing.expect(std.mem.find(u8, t_dump, "L TRK ") != null);

    // `dflt` keeps the script's default language system, and naming the
    // script alone keeps all of them
    for ([_]struct { layout.ScriptChoice, bool, bool }{
        .{ .{ .tag = "latn".*, .lang = "dflt".* }, true, false },
        .{ .{ .tag = "latn".* }, true, true },
    }) |c| {
        const o = try fs.subset(gpa, &font, &set, .{ .cmap = true, .layout_scripts = .{ .only = &.{c[0]} } });
        defer gpa.free(o);
        const d = try dumpSubset(gpa, o, old[0..(try fs.Font.parse(o, 0)).glyph_count]);
        defer gpa.free(d);
        try testing.expectEqual(c[1], std.mem.find(u8, d, "D - ") != null);
        try testing.expectEqual(c[2], std.mem.find(u8, d, "L TRK ") != null);
    }
}

fn rd32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .big);
}

fn wr32(b: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, b[off..][0..4], v, .big);
}

/// The variable layout fixture's GSUB, to damage: where its
/// `FeatureVariations` records lie.
const VarGsub = struct {
    t: []u8,

    fn fv(g: VarGsub) usize {
        return rd32(g.t, 10);
    }

    /// The record whose condition set has `count` conditions, the first on
    /// `axis` (any when null).
    fn record(g: VarGsub, count: u16, axis: ?u16) usize {
        for (0..rd32(g.t, g.fv() + 4)) |i| {
            const rec = g.fv() + 8 + i * 8;
            const set = g.fv() + rd32(g.t, rec);
            if (rd(g.t, set) == count and (axis == null or rd(g.t, set + rd32(g.t, set + 2) + 2) == axis.?)) return rec;
        }
        unreachable;
    }

    fn condition(g: VarGsub, rec: usize, k: usize) usize {
        const set = g.fv() + rd32(g.t, rec);
        return set + rd32(g.t, set + 2 + k * 4);
    }

    fn subst(g: VarGsub, rec: usize) usize {
        return g.fv() + rd32(g.t, rec + 4);
    }
};

/// `varClosure` of a damaged GSUB.
fn varClosureOf(gsub: []const u8, coords: []const f64) ![2]bool {
    const gpa = testing.allocator;
    var reached: std.DynamicBitSetUnmanaged = try .initEmpty(gpa, 15);
    defer reached.deinit(gpa);
    reached.set(4);
    const loc: @import("var.zig").Location = .{ .coords = coords, .order = &.{ 0, 1 }, .user = &.{ 0, 0 } };
    try layout.closure(gpa, gsub, &reached, .{ .location = &loc });
    return .{ reached.isSet(5), reached.isSet(6) };
}

test "a damaged FeatureVariations is refused where fontTools reads it, and only there" {
    const gpa = testing.allocator;
    const font: fs.Font = try .parse(var_fixture, 0);
    const source = (try font.directory.find("GSUB")).?;
    const Damage = enum { no_table, no_condition_set, axis_past, second_condition_unknown, condition_format_2, subst_version, feature_index_past, lookup_index_past };
    for (std.enums.values(Damage)) |damage| {
        const t = try gpa.dupe(u8, source);
        defer gpa.free(t);
        const g: VarGsub = .{ .t = t };
        const r0 = g.record(2, null); // wght 0.6..1 and wdth -1..-0.5
        const r1 = g.record(1, 0); // wght 0.5..1
        switch (damage) {
            // no FeatureVariations: the default's glyphs everywhere
            .no_table => {
                wr32(t, 10, 0);
                try testing.expectEqual([2]bool{ false, false }, try varClosureOf(t, &.{ 1, -1 }));
            },
            // a record without conditions always holds
            .no_condition_set => {
                wr32(t, r1, 0);
                try testing.expectEqual([2]bool{ true, false }, try varClosureOf(t, &.{ 0, 0 }));
            },
            .axis_past => {
                wr(t, g.condition(r1, 0) + 2, 7);
                try testing.expectError(error.Malformed, varClosureOf(t, &.{ 0, 0 }));
            },
            // read only once the first condition holds
            .second_condition_unknown => {
                wr(t, g.condition(r0, 1), 9);
                try testing.expectEqual([2]bool{ false, false }, try varClosureOf(t, &.{ 0, 0 }));
                try testing.expectError(error.Malformed, varClosureOf(t, &.{ 1, -1 }));
            },
            // a condition fontTools does not evaluate never holds
            .condition_format_2 => {
                wr(t, g.condition(r1, 0), 2);
                try testing.expectEqual([2]bool{ false, false }, try varClosureOf(t, &.{ 1, 0 }));
            },
            // the chosen record's substitutions are read whole; the others not
            .subst_version => {
                wr32(t, g.subst(r1), 0x00010001);
                try testing.expectEqual([2]bool{ false, false }, try varClosureOf(t, &.{ 0, 0 }));
                try testing.expectError(error.Malformed, varClosureOf(t, &.{ 1, 0 }));
            },
            .feature_index_past => {
                wr(t, g.subst(r1) + 6, 99);
                try testing.expectError(error.Malformed, varClosureOf(t, &.{ 1, 0 }));
            },
            .lookup_index_past => {
                const s = g.subst(r1);
                const alt = s + rd32(t, s + 8);
                try testing.expect(rd(t, alt + 2) > 0);
                wr(t, alt + 4, 99);
                try testing.expectError(error.Malformed, varClosureOf(t, &.{ 1, 0 }));
            },
        }
    }
}

test "a GDEF without a variation store leaves the instance's anchors at the default" {
    const gpa = testing.allocator;
    const bytes = try gpa.dupe(u8, var_fixture);
    defer gpa.free(bytes);
    const font: fs.Font = try .parse(bytes, 0);
    const gdef = (try font.directory.find("GDEF")).?;
    const at_ = @intFromPtr(gdef.ptr) - @intFromPtr(bytes.ptr);
    try testing.expect(rd(gdef, 2) >= 3 and rd32(gdef, 14) != 0);
    wr32(bytes, at_ + 14, 0);
    const damaged: fs.Font = try .parse(bytes, 0);
    var set: fs.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    for ([_]u16{ 0, 10 }) |g| _ = try set.add(gpa, g);
    const out = try fs.subset(gpa, &damaged, &set, .{ .cmap = true, .axes = &.{.{ .tag = "wght".*, .value = 900 }} });
    defer gpa.free(out);
    const got = try dumpSubset(gpa, out, &.{ 0, 10 });
    defer gpa.free(got);
    try testing.expect(std.mem.find(u8, got, "m 10=0(150,500)") != null);
}

test "a ligature caret moves by its variation delta; past 16 bits it is refused" {
    const gpa = testing.allocator;
    // GDEF 1.3: a caret list (glyph 1, one caret of format 3 with a
    // variation index) and an item variation store of one axis, one region
    // peaking at 1, one delta of 20
    for ([_]struct { u16, f64, ?u16 }{ .{ 300, 1, 320 }, .{ 300, 0.5, 310 }, .{ 300, 0, 300 }, .{ 32760, 1, null }, .{ 0xff9c, -1, 0xff9c } }) |c| {
        const words = [_]u16{
            1, 3, 0, 0, 18, 0, 0, 0, 46, // header
            22, 1, 6, // caret list
            1, 4, // ligature glyph
            3, c[0], 6, // caret
            0, 0, 0x8000, // variation index 0/0
            1, 1, 1, // coverage
            1, 0, 12, 1, 0, 22, // item variation store
            1, 1, 0, 0x4000, 0x4000, // regions
            1, 0, 1, 0, 20 << 8, // item variation data: one int8 delta
        };
        const gdef = try wordsAlloc(gpa, &words);
        defer gpa.free(gdef);
        const loc: @import("var.zig").Location = .{ .coords = &.{c[1]}, .order = &.{0}, .user = &.{0} };
        var map = [_]u16{ 0, 1 };
        const result = layout.subset(gpa, .{ .gdef = gdef }, &map, .{ .location = &loc });
        const want = c[2] orelse {
            try testing.expectError(error.Malformed, result);
            continue;
        };
        var out = try result;
        defer out.deinit(gpa);
        const o = out.gdef.?;
        try testing.expectEqual(@as(u16, 0), rd(o, 2)); // no store: version 1.0
        const lcl: usize = rd(o, 8);
        const lg = lcl + rd(o, lcl + 4);
        const cv = lg + rd(o, lg + 2);
        try testing.expectEqual(@as(u16, 1), rd(o, cv));
        try testing.expectEqual(want, rd(o, cv + 2));
    }
}

test "GDEF's equal tables are written once; GSUB's and GPOS's lists never are" {
    const gpa = testing.allocator;
    // GDEF 1.0 whose glyph classes and mark attachment classes are the same table
    const gdef = try wordsAlloc(gpa, &.{ 1, 0, 12, 0, 0, 20, 1, 1, 1, 1, 1, 1, 1, 1 });
    defer gpa.free(gdef);
    var map = [_]u16{ 0, 1 };
    var out = try layout.subset(gpa, .{ .gdef = gdef }, &map, .{});
    defer out.deinit(gpa);
    const o = out.gdef.?;
    try testing.expectEqual(@as(u16, 12), rd(o, 4));
    try testing.expectEqual(@as(u16, 12), rd(o, 10));
    try testing.expectEqual(@as(usize, 20), o.len);

    // a GPOS left empty: its three lists are equal ("no records") and stay
    // three tables, as fontTools' `DontShare` writes them
    const single = try wordsAlloc(gpa, &.{ 1, 8, 4, 100, 1, 1, 5 });
    defer gpa.free(single);
    const gpos = try buildTable(gpa, 9, &.{1}, &.{single}, 1);
    defer gpa.free(gpos);
    var map6 = [_]u16{ 0, 1, 2, 3, 4, layout.none };
    var empty = try layout.subset(gpa, .{ .gpos = gpos }, &map6, .{});
    defer empty.deinit(gpa);
    const e = empty.gpos.?;
    try testing.expect(rd(e, 4) != rd(e, 6) and rd(e, 6) != rd(e, 8) and rd(e, 4) != rd(e, 8));
}

test "an alternate or ligature substitution's coverage goes behind its other children, as fontTools" {
    const gpa = testing.allocator;
    const lig = try wordsAlloc(gpa, &.{ 1, 18, 1, 8, 1, 4, 3, 2, 2, 1, 1, 1 });
    defer gpa.free(lig);
    // coverages of different glyphs: neither is shared with the other
    const alt = try wordsAlloc(gpa, &.{ 1, 12, 1, 8, 1, 4, 1, 1, 2 });
    defer gpa.free(alt);
    const table = try buildGsub(gpa, &.{ 4, 3 }, &.{ lig, alt }, 2);
    defer gpa.free(table);
    var map = [_]u16{ 0, 1, 2, 3, 4, 5 };
    var out = try layout.subset(gpa, .{ .gsub = table }, &map, .{});
    defer out.deinit(gpa);
    const o = out.gsub.?;
    for (0..2) |i| {
        const st = subtableAt(o, i, 0);
        try testing.expect(rd(o, st + 2) > rd(o, st + 6));
    }
}

test "an offset past 0x7fff and within 16 bits is written plainly" {
    const gpa = testing.allocator;
    const glyphs = 20000;
    // single substitution format 2 of glyphs 1..20000, reversed: its
    // coverage 40 006 bytes behind it
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(gpa);
    try b.resize(gpa, (3 + glyphs + 5) * 2);
    for ([_]u16{ 2, 6 + 2 * glyphs, glyphs }, 0..) |v, i| wr(b.items, i * 2, v);
    for (0..glyphs) |g| wr(b.items, 6 + g * 2, @intCast(2 * glyphs - g));
    const cov = 6 + 2 * glyphs;
    for ([_]u16{ 2, 1, 1, glyphs, 0 }, 0..) |v, i| wr(b.items, cov + i * 2, v);
    const table = try buildGsub(gpa, &.{1}, &.{b.items}, 1);
    defer gpa.free(table);
    const map = try gpa.alloc(u16, 2 * glyphs + 1);
    defer gpa.free(map);
    for (map, 0..) |*m, i| m.* = @intCast(i);
    var out = try layout.subset(gpa, .{ .gsub = table }, map, .{});
    defer out.deinit(gpa);
    const o = out.gsub.?;
    const ll = rd(o, 8);
    try testing.expectEqual(@as(u16, 1), rd(o, ll + rd(o, ll + 2)));
    const st = subtableAt(o, 0, 0);
    try testing.expectEqual(@as(u16, 6 + 2 * glyphs), rd(o, st + 2));
}

test "sweep: a context by classes pays a step for each glyph of its coverage" {
    const gpa = testing.allocator;
    const n = 2000;
    // format 2: the coverage 0..n-1 (a range), one class for all of them, no class sets
    const ctx = be(&.{ 2, 8, 18, 0, 2, 1, 0, n - 1, 0, 2, 1, 0, n - 1, 1 });
    const gsub = try buildGsub(gpa, &.{5}, &.{&ctx}, 1);
    defer gpa.free(gsub);
    var map: [n]u16 = undefined;
    for (&map, 0..) |*m, i| m.* = @intCast(i);
    // the least budget that does it: bisected
    var lo: usize = 0;
    var hi: usize = 1 << 20;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (layout.subsetBudget(gpa, .{ .gsub = gsub }, &map, .{}, mid)) |*out| {
            var o = out.*;
            o.deinit(gpa);
            hi = mid;
        } else |err| {
            try testing.expectEqual(error.Malformed, err);
            lo = mid + 1;
        }
    }
    // the coverage read twice (kept glyphs, classes) and the glyphs' classes: 2n and a few; the
    // walk over the coverage's glyphs for their classes is the third n
    if (lo <= n * 5 / 2) {
        std.debug.print("least budget {d} for {d} glyphs\n", .{ lo, n });
        return error.TestUnexpectedResult;
    }
}

test "a context by classes keeps no rules for a class its coverage no longer meets" {
    const gpa = testing.allocator;
    // format 2: coverage glyph 1; glyph 1 class 1, glyph 2 class 2; a rule of
    // one glyph and no lookups for each of the two classes. Glyph 2 is kept,
    // but the coverage does not have it: its class's rules cannot apply, and
    // fontTools drops them, so two sets are left (class 0 has none).
    const ctx = be(&.{ 2, 30, 36, 3, 0, 14, 22, 1, 4, 1, 0, 1, 4, 1, 0, 1, 1, 1, 1, 1, 2, 1, 2 });
    const gsub = try buildGsub(gpa, &.{5}, &.{&ctx}, 1);
    defer gpa.free(gsub);
    const map = [_]u16{ 0, 1, 2, 3 };
    var out = try layout.subset(gpa, .{ .gsub = gsub }, &map, .{});
    defer out.deinit(gpa);
    const o = out.gsub.?;
    const st = subtableAt(o, 0, 0);
    try testing.expectEqual(2, rd(o, st));
    try testing.expectEqual(2, rd(o, st + 6));
    try testing.expectEqual(0, rd(o, st + 8));
    try testing.expect(rd(o, st + 10) != 0);
}
