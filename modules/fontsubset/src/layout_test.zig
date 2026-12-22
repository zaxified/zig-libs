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
        return list.toOwnedSlice(d.gpa);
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
                            try s.writer.print("3:{d}:{s}", .{ rdi(cv, 2), dev orelse "-" });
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
        try layout.closure(gpa, (try font.directory.find("GSUB")).?, &reached);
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
    try testing.expectEqual(8, n);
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
