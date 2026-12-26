// SPDX-License-Identifier: MIT

//! Subsets checked by fontTools (`tools/oracle.py`): every outline of a
//! subset, drawn by fontTools, equal to the source's glyph it came from, the
//! advances equal, the file opened with its sums checked, CFF subsets
//! CID-keyed (Adobe-Identity-0), and with `Options.cmap` the map read back
//! equal to the source's characters of the kept glyphs, `name`, `OS/2` and
//! `post` present. Each web font is also written as WOFF 2.0 and WOFF 1.0:
//! fontTools opens both and draws every glyph as the font file's, its WOFF
//! 2.0 decompressor gives back every table (glyf and loca as outlines, boxes
//! and instructions), WOFF 1.0 every table byte for byte, and the sizes are
//! printed beside fontTools' own WOFF 2.0 and WOFF of the same font file.
//! With `OTS_SANITIZE=<path of ots-sanitize>` each web font, WOFF 2.0 and
//! WOFF 1.0 also goes through the sanitizer browsers use. A web font's
//! layout tables are compared with fontTools' subsetter's of the same glyphs:
//! the glyphs the GSUB closure adds, then GSUB, GPOS and GDEF written out
//! line by line (`tools/layout_dump.py`) in the source's glyph ids.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build interop-fontsubset` runs it on
//! the generated fixtures; fonts given after `--` are subset too, with a text
//! of Latin, Greek, Cyrillic and CJK characters:
//!
//!   zig build interop-fontsubset -- /usr/share/fonts/opentype/inter/Inter-Regular.otf
//!   zig build interop-fontsubset -- /usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc:0
//!
//! A variable font (the fixture `fixture_var.ttf`, and any given after `--`)
//! is pinned at its default, at each axis's minimum and maximum (the others
//! at their defaults), at a point inside every axis's range and halfway
//! between its first two named instances; each instance is checked against
//! fontTools' instancer (`instantiateVariableFont`, every axis pinned) at the
//! same location: outlines, advances, side bearings, the glyphs a fontTools
//! subset of the instance keeps, and for web fonts `hhea`, `OS/2` and
//! `post`. The first variable font after `--` is also written whole, pinned
//! inside its ranges, as `static-instance.ttf` beside the jobs (for
//! `modules/pdfwrite/tools/check.py`).
//!
//! Needs python3 with fontTools (4.61.1 was used); no network.

const std = @import("std");
const fontsubset = @import("fontsubset");

const scratch = ".zig-cache/interop-fontsubset";
const script = "modules/fontsubset/tools/oracle.py";
const testdata = "modules/fontsubset/src/testdata/";

const sample = "Příliš žluťoučký kůň úpěl ďábelské ódy. ΑΒΓ αβγ Жизнь 0123456789 fi ffl AVATAR 1/2 “quotes” — 漢字かなカナ한국어 中文字体测试 「」 السلام عليكم";

const Case = struct {
    name: []const u8,
    path: []const u8,
    face: u32 = 0,
    /// Characters whose glyphs are taken, in this order.
    text: []const u8,
    cmap: bool = false,
    /// `Options.hinting` and `Options.desubroutinize`; fontTools' subsetter
    /// is run with the same two and every charstring compared.
    hinting: bool = true,
    desubroutinize: bool = false,
    /// False where fontTools is no reference for the charstrings: the outlines
    /// drawn are still compared with the source's.
    same_charstrings: bool = true,
    /// A variable font's location; `variable` says the job is one.
    axes: []const fontsubset.AxisValue = &.{},
    variable: bool = false,
    /// The caller's features and scripts, also handed to fontTools.
    features: fontsubset.LayoutFeatures = .default,
    scripts: fontsubset.LayoutScripts = .all,
};

/// Features and scripts a caller chooses: `liga` and the scripts but Latin and
/// Arabic left out, Turkish the only Latin language.
const chosen_features = [_][4]u8{ "locl".*, "kern".*, "mark".*, "mkmk".*, "ccmp".*, "init".*, "medi".*, "fina".*, "rlig".* };
const chosen_scripts = [_]fontsubset.LayoutScript{ .{ .tag = "latn".*, .lang = "TRK ".* }, .{ .tag = "latn".*, .lang = "dflt".* }, .{ .tag = "arab".* } };

/// The locations a variable font is checked at, each with a name.
fn locations(arena: std.mem.Allocator, font: *const fontsubset.Font) ![]const struct { []const u8, []const fontsubset.AxisValue } {
    const L = struct { []const u8, []const fontsubset.AxisValue };
    var out: std.ArrayList(L) = .empty;
    try out.append(arena, .{ "default", &.{} });
    const n = font.axisCount();
    for (0..n) |i| {
        const a = font.axis(@intCast(i)).?;
        for ([_]f64{ a.min, a.max }, [_][]const u8{ "min", "max" }) |v, what| {
            const one = try arena.alloc(fontsubset.AxisValue, 1);
            one[0] = .{ .tag = a.tag, .value = v };
            try out.append(arena, .{ try arena.print("{s}-{s}", .{ &a.tag, what }), one });
        }
    }
    const inside = try arena.alloc(fontsubset.AxisValue, n);
    for (inside, 0..) |*v, i| {
        const a = font.axis(@intCast(i)).?;
        v.* = .{ .tag = a.tag, .value = a.min + (a.max - a.min) * 0.37 };
    }
    try out.append(arena, .{ "inside", inside });
    if (font.namedInstanceCount() >= 2) {
        const x = try arena.alloc(fontsubset.AxisValue, n);
        const y = try arena.alloc(fontsubset.AxisValue, n);
        _ = font.namedInstance(0, x).?;
        _ = font.namedInstance(1, y).?;
        for (x, y) |*p, q| p.value = (p.value + q.value) / 2;
        try out.append(arena, .{ "between-named", x });
    }
    return out.items;
}

const fixtures = [_]Case{
    .{ .name = "cff-plain", .path = testdata ++ "fixture_cff.otf", .text = "DCBA 😀" },
    .{ .name = "cff-web", .path = testdata ++ "fixture_cff.otf", .text = "ABD😀", .cmap = true },
    .{ .name = "cff-nohint", .path = testdata ++ "fixture_cff.otf", .text = "DCBA 😀", .hinting = false },
    .{ .name = "cff-nohint-web", .path = testdata ++ "fixture_cff.otf", .text = "ABD😀", .cmap = true, .hinting = false },
    .{ .name = "cff-desub", .path = testdata ++ "fixture_cff.otf", .text = "ABD😀", .cmap = true, .desubroutinize = true },
    .{ .name = "cff-nohint-desub", .path = testdata ++ "fixture_cff.otf", .text = "ABD😀", .cmap = true, .hinting = false, .desubroutinize = true },
    .{ .name = "cff-kept-subrs", .path = testdata ++ "fixture_cff.otf", .text = "FA´", .cmap = true },
    .{ .name = "cid-two-fds", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e09}\u{4e04}\u{4e05}\u{4e0a}" },
    .{ .name = "cid-nohint", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e09}\u{4e04}\u{4e05}\u{4e0a}", .hinting = false },
    .{ .name = "cid-nohint-desub", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e09}\u{4e04}\u{4e05}\u{4e0a}", .hinting = false, .desubroutinize = true },
    .{ .name = "cid-all", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e0b}\u{4e0a}\u{4e09}\u{4e08}\u{4e07}\u{4e06}\u{4e05}\u{4e04}\u{4e03}\u{4e02}\u{4e01}", .cmap = true },
    // glyphs 8 and 11 call a global subroutine that calls their dict's local one;
    // fontTools keeps the first dict's inlined body for both, so its charstrings
    // are not the reference here
    .{ .name = "cid-all-desub", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e0b}\u{4e0a}\u{4e09}\u{4e08}\u{4e07}\u{4e06}\u{4e05}\u{4e04}\u{4e03}\u{4e02}\u{4e01}", .cmap = true, .desubroutinize = true, .same_charstrings = false },
    .{ .name = "ttf-web", .path = testdata ++ "fixture.ttf", .text = "AÁǺ½x😀\u{2201}", .cmap = true },
    .{ .name = "layout-web", .path = testdata ++ "fixture_layout.ttf", .text = "fi VAT A\u{301}e\u{323} \u{628}1", .cmap = true },
    .{ .name = "layout-pdf", .path = testdata ++ "fixture_layout.ttf", .text = "fi VAT" },
    .{ .name = "layout-chosen-web", .path = testdata ++ "fixture_layout.ttf", .text = "fi VAT A\u{301}e\u{323} \u{628}1", .cmap = true, .features = .{ .only = &chosen_features }, .scripts = .{ .only = &chosen_scripts } },
    .{ .name = "layout-all-features-web", .path = testdata ++ "fixture_layout.ttf", .text = "fi VAT A\u{301}e\u{323} \u{628}1", .cmap = true, .features = .all },
};

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{ .environ = init.environ });
    defer threaded.deinit();
    const io = threaded.io();

    var cases: std.ArrayList(Case) = .empty;
    try cases.appendSlice(arena, &fixtures);
    const cwd = std.Io.Dir.cwd();
    cwd.createDirPath(io, scratch) catch {};
    var args = init.args.iterate();
    _ = args.skip();
    var paths: std.ArrayList(struct { []const u8, u32, []const u8 }) = .empty;
    try paths.append(arena, .{ testdata ++ "fixture_var.ttf", 0, "var" });
    var n: usize = 0;
    while (args.next()) |a| : (n += 1) {
        // path[:face]
        const colon = std.mem.findScalarLast(u8, a, ':');
        const path, const face = if (colon) |c| .{ a[0..c], try std.fmt.parseInt(u32, a[c + 1 ..], 10) } else .{ a, 0 };
        try paths.append(arena, .{ path, face, try arena.print("font{d}", .{n}) });
    }
    try paths.append(arena, .{ testdata ++ "fixture_layout_var.ttf", 0, "layoutvar" });
    var static_written = false;
    for (paths.items, 0..) |p, k| {
        const path, const face, const label = p;
        const bytes = try cwd.readFileAlloc(io, path, arena, .limited(64 << 20));
        const font: fontsubset.Font = try .parse(bytes, face);
        if (font.variation == null) {
            for ([_]bool{ false, true }) |web| try cases.append(arena, .{
                .name = try arena.print("{s}-{s}", .{ label, if (web) "web" else "pdf" }),
                .path = path,
                .face = face,
                .text = sample,
                .cmap = web,
            });
            if (font.outlines == .cff) for ([_]bool{ false, true }) |desub| try cases.append(arena, .{
                .name = try arena.print("{s}-nohint{s}-web", .{ label, if (desub) "-desub" else "" }),
                .path = path,
                .face = face,
                .text = sample,
                .cmap = true,
                .hinting = false,
                .desubroutinize = desub,
            });
            try cases.append(arena, .{
                .name = try arena.print("{s}-chosen-web", .{label}),
                .path = path,
                .face = face,
                .text = sample,
                .cmap = true,
                .features = .{ .only = &chosen_features },
                .scripts = .{ .only = &chosen_scripts },
            });
            continue;
        }
        for (try locations(arena, &font)) |l| for ([_]bool{ false, true }) |web| try cases.append(arena, .{
            .name = try arena.print("{s}-{s}-{s}", .{ label, l[0], if (web) "web" else "pdf" }),
            .path = path,
            .face = face,
            .text = if (k == 0) "AÁÅᴀB ´˚" else if (std.mem.eql(u8, label, "layoutvar")) "AV a fi \u{301}\u{300}\u{323} \u{627}\u{628}" else sample,
            .cmap = web,
            .axes = l[1],
            .variable = true,
        });
        // the whole font pinned inside its ranges, for pdfwrite's check
        if (k > 0 and !static_written and std.mem.startsWith(u8, label, "font")) {
            static_written = true;
            var all: fontsubset.GlyphSet = try .init(gpa);
            defer all.deinit(gpa);
            for (1..font.glyph_count) |g| _ = try all.add(gpa, @intCast(g));
            const inside = (try locations(arena, &font))[1 + 2 * @as(usize, font.axisCount())][1];
            const whole = try fontsubset.subset(gpa, &font, &all, .{ .cmap = true, .axes = inside });
            defer gpa.free(whole);
            const out_path = scratch ++ "/static-instance.ttf";
            try cwd.writeFile(io, .{ .sub_path = out_path, .data = whole });
            std.debug.print("{s}: {s} pinned at", .{ out_path, path });
            for (inside) |v| std.debug.print(" {s}={d}", .{ &v.tag, v.value });
            std.debug.print(", {d} bytes\n", .{whole.len});
        }
    }

    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ "python3", script });
    for (cases.items) |c| {
        const bytes = try cwd.readFileAlloc(io, c.path, arena, .limited(64 << 20));
        const font: fontsubset.Font = try .parse(bytes, c.face);
        var set: fontsubset.GlyphSet = try .init(gpa);
        defer set.deinit(gpa);
        var it = (try std.unicode.Utf8View.init(c.text)).iterator();
        while (it.nextCodepoint()) |cp| if (font.glyph(cp)) |g| {
            _ = try set.add(gpa, g);
        };
        const opts: fontsubset.Options = .{ .cmap = c.cmap, .hinting = c.hinting, .desubroutinize = c.desubroutinize, .axes = c.axes, .layout_features = c.features, .layout_scripts = c.scripts };
        const out = try fontsubset.subset(gpa, &font, &set, opts);
        defer gpa.free(out);
        // the order of the subset as the font's own ids, behind it any components
        const sub: fontsubset.Font = try .parse(out, 0);
        var ids: std.Io.Writer.Allocating = .init(arena);
        for (set.glyphs(), 0..) |g, i| try ids.writer.print("{s}{d}", .{ if (i == 0) "" else ",", g });
        var axes: std.Io.Writer.Allocating = .init(arena);
        for (c.axes, 0..) |v, i| try axes.writer.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", &v.tag, v.value });
        // fontTools' `layout_features` and `layout_scripts` for a caller's choice
        var choice: std.Io.Writer.Allocating = .init(arena);
        switch (c.features) {
            .default => {},
            .all => try choice.writer.writeAll(",\"layout_features\":[\"*\"]"),
            .only => |tags| {
                try choice.writer.writeAll(",\"layout_features\":[");
                for (tags, 0..) |t, i| try choice.writer.print("{s}\"{s}\"", .{ if (i == 0) "" else ",", std.mem.trimEnd(u8, &t, " ") });
                try choice.writer.writeAll("]");
            },
        }
        switch (c.scripts) {
            .all => {},
            .only => |list| {
                try choice.writer.writeAll(",\"layout_scripts\":[");
                for (list, 0..) |x, i| {
                    try choice.writer.print("{s}\"{s}", .{ if (i == 0) "" else ",", std.mem.trimEnd(u8, &x.tag, " ") });
                    if (x.lang) |l| try choice.writer.print(".{s}", .{std.mem.trimEnd(u8, &l, " ")});
                    try choice.writer.writeAll("\"");
                }
                try choice.writer.writeAll("]");
            },
        }
        const job = try arena.print(
            "{{\"source\":\"{s}\",\"face\":{d},\"cmap\":{},\"requested\":[{s}],\"glyphs\":{d},\"outlines\":\"{t}\",\"hinting\":{},\"desubroutinize\":{},\"same_charstrings\":{}{s}{s}{s}{s}}}",
            .{ c.path, c.face, c.cmap, ids.written(), sub.glyph_count, font.outlines, c.hinting, c.desubroutinize, c.same_charstrings, if (c.variable) ",\"axes\":{" else "", axes.written(), if (c.variable) "}" else "", choice.written() },
        );
        const base = try arena.print("{s}/{s}", .{ scratch, c.name });
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}.font", .{base}), .data = out });
        // the web font packed for a browser, beside the font file it holds
        if (c.cmap) for ([_]fontsubset.Options.Flavor{ .woff2, .woff }) |flavor| {
            var packed_opts = opts;
            packed_opts.flavor = flavor;
            const packed_font = try fontsubset.subset(gpa, &font, &set, packed_opts);
            defer gpa.free(packed_font);
            try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}.{t}", .{ base, flavor }), .data = packed_font });
        };
        // and with the transform of `hmtx`, which is asked for
        if (c.cmap) {
            var packed_opts = opts;
            packed_opts.flavor = .woff2;
            packed_opts.woff2_hmtx = true;
            const packed_font = try fontsubset.subset(gpa, &font, &set, packed_opts);
            defer gpa.free(packed_font);
            try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}.hmtx.woff2", .{base}), .data = packed_font });
        }
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}.json", .{base}), .data = job });
        std.debug.print("{s}: {d} glyphs asked, {d} in the subset, {d} of {d} bytes\n", .{ c.name, set.glyphs().len, sub.glyph_count, out.len, bytes.len });
        try argv.append(arena, try arena.print("{s}.json", .{base}));
    }

    const env = try init.environ.createMap(arena);
    var child = std.process.spawn(io, .{ .argv = argv.items, .environ_map = &env, .stdin = .close }) catch |e| {
        std.debug.print("could not spawn python3 ({t}) -- the oracle needs it\n", .{e});
        return 1;
    };
    return switch (try child.wait(io)) {
        .exited => |code| code,
        else => 1,
    };
}
