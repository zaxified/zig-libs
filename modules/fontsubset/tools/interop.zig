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
};

const fixtures = [_]Case{
    .{ .name = "cff-plain", .path = testdata ++ "fixture_cff.otf", .text = "DCBA 😀" },
    .{ .name = "cff-web", .path = testdata ++ "fixture_cff.otf", .text = "ABD😀", .cmap = true },
    .{ .name = "cff-kept-subrs", .path = testdata ++ "fixture_cff.otf", .text = "FA´", .cmap = true },
    .{ .name = "cid-two-fds", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e09}\u{4e04}\u{4e05}\u{4e0a}" },
    .{ .name = "cid-all", .path = testdata ++ "fixture_cid.otf", .text = "\u{4e0b}\u{4e0a}\u{4e09}\u{4e08}\u{4e07}\u{4e06}\u{4e05}\u{4e04}\u{4e03}\u{4e02}\u{4e01}", .cmap = true },
    .{ .name = "ttf-web", .path = testdata ++ "fixture.ttf", .text = "AÁǺ½x😀\u{2201}", .cmap = true },
    .{ .name = "layout-web", .path = testdata ++ "fixture_layout.ttf", .text = "fi VAT A\u{301}e\u{323} \u{628}1", .cmap = true },
    .{ .name = "layout-pdf", .path = testdata ++ "fixture_layout.ttf", .text = "fi VAT" },
};

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cases: std.ArrayList(Case) = .empty;
    try cases.appendSlice(arena, &fixtures);
    var args = init.args.iterate();
    _ = args.skip();
    var n: usize = 0;
    while (args.next()) |a| : (n += 1) {
        // path[:face]
        const colon = std.mem.findScalarLast(u8, a, ':');
        const path, const face = if (colon) |c| .{ a[0..c], try std.fmt.parseInt(u32, a[c + 1 ..], 10) } else .{ a, 0 };
        for ([_]bool{ false, true }) |web| try cases.append(arena, .{
            .name = try arena.print("font{d}-{s}", .{ n, if (web) "web" else "pdf" }),
            .path = path,
            .face = face,
            .text = sample,
            .cmap = web,
        });
    }

    const cwd = std.Io.Dir.cwd();
    cwd.createDirPath(io, scratch) catch {};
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
        const out = try fontsubset.subset(gpa, &font, &set, .{ .cmap = c.cmap, .hinting = true });
        defer gpa.free(out);
        // the order of the subset as the font's own ids, behind it any components
        const sub: fontsubset.Font = try .parse(out, 0);
        var ids: std.Io.Writer.Allocating = .init(arena);
        for (set.glyphs(), 0..) |g, i| try ids.writer.print("{s}{d}", .{ if (i == 0) "" else ",", g });
        const job = try arena.print(
            "{{\"source\":\"{s}\",\"face\":{d},\"cmap\":{},\"requested\":[{s}],\"glyphs\":{d},\"outlines\":\"{t}\"}}",
            .{ c.path, c.face, c.cmap, ids.written(), sub.glyph_count, font.outlines },
        );
        const base = try arena.print("{s}/{s}", .{ scratch, c.name });
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}.font", .{base}), .data = out });
        // the web font packed for a browser, beside the font file it holds
        if (c.cmap) for ([_]fontsubset.Options.Flavor{ .woff2, .woff }) |flavor| {
            const packed_font = try fontsubset.subset(gpa, &font, &set, .{ .cmap = true, .hinting = true, .flavor = flavor });
            defer gpa.free(packed_font);
            try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}.{t}", .{ base, flavor }), .data = packed_font });
        };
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
