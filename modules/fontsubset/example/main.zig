// SPDX-License-Identifier: MIT

//! What a PDF writer does with `fontsubset`: a line of text is measured and
//! written as glyph ids of a subset that does not exist yet, then the subset
//! of exactly those glyphs is made.
//!
//!     example [font.ttf] [text]
//!
//! Without a font it only checks the parts that need none. Built by
//! `zig build check-examples` against the published module.

const std = @import("std");
const fontsubset = @import("fontsubset");

/// A check that survives every optimize mode (an `assert` does not).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.skip();
    const path = args.next() orelse {
        std.debug.print("usage: example <font.ttf> [text]\n", .{});
        return check(gpa);
    };
    const text = args.next() orelse "Příliš žluťoučký kůň";
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, path, gpa, .limited(64 << 20));
    defer gpa.free(bytes);
    try run(gpa, bytes, text);
}

fn check(gpa: std.mem.Allocator) !void {
    if (fontsubset.Font.parse("%PDF-1.7", 0)) |_| must(false, @src()) else |err| must(err == error.NotAFont, @src());
    var set: fontsubset.GlyphSet = try .init(gpa);
    defer set.deinit(gpa);
    must(try set.add(gpa, 41) == 1, @src()); // the first glyph used is 1 in the subset
    must(try set.add(gpa, 7) == 2, @src());
    must(try set.add(gpa, 41) == 1, @src());
}

fn run(gpa: std.mem.Allocator, bytes: []const u8, text: []const u8) !void {
    const font: fontsubset.Font = try .parse(bytes, 0);
    var name: [63]u8 = undefined;
    std.debug.print("font:   {s}, {d} glyphs, weight {d}\n", .{ font.postscriptName(&name) orelse "?", font.glyph_count, font.weight });

    var used: fontsubset.GlyphSet = try .init(gpa);
    defer used.deinit(gpa);
    var width: u32 = 0;
    std.debug.print("text:   <", .{});
    var it = (try std.unicode.Utf8View.init(text)).iterator();
    while (it.nextCodepoint()) |cp| {
        const gid = font.glyph(cp) orelse 0;
        width += font.advanceMille(gid);
        std.debug.print("{x:0>4}", .{try used.add(gpa, gid)});
    }
    std.debug.print(">\nwidth:  {d}/1000 em\n", .{width});

    const small = try fontsubset.subset(gpa, &font, &used, .{ .hinting = false });
    defer gpa.free(small);
    std.debug.print("subset: {d} of {d} bytes\n", .{ small.len, bytes.len });
    must((try fontsubset.Font.parse(small, 0)).glyph_count >= used.glyphs().len, @src());
}
