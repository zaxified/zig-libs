// SPDX-License-Identifier: MIT

//! Tests of rotated text, paths with curves and gradients. The expected text
//! is written by hand from ISO 32000-1 (the operators of 8.5 and 9.4, the
//! shading and function dictionaries of 8.7.4 and 7.10); the control points
//! of the arcs are 4/3 tan(pi/8) = 0.5523 of a radius, worked out on paper.

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const tests = @import("tests.zig");

/// A page of 200 x 100 points drawn by `draw`; returns its content stream.
fn content(comptime draw: fn (*pdf.Document, *pdf.Page) anyerror!void) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    var p = try d.addPage(.{ .w = 200, .h = 100 });
    defer p.deinit();
    try draw(&d, &p);
    try p.end();
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    return f.page(testing.allocator, 0);
}

fn expectDrawn(comptime draw: fn (*pdf.Document, *pdf.Page) anyerror!void, want: []const u8) !void {
    const got = try content(draw);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "text turned: the matrix of a rotation (8.3.4) set with Tm (9.4.2)" {
    try expectDrawn(struct {
        fn draw(d: *pdf.Document, p: *pdf.Page) !void {
            const style: pdf.TextStyle = .{ .font = try d.addFont(tests.fixture, 0), .size = 12 };
            try p.textRotated(style, 10, 20, 90, "A");
            try p.textRotated(style, 10, 20, 30, "A");
            try p.textRotated(style, 10, 20, -45, "A");
            try p.textRotated(style, 10, 20, 180, "A");
            try p.textRotated(style, 10, 20, 0, "A");
            try p.textRotated(style, 10, 20, 360, "");
            try p.text(style, 10, 20, "A");
        }
    }.draw,
        \\0 g BT /F0 12 Tf 0 1 -1 0 10 80 Tm <0001> Tj ET
        \\0 g BT /F0 12 Tf 0.866 0.5 -0.5 0.866 10 80 Tm <0001> Tj ET
        \\0 g BT /F0 12 Tf 0.7071 -0.7071 0.7071 0.7071 10 80 Tm <0001> Tj ET
        \\0 g BT /F0 12 Tf -1 0 0 -1 10 80 Tm <0001> Tj ET
        \\0 g BT /F0 12 Tf 1 0 0 1 10 80 Tm <0001> Tj ET
        \\0 g BT /F0 12 Tf 10 80 Td <0001> Tj ET
        \\
    );
}

test "text turned: numbers that are none are refused" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const style: pdf.TextStyle = .{ .font = try d.addFont(tests.fixture, 0), .size = 12 };
    var p = try d.addPage(.a4);
    defer p.deinit();
    try testing.expectError(error.BadNumber, p.textRotated(style, 0, 0, std.math.nan(f64), "A"));
    try testing.expectError(error.BadNumber, p.textRotated(style, 0, 0, std.math.inf(f64), "A"));
    try testing.expectError(error.BadNumber, p.textRotated(style, 0, 0, 1.0000001e9, "A"));
    try testing.expectError(error.InvalidUtf8, p.textRotated(style, 0, 0, 5, "\xff"));
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
    try p.textRotated(style, 0, 0, 1e9, "A");
    try testing.expect(p.content.written().len > 0);
}

test "a path: m l c v y h, filled and stroked, y turned up (8.5.2, 8.5.3)" {
    const segs = [_]pdf.Segment{
        .{ .move = .{ .x = 10, .y = 20 } },
        .{ .line = .{ .x = 30, .y = 20 } },
        .{ .curve = .{ .c1 = .{ .x = 40, .y = 30 }, .c2 = .{ .x = 50, .y = 40 }, .to = .{ .x = 60, .y = 20 } } },
        .{ .curve_v = .{ .c2 = .{ .x = 70, .y = 10 }, .to = .{ .x = 80, .y = 20 } } },
        .{ .curve_y = .{ .c1 = .{ .x = 90, .y = 30 }, .to = .{ .x = 95, .y = 20 } } },
        .close,
    };
    const Run = struct {
        fn draw(_: *pdf.Document, p: *pdf.Page) !void {
            try p.path(&segs, .{ .fill = .{ .r = 255 }, .stroke = .{ .width = 1 } });
            try p.path(&segs[0..2].*, .{ .fill = .black, .even_odd = true });
            try p.path(&segs[0..2].*, .{ .fill = .black, .stroke = .{ .color = .{ .b = 255 } }, .even_odd = true });
            try p.path(&segs[0..2].*, .{ .stroke = .{ .dash = .{ 3, 1 } } });
            try p.path(&segs, .{}); // paints nothing
            try p.path(&.{}, .{ .fill = .black });
        }
    };
    try expectDrawn(Run.draw,
        \\1 0 0 rg 0 G 1 w 10 80 m 30 80 l 40 70 50 60 60 80 c 70 90 80 80 v 90 70 95 80 y h B
        \\0 g 10 80 m 30 80 l f*
        \\0 g 0 0 1 RG 0.5 w 10 80 m 30 80 l B*
        \\0 G 0.5 w [3 1 ] 0 d 10 80 m 30 80 l S
        \\[] 0 d
        \\
    );
}

test "a path that does not begin with a move, or has a bad number, is refused" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    const nan = std.math.nan(f64);
    const pt: pdf.Point = .{ .x = 1, .y = 1 };
    const bad: pdf.Point = .{ .x = 1, .y = nan };
    const bad_x: pdf.Point = .{ .x = nan, .y = 1 };
    const style: pdf.PathStyle = .{ .fill = .black, .stroke = .{} };
    try testing.expectError(error.BadPath, p.path(&.{.{ .line = pt }}, style));
    try testing.expectError(error.BadPath, p.path(&.{.close}, style));
    try testing.expectError(error.BadPath, p.pushClipPath(&.{.{ .line = pt }}, false));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .line = bad } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .line = bad_x } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{.{ .move = bad_x }}, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve = .{ .c1 = pt, .c2 = bad, .to = pt } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve = .{ .c1 = bad, .c2 = pt, .to = pt } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve = .{ .c1 = pt, .c2 = pt, .to = bad } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve_v = .{ .c2 = bad, .to = pt } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve_v = .{ .c2 = pt, .to = bad } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve_y = .{ .c1 = bad, .to = pt } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{ .{ .move = pt }, .{ .curve_y = .{ .c1 = pt, .to = bad } } }, style));
    try testing.expectError(error.BadNumber, p.path(&.{.{ .move = pt }}, .{ .stroke = .{ .width = -1 } }));
    try testing.expectError(error.BadNumber, p.pushClipPath(&.{.{ .move = bad }}, false));
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
    try testing.expectEqual(@as(u32, 0), p.clips);
}

test "a clip along a path: W n, W* n, closed by popClip" {
    try expectDrawn(struct {
        fn draw(_: *pdf.Document, p: *pdf.Page) !void {
            const tri = [_]pdf.Segment{ .{ .move = .{ .x = 10, .y = 10 } }, .{ .line = .{ .x = 50, .y = 10 } }, .{ .line = .{ .x = 30, .y = 40 } }, .close };
            try p.pushClipPath(&tri, false);
            try p.fillRect(.{ .x = 0, .y = 0, .w = 200, .h = 100 }, .black);
            try p.popClip();
            try p.pushClipPath(&tri, true);
            try p.pushClipPath(&.{}, true); // nothing to clip by: no change
            try p.popClip();
        }
    }.draw,
        \\q 10 90 m 50 90 l 30 60 l h W n
        \\0 g 0 0 200 100 re f
        \\Q
        \\q 10 90 m 50 90 l 30 60 l h W* n
        \\Q
        \\
    );
}

test "an ellipse is four curves, 4/3 tan(pi/8) of a radius out" {
    try expectDrawn(struct {
        fn draw(_: *pdf.Document, p: *pdf.Page) !void {
            // centre (30, 30), radii 20 and 10
            try p.ellipse(.{ .x = 10, .y = 20, .w = 40, .h = 20 }, .{ .fill = .black });
            // a negative size is the same ellipse
            try p.ellipse(.{ .x = 50, .y = 40, .w = -40, .h = -20 }, .{ .stroke = .{} });
        }
    }.draw,
        \\0 g 50 70 m 50 75.5228 41.0457 80 30 80 c 18.9543 80 10 75.5228 10 70 c 10 64.4772 18.9543 60 30 60 c 41.0457 60 50 64.4772 50 70 c h f
        \\0 G 0.5 w 50 70 m 50 75.5228 41.0457 80 30 80 c 18.9543 80 10 75.5228 10 70 c 10 64.4772 18.9543 60 30 60 c 41.0457 60 50 64.4772 50 70 c h S
        \\
    );
}

test "an arc: counterclockwise as seen, pieces of at most a quarter" {
    try expectDrawn(struct {
        fn draw(_: *pdf.Document, p: *pdf.Page) !void {
            const s: pdf.PathStyle = .{ .stroke = .{} };
            try p.arc(50, 50, 10, 10, 0, 90, s); // from the right up to the top
            try p.arc(50, 50, 10, 10, 0, -90, s); // from the right down to the bottom
            try p.arc(50, 50, 10, 10, 0, 135, s); // 2 pieces, ends at 135 degrees
            try p.arc(50, 50, 10, 10, 0, 90.5, s); // 2 pieces
            try p.arc(50, 50, 10, 10, 0, 360, s); // 4 pieces
            try p.arc(50, 50, 0, 10, 0, 90, s); // a radius of nothing is a line
            try p.arc(50, 50, 10, 0, 0, 90, s);
            try p.arc(50, 50, 10, 10, 90, -90, s); // from the top round to the right
            try p.arc(50, 50, 10, 10, 180, 90, s); // from the left down to the bottom
        }
    }.draw,
        \\0 G 0.5 w 60 50 m 60 55.5228 55.5228 60 50 60 c S
        \\0 G 0.5 w 60 50 m 60 44.4772 55.5228 40 50 40 c S
        \\0 G 0.5 w 60 50 m 60 54.0446 57.5636 57.691 53.8268 59.2388 c 50.0901 60.7866 45.7889 59.931 42.9289 57.0711 c S
        \\0 G 0.5 w 60 50 m 60 52.6673 58.9344 55.224 57.0401 57.1019 c 55.1459 58.9797 52.5799 60.0229 49.9127 59.9996 c S
        \\0 G 0.5 w 60 50 m 60 55.5228 55.5228 60 50 60 c 44.4772 60 40 55.5228 40 50 c 40 44.4772 44.4772 40 50 40 c 55.5228 40 60 44.4772 60 50 c S
        \\0 G 0.5 w 50 50 m 50 55.5228 50 60 50 60 c S
        \\0 G 0.5 w 60 50 m 60 50 55.5228 50 50 50 c S
        \\0 G 0.5 w 50 60 m 55.5228 60 60 55.5228 60 50 c S
        \\0 G 0.5 w 40 50 m 40 44.4772 44.4772 40 50 40 c S
        \\
    );
}

test "arcs of no angle, more than a turn or a negative radius are refused" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    const s: pdf.PathStyle = .{ .stroke = .{} };
    try testing.expectError(error.BadPath, p.arc(0, 0, 1, 1, 0, 0, s));
    try testing.expectError(error.BadPath, p.arc(0, 0, 1, 1, 0, 360.5, s));
    try testing.expectError(error.BadPath, p.arc(0, 0, 1, 1, 0, -361, s));
    try testing.expectError(error.BadPath, p.arc(0, 0, -1, 1, 0, 90, s));
    try testing.expectError(error.BadPath, p.arc(0, 0, 1, -1, 0, 90, s));
    try testing.expectError(error.BadNumber, p.arc(std.math.nan(f64), 0, 1, 1, 0, 90, s));
    try testing.expectError(error.BadNumber, p.arc(0, 0, 1, 1, std.math.inf(f64), 90, s));
    try testing.expectError(error.BadNumber, p.arc(0, 0, 1, 1, 0, std.math.nan(f64), s));
    try testing.expectError(error.BadNumber, p.arc(0, 0, 1, 1, 0, 90, .{ .stroke = .{ .width = -1 } }));
    try testing.expectError(error.BadNumber, p.ellipse(.{ .x = 0, .y = 0, .w = 1, .h = std.math.nan(f64) }, s));
    try testing.expectError(error.BadNumber, p.ellipse(.{ .x = -1e9, .y = 0, .w = 1.5e9, .h = 1 }, s)); // its points are inside
    try testing.expectError(error.BadPath, p.roundedRect(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, -1, s));
    try testing.expectError(error.BadNumber, p.roundedRect(.{ .x = 0, .y = 0, .w = 1, .h = 1 }, std.math.nan(f64), s));
    try testing.expectError(error.BadNumber, p.roundedRect(.{ .x = 0, .y = 0, .w = std.math.nan(f64), .h = 1 }, 1, s));
    // a size past the limit, though the corners it makes are inside
    try testing.expectError(error.BadNumber, p.roundedRect(.{ .x = -1e9, .y = 0, .w = 1.5e9, .h = 1 }, 1, s));
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
}

test "a rounded rectangle: four edges and four corner curves" {
    try expectDrawn(struct {
        fn draw(_: *pdf.Document, p: *pdf.Page) !void {
            try p.roundedRect(.{ .x = 10, .y = 10, .w = 60, .h = 40 }, 5, .{ .fill = .black });
            // no radius: a rectangle; too large a one: cut to half the short side
            try p.roundedRect(.{ .x = 10, .y = 10, .w = 60, .h = 40 }, 0, .{ .fill = .black });
            try p.roundedRect(.{ .x = 10, .y = 10, .w = 60, .h = 40 }, 1000, .{ .stroke = .{} });
            // a negative size is the same rectangle
            try p.roundedRect(.{ .x = 70, .y = 50, .w = -60, .h = -40 }, 0, .{ .fill = .black });
            // the shorter side is the width here
            try p.roundedRect(.{ .x = 10, .y = 10, .w = 40, .h = 60 }, 1000, .{ .fill = .black });
        }
    }.draw,
        \\0 g 15 90 m 65 90 l 67.7614 90 70 87.7614 70 85 c 70 55 l 70 52.2386 67.7614 50 65 50 c 15 50 l 12.2386 50 10 52.2386 10 55 c 10 85 l 10 87.7614 12.2386 90 15 90 c h f
        \\0 g 10 90 m 70 90 l 70 50 l 10 50 l 10 90 l h f
        \\0 G 0.5 w 30 90 m 50 90 l 61.0457 90 70 81.0457 70 70 c 70 70 l 70 58.9543 61.0457 50 50 50 c 30 50 l 18.9543 50 10 58.9543 10 70 c 10 70 l 10 81.0457 18.9543 90 30 90 c h S
        \\0 g 10 90 m 70 90 l 70 50 l 10 50 l 10 90 l h f
        \\0 g 30 90 m 30 90 l 41.0457 90 50 81.0457 50 70 c 50 50 l 50 38.9543 41.0457 30 30 30 c 30 30 l 18.9543 30 10 38.9543 10 50 c 10 70 l 10 81.0457 18.9543 90 30 90 c h f
        \\
    );
}

const red: pdf.Color = .{ .r = 255 };
const green: pdf.Color = .{ .g = 255 };
const blue: pdf.Color = .{ .b = 255 };

fn objectOf(f: tests.File, needle: []const u8) ?usize {
    for (1..f.offsets.len) |id| {
        if (f.offsets[id] != 0 and std.mem.startsWith(u8, f.object(id), needle)) return id;
    }
    return null;
}

test "axial shadings: type 2 for two stops, type 3 stitching for more (8.7.4.5.3, 7.10)" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    const a = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 100, .y1 = 0, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } } });
    const b = try d.addAxialShading(.{
        .x0 = 10.5,
        .y0 = 20,
        .x1 = 10.5,
        .y1 = 80,
        .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.25, .color = green }, .{ .offset = 1, .color = .gray(51) } },
        .extend_start = false,
    });
    const c = try d.addAxialShading(.{
        .x0 = 0,
        .y0 = 0,
        .x1 = 1,
        .y1 = 1,
        .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.25, .color = green }, .{ .offset = 0.5, .color = blue }, .{ .offset = 1, .color = red } },
        .extend_end = false,
    });
    try testing.expectEqual(@as(u32, 0), @backingInt(a));
    try testing.expectEqual(@as(u32, 1), @backingInt(b));
    try testing.expectEqual(@as(u32, 2), @backingInt(c));
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings(
        "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> /Extend [true true] >>",
        f.object(5),
    );
    try testing.expectEqualStrings(
        "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [10.5 20 10.5 80] /Function << /FunctionType 3 /Domain [0 1] /Functions [" ++
            "<< /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 1 0] /N 1 >> " ++
            "<< /FunctionType 2 /Domain [0 1] /C0 [0 1 0] /C1 [0.2 0.2 0.2] /N 1 >>] /Bounds [0.25] /Encode [0 1 0 1] >> /Extend [false true] >>",
        f.object(6),
    );
    try testing.expectEqualStrings(
        "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 1 1] /Function << /FunctionType 3 /Domain [0 1] /Functions [" ++
            "<< /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 1 0] /N 1 >> " ++
            "<< /FunctionType 2 /Domain [0 1] /C0 [0 1 0] /C1 [0 0 1] /N 1 >> " ++
            "<< /FunctionType 2 /Domain [0 1] /C0 [0 0 1] /C1 [1 0 0] /N 1 >>] /Bounds [0.25 0.5] /Encode [0 1 0 1 0 1] >> /Extend [true false] >>",
        f.object(7),
    );
    try testing.expectEqualStrings("<< /Font << >> /XObject << >> /Shading << /Sh0 5 0 R /Sh1 6 0 R /Sh2 7 0 R >> >>", f.object(3));
}

test "a radial shading: type 3, circles (8.7.4.5.4)" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    const first = try d.addRadialShading(.{
        .x0 = 50,
        .y0 = 50,
        .r0 = 0,
        .x1 = 60,
        .y1 = 55.5,
        .r1 = 40,
        .stops = &.{ .{ .offset = 0, .color = .white }, .{ .offset = 1, .color = .black } },
        .extend_start = false,
        .extend_end = false,
    });
    const second = try d.addRadialShading(.{ .x0 = 1, .y0 = 1, .r0 = 5, .x1 = 1, .y1 = 1, .r1 = 0, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } } });
    const third = try d.addRadialShading(.{ .x0 = 1, .y0 = 1, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = 5, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } }, .extend_start = false });
    const fourth = try d.addRadialShading(.{ .x0 = 1, .y0 = 1, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = 5, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } }, .extend_end = false });
    try testing.expectEqual([4]u32{ 0, 1, 2, 3 }, [4]u32{ @backingInt(first), @backingInt(second), @backingInt(third), @backingInt(fourth) });
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings(
        "<< /ShadingType 3 /ColorSpace /DeviceRGB /Coords [50 50 0 60 55.5 40] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 1 1] /C1 [0 0 0] /N 1 >> /Extend [false false] >>",
        f.object(5),
    );
    try testing.expectEqualStrings(
        "<< /ShadingType 3 /ColorSpace /DeviceRGB /Coords [1 1 5 1 1 0] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> /Extend [true true] >>",
        f.object(6),
    );
    try testing.expect(std.mem.endsWith(u8, f.object(7), "/N 1 >> /Extend [false true] >>"));
    try testing.expect(std.mem.endsWith(u8, f.object(8), "/N 1 >> /Extend [true false] >>"));
    try testing.expect(objectOf(f, "<< /ShadingType 3") == 5);
}

test "painting a shading: sh in the page turned y down, alone or inside a rectangle" {
    try expectDrawn(struct {
        fn draw(d: *pdf.Document, p: *pdf.Page) !void {
            const s = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 100, .y1 = 0, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } } });
            try p.shade(s);
            try p.fillShading(.{ .x = 10, .y = 20, .w = 30, .h = 40 }, s);
            try testing.expectError(error.BadNumber, p.fillShading(.{ .x = 10, .y = std.math.nan(f64), .w = 30, .h = 40 }, s));
        }
    }.draw,
        \\q 1 0 0 -1 0 100 cm /Sh0 sh Q
        \\q 10 40 30 40 re W n q 1 0 0 -1 0 100 cm /Sh0 sh Q
        \\Q
        \\
    );
}

test "shadings that cannot be drawn are refused and leave the document as it was" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const objects = d.offsets.items.len;
    const nan = std.math.nan(f64);
    const two = [_]pdf.Stop{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } };
    const bad_stops = [_][]const pdf.Stop{
        &.{},
        two[0..1],
        &.{ .{ .offset = 0.1, .color = red }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.9, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 0, .color = green }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = green }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.6, .color = green }, .{ .offset = 0.5, .color = green }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.00004, .color = green }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = nan, .color = green }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = nan, .color = red }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = nan, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 1.5, .color = blue } },
    };
    for (bad_stops) |stops| {
        try testing.expectError(error.BadShading, d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 1, .y1 = 0, .stops = stops }));
        try testing.expectError(error.BadShading, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 1, .x1 = 0, .y1 = 0, .r1 = 2, .stops = stops }));
    }
    // two stops 0.0001 apart are fine
    const close = [_]pdf.Stop{ .{ .offset = 0, .color = red }, .{ .offset = 0.9999, .color = green }, .{ .offset = 1, .color = blue } };
    _ = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 1, .y1 = 0, .stops = &close });
    try testing.expectEqual(objects + 1, d.offsets.items.len);
    d.offsets.shrinkRetainingCapacity(objects);
    d.shadings.clearRetainingCapacity();

    try testing.expectError(error.BadShading, d.addAxialShading(.{ .x0 = 3, .y0 = 4, .x1 = 3, .y1 = 4, .stops = &two }));
    try testing.expectError(error.BadShading, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = -1, .stops = &two }));
    try testing.expectError(error.BadShading, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = -1, .x1 = 1, .y1 = 1, .r1 = 1, .stops = &two }));
    try testing.expectError(error.BadShading, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = 0, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addAxialShading(.{ .x0 = nan, .y0 = 0, .x1 = 1, .y1 = 0, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addAxialShading(.{ .x0 = 0, .y0 = nan, .x1 = 1, .y1 = 0, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = nan, .y1 = 0, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 1, .y1 = nan, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addRadialShading(.{ .x0 = nan, .y0 = 0, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = 1, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addRadialShading(.{ .x0 = 0, .y0 = nan, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = 1, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = nan, .x1 = 1, .y1 = 1, .r1 = 1, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 0, .x1 = nan, .y1 = 1, .r1 = 1, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 0, .x1 = 1, .y1 = nan, .r1 = 1, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 0, .x1 = 1, .y1 = 1, .r1 = nan, .stops = &two }));
    try testing.expectEqual(objects, d.offsets.items.len);
    try testing.expectEqual(@as(usize, 0), d.shadings.items.len);
}

test "a document with gradients and curves in every allocation failure" {
    const Run = struct {
        fn draw(gpa: std.mem.Allocator, w: *std.Io.Writer) !void {
            var d: pdf.Document = try .init(gpa, w, .{});
            defer d.deinit();
            const font = try d.addFont(tests.fixture, 0);
            const s = try d.addAxialShading(.{ .x0 = 0, .y0 = 0, .x1 = 1, .y1 = 1, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } } });
            _ = try d.addRadialShading(.{ .x0 = 0, .y0 = 0, .r0 = 1, .x1 = 1, .y1 = 1, .r1 = 2, .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.5, .color = green }, .{ .offset = 1, .color = blue } } });
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.textRotated(.{ .font = font, .size = 10 }, 0, 0, 33, "A");
            try p.ellipse(.{ .x = 0, .y = 0, .w = 10, .h = 10 }, .{ .fill = .black });
            try p.shade(s);
            try p.end();
            try d.finish();
        }
        fn run(gpa: std.mem.Allocator) !void {
            var out: std.Io.Writer.Discarding = .init(&.{});
            draw(gpa, &out.writer) catch |err| return if (err == error.WriteFailed) error.OutOfMemory else err;
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{});
}

/// The text of the function stream of the first sweep shading (stored raw: no compression in these tests).
fn sweepCode(f: tests.File) []const u8 {
    const data = f.bytes[f.offsets[objectOf(f, "<< /ShadingType 1").? - 1]..];
    const at = std.mem.find(u8, data, "\nstream\n").? + 8;
    return data[at..std.mem.find(u8, data, "\nendstream").?];
}

test "a sweep shading: a type 1 shading over its area with a type 4 function (7.10.5)" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    const id = try d.addSweepShading(.{
        .cx = 50,
        .cy = 60,
        .start_angle = 90,
        .end_angle = 270,
        .area = .{ .x = 10, .y = 20, .w = 100, .h = 200 },
        .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } },
    });
    try testing.expectEqual(@as(u32, 0), @backingInt(id));
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.shade(id);
    try p.end();
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    const sh = objectOf(f, "<< /ShadingType 1").?;
    try testing.expectEqualStrings(
        "<< /ShadingType 1 /ColorSpace /DeviceRGB /Domain [10 110 20 220] /Function 5 0 R >>",
        f.object(sh),
    );
    try testing.expectEqual(@as(usize, 5), sh - 1);
    // the domain of the function is the shading's, its range three colours
    try testing.expect(std.mem.startsWith(u8, f.object(sh - 1), "<< /FunctionType 4 /Domain [10 110 20 220] /Range [0 1 0 1 0 1] /Length "));
    // x y -> the angle counterclockwise about (50, 60), minus the start angle (90), into 0..360,
    // over the span (180); then blue-red by that fraction
    try testing.expectEqualStrings(
        "{ 60 sub neg exch 50 sub atan 90 sub dup 360 div floor 360 mul sub 180 div\n" ++
            "dup 1 lt { 0 sub 1 div dup -1 mul 1 add exch dup 0 mul 0 add exch 1 mul 0 add } {\n" ++
            "pop 0 0 1 } ifelse }",
        sweepCode(f),
    );
}

test "a sweep shading: one ifelse per pair of stops, each blending between its two colours" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    _ = try d.addSweepShading(.{
        .cx = 0,
        .cy = 0,
        .area = .{ .x = -5, .y = -5, .w = 10, .h = 10 },
        .stops = &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.25, .color = green }, .{ .offset = 1, .color = blue } },
    });
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expectEqualStrings(
        "{ 0 sub neg exch 0 sub atan 0 sub dup 360 div floor 360 mul sub 360 div\n" ++
            "dup 0.25 lt { 0 sub 0.25 div dup -1 mul 1 add exch dup 1 mul 0 add exch 0 mul 0 add } {\n" ++
            "dup 1 lt { 0.25 sub 0.75 div dup 0 mul 0 add exch dup -1 mul 1 add exch 1 mul 0 add } {\n" ++
            "pop 0 0 1 } ifelse } ifelse }",
        sweepCode(f),
    );
    try testing.expect(std.mem.startsWith(u8, f.object(objectOf(f, "<< /ShadingType 1").?), "<< /ShadingType 1 /ColorSpace /DeviceRGB /Domain [-5 5 -5 5]"));
}

test "a sweep shading: the start angle moves the cut, a shorter span stretches the stops" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{ .compress = false });
    defer d.deinit();
    const two = [_]pdf.Stop{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } };
    _ = try d.addSweepShading(.{ .cx = 1, .cy = 2, .start_angle = -30.5, .end_angle = 89.5, .area = .{ .x = 0, .y = 0, .w = 1, .h = 1 }, .stops = &two });
    // no end angle: one full turn from the start, whatever the start is
    _ = try d.addSweepShading(.{ .cx = 1, .cy = 2, .start_angle = 90, .area = .{ .x = 0, .y = 0, .w = 1, .h = 1 }, .stops = &two });
    try d.finish();
    const f: tests.File = try .read(testing.allocator, out.written());
    defer f.deinit(testing.allocator);
    try testing.expect(std.mem.startsWith(u8, sweepCode(f), "{ 2 sub neg exch 1 sub atan -30.5 sub dup 360 div floor 360 mul sub 120 div\n"));
    const second = f.bytes[f.offsets[objectOf(f, "<< /ShadingType 1 /ColorSpace /DeviceRGB /Domain [0 1 0 1] /Function 7").? - 1]..];
    try testing.expect(std.mem.find(u8, second, "atan 90 sub dup 360 div floor 360 mul sub 360 div\n") != null);
}

test "sweep shadings that cannot be drawn are refused and leave the document as it was" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const objects = d.offsets.items.len;
    const nan = std.math.nan(f64);
    const inf = std.math.inf(f64);
    const two = [_]pdf.Stop{ .{ .offset = 0, .color = red }, .{ .offset = 1, .color = blue } };
    const area: pdf.Rect = .{ .x = 0, .y = 0, .w = 10, .h = 10 };
    const bad_stops = [_][]const pdf.Stop{
        &.{},
        two[0..1],
        &.{ .{ .offset = 0.1, .color = red }, .{ .offset = 1, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = 0.9, .color = blue } },
        &.{ .{ .offset = 0, .color = red }, .{ .offset = nan, .color = green }, .{ .offset = 1, .color = blue } },
    };
    for (bad_stops) |stops| try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = area, .stops = stops }));
    // 98 stops, well apart, are one too many; 97 are fine
    var many: [98]pdf.Stop = undefined;
    for (&many, 0..) |*s, i| s.* = .{ .offset = @as(f64, @floatFromInt(i)) / 97, .color = red };
    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = area, .stops = &many }));
    var ok: [97]pdf.Stop = undefined;
    for (&ok, 0..) |*s, i| s.* = .{ .offset = @as(f64, @floatFromInt(i)) / 96, .color = red };
    _ = try d.addSweepShading(.{ .cx = 0, .cy = 0, .area = area, .stops = &ok });
    d.offsets.shrinkRetainingCapacity(objects);
    d.shadings.clearRetainingCapacity();

    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .start_angle = 10, .end_angle = 10, .area = area, .stops = &two }));
    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .start_angle = 10, .end_angle = 5, .area = area, .stops = &two }));
    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .start_angle = 0, .end_angle = 361, .area = area, .stops = &two }));
    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = .{ .x = 0, .y = 0, .w = 0, .h = 10 }, .stops = &two }));
    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = .{ .x = 0, .y = 0, .w = 10, .h = -1 }, .stops = &two }));
    try testing.expectError(error.BadShading, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = .{ .x = 0, .y = 0, .w = 10, .h = 0 }, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addSweepShading(.{ .cx = nan, .cy = 0, .area = area, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addSweepShading(.{ .cx = 0, .cy = inf, .area = area, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addSweepShading(.{ .cx = 0, .cy = 0, .start_angle = nan, .area = area, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addSweepShading(.{ .cx = 0, .cy = 0, .end_angle = nan, .area = area, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = .{ .x = nan, .y = 0, .w = 10, .h = 10 }, .stops = &two }));
    try testing.expectError(error.BadNumber, d.addSweepShading(.{ .cx = 0, .cy = 0, .area = .{ .x = 0, .y = 0, .w = inf, .h = 10 }, .stops = &two }));
    try testing.expectEqual(objects, d.offsets.items.len);
    try testing.expectEqual(@as(usize, 0), d.shadings.items.len);
}
