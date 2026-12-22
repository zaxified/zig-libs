// SPDX-License-Identifier: MIT

//! No-panic sweep: what a caller can pass or call that used to index out of
//! bounds, overflow or reach an `assert` is an error.

const std = @import("std");
const testing = std.testing;
const pdf = @import("root.zig");
const tests = @import("tests.zig");

const box: pdf.Rect = .{ .x = 10, .y = 10, .w = 20, .h = 20 };

test "sweep: a pattern matrix whose product with the cell passes the number range is refused" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    try testing.expectError(error.BadNumber, d.beginPattern(.{ .width = 10, .height = 1e9, .matrix = .{ .c = 1e9 } }));
    try testing.expectError(error.BadNumber, d.beginPattern(.{ .width = 10, .height = 1e9, .matrix = .{ .d = 1e9 } }));
    // within the range it is still taken, and writes
    var t = try d.beginPattern(.{ .width = 10, .height = 1000, .matrix = .{ .c = 1000, .d = 1000 } });
    defer t.deinit();
    try t.page.fillRect(box, .black);
    const id = try t.finish();
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.fillPattern(box, id);
    try p.end();
    try d.finish();
}

test "sweep: an id that is not the document's is an error, on a page and in a tile" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    const font: pdf.FontId = @fromBackingInt(0);
    const image: pdf.ImageId = @fromBackingInt(0);
    const shading: pdf.ShadingId = @fromBackingInt(7);
    var p = try d.addPage(.a4);
    defer p.deinit();
    try testing.expectError(error.BadFont, p.text(.{ .font = font, .size = 10 }, 0, 0, "a"));
    try testing.expectError(error.BadFont, d.fontInfo(font));
    try testing.expectError(error.BadFont, d.textWidth(.{ .font = font, .size = 10 }, "a"));
    try testing.expectError(error.BadImage, p.image(image, box));
    try testing.expectError(error.BadShading, p.shade(shading));
    try testing.expectError(error.BadShading, p.fillShading(box, shading));
    // the first id past the list, not only one far past it
    try testing.expectError(error.BadShading, p.shade(@fromBackingInt(0)));
    var t = try d.beginPattern(.{ .width = 10, .height = 10 });
    defer t.deinit();
    try testing.expectError(error.BadImage, t.page.image(image, box));
    try testing.expectError(error.BadShading, t.page.fillShading(box, shading));
    try testing.expectEqual(@as(usize, 0), p.content.written().len);
    try testing.expectEqual(@as(usize, 0), t.page.content.written().len);
}

test "sweep: a page ends once and a document finishes once" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    var p = try d.addPage(.a4);
    defer p.deinit();
    try p.end();
    try testing.expectError(error.Finished, p.end());
    try d.finish();
    const len = out.written().len;
    try testing.expectError(error.Finished, d.finish());
    try testing.expectEqual(len, out.written().len);
    const f = try tests.File.read(testing.allocator, out.written());
    f.deinit(testing.allocator);
}

test "sweep: a tile's page given to Page.deinit does nothing" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var d: pdf.Document = try .init(testing.allocator, &out.writer, .{});
    defer d.deinit();
    var t = try d.beginPattern(.{ .width = 10, .height = 10 });
    defer t.deinit();
    try t.page.fillRect(box, .black);
    t.page.deinit();
    _ = try t.finish();
}
