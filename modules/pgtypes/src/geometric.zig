// SPDX-License-Identifier: MIT

//! Codecs of the geometric built-in types: point, line, lseg, box, path,
//! polygon and circle.
//!
//! Same shape as `scalar.zig`: every type is a namespace with
//! `decodeBinary`, `decodeText` (the server's text OUTPUT form only),
//! `encodeBinary` and `formatText`. Every coordinate is a float8 on the wire
//! and prints with the float8 text layout (`1e+300`, `-0`, `NaN`).
//! `path` and `polygon` decode into a slice allocated from `gpa`.

const std = @import("std");
const scalar = @import("scalar.zig");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;

pub const Error = scalar.Error;

const f8 = scalar.float8;

pub const Point = struct { x: f64, y: f64 };
pub const Line = struct { a: f64, b: f64, c: f64 };
pub const Lseg = struct { p1: Point, p2: Point };
/// `high` is the upper right corner, `low` the lower left one, in the order
/// the server prints and sends them.
pub const Box = struct { high: Point, low: Point };
pub const Path = struct { closed: bool, points: []const Point };
pub const Polygon = struct { points: []const Point };
pub const Circle = struct { center: Point, radius: f64 };

// ── helpers ─────────────────────────────────────────────────────────────────

fn readF(b: []const u8) f64 {
    return f8.decodeBinary(b[0..8]) catch unreachable;
}

/// The server's geometric tolerance for zero.
fn fpZero(x: f64) bool {
    return @abs(x) <= 1.0e-6;
}

fn readPoint(b: []const u8) Point {
    return .{ .x = readF(b[0..8]), .y = readF(b[8..16]) };
}

fn writePoint(w: *Writer, p: Point) Writer.Error!void {
    try f8.encodeBinary(w, p.x);
    try f8.encodeBinary(w, p.y);
}

fn formatPoint(w: *Writer, p: Point) Writer.Error!void {
    try w.writeByte('(');
    try f8.formatText(w, p.x);
    try w.writeByte(',');
    try f8.formatText(w, p.y);
    try w.writeByte(')');
}

/// A cursor over the text of a value in the output form.
const Cursor = struct {
    s: []const u8,
    i: usize = 0,

    fn eat(c: *Cursor, ch: u8) Error!void {
        if (c.i >= c.s.len or c.s[c.i] != ch) return error.InvalidText;
        c.i += 1;
    }

    fn peek(c: *const Cursor) ?u8 {
        return if (c.i < c.s.len) c.s[c.i] else null;
    }

    /// One float8 token, up to the next delimiter.
    fn num(c: *Cursor) Error!f64 {
        const start = c.i;
        while (c.i < c.s.len) : (c.i += 1) switch (c.s[c.i]) {
            ',', ')', ']', '>', '}', '(', '[', '<', '{' => break,
            else => {},
        };
        return f8.decodeText(c.s[start..c.i]);
    }

    fn point(c: *Cursor) Error!Point {
        try c.eat('(');
        const x = try c.num();
        try c.eat(',');
        const y = try c.num();
        try c.eat(')');
        return .{ .x = x, .y = y };
    }

    fn end(c: *const Cursor) Error!void {
        if (c.i != c.s.len) return error.InvalidText;
    }
};

// ── point ───────────────────────────────────────────────────────────────────

/// Binary: x, y as float8 (16 bytes). Text: `(1.5,-2)`.
pub const point = struct {
    pub const size = 16;

    pub fn decodeBinary(b: []const u8) Error!Point {
        if (b.len != size) return error.InvalidBinary;
        return readPoint(b);
    }

    pub fn decodeText(s: []const u8) Error!Point {
        var c: Cursor = .{ .s = s };
        const p = try c.point();
        try c.end();
        return p;
    }

    pub fn encodeBinary(w: *Writer, v: Point) Writer.Error!void {
        try writePoint(w, v);
    }

    pub fn formatText(w: *Writer, v: Point) Writer.Error!void {
        try formatPoint(w, v);
    }
};

// ── line ────────────────────────────────────────────────────────────────────

/// `Ax + By + C = 0`. Binary: A, B, C (24 bytes). Text: `{1,-1,0}`.
pub const line = struct {
    pub const size = 24;

    pub fn decodeBinary(b: []const u8) Error!Line {
        if (b.len != size) return error.InvalidBinary;
        const v: Line = .{ .a = readF(b[0..8]), .b = readF(b[8..16]), .c = readF(b[16..24]) };
        // The server refuses A and B both zero, within its geometric
        // tolerance (|x| <= 1e-6; observed by the receive differential).
        if (fpZero(v.a) and fpZero(v.b)) return error.InvalidBinary;
        return v;
    }

    pub fn decodeText(s: []const u8) Error!Line {
        var c: Cursor = .{ .s = s };
        try c.eat('{');
        const a = try c.num();
        try c.eat(',');
        const b = try c.num();
        try c.eat(',');
        const cc = try c.num();
        try c.eat('}');
        try c.end();
        // The server's input refuses it as its receive does (observed).
        if (fpZero(a) and fpZero(b)) return error.InvalidText;
        return .{ .a = a, .b = b, .c = cc };
    }

    pub fn encodeBinary(w: *Writer, v: Line) Writer.Error!void {
        try f8.encodeBinary(w, v.a);
        try f8.encodeBinary(w, v.b);
        try f8.encodeBinary(w, v.c);
    }

    pub fn formatText(w: *Writer, v: Line) Writer.Error!void {
        try w.writeByte('{');
        try f8.formatText(w, v.a);
        try w.writeByte(',');
        try f8.formatText(w, v.b);
        try w.writeByte(',');
        try f8.formatText(w, v.c);
        try w.writeByte('}');
    }
};

// ── lseg ────────────────────────────────────────────────────────────────────

/// Binary: p1, p2 (32 bytes). Text: `[(0,0),(1,0.1)]`.
pub const lseg = struct {
    pub const size = 32;

    pub fn decodeBinary(b: []const u8) Error!Lseg {
        if (b.len != size) return error.InvalidBinary;
        return .{ .p1 = readPoint(b[0..16]), .p2 = readPoint(b[16..32]) };
    }

    pub fn decodeText(s: []const u8) Error!Lseg {
        var c: Cursor = .{ .s = s };
        try c.eat('[');
        const p1 = try c.point();
        try c.eat(',');
        const p2 = try c.point();
        try c.eat(']');
        try c.end();
        return .{ .p1 = p1, .p2 = p2 };
    }

    pub fn encodeBinary(w: *Writer, v: Lseg) Writer.Error!void {
        try writePoint(w, v.p1);
        try writePoint(w, v.p2);
    }

    pub fn formatText(w: *Writer, v: Lseg) Writer.Error!void {
        try w.writeByte('[');
        try formatPoint(w, v.p1);
        try w.writeByte(',');
        try formatPoint(w, v.p2);
        try w.writeByte(']');
    }
};

// ── box ─────────────────────────────────────────────────────────────────────

/// Binary: the high point, then the low point (32 bytes). Text:
/// `(2,3),(0,0)` (high first).
pub const box = struct {
    pub const size = 32;

    pub fn decodeBinary(b: []const u8) Error!Box {
        if (b.len != size) return error.InvalidBinary;
        // The server puts the larger coordinate of each axis in `high`
        // (observed: corners in any order are accepted and reordered).
        var high = readPoint(b[0..16]);
        var low = readPoint(b[16..32]);
        if (high.x < low.x) std.mem.swap(f64, &high.x, &low.x);
        if (high.y < low.y) std.mem.swap(f64, &high.y, &low.y);
        return .{ .high = high, .low = low };
    }

    pub fn decodeText(s: []const u8) Error!Box {
        var c: Cursor = .{ .s = s };
        var high = try c.point();
        try c.eat(',');
        var low = try c.point();
        try c.end();
        // Reordered as the binary receive does: the server's input does the
        // same (observed; found by the fuzz harness's two-format oracle).
        if (high.x < low.x) std.mem.swap(f64, &high.x, &low.x);
        if (high.y < low.y) std.mem.swap(f64, &high.y, &low.y);
        return .{ .high = high, .low = low };
    }

    pub fn encodeBinary(w: *Writer, v: Box) Writer.Error!void {
        try writePoint(w, v.high);
        try writePoint(w, v.low);
    }

    pub fn formatText(w: *Writer, v: Box) Writer.Error!void {
        try formatPoint(w, v.high);
        try w.writeByte(',');
        try formatPoint(w, v.low);
    }
};

// ── path and polygon ────────────────────────────────────────────────────────

/// The points of `b` (exactly `n * 16` bytes) into a new slice.
fn readPoints(gpa: Allocator, b: []const u8, n: usize) (Error || Allocator.Error)![]Point {
    if (n > b.len / 16 or b.len != n * 16) return error.InvalidBinary;
    const out = try gpa.alloc(Point, n);
    for (out, 0..) |*p, i| p.* = readPoint(b[i * 16 ..][0..16]);
    return out;
}

/// `(x,y),(x,y),...`: one or more points (the output form never has none).
fn parsePoints(gpa: Allocator, c: *Cursor) (Error || Allocator.Error)![]Point {
    var list: std.ArrayList(Point) = .empty;
    errdefer list.deinit(gpa);
    while (true) {
        try list.append(gpa, try c.point());
        if (c.peek() == ',') c.i += 1 else break;
    }
    return list.toOwnedSlice(gpa);
}

fn formatPoints(w: *Writer, pts: []const Point) Writer.Error!void {
    for (pts, 0..) |p, i| {
        if (i != 0) try w.writeByte(',');
        try formatPoint(w, p);
    }
}

/// Binary: a byte `closed` (1 closed, 0 open), an int4 point count, the
/// points. Text: closed `((0,0),(1,1),(2,0))`, open `[(0,0),(1,1)]`. The
/// caller frees `points` with `gpa`.
pub const path = struct {
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!Path {
        if (b.len < 5) return error.InvalidBinary;
        const n = std.mem.readInt(i32, b[1..5], .big);
        // The server refuses no points; any non-zero `closed` byte is closed.
        if (n <= 0) return error.InvalidBinary;
        const pts = try readPoints(gpa, b[5..], @intCast(n));
        return .{ .closed = b[0] != 0, .points = pts };
    }

    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Path {
        var c: Cursor = .{ .s = s };
        const closed = switch (c.peek() orelse return error.InvalidText) {
            '(' => true,
            '[' => false,
            else => return error.InvalidText,
        };
        c.i += 1;
        const pts = try parsePoints(gpa, &c);
        errdefer gpa.free(pts);
        try c.eat(if (closed) ')' else ']');
        try c.end();
        return .{ .closed = closed, .points = pts };
    }

    pub fn encodeBinary(w: *Writer, v: Path) Writer.Error!void {
        try w.writeByte(@intFromBool(v.closed));
        try w.writeInt(i32, scalar.wireLen(v.points.len, "a path's point count"), .big);
        for (v.points) |p| try writePoint(w, p);
    }

    pub fn formatText(w: *Writer, v: Path) Writer.Error!void {
        try w.writeByte(if (v.closed) '(' else '[');
        try formatPoints(w, v.points);
        try w.writeByte(if (v.closed) ')' else ']');
    }
};

/// Binary: an int4 point count, the points. Text `((0,0),(1,1),(2,0))`. The
/// caller frees `points` with `gpa`.
pub const polygon = struct {
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!Polygon {
        if (b.len < 4) return error.InvalidBinary;
        const n = std.mem.readInt(i32, b[0..4], .big);
        if (n <= 0) return error.InvalidBinary; // the server refuses no points
        return .{ .points = try readPoints(gpa, b[4..], @intCast(n)) };
    }

    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Polygon {
        var c: Cursor = .{ .s = s };
        try c.eat('(');
        const pts = try parsePoints(gpa, &c);
        errdefer gpa.free(pts);
        try c.eat(')');
        try c.end();
        return .{ .points = pts };
    }

    pub fn encodeBinary(w: *Writer, v: Polygon) Writer.Error!void {
        try w.writeInt(i32, scalar.wireLen(v.points.len, "a polygon's point count"), .big);
        for (v.points) |p| try writePoint(w, p);
    }

    pub fn formatText(w: *Writer, v: Polygon) Writer.Error!void {
        try w.writeByte('(');
        try formatPoints(w, v.points);
        try w.writeByte(')');
    }
};

// ── circle ──────────────────────────────────────────────────────────────────

/// Binary: x, y, radius (24 bytes). Text: `<(1,2),3>`.
pub const circle = struct {
    pub const size = 24;

    pub fn decodeBinary(b: []const u8) Error!Circle {
        if (b.len != size) return error.InvalidBinary;
        const v: Circle = .{ .center = readPoint(b[0..16]), .radius = readF(b[16..24]) };
        if (v.radius < 0) return error.InvalidBinary; // the server refuses a negative radius
        return v;
    }

    pub fn decodeText(s: []const u8) Error!Circle {
        var c: Cursor = .{ .s = s };
        try c.eat('<');
        const p = try c.point();
        try c.eat(',');
        const r = try c.num();
        try c.eat('>');
        try c.end();
        if (r < 0) return error.InvalidText; // as the server's input (observed)
        return .{ .center = p, .radius = r };
    }

    pub fn encodeBinary(w: *Writer, v: Circle) Writer.Error!void {
        try writePoint(w, v.center);
        try f8.encodeBinary(w, v.radius);
    }

    pub fn formatText(w: *Writer, v: Circle) Writer.Error!void {
        try w.writeByte('<');
        try formatPoint(w, v.center);
        try w.writeByte(',');
        try f8.formatText(w, v.radius);
        try w.writeByte('>');
    }
};

// ── tests ───────────────────────────────────────────────────────────────────
// Texts and binary forms below were observed from a PostgreSQL 19.0 server
// (`*_send` for the binary). The live oracle (tools/interop.zig) covers the rest.

const testing = std.testing;

fn textOf(comptime f: anytype, v: anytype) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try f(&aw.writer, v);
    return aw.toOwnedSlice();
}

fn hexOf(comptime f: anytype, v: anytype, out: []u8) ![]const u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try f(&aw.writer, v);
    return std.fmt.bufPrint(out, "{x}", .{aw.written()});
}

fn unhex(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

/// text, binary roundtrip of one fixed-size value.
fn checkFixed(comptime ns: type, v: anytype, text: []const u8, comptime hex: []const u8) !void {
    const s = try textOf(ns.formatText, v);
    defer testing.allocator.free(s);
    try testing.expectEqualStrings(text, s);
    try testing.expectEqual(v, try ns.decodeText(text));
    const bin = unhex(hex);
    try testing.expectEqual(v, try ns.decodeBinary(&bin));
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings(hex, try hexOf(ns.encodeBinary, v, &buf));
}

test "point" {
    try checkFixed(point, Point{ .x = 1.5, .y = -2 }, "(1.5,-2)", "3ff8000000000000c000000000000000");
    const e = try point.decodeText("(1e+300,-0)");
    try testing.expect(std.math.signbit(e.y) and e.x == 1e300);
    const s = try textOf(point.formatText, e);
    defer testing.allocator.free(s);
    try testing.expectEqualStrings("(1e+300,-0)", s);
    const n = try point.decodeText("(NaN,Infinity)");
    try testing.expect(std.math.isNan(n.x) and std.math.isInf(n.y));
    for ([_][]const u8{ "", "(1,2", "1,2)", "(1,2) ", " (1,2)", "(1;2)", "(1,2,3)", "(,2)", "(1,)", "((1,2))", "(inf,1)", "(0x1,1)" }) |t|
        try testing.expectError(error.InvalidText, point.decodeText(t));
    try testing.expectError(error.InvalidBinary, point.decodeBinary(&@as([15]u8, @splat(0))));
    try testing.expectError(error.InvalidBinary, point.decodeBinary(&@as([17]u8, @splat(0))));
}

test "line" {
    try checkFixed(line, Line{ .a = 1, .b = -1, .c = 0 }, "{1,-1,0}", "3ff0000000000000bff00000000000000000000000000000");
    for ([_][]const u8{ "{1,-1}", "[1,-1,0]", "{1,-1,0", "{1,-1,0}x", "(1,-1,0)", "{}" }) |t|
        try testing.expectError(error.InvalidText, line.decodeText(t));
    try testing.expectError(error.InvalidBinary, line.decodeBinary(&@as([23]u8, @splat(0))));
}

test "lseg" {
    try checkFixed(lseg, Lseg{ .p1 = .{ .x = 0, .y = 0 }, .p2 = .{ .x = 1, .y = 0.1 } }, "[(0,0),(1,0.1)]", "000000000000000000000000000000003ff00000000000003fb999999999999a");
    for ([_][]const u8{ "(0,0),(1,1)", "[(0,0),(1,1)", "[(0,0)]", "[(0,0),(1,1),(2,2)]", "((0,0),(1,1))" }) |t|
        try testing.expectError(error.InvalidText, lseg.decodeText(t));
    try testing.expectError(error.InvalidBinary, lseg.decodeBinary(&@as([16]u8, @splat(0))));
}

test "box: high corner first" {
    try checkFixed(box, Box{ .high = .{ .x = 2, .y = 3 }, .low = .{ .x = 0, .y = 0 } }, "(2,3),(0,0)", "4000000000000000400800000000000000000000000000000000000000000000");
    for ([_][]const u8{ "((2,3),(0,0))", "(2,3)", "(2,3),(0,0),(1,1)", "(2,3),(0,0)," }) |t|
        try testing.expectError(error.InvalidText, box.decodeText(t));
    try testing.expectError(error.InvalidBinary, box.decodeBinary(&@as([33]u8, @splat(0))));
}

test "circle" {
    try checkFixed(circle, Circle{ .center = .{ .x = 1, .y = 2 }, .radius = 3 }, "<(1,2),3>", "3ff000000000000040000000000000004008000000000000");
    for ([_][]const u8{ "(1,2),3", "<(1,2),3", "<(1,2)>", "<1,2,3>", "<(1,2),3>>", "<(1,2),>" }) |t|
        try testing.expectError(error.InvalidText, circle.decodeText(t));
    try testing.expectError(error.InvalidBinary, circle.decodeBinary(&@as([23]u8, @splat(0))));
}

test "path: closed and open" {
    const a = testing.allocator;
    const pts = [_]Point{ .{ .x = 0, .y = 0 }, .{ .x = 1, .y = 1 }, .{ .x = 2, .y = 0 } };
    const closed_hex = "0100000003000000000000000000000000000000003ff00000000000003ff000000000000040000000000000000000000000000000";
    const open_hex = "0000000002000000000000000000000000000000003ff00000000000003ff0000000000000";
    const cases = [_]struct { Path, []const u8, []const u8 }{
        .{ .{ .closed = true, .points = &pts }, "((0,0),(1,1),(2,0))", closed_hex },
        .{ .{ .closed = false, .points = pts[0..2] }, "[(0,0),(1,1)]", open_hex },
        .{ .{ .closed = true, .points = &.{.{ .x = 1, .y = 2 }} }, "((1,2))", "01000000013ff00000000000004000000000000000" },
    };
    inline for (cases) |c| {
        const s = try textOf(path.formatText, c[0]);
        defer a.free(s);
        try testing.expectEqualStrings(c[1], s);
        const t = try path.decodeText(a, c[1]);
        defer a.free(t.points);
        try testing.expectEqual(c[0].closed, t.closed);
        try testing.expectEqualSlices(Point, c[0].points, t.points);
        const bin = unhex(c[2]);
        const d = try path.decodeBinary(a, &bin);
        defer a.free(d.points);
        try testing.expectEqual(c[0].closed, d.closed);
        try testing.expectEqualSlices(Point, c[0].points, d.points);
        var buf: [256]u8 = undefined;
        try testing.expectEqualStrings(c[2], try hexOf(path.encodeBinary, c[0], &buf));
    }
    for ([_][]const u8{ "", "[]", "()", "((0,0)", "[(0,0))", "((0,0),)", "(0,0)", "((0,0))x", "((0,0),(1,1)]", "{(0,0)}" }) |t|
        try testing.expectError(error.InvalidText, path.decodeText(a, t));
    // wrong lengths and counts
    const closed = unhex(closed_hex);
    try testing.expectError(error.InvalidBinary, path.decodeBinary(a, closed[0..4]));
    try testing.expectError(error.InvalidBinary, path.decodeBinary(a, closed[0 .. closed.len - 1]));
    try testing.expectError(error.InvalidBinary, path.decodeBinary(a, &(closed ++ [_]u8{0})));
    try testing.expectError(error.InvalidBinary, path.decodeBinary(a, &.{ 1, 0xff, 0xff, 0xff, 0xff }));
    try testing.expectError(error.InvalidBinary, path.decodeBinary(a, &.{ 1, 0x7f, 0xff, 0xff, 0xff }));
}

test "polygon" {
    const a = testing.allocator;
    const pts = [_]Point{ .{ .x = 0, .y = 0 }, .{ .x = 1, .y = 1 }, .{ .x = 2, .y = 0 } };
    const hex = "00000003000000000000000000000000000000003ff00000000000003ff000000000000040000000000000000000000000000000";
    const v: Polygon = .{ .points = &pts };
    const s = try textOf(polygon.formatText, v);
    defer a.free(s);
    try testing.expectEqualStrings("((0,0),(1,1),(2,0))", s);
    const t = try polygon.decodeText(a, s);
    defer a.free(t.points);
    try testing.expectEqualSlices(Point, &pts, t.points);
    const bin = unhex(hex);
    const d = try polygon.decodeBinary(a, &bin);
    defer a.free(d.points);
    try testing.expectEqualSlices(Point, &pts, d.points);
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(hex, try hexOf(polygon.encodeBinary, v, &buf));
    for ([_][]const u8{ "", "()", "((0,0)", "[(0,0),(1,1)]", "(0,0),(1,1)", "((0,0),(1,1)))" }) |x|
        try testing.expectError(error.InvalidText, polygon.decodeText(a, x));
    try testing.expectError(error.InvalidBinary, polygon.decodeBinary(a, bin[0..3]));
    try testing.expectError(error.InvalidBinary, polygon.decodeBinary(a, bin[0 .. bin.len - 8]));
    try testing.expectError(error.InvalidBinary, polygon.decodeBinary(a, &.{ 0x7f, 0xff, 0xff, 0xff }));
    try testing.expectError(error.InvalidBinary, polygon.decodeBinary(a, &.{ 0xff, 0xff, 0xff, 0xff }));
}

test "receive rules observed from the server: zero line, box order, negative radius, empty path" {
    const a = testing.allocator;
    var buf: [40]u8 = undefined;
    // A = 1e-7, B = 0: both zero within the tolerance -> refused; A = 1e-5 is not.
    std.mem.writeInt(u64, buf[0..8], @bitCast(@as(f64, 1e-7)), .big);
    @memset(buf[8..24], 0);
    try testing.expectError(error.InvalidBinary, line.decodeBinary(buf[0..24]));
    std.mem.writeInt(u64, buf[0..8], @bitCast(@as(f64, 1e-5)), .big);
    _ = try line.decodeBinary(buf[0..24]);
    // Box corners (0,5),(3,1) -> high (3,5), low (0,1).
    for ([_]f64{ 0, 5, 3, 1 }, 0..) |f, i| std.mem.writeInt(u64, buf[i * 8 ..][0..8], @bitCast(f), .big);
    const bx = try box.decodeBinary(buf[0..32]);
    try testing.expectEqual(Point{ .x = 3, .y = 5 }, bx.high);
    try testing.expectEqual(Point{ .x = 0, .y = 1 }, bx.low);
    // Circle radius -1 refused, 0 accepted.
    for ([_]f64{ 0, 0, -1 }, 0..) |f, i| std.mem.writeInt(u64, buf[i * 8 ..][0..8], @bitCast(f), .big);
    try testing.expectError(error.InvalidBinary, circle.decodeBinary(buf[0..24]));
    std.mem.writeInt(u64, buf[16..24], @bitCast(@as(f64, 0)), .big);
    _ = try circle.decodeBinary(buf[0..24]);
    // No points.
    try testing.expectError(error.InvalidBinary, path.decodeBinary(a, "\x01\x00\x00\x00\x00"));
    try testing.expectError(error.InvalidBinary, polygon.decodeBinary(a, "\x00\x00\x00\x00"));
}

test "text input holds the same rules (observed: line_in, box_in, circle_in)" {
    try testing.expectError(error.InvalidText, line.decodeText("{1e-07,0,1}"));
    try testing.expectError(error.InvalidText, circle.decodeText("<(0,0),-1>"));
    const bx = try box.decodeText("(1,2),(2,1)");
    try testing.expectEqual(Point{ .x = 2, .y = 2 }, bx.high);
    try testing.expectEqual(Point{ .x = 1, .y = 1 }, bx.low);
    _ = try circle.decodeText("<(0,0),NaN>");
}
