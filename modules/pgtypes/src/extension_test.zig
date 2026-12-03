// SPDX-License-Identifier: MIT
//! Killing tests for the P3.h5 delta mutation audit, through the public API:
//! the extension codecs (hstore, cube, ltree family), the wire-length
//! checks, the user-type decode of extensions, and the caller codecs and
//! extension rules of `map`.
const std = @import("std");
const testing = std.testing;
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const pgtypes = @import("root.zig");
const Value = pgtypes.Value;
const Format = pgtypes.Format;
const Registry = pgtypes.Registry;
const oid = pgtypes.oid;
const ext = pgtypes.extension;
const Extension = ext.Extension;
const hstore = ext.hstore;
const cube = ext.cube;

// ── forked child (copied from sweep_test.zig) ────────────────────────────────

const expectPanicMessage = @import("sweep_test.zig").expectPanicMessage;
const expectNoPanic = @import("sweep_test.zig").expectNoPanic;

/// `v` in binary or in text, into a writer that keeps nothing.
fn encode(v: Value, binary: bool) void {
    var sink: [64]u8 = undefined;
    var d: Writer.Discarding = .init(&sink);
    (if (binary) pgtypes.encodeBinary(&d.writer, v) else pgtypes.formatText(&d.writer, v)) catch {};
}

// Needles live in consts, never inline in the expectPanicMessage call.
const hstore_pairs = "pgtypes: an hstore with more than 2^31-1 pairs";
const hstore_key = "pgtypes: an hstore key past 2^31-1 bytes";
const hstore_value = "pgtypes: an hstore value past 2^31-1 bytes";
const cube_dims = "pgtypes: a cube of more than 2^31-1 dimensions";
const cube_odd = "pgtypes: a cube box with an odd number of coordinates";
const probe_len = "pgtypes: a probe past 2^31-1";
const bits_len = "pgtypes: a bit string's length past 2^31-1";
const bad_time = "pgtypes: a time outside 00:00..24:00";
const bad_timetz = "pgtypes: a timetz outside 00:00..24:00";
const bad_zone = "pgtypes: a timetz zone past +-15:59";
const array_dim = "pgtypes: an array dimension past 2^31-1";
const not_filled = "pgtypes: an array whose items do not fill its dimensions";
const array_element = "pgtypes: an array element past 2^31-1";
const range_bound = "pgtypes: a range bound past 2^31-1";
const multi_count = "pgtypes: a multirange's range count past 2^31-1";
const multi_member = "pgtypes: a multirange member past 2^31-1";
const record_count = "pgtypes: a record's field count past 2^31-1";
const record_field = "pgtypes: a record field past 2^31-1";
const path_count = "pgtypes: a path's point count past 2^31-1";
const polygon_count = "pgtypes: a polygon's point count past 2^31-1";
const vector_len = "pgtypes: a vector's length past 2^31-1";
const xip_count = "pgtypes: a snapshot's xip count past 2^31-1";

// ── fake slices: a real first element, a length no memory backs ─────────────
// Nothing past the first element is read by a correct codec: the check under
// test panics (or the sink refuses) before.

const over: usize = 1 << 31;
const edge: usize = (1 << 31) - 1;

const text_buf: [256]u8 = @splat(0);
const one_pair = [_]ext.Pair{.{ .key = "a", .value = null }};
const one_point = [_]pgtypes.geometric.Point{.{ .x = 0, .y = 0 }};
const one_coord = [_]f64{0};
const one_i16 = [_]i16{0};
const one_u64 = [_]u64{0};
const one_field = [_]pgtypes.container.Field{.{ .type = oid.int4, .value = null }};
const one_range = [_]pgtypes.container.Range{.{ .type = oid.int4range, .sub = oid.int4, .empty = true, .lower = null, .upper = null, .lower_inc = false, .upper_inc = false }};

fn fake(comptime T: type, base: *const T, n: usize) []const T {
    const p: [*]const T = @ptrCast(base);
    return p[0..n];
}

fn bigText() Value {
    return .{ .text = fake(u8, &text_buf[0], over) };
}

// ── Extension names ─────────────────────────────────────────────────────────

test "Extension: the send function that marks each type, the name lookup" {
    try testing.expectEqualStrings("hstore_send", Extension.hstore.sendFunction());
    try testing.expectEqualStrings("ltree_send", Extension.ltree.sendFunction());
    try testing.expectEqualStrings("lquery_send", Extension.lquery.sendFunction());
    try testing.expectEqualStrings("ltxtq_send", Extension.ltxtquery.sendFunction());
    try testing.expectEqualStrings("cube_send", Extension.cube.sendFunction());
    try testing.expectEqualStrings("citextsend", Extension.citext.sendFunction());
}

// ── hstore ───────────────────────────────────────────────────────────────────

fn hText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try hstore.formatText(&aw.writer, try hstore.decodeText(a, s));
    return aw.written();
}

test "hstore text: tab, CR, VT and FF are white space (leading, around =>, around the comma)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]u8{ ' ', '\t', '\n', '\r', 0x0b, 0x0c }) |c| {
        const s = try std.fmt.allocPrint(a, "{c}a{c}=>{c}b{c},{c}c=>d{c}", .{ c, c, c, c, c, c });
        try testing.expectEqualStrings("\"a\"=>\"b\", \"c\"=>\"d\"", try hText(a, s));
    }
}

test "hstore text: refusals that need the exact edge" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "==>b", // an unquoted key cannot start with `=`
        "a >>b", // after the key comes `=>`, not `>>`
        "a=", // `=` at the very end
        "a", // a key and nothing
        "a  ", // a key and white space
        "\"a", // an unterminated quote
        "a=>\"b", // an unterminated quoted value
        "\"a\\", // a backslash at the end of a quoted key
        "a=>\"b\\", // a backslash at the end of a quoted value
    }) |bad| try testing.expectError(error.InvalidText, hstore.decodeText(a, bad));
}

test "hstore binary: a value with NUL, a truncated length word, short input" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The value `x\0y`: NUL is not text.
    try testing.expectError(error.InvalidBinary, hstore.decodeBinary(a, "\x00\x00\x00\x01" ++ "\x00\x00\x00\x01a" ++ "\x00\x00\x00\x03x\x00y"));
    // The value's length word has 3 of its 4 bytes.
    try testing.expectError(error.InvalidBinary, hstore.decodeBinary(a, "\x00\x00\x00\x01" ++ "\x00\x00\x00\x01a" ++ "\x00\x00\x00"));
    // Fewer than the 4 bytes of the pair count.
    try testing.expectError(error.InvalidBinary, hstore.decodeBinary(a, ""));
    try testing.expectError(error.InvalidBinary, hstore.decodeBinary(a, "\x00\x00\x00"));
}

test "hstore binary: a count the bytes cannot hold is refused before anything is allocated" {
    var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.InvalidBinary, hstore.decodeBinary(fa.allocator(), "\x00\x00\x00\x05"));
}

test "hstore binary: more pairs than the server's maximum are refused, bytes for them or not" {
    // The server: count > MaxAllocSize / sizeof(Pairs) = 26843545 is an error.
    // The buffer holds exactly 8 bytes per pair, so only the maximum refuses.
    const n: usize = ext.max_pairs + 1;
    const big = try std.heap.page_allocator.alloc(u8, 4 + 8 * n);
    defer std.heap.page_allocator.free(big);
    std.mem.writeInt(u32, big[0..4], @intCast(n), .big);
    var fa = testing.FailingAllocator.init(std.heap.page_allocator, .{ .fail_index = 0 });
    try testing.expectError(error.InvalidBinary, hstore.decodeBinary(fa.allocator(), big));
}

fn hstorePairsOver() void {
    var buf: [4]u8 = undefined;
    var w: Writer = .fixed(&buf);
    hstore.encodeBinary(&w, .{ .pairs = fake(ext.Pair, &one_pair[0], over) }) catch {};
}
fn hstorePairsEdge() void {
    var buf: [4]u8 = undefined;
    var w: Writer = .fixed(&buf);
    hstore.encodeBinary(&w, .{ .pairs = fake(ext.Pair, &one_pair[0], edge) }) catch {};
}
fn hstoreKeyOver() void {
    var sink: [64]u8 = undefined;
    var d: Writer.Discarding = .init(&sink);
    const ps = [_]ext.Pair{.{ .key = fake(u8, &text_buf[0], over), .value = null }};
    hstore.encodeBinary(&d.writer, .{ .pairs = &ps }) catch {};
}
fn hstoreKeyEdge() void {
    var sink: [64]u8 = undefined;
    var d: Writer.Discarding = .init(&sink);
    const ps = [_]ext.Pair{.{ .key = fake(u8, &text_buf[0], edge), .value = null }};
    hstore.encodeBinary(&d.writer, .{ .pairs = &ps }) catch {};
}
fn hstoreValueOver() void {
    var sink: [64]u8 = undefined;
    var d: Writer.Discarding = .init(&sink);
    const ps = [_]ext.Pair{.{ .key = "k", .value = fake(u8, &text_buf[0], over) }};
    hstore.encodeBinary(&d.writer, .{ .pairs = &ps }) catch {};
}
fn hstoreValueEdge() void {
    var sink: [64]u8 = undefined;
    var d: Writer.Discarding = .init(&sink);
    const ps = [_]ext.Pair{.{ .key = "k", .value = fake(u8, &text_buf[0], edge) }};
    hstore.encodeBinary(&d.writer, .{ .pairs = &ps }) catch {};
}

test "hstore encode: counts and lengths past 2^31-1 panic, 2^31-1 itself does not" {
    try expectPanicMessage(hstorePairsOver, hstore_pairs);
    try expectNoPanic(hstorePairsEdge);
    try expectPanicMessage(hstoreKeyOver, hstore_key);
    try expectNoPanic(hstoreKeyEdge);
    try expectPanicMessage(hstoreValueOver, hstore_value);
    try expectNoPanic(hstoreValueEdge);
}

// ── cube ─────────────────────────────────────────────────────────────────────

fn cText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try cube.formatText(&aw.writer, try cube.decodeText(a, s));
    return aw.written();
}

test "cube binary: input shorter than the header" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.InvalidBinary, cube.decodeBinary(a, ""));
    try testing.expectError(error.InvalidBinary, cube.decodeBinary(a, "\x80\x00\x00"));
}

test "cube text: the syntax edges the grammar refuses" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "[(1,2)(3,4)]", // no comma between the corners
        "[(1,2),(3,4)", // no closing bracket
        "[1,2),(3,4)]", // a corner without its `(`
        "(1),2)", // the second corner without its `(`
        "(1,2", // no closing parenthesis
        "(1", // no closing parenthesis
        "(0-0)", // digits and signs, but not a number
        "(0.0.0)",
        "(.)",
        "(e)",
    }) |bad| try testing.expectError(error.InvalidText, cube.decodeText(a, bad));
}

test "cube text: white space after the closing bracket, signed infinity, a zero with an exponent" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("(1, 2),(3, 4)", try cText(a, "[(1,2),(3,4)]  "));
    try testing.expectEqualStrings("(1, 2),(3, 4)", try cText(a, "[(1,2),(3,4)]\t\r\n"));
    // float8 input takes "+inf" and "+infinity".
    try testing.expectEqualStrings("(Infinity)", try cText(a, "(+inf)"));
    try testing.expectEqualStrings("(Infinity)", try cText(a, "(+Infinity)"));
    try testing.expectEqualStrings("(-Infinity)", try cText(a, "(-inf)"));
    // A zero is not an underflow, whatever digits follow the exponent mark.
    try testing.expectEqualStrings("(0)", try cText(a, "(0e5)"));
    try testing.expectEqualStrings("(0)", try cText(a, "(0.0E-3)"));
    try testing.expectEqualStrings("(0)", try cText(a, "(0.00e+10)"));
    // ... but a non-zero mantissa that underflows is one.
    try testing.expectError(error.InvalidText, cube.decodeText(a, "(1e-400)"));
}

test "cube text: a list is refused at its 101st number, not parsed to the end" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const long = try arena.allocator().alloc(u8, 2 * 100_000 - 1);
    for (long, 0..) |*c, i| c.* = if (i % 2 == 0) '1' else ',';
    // The refusal stops the list's growth: a handful of allocations at most.
    var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 8, .resize_fail_index = 0 });
    try testing.expectError(error.InvalidText, cube.decodeText(fa.allocator(), long));
}

fn cubeDimOver() void {
    var buf: [4]u8 = undefined;
    var w: Writer = .fixed(&buf);
    cube.encodeBinary(&w, .{ .coords = fake(f64, &one_coord[0], over), .point = true }) catch {};
}
fn cubeDimEdge() void {
    var buf: [4]u8 = undefined;
    var w: Writer = .fixed(&buf);
    cube.encodeBinary(&w, .{ .coords = fake(f64, &one_coord[0], edge), .point = true }) catch {};
}
fn cubeOddBinary() void {
    encode(.{ .cube = .{ .coords = &.{ 1, 2, 3 }, .point = false } }, true);
}
fn cubeOddText() void {
    encode(.{ .cube = .{ .coords = &.{ 1, 2, 3 }, .point = false } }, false);
}

test "cube encode: a box of odd coordinates, a dimension past 2^31-1" {
    try expectPanicMessage(cubeOddBinary, cube_odd);
    try expectPanicMessage(cubeOddText, cube_odd);
    try expectPanicMessage(cubeDimOver, cube_dims);
    try expectNoPanic(cubeDimEdge);
}

// ── the wire length ─────────────────────────────────────────────────────────

fn wireLenOver() void {
    _ = pgtypes.scalar.wireLen(over, "a probe");
}

fn bitsLenOver() void {
    encode(.{ .bits = .{ .len = 0x8000_0000, .bytes = &.{} } }, true);
}

fn timeOver() void {
    encode(.{ .time = 86_400_000_001 }, false);
}
fn timetzMicrosOver() void {
    encode(.{ .timetz = .{ .micros = 86_400_000_001, .zone = 0 } }, false);
}
fn timetzZoneOver() void {
    encode(.{ .timetz = .{ .micros = 0, .zone = 57541 } }, false);
}

fn arrayDimOver() void {
    encode(.{ .array = .{ .elem = oid.int4, .dims = &.{.{ .len = 0x8000_0000, .lower = 1 }}, .items = &.{} } }, true);
}
fn arrayProductOverflows() void {
    // 2^30 * 2^30 * 16 = 2^64: wraps to 0, the number of items given.
    encode(.{ .array = .{ .elem = oid.int4, .dims = &.{ .{ .len = 1 << 30, .lower = 1 }, .{ .len = 1 << 30, .lower = 1 }, .{ .len = 16, .lower = 1 } }, .items = &.{} } }, true);
}
fn arrayElementOver() void {
    const items = [_]?Value{bigText()};
    encode(.{ .array = .{ .elem = oid.text, .dims = &.{.{ .len = 1, .lower = 1 }}, .items = &items } }, true);
}
fn rangeBoundOver() void {
    const b = bigText();
    encode(.{ .range = .{ .type = oid.int4range, .sub = oid.int4, .empty = false, .lower = &b, .upper = null, .lower_inc = true, .upper_inc = false } }, true);
}
fn multirangeCountOver() void {
    encode(.{ .multirange = .{ .range = oid.int4range, .ranges = fake(pgtypes.container.Range, &one_range[0], over) } }, true);
}
fn multirangeMemberOver() void {
    const b = bigText();
    const rs = [_]pgtypes.container.Range{.{ .type = oid.int4range, .sub = oid.int4, .empty = false, .lower = &b, .upper = null, .lower_inc = true, .upper_inc = false }};
    encode(.{ .multirange = .{ .range = oid.int4range, .ranges = &rs } }, true);
}
fn recordCountOver() void {
    encode(.{ .record = .{ .type = oid.record, .fields = fake(pgtypes.container.Field, &one_field[0], over) } }, true);
}
fn recordFieldOver() void {
    const fs = [_]pgtypes.container.Field{.{ .type = oid.text, .value = bigText() }};
    encode(.{ .record = .{ .type = oid.record, .fields = &fs } }, true);
}
fn pathOver() void {
    encode(.{ .path = .{ .closed = true, .points = fake(pgtypes.geometric.Point, &one_point[0], over) } }, true);
}
fn polygonOver() void {
    encode(.{ .polygon = .{ .points = fake(pgtypes.geometric.Point, &one_point[0], over) } }, true);
}
fn vectorOver() void {
    encode(.{ .int2vector = fake(i16, &one_i16[0], over) }, true);
}
fn snapshotOver() void {
    encode(.{ .snapshot = .{ .xmin = 1, .xmax = 2, .xip = fake(u64, &one_u64[0], over) } }, true);
}

test "wire lengths: scalar.wireLen, bit string, time, timetz" {
    try expectPanicMessage(wireLenOver, probe_len);
    try expectPanicMessage(bitsLenOver, bits_len);
    try expectPanicMessage(timeOver, bad_time);
    try expectPanicMessage(timetzMicrosOver, bad_timetz);
    try expectPanicMessage(timetzZoneOver, bad_zone);
}

test "wire lengths: array dimension and shape" {
    try expectPanicMessage(arrayDimOver, array_dim);
    try expectPanicMessage(arrayProductOverflows, not_filled);
    try expectPanicMessage(arrayElementOver, array_element);
}

test "wire lengths: range, multirange, record" {
    try expectPanicMessage(rangeBoundOver, range_bound);
    try expectPanicMessage(multirangeCountOver, multi_count);
    try expectPanicMessage(multirangeMemberOver, multi_member);
    try expectPanicMessage(recordCountOver, record_count);
    try expectPanicMessage(recordFieldOver, record_field);
}

test "wire lengths: path, polygon, vectors, snapshot" {
    try expectPanicMessage(pathOver, path_count);
    try expectPanicMessage(polygonOver, polygon_count);
    try expectPanicMessage(vectorOver, vector_len);
    try expectPanicMessage(snapshotOver, xip_count);
}

// ── extension types through a Registry ──────────────────────────────────────

const t_hstore: u32 = 70100;
const t_cube: u32 = 70101;
const t_ltree: u32 = 70102;
const t_lquery: u32 = 70103;
const t_ltxtquery: u32 = 70104;
const t_citext: u32 = 70105;
/// The array type of extension type `t` is `t + 10`.
const array_gap: u32 = 10;

fn extRegistry(reg: *Registry) !void {
    const names = [_][]const u8{ "hstore", "cube", "ltree", "lquery", "ltxtquery", "citext" };
    const kinds = [_]Extension{ .hstore, .cube, .ltree, .lquery, .ltxtquery, .citext };
    for (names, kinds, 0..) |n, k, i| {
        const t: u32 = t_hstore + @as(u32, @intCast(i));
        try reg.add(.{ .oid = t, .name = n, .kind = .{ .extension = k } });
        try reg.add(.{ .oid = t + array_gap, .name = "_x", .kind = .{ .array = t } });
    }
}

fn expectString(v: Value, tag: std.meta.Tag(Value), s: []const u8) !void {
    try testing.expectEqual(tag, std.meta.activeTag(v));
    const got = switch (v) {
        .text, .ltree, .lquery, .ltxtquery => |x| x,
        else => return error.TestUnexpectedResult,
    };
    try testing.expectEqualStrings(s, got);
}

test "Registry.decode: the ltree family keeps its own tag, in text and in binary" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try extRegistry(&reg);
    try expectString(try reg.decode(a, t_ltree, .text, "a.b"), .ltree, "a.b");
    try expectString(try reg.decode(a, t_lquery, .text, "a.*"), .lquery, "a.*");
    try expectString(try reg.decode(a, t_ltxtquery, .text, "a & b"), .ltxtquery, "a & b");
    try expectString(try reg.decode(a, t_citext, .text, "Ab"), .text, "Ab");
    try expectString(try reg.decode(a, t_ltree, .binary, "\x01a.b"), .ltree, "a.b");
    try expectString(try reg.decode(a, t_lquery, .binary, "\x01a.*"), .lquery, "a.*");
    try expectString(try reg.decode(a, t_ltxtquery, .binary, "\x01a & b"), .ltxtquery, "a & b");
    try expectString(try reg.decode(a, t_citext, .binary, "Ab"), .text, "Ab");
}

test "bindForIn: strings in an array of an ltree-family or citext type" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try extRegistry(&reg);
    const Case = struct { t: u32, tag: std.meta.Tag(Value), s: []const u8 };
    for ([_]Case{
        .{ .t = t_citext, .tag = .text, .s = "Ab" },
        .{ .t = t_ltree, .tag = .ltree, .s = "a.b" },
        .{ .t = t_lquery, .tag = .lquery, .s = "a.*" },
        .{ .t = t_ltxtquery, .tag = .ltxtquery, .s = "a & b" },
    }) |c| {
        const arr_t = c.t + array_gap;
        var b = try pgtypes.bindForIn(testing.allocator, &reg, &[_]u32{arr_t}, .{@as([]const []const u8, &.{c.s})});
        defer b.deinit(testing.allocator);
        try testing.expectEqual(Format.binary, b.formats[0]);
        const v = try reg.decode(a, arr_t, .binary, b.values[0].?);
        try testing.expectEqual(@as(usize, 1), v.array.items.len);
        try expectString(v.array.items[0].?, c.tag, c.s);
        // An ltree-family element carries its version byte on the wire.
        const wire = b.values[0].?;
        try testing.expectEqualStrings(c.s, wire[wire.len - c.s.len ..]);
        if (c.tag != .text) try testing.expectEqual(@as(u8, 1), wire[wire.len - c.s.len - 1]);
    }
}

test "bindForIn: an extension Value fits only a parameter of its own extension type" {
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try extRegistry(&reg);
    const Case = struct { v: Value, t: u32 };
    const cases = [_]Case{
        .{ .v = .{ .hstore = .{ .pairs = &.{.{ .key = "a", .value = "b" }} } }, .t = t_hstore },
        .{ .v = .{ .cube = .{ .coords = &.{ 1, 2 }, .point = true } }, .t = t_cube },
        .{ .v = .{ .ltree = "a.b" }, .t = t_ltree },
        .{ .v = .{ .lquery = "a.*" }, .t = t_lquery },
        .{ .v = .{ .ltxtquery = "a & b" }, .t = t_ltxtquery },
    };
    const targets = [_]u32{ t_hstore, t_cube, t_ltree, t_lquery, t_ltxtquery, t_citext, oid.text };
    for (cases) |c| for (targets) |t| {
        if (t == c.t) {
            var b = try pgtypes.bindForIn(testing.allocator, &reg, &[_]u32{t}, .{c.v});
            defer b.deinit(testing.allocator);
            try testing.expectEqual(Format.binary, b.formats[0]);
        } else {
            try testing.expectError(error.TypeMismatch, pgtypes.bindForIn(testing.allocator, &reg, &[_]u32{t}, .{c.v}));
        }
    };
}

test "bind: an extension value has no type OID of its own, so it goes as text under OID 0" {
    const gpa = testing.allocator;
    const vals = [_]Value{
        .{ .hstore = .{ .pairs = &.{.{ .key = "a", .value = "b" }} } },
        .{ .cube = .{ .coords = &.{ 1, 2 }, .point = true } },
        .{ .ltree = "a.b" },
        .{ .lquery = "a.*" },
        .{ .ltxtquery = "a & b" },
    };
    const text = [_][]const u8{ "\"a\"=>\"b\"", "(1, 2)", "a.b", "a.*", "a & b" };
    for (vals, text) |v, s| {
        var b = try pgtypes.bind(gpa, .{v});
        defer b.deinit(gpa);
        try testing.expectEqualSlices(u32, &.{0}, b.types);
        try testing.expectEqualSlices(Format, &.{.text}, b.formats);
        try testing.expectEqualStrings(s, b.values[0].?);
    }
}

test "bind: tsvector and tsquery values go as their own types, in binary" {
    const gpa = testing.allocator;
    var b = try pgtypes.bind(gpa, .{ Value{ .tsvector = .{ .lexemes = &.{} } }, Value{ .tsquery = .{ .items = &.{}, .links = &.{} } } });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u32, &.{ oid.tsvector, oid.tsquery }, b.types);
    try testing.expectEqualSlices(Format, &.{ .binary, .binary }, b.formats);
}

// ── caller codecs ────────────────────────────────────────────────────────────

/// A hook that keeps what it was told.
fn Echo(comptime binary: bool) type {
    return struct {
        type_oid: u32,
        format: Format,
        bytes: []const u8,
        pub const pg_binary = binary;

        pub fn pgDecode(_: Allocator, type_oid: u32, format: Format, bytes: []const u8) pgtypes.map.ScanError!@This() {
            return .{ .type_oid = type_oid, .format = format, .bytes = bytes };
        }
    };
}
const EchoT = Echo(false);
const EchoB = Echo(true);

/// An encode hook in binary without a type OID of its own.
const BinNoOid = struct {
    pub const pg_binary = true;

    pub fn pgEncode(_: BinNoOid, w: *Writer, _: u32, _: Format) pgtypes.map.EncodeError!void {
        try w.writeAll("ab");
    }
};

/// An encode hook that writes a lot (to run the buffer out of memory).
const BigEnc = struct {
    pub fn pgEncode(_: BigEnc, w: *Writer, _: u32, _: Format) pgtypes.map.EncodeError!void {
        try w.splatByteAll('x', 5000);
    }
};

fn addDomains(reg: *Registry) !void {
    try reg.add(.{ .oid = 70020, .name = "d_acl", .kind = .{ .domain = oid.aclitem } });
    try reg.add(.{ .oid = 70021, .name = "d_int", .kind = .{ .domain = oid.int4 } });
    try reg.add(.{ .oid = 70022, .name = "loop", .kind = .{ .domain = 70022 } });
}

test "column: a caller codec gets its own copy of the bytes and the base type of a domain" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try addDomains(&reg);
    const input = try a.dupe(u8, "payload");
    const r = try pgtypes.map.column(EchoT, a, null, oid.text, .text, input);
    try testing.expectEqualStrings("payload", r.bytes);
    try testing.expect(r.bytes.ptr != input.ptr);
    const d = try pgtypes.map.column(EchoT, a, &reg, 70021, .text, "7");
    try testing.expectEqual(oid.int4, d.type_oid);
    // A domain that never reaches a base type: the column is refused.
    try testing.expectError(error.TypeMismatch, pgtypes.map.column(EchoT, a, &reg, 70022, .text, "7"));
}

test "as: a caller codec is told the type, the format of its own, and the value in that format" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try pgtypes.as(EchoT, a, null, Value{ .int4 = 7 });
    try testing.expectEqual(oid.int4, t.type_oid);
    try testing.expectEqual(Format.text, t.format);
    try testing.expectEqualStrings("7", t.bytes);
    const b = try pgtypes.as(EchoB, a, null, Value{ .int4 = 7 });
    try testing.expectEqual(oid.int4, b.type_oid);
    try testing.expectEqual(Format.binary, b.format);
    try testing.expectEqualStrings("\x00\x00\x00\x07", b.bytes);
    // A passed-through text stays text, even for a binary hook.
    const s = try pgtypes.as(EchoB, a, null, Value{ .text = "hi" });
    try testing.expectEqual(oid.text, s.type_oid);
    try testing.expectEqual(Format.text, s.format);
    try testing.expectEqualStrings("hi", s.bytes);
}

test "as: a record field's declared type (a domain resolved) reaches the caller codec" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try addDomains(&reg);
    // A text of a type with no codec (aclitem), under a domain over it.
    const acl: Value = .{ .record = .{ .type = oid.record, .fields = &.{.{ .type = 70020, .value = .{ .text = "a=r/b" } }} } };
    const r = try pgtypes.as(struct { f: EchoT }, a, &reg, acl);
    try testing.expectEqual(oid.aclitem, r.f.type_oid);
    try testing.expectEqualStrings("a=r/b", r.f.bytes);
    // A value of a built-in type under a domain over it.
    const num: Value = .{ .record = .{ .type = oid.record, .fields = &.{.{ .type = 70021, .value = .{ .int4 = 9 } }} } };
    const q = try pgtypes.as(struct { f: EchoT }, a, &reg, num);
    try testing.expectEqual(oid.int4, q.f.type_oid);
    try testing.expectEqual(Format.text, q.f.format);
    try testing.expectEqualStrings("9", q.f.bytes);
    // Without the registry the record's own type stands.
    const p = try pgtypes.as(struct { f: EchoT }, a, null, acl);
    try testing.expectEqual(@as(u32, 70020), p.f.type_oid);
}

test "as: array items of a domain that never reaches a base type are refused by the hook's caller" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try addDomains(&reg);
    const items = [_]?Value{.{ .int4 = 1 }};
    const arr: Value = .{ .array = .{ .elem = 70022, .dims = &.{.{ .len = 1, .lower = 1 }}, .items = &items } };
    try testing.expectError(error.TypeMismatch, pgtypes.as([]const EchoT, a, &reg, arr));
}

test "as: a caller codec's buffer is freed when memory runs out while it is written" {
    // 1000 bytes: their text form is written in several growing steps.
    const bytes: [1000]u8 = @splat(7);
    const v: Value = .{ .bytea = &bytes };
    var i: usize = 0;
    var finished = false;
    while (i < 64) : (i += 1) {
        var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i, .resize_fail_index = 0 });
        if (pgtypes.as(EchoT, fa.allocator(), null, v)) |r| {
            fa.allocator().free(r.bytes);
            finished = true;
            break;
        } else |err| try testing.expect(err == error.OutOfMemory);
    }
    try testing.expect(finished);
}

test "bind: a caller codec in binary with no type OID goes as text; with a type, in binary" {
    const gpa = testing.allocator;
    var b = try pgtypes.bind(gpa, .{BinNoOid{}});
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u32, &.{0}, b.types);
    try testing.expectEqualSlices(Format, &.{.text}, b.formats);
    try testing.expectEqualStrings("ab", b.values[0].?);
    var f = try pgtypes.bindFor(gpa, &.{oid.bytea}, .{BinNoOid{}});
    defer f.deinit(gpa);
    try testing.expectEqualSlices(Format, &.{.binary}, f.formats);
}

test "bind: a caller codec's buffer is freed when memory runs out while it is written" {
    var i: usize = 0;
    var finished = false;
    while (i < 64) : (i += 1) {
        var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i, .resize_fail_index = 0 });
        if (pgtypes.bind(fa.allocator(), .{BigEnc{}})) |bound| {
            var b = bound;
            b.deinit(fa.allocator());
            finished = true;
            break;
        } else |err| try testing.expect(err == error.OutOfMemory);
    }
    try testing.expect(finished);
}
