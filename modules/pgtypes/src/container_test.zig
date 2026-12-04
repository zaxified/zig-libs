// SPDX-License-Identifier: MIT

//! Tests through the public API that the whole-module mutation audit of
//! 2026-12-02 found missing (each names what it pins). Expected values come
//! from the server's behaviour (SPEC.md, the recorded transcripts), never
//! from this module's own output.

const std = @import("std");
const testing = std.testing;
const pgtypes = @import("root.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const container = pgtypes.container;
const oid = pgtypes.oid;
const Value = pgtypes.Value;
const Registry = pgtypes.Registry;

/// Big-endian bytes under construction.
const B = struct {
    list: std.ArrayList(u8) = .empty,
    a: Allocator,

    fn put(b: *B, comptime T: type, v: T) !void {
        var buf: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &buf, v, .big);
        try b.list.appendSlice(b.a, &buf);
    }

    fn raw(b: *B, s: []const u8) !void {
        try b.list.appendSlice(b.a, s);
    }

    fn bytes(b: *const B) []const u8 {
        return b.list.items;
    }
};

fn be(a: Allocator, comptime T: type, v: T) ![]const u8 {
    var b: B = .{ .a = a };
    try b.put(T, v);
    return b.bytes();
}

/// A binary range: flags, then each given bound as a length and its bytes.
fn rangeBin(a: Allocator, flags: u8, lo: ?[]const u8, hi: ?[]const u8) ![]const u8 {
    var b: B = .{ .a = a };
    try b.put(u8, flags);
    for ([_]?[]const u8{ lo, hi }) |x| if (x) |bytes| {
        try b.put(i32, @intCast(bytes.len));
        try b.raw(bytes);
    };
    return b.bytes();
}

/// A binary multirange of the given binary ranges.
fn multiBin(a: Allocator, ranges: []const []const u8) ![]const u8 {
    var b: B = .{ .a = a };
    try b.put(i32, @intCast(ranges.len));
    for (ranges) |r| {
        try b.put(i32, @intCast(r.len));
        try b.raw(r);
    }
    return b.bytes();
}

fn arrayText(a: Allocator, arr: container.Array) ![]const u8 {
    var aw: Writer.Allocating = .init(a);
    try container.formatArrayText(&aw.writer, arr);
    return aw.written();
}

fn rangeText(a: Allocator, rg: container.Range) ![]const u8 {
    var aw: Writer.Allocating = .init(a);
    try container.formatRangeText(&aw.writer, rg);
    return aw.written();
}

fn textArray(dim: *[1]container.Dim, items: []const ?Value) container.Array {
    dim.* = .{.{ .len = @intCast(items.len), .lower = 1 }};
    return .{ .elem = oid.text, .dims = dim, .items = items };
}

// ── arrays, binary ───────────────────────────────────────────────────────────

test "pgtypes mutants: array binary: element count guards, dimension product, element length" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();

    // (1244) three dimensions of 2^30: the first already exceeds the server's
    // element limit; the product of all three would overflow u64.
    {
        var b: B = .{ .a = a };
        try b.put(i32, 3);
        try b.put(i32, 0);
        try b.put(u32, oid.int4);
        for (0..3) |_| {
            try b.put(i32, 1 << 30);
            try b.put(i32, 1);
        }
        try testing.expectError(error.InvalidBinary, container.decodeArrayBinary(a, null, oid.int4, b.bytes()));
    }

    // (1248, 1250) two elements announced but only four bytes follow: refused
    // before anything is allocated (the allocator is made to fail at once).
    {
        var b: B = .{ .a = a };
        try b.put(i32, 1);
        try b.put(i32, 0);
        try b.put(u32, oid.int4);
        try b.put(i32, 2);
        try b.put(i32, 1);
        try b.put(i32, -1);
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(error.InvalidBinary, container.decodeArrayBinary(fa.allocator(), null, oid.int4, b.bytes()));
    }

    // (1254) an element length below -1.
    {
        var b: B = .{ .a = a };
        try b.put(i32, 1);
        try b.put(i32, 1);
        try b.put(u32, oid.int4);
        try b.put(i32, 1);
        try b.put(i32, 1);
        try b.put(i32, -2);
        try testing.expectError(error.InvalidBinary, container.decodeArrayBinary(a, null, oid.int4, b.bytes()));
    }

    // (1260, 1261) the element OID is held to the expected one for a type
    // below 10000 only: 9999 is checked, 10000 is not.
    var head: B = .{ .a = a };
    try head.put(i32, 0);
    try head.put(i32, 0);
    try head.put(u32, 1);
    try testing.expectError(error.InvalidBinary, container.decodeArrayBinary(a, null, 9999, head.bytes()));
    const empty = try container.decodeArrayBinary(a, null, 10000, head.bytes());
    try testing.expectEqual(@as(usize, 0), empty.items.len);
}

test "pgtypes mutants: binaryLen of an empty range counts the flags byte only" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const one: Value = .{ .int4 = 1 };
    const rg: container.Range = .{ .type = oid.int4range, .sub = oid.int4, .empty = true, .lower = &one, .upper = &one, .lower_inc = false, .upper_inc = false };
    try testing.expectEqual(@as(usize, 1), container.binaryLen(.{ .range = rg }));
    var aw: Writer.Allocating = .init(a);
    try container.encodeRangeBinary(&aw.writer, rg);
    try testing.expectEqualStrings("\x01", aw.written());
}

// ── arrays, text ─────────────────────────────────────────────────────────────

test "pgtypes mutants: array text: elements holding white space or specials are quoted" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // The server's array_out quotes on space, \t, \n, \r, \v and \f.
    const items = [_]?Value{
        .{ .text = "a\nb" }, .{ .text = "a\rb" }, .{ .text = "a\x0bb" }, .{ .text = "a\x0cb" },
        .{ .text = "a\tb" }, .{ .text = "a b" },  .{ .text = "abc" },    .{ .text = "" },
        .{ .text = "a\"b" }, .{ .text = "a\\b" }, .{ .text = "a{b" },    .{ .text = "a}b" },
        .{ .text = "a,b" },  .{ .text = "NULL" }, .{ .text = "null" },   null,
    };
    var dim: [1]container.Dim = undefined;
    const got = try arrayText(a, textArray(&dim, &items));
    try testing.expectEqualStrings(
        "{\"a\nb\",\"a\rb\",\"a\x0bb\",\"a\x0cb\",\"a\tb\",\"a b\",abc,\"\"," ++
            "\"a\\\"b\",\"a\\\\b\",\"a{b\",\"a}b\",\"a,b\",\"NULL\",\"null\",NULL}",
        got,
    );
    // Numbers stay bare.
    const nums = [_]?Value{ .{ .int4 = 1 }, .{ .int4 = -22 } };
    const ints: container.Array = .{ .elem = oid.int4, .dims = &.{.{ .len = 2, .lower = 1 }}, .items = &nums };
    try testing.expectEqualStrings("{1,-22}", try arrayText(a, ints));
}

test "pgtypes mutants: array text: a quoted element of more than one buffer is written whole" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // The element is an array of 30 texts with a space each: its text is
    // 6 * 30 + 1 bytes, quoted and escaped in several writes after the
    // first white space.
    var inner_items: [30]?Value = undefined;
    for (&inner_items) |*it| it.* = .{ .text = "a b" };
    var inner_dim: [1]container.Dim = undefined;
    const inner = textArray(&inner_dim, &inner_items);
    const outer_items = [_]?Value{.{ .array = inner }};
    var outer_dim: [1]container.Dim = undefined;
    const outer = textArray(&outer_dim, &outer_items);

    var want: std.ArrayList(u8) = .empty;
    try want.appendSlice(a, "{\"{");
    for (0..30) |i| {
        if (i > 0) try want.append(a, ',');
        try want.appendSlice(a, "\\\"a b\\\"");
    }
    try want.appendSlice(a, "}\"}");
    try testing.expectEqualStrings(want.items, try arrayText(a, outer));
}

test "pgtypes mutants: array text decode: dimension prefix" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();

    // Six dimensions are allowed, seven are not.
    const six = try container.decodeArrayText(a, null, oid.int4, "[1:1][1:1][1:1][1:1][1:1][1:1]={{{{{{1}}}}}}");
    try testing.expectEqual(@as(usize, 6), six.dims.len);
    try testing.expectEqual(@as(usize, 1), six.items.len);
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[1:1][1:1][1:1][1:1][1:1][1:1][1:1]={{{{{{{1}}}}}}}"));

    // A bound outside i32 is refused whichever side it is on.
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[2147483648:0]={1}"));
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[-1:4294967296]={1,2}"));
    // The upper bound below the lower one.
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[5:1]={1}"));
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[3:1]={1,2,3}"));

    // The digit 9 counts as a digit of a bound.
    const nine = try container.decodeArrayText(a, null, oid.int4, "[9:9]={1}");
    try testing.expectEqual(@as(i32, 9), nine.dims[0].lower);
    try testing.expectEqual(@as(u32, 1), nine.dims[0].len);
    const nn = try container.decodeArrayText(a, null, oid.int4, "[19:20]={1,2}");
    try testing.expectEqual(@as(i32, 19), nn.dims[0].lower);
    try testing.expectEqual(@as(u32, 2), nn.dims[0].len);

    // The dimensions named must be the ones the braces have.
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[1:1]={{1}}"));
    try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, "[1:1][1:1]={1}"));
}

test "pgtypes mutants: array text decode: structure" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const bad = [_][]const u8{
        "{1}x", // trailing bytes
        "{1 2}", // two elements without a delimiter
        "{1;2}",
        "{{},{1}}", // an empty sub-array
        "{{1},{}}",
        "{{{1}},{2}}", // leaves at different depths
        "{{{{{{{1}}}}}}}", // seven levels
        "{{{{{{{}}}}}}}",
    };
    for (bad) |s| try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.int4, s));
    // Six levels are fine.
    const six = try container.decodeArrayText(a, null, oid.int4, "{{{{{{1}}}}}}");
    try testing.expectEqual(@as(usize, 6), six.dims.len);
}

test "pgtypes mutants: array text decode: unquoted text elements" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // The module reads the server's output, where an unquoted element holds
    // none of these bytes: each one is refused.
    for ([_][]const u8{ "{a{b}", "{a\"b}", "{a\\b}", "{a b}", "{a\tb}", "{a,}", "{,a}", "{a,,b}" }) |s|
        try testing.expectError(error.InvalidText, container.decodeArrayText(a, null, oid.text, s));
    // NULL is read in any case.
    const nulls = try container.decodeArrayText(a, null, oid.text, "{null,Null,NULL,nUlL}");
    try testing.expectEqual(@as(usize, 4), nulls.items.len);
    for (nulls.items) |it| try testing.expect(it == null);
    // Quoted, it is text.
    const quoted = try container.decodeArrayText(a, null, oid.text, "{\"null\",\"NULL\"}");
    try testing.expectEqualStrings("null", quoted.items[0].?.text);
    try testing.expectEqualStrings("NULL", quoted.items[1].?.text);
}

test "pgtypes mutants: an empty array keeps the delimiter of a user-defined element type" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var reg = Registry.init(testing.allocator);
    defer reg.deinit();
    // A domain over box has the delimiter `;` (observed, see container.zig).
    try reg.add(.{ .oid = 20001, .name = "boxd", .kind = .{ .domain = oid.box }, .delim = ';' });
    const arr = try container.decodeArrayText(a, &reg, 20001, "{}");
    try testing.expectEqual(@as(?u8, ';'), arr.delim);
    try testing.expectEqual(@as(usize, 0), arr.items.len);
}

// ── ranges ───────────────────────────────────────────────────────────────────

test "pgtypes mutants: range binary: not a range type, empty flags, infinite dates" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();

    // A scalar type is no range type.
    try testing.expectError(error.UnsupportedType, container.decodeRangeBinary(a, null, oid.int4, "\x01"));
    try testing.expectError(error.UnsupportedType, container.decodeRangeText(a, null, oid.int4, "empty"));

    // The empty range has no inclusive bound.
    const e = try container.decodeRangeBinary(a, null, oid.int4range, "\x01");
    try testing.expect(e.empty and !e.lower_inc and !e.upper_inc);
    const et = try container.decodeRangeText(a, null, oid.int4range, "empty");
    try testing.expect(et.empty and !et.lower_inc and !et.upper_inc);
    // [3,3) is empty too.
    const three = try be(a, i32, 3);
    const e2 = try container.decodeRangeBinary(a, null, oid.int4range, try rangeBin(a, 0x02, three, three));
    try testing.expect(e2.empty and !e2.lower_inc and !e2.upper_inc);

    // A date's infinity is never stepped, whichever the flags: (-infinity,2000-01-01)
    // and [2000-01-01,infinity] stay as they are.
    const ninf = try be(a, i32, std.math.minInt(i32));
    const pinf = try be(a, i32, std.math.maxInt(i32));
    const d0 = try be(a, i32, 0);
    const r1 = try container.decodeRangeBinary(a, null, oid.daterange, try rangeBin(a, 0x00, ninf, d0));
    try testing.expectEqual(@as(i32, std.math.minInt(i32)), r1.lower.?.date);
    try testing.expect(!r1.lower_inc);
    try testing.expectEqual(@as(i32, 0), r1.upper.?.date);
    try testing.expect(!r1.upper_inc);
    const r2 = try container.decodeRangeBinary(a, null, oid.daterange, try rangeBin(a, 0x06, d0, pinf));
    try testing.expectEqual(@as(i32, 0), r2.lower.?.date);
    try testing.expect(r2.lower_inc);
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), r2.upper.?.date);
    try testing.expect(r2.upper_inc);
}

test "pgtypes mutants: orderable subtypes" {
    for ([_]u32{ oid.int2, oid.int4, oid.int8, oid.float4, oid.float8, oid.numeric, oid.date, oid.time, oid.timestamp, oid.timestamptz }) |t|
        try testing.expect(container.orderable(t));
    for ([_]u32{ oid.text, oid.bool, oid.uuid, oid.interval, oid.timetz, oid.bytea, oid.int4range, oid.box, oid.json }) |t|
        try testing.expect(!container.orderable(t));
}

test "pgtypes mutants: user-defined ranges: bounds of each ordered subtype are compared in the right order" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var reg = Registry.init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 20010, .name = "i2r", .kind = .{ .range = .{ .sub = oid.int2, .canonical = false } } });
    try reg.add(.{ .oid = 20011, .name = "f4r", .kind = .{ .range = .{ .sub = oid.float4, .canonical = false } } });
    try reg.add(.{ .oid = 20012, .name = "tmr", .kind = .{ .range = .{ .sub = oid.time, .canonical = false } } });
    try reg.add(.{ .oid = 20013, .name = "txr", .kind = .{ .range = .{ .sub = oid.text, .canonical = false } } });
    try reg.add(.{ .oid = 20002, .name = "dom", .kind = .{ .domain = oid.int4 } });
    try reg.add(.{ .oid = 20003, .name = "domr", .kind = .{ .range = .{ .sub = 20002, .canonical = false } } });

    // int2 [1,2)
    const r2 = try container.decodeRangeBinary(a, &reg, 20010, try rangeBin(a, 0x02, try be(a, i16, 1), try be(a, i16, 2)));
    try testing.expect(!r2.empty);
    try testing.expectEqual(@as(i16, 1), r2.lower.?.int2);
    try testing.expectEqual(@as(i16, 2), r2.upper.?.int2);
    // and its bounds the wrong way round are refused.
    try testing.expectError(error.InvalidBinary, container.decodeRangeBinary(a, &reg, 20010, try rangeBin(a, 0x02, try be(a, i16, 2), try be(a, i16, 1))));

    // float4 [1.0,2.0)
    const r4 = try container.decodeRangeBinary(a, &reg, 20011, try rangeBin(a, 0x02, "\x3f\x80\x00\x00", "\x40\x00\x00\x00"));
    try testing.expect(!r4.empty);
    try testing.expectEqual(@as(f32, 1.0), r4.lower.?.float4);
    try testing.expectEqual(@as(f32, 2.0), r4.upper.?.float4);
    try testing.expectError(error.InvalidBinary, container.decodeRangeBinary(a, &reg, 20011, try rangeBin(a, 0x02, "\x40\x00\x00\x00", "\x3f\x80\x00\x00")));

    // time [1us,2us)
    const rt = try container.decodeRangeBinary(a, &reg, 20012, try rangeBin(a, 0x02, try be(a, i64, 1), try be(a, i64, 2)));
    try testing.expect(!rt.empty);
    try testing.expectEqual(@as(i64, 1), rt.lower.?.time);
    try testing.expectEqual(@as(i64, 2), rt.upper.?.time);
    try testing.expectError(error.InvalidBinary, container.decodeRangeBinary(a, &reg, 20012, try rangeBin(a, 0x02, try be(a, i64, 2), try be(a, i64, 1))));

    // text has no order here: two bounds cannot be compared.
    try testing.expectError(error.UnsupportedType, container.decodeRangeBinary(a, &reg, 20013, try rangeBin(a, 0x02, "a", "b")));
    // one bound needs no comparison.
    const one = try container.decodeRangeBinary(a, &reg, 20013, try rangeBin(a, 0x12, "a", null));
    try testing.expectEqualStrings("a", one.lower.?.text);

    // The bound of a range over a user-defined type is decoded with the registry.
    const rd = try container.decodeRangeBinary(a, &reg, 20003, try rangeBin(a, 0x12, try be(a, i32, 5), null));
    try testing.expectEqual(@as(i32, 5), rd.lower.?.int4);
}

test "pgtypes mutants: range text: bounds are quoted when they hold specials" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // The server's range_out quotes on `"`, `\`, `(`, `)`, `[`, `]`, `,`,
    // white space and for the empty string, doubling `"` and `\`.
    const cases = [_][2][]const u8{
        .{ "a\"b", "[\"a\"\"b\",)" },
        .{ "a\\b", "[\"a\\\\b\",)" },
        .{ "a,b", "[\"a,b\",)" },
        .{ "a(b", "[\"a(b\",)" },
        .{ "a)b", "[\"a)b\",)" },
        .{ "a[b", "[\"a[b\",)" },
        .{ "a]b", "[\"a]b\",)" },
        .{ "a b", "[\"a b\",)" },
        .{ "", "[\"\",)" },
        .{ "abc", "[abc,)" },
    };
    for (cases) |c| {
        const lo: Value = .{ .text = c[0] };
        const rg: container.Range = .{ .type = oid.int4range, .sub = oid.text, .empty = false, .lower = &lo, .upper = null, .lower_inc = true, .upper_inc = false };
        try testing.expectEqualStrings(c[1], try rangeText(a, rg));
    }
}

test "pgtypes mutants: range text decode: malformed texts" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var reg = Registry.init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 20013, .name = "txr", .kind = .{ .range = .{ .sub = oid.text, .canonical = false } } });

    const int4_bad = [_][]const u8{
        "[\"1", // an unterminated quote
        "[\"1\\", // a backslash at the end of a quote
        "x5,7)", // no opening bracket
        "[1)2)", // no comma
        "[1,2", // no closing bracket
        "(1,5)", // not canonical (the lower bound is exclusive)
        "[1,11]", // not canonical (the upper bound is inclusive)
        "[3,3)", // an empty range is written `empty`
        "[1,5)x", // trailing bytes
        "[1,5))",
    };
    for (int4_bad) |s| try testing.expectError(error.InvalidText, container.decodeRangeText(a, null, oid.int4range, s));
    // A closing byte that is neither `]` nor `)` (`(` and `,` end the bound too).
    for ([_][]const u8{ "[1,2(", "[1,2,", "(1,1)", "[1,1)" }) |s|
        try testing.expectError(error.InvalidText, container.decodeRangeText(a, null, oid.numrange, s));
    // An unquoted timestamp holds a space: the server quotes it.
    try testing.expectError(error.InvalidText, container.decodeRangeText(a, null, oid.tsrange, "[2000-01-01 00:00:00,)"));
    // An unquoted bound holds none of `"`, `\`, `(`, `[`.
    for ([_][]const u8{ "[a\"b,)", "[a\\b,)", "[a(b,)", "[a[b,)" }) |s|
        try testing.expectError(error.InvalidText, container.decodeRangeText(a, &reg, 20013, s));
    // Quoted, they are text.
    const q = try container.decodeRangeText(a, &reg, 20013, "[\"a(b\",)");
    try testing.expectEqualStrings("a(b", q.lower.?.text);
    const q2 = try container.decodeRangeText(a, &reg, 20013, "[\"a\"\"b\\\\c\",)");
    try testing.expectEqualStrings("a\"b\\c", q2.lower.?.text);
}

// ── multiranges ──────────────────────────────────────────────────────────────

test "pgtypes mutants: multirange binary: normalising" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();

    // [1,) and [2,5) merge into [1,): an unbounded upper bound is the last.
    const inf1 = try rangeBin(a, 0x12, try be(a, i32, 1), null);
    const r25 = try rangeBin(a, 0x02, try be(a, i32, 2), try be(a, i32, 5));
    for ([_][2][]const u8{ .{ inf1, r25 }, .{ r25, inf1 } }) |order| {
        const m = try container.decodeMultirangeBinary(a, null, oid.int4range, try multiBin(a, &order));
        try testing.expectEqual(@as(usize, 1), m.ranges.len);
        try testing.expectEqual(@as(i32, 1), m.ranges[0].lower.?.int4);
        try testing.expect(m.ranges[0].upper == null);
        try testing.expect(!m.ranges[0].upper_inc);
    }

    // tsrange: [1,3] and (3,5) merge into [1,5): the shared 3 belongs to the first.
    const ts = struct {
        fn v(al: Allocator, x: i64) ![]const u8 {
            return be(al, i64, x);
        }
    }.v;
    const t13 = try rangeBin(a, 0x06, try ts(a, 1), try ts(a, 3));
    const t35 = try rangeBin(a, 0x00, try ts(a, 3), try ts(a, 5));
    for ([_][2][]const u8{ .{ t13, t35 }, .{ t35, t13 } }) |order| {
        const m = try container.decodeMultirangeBinary(a, null, oid.tsrange, try multiBin(a, &order));
        try testing.expectEqual(@as(usize, 1), m.ranges.len);
        try testing.expectEqual(@as(i64, 1), m.ranges[0].lower.?.timestamp);
        try testing.expect(m.ranges[0].lower_inc);
        try testing.expectEqual(@as(i64, 5), m.ranges[0].upper.?.timestamp);
        try testing.expect(!m.ranges[0].upper_inc);
    }
    // [1,3) and (3,5) do not touch: the 3 belongs to neither.
    const t13x = try rangeBin(a, 0x02, try ts(a, 1), try ts(a, 3));
    const sep = try container.decodeMultirangeBinary(a, null, oid.tsrange, try multiBin(a, &.{ t13x, t35 }));
    try testing.expectEqual(@as(usize, 2), sep.ranges.len);

    // Equal lower bounds, one exclusive: (1,5) and [1,3) make [1,5).
    const e15 = try rangeBin(a, 0x00, try ts(a, 1), try ts(a, 5));
    const in13 = try rangeBin(a, 0x02, try ts(a, 1), try ts(a, 3));
    for ([_][2][]const u8{ .{ e15, in13 }, .{ in13, e15 } }) |order| {
        const m = try container.decodeMultirangeBinary(a, null, oid.tsrange, try multiBin(a, &order));
        try testing.expectEqual(@as(usize, 1), m.ranges.len);
        try testing.expect(m.ranges[0].lower_inc);
        try testing.expectEqual(@as(i64, 5), m.ranges[0].upper.?.timestamp);
    }
    // Equal upper bounds, one inclusive: [1,5) and [2,5] make [1,5].
    const in15 = try rangeBin(a, 0x02, try ts(a, 1), try ts(a, 5));
    const c25 = try rangeBin(a, 0x06, try ts(a, 2), try ts(a, 5));
    for ([_][2][]const u8{ .{ in15, c25 }, .{ c25, in15 } }) |order| {
        const m = try container.decodeMultirangeBinary(a, null, oid.tsrange, try multiBin(a, &order));
        try testing.expectEqual(@as(usize, 1), m.ranges.len);
        try testing.expect(m.ranges[0].upper_inc);
        try testing.expectEqual(@as(i64, 5), m.ranges[0].upper.?.timestamp);
    }
}

test "pgtypes mutants: multirange binary: a subtype that cannot be ordered is refused, not merged" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var reg = Registry.init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 20013, .name = "txr", .kind = .{ .range = .{ .sub = oid.text, .canonical = false } } });
    // [a,) and [b,): each alone needs no comparison, together they do.
    const ra = try rangeBin(a, 0x12, "a", null);
    const rb = try rangeBin(a, 0x12, "b", null);
    try testing.expectError(error.UnsupportedType, container.decodeMultirangeBinary(a, &reg, 20013, try multiBin(a, &.{ ra, rb })));
    const single = try container.decodeMultirangeBinary(a, &reg, 20013, try multiBin(a, &.{ra}));
    try testing.expectEqual(@as(usize, 1), single.ranges.len);
}

test "pgtypes mutants: multirange text decode: framing" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for ([_][]const u8{ "", "{", "}", "x}", "{[1,5)x", "{[1,5)x[7,9)}", "{[1,5)[7,9)}", "{[1,5),}", "[1,5)" }) |s|
        try testing.expectError(error.InvalidText, container.decodeMultirangeText(a, null, oid.int4range, s));
    const m = try container.decodeMultirangeText(a, null, oid.int4range, "{[1,5),[7,9)}");
    try testing.expectEqual(@as(usize, 2), m.ranges.len);
}

// ── records ──────────────────────────────────────────────────────────────────

test "pgtypes mutants: record binary" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();

    // A negative field count.
    try testing.expectError(error.InvalidBinary, container.decodeRecordBinary(a, null, oid.record, null, "\xff\xff\xff\xff"));

    // Two fields announced, one field's worth of bytes: refused before allocating.
    {
        var b: B = .{ .a = a };
        try b.put(i32, 2);
        try b.put(u32, oid.int4);
        try b.put(i32, -1);
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(error.InvalidBinary, container.decodeRecordBinary(fa.allocator(), null, oid.record, null, b.bytes()));
    }

    // One field announced, 7 bytes after the count (a field takes at least 8):
    // refused before allocating (the bound is over the bytes after the count).
    {
        var b: B = .{ .a = a };
        try b.put(i32, 1);
        try b.put(u32, oid.int4);
        try b.put(u8, 0);
        try b.put(u8, 0);
        try b.put(u8, 0);
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(error.InvalidBinary, container.decodeRecordBinary(fa.allocator(), null, oid.record, null, b.bytes()));
    }

    // A field length below -1.
    {
        var b: B = .{ .a = a };
        try b.put(i32, 1);
        try b.put(u32, oid.int4);
        try b.put(i32, -2);
        try testing.expectError(error.InvalidBinary, container.decodeRecordBinary(a, null, oid.record, null, b.bytes()));
    }

    // Bytes after the last field.
    try testing.expectError(error.InvalidBinary, container.decodeRecordBinary(a, null, oid.record, null, "\x00\x00\x00\x00\x00"));

    // The type of the record is the one named by the caller.
    const rec = try container.decodeRecordBinary(a, null, 12345, null, "\x00\x00\x00\x00");
    try testing.expectEqual(@as(u32, 12345), rec.type);
    try testing.expectEqual(@as(usize, 0), rec.fields.len);

    // A composite's field has its attribute's type, whatever OID passed
    // (above 10000), and its value is decoded as that type.
    var reg = Registry.init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 20020, .name = "intdom", .kind = .{ .domain = oid.int4 } });
    {
        var b: B = .{ .a = a };
        try b.put(i32, 1);
        try b.put(u32, oid.int4);
        try b.put(i32, 4);
        try b.put(i32, 7);
        const r = try container.decodeRecordBinary(a, &reg, 20021, &.{20020}, b.bytes());
        try testing.expectEqual(@as(u32, 20021), r.type);
        try testing.expectEqual(@as(u32, 20020), r.fields[0].type);
        try testing.expectEqual(@as(i32, 7), r.fields[0].value.?.int4);
    }
}

test "pgtypes mutants: record text: quoting" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // The server's record_out quotes on `"`, `\`, `(`, `)`, `,`, white space
    // and for the empty string, doubling `"` and `\`; NULL is nothing.
    const fields = [_]container.Field{
        .{ .type = oid.text, .value = .{ .text = "a\"b" } },
        .{ .type = oid.text, .value = .{ .text = "a\\b" } },
        .{ .type = oid.text, .value = .{ .text = "a,b" } },
        .{ .type = oid.text, .value = .{ .text = "a(b" } },
        .{ .type = oid.text, .value = .{ .text = "a)b" } },
        .{ .type = oid.text, .value = .{ .text = "a b" } },
        .{ .type = oid.text, .value = .{ .text = "" } },
        .{ .type = oid.text, .value = .{ .text = "abc" } },
        .{ .type = oid.text, .value = null },
    };
    var aw: Writer.Allocating = .init(a);
    try container.formatRecordText(&aw.writer, .{ .type = oid.record, .fields = &fields });
    try testing.expectEqualStrings("(\"a\"\"b\",\"a\\\\b\",\"a,b\",\"a(b\",\"a)b\",\"a b\",\"\",abc,)", aw.written());
}

test "pgtypes mutants: record text decode: malformed texts" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const one_int = [_]u32{oid.int4};
    const two_int = [_]u32{ oid.int4, oid.int4 };
    const one_text = [_]u32{oid.text};
    for ([_][]const u8{ "", "(", "x)", "(1x", "(1,2)" }) |s|
        try testing.expectError(error.InvalidText, container.decodeRecordText(a, null, oid.record, &one_int, s));
    // A quoted field followed by something other than a comma.
    try testing.expectError(error.InvalidText, container.decodeRecordText(a, null, oid.record, &two_int, "(\"1\"x2)"));
    try testing.expectError(error.InvalidText, container.decodeRecordText(a, null, oid.record, &two_int, "(1"));
    // An unquoted field holds none of `"`, `\`, `(`, `)` or white space.
    for ([_][]const u8{ "(a\"b)", "(a\\b)", "(a(b)", "(a)b)", "(a b)", "(a\tb)" }) |s|
        try testing.expectError(error.InvalidText, container.decodeRecordText(a, null, oid.record, &one_text, s));
    // The well-formed ones.
    const ok = try container.decodeRecordText(a, null, oid.record, &two_int, "(\"1\",2)");
    try testing.expectEqual(@as(i32, 1), ok.fields[0].value.?.int4);
    try testing.expectEqual(@as(i32, 2), ok.fields[1].value.?.int4);
    const nul = try container.decodeRecordText(a, null, oid.record, &two_int, "(,2)");
    try testing.expect(nul.fields[0].value == null);
}

test "pgtypes mutants: explicit bounds with empty braces are refused (observed: the server refuses them)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    // PG 19 (2026-12-02): '[1:0]={}' and '[2:1]={}' "upper bound cannot be less than lower
    // bound", '[1:1]={}' "malformed array literal"; its output writes an empty array as `{}`.
    for ([_][]const u8{ "[1:0]={}", "[1:1]={}", "[2:1]={}" }) |s|
        try testing.expectError(error.InvalidText, pgtypes.decode(arena.allocator(), pgtypes.oid._int4, .text, s));
}
