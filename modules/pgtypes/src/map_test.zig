// SPDX-License-Identifier: MIT

//! Tests through the public API that the whole-module mutation audit of
//! 2026-12-02 found missing (each names what it pins). Expected values come
//! from the server's behaviour (SPEC.md, the recorded transcripts), never
//! from this module's own output.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const pg = @import("pg");
const decimal = @import("decimal");
const datefmt = @import("datefmt");
const pgtypes = @import("root.zig");

const oid = pgtypes.oid;
const Value = pgtypes.Value;
const Format = pgtypes.Format;
const Registry = pgtypes.Registry;
const as = pgtypes.as;

fn field(name: []const u8, t: u32, format: Format) pg.query.Field {
    return .{ .name = name, .table_oid = 0, .column = 0, .type_oid = t, .type_size = -1, .type_modifier = -1, .format = format };
}

fn formatted(gpa: Allocator, v: Value) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try pgtypes.formatText(&aw.writer, v);
    return aw.toOwnedSlice();
}

fn expectText(v: Value, s: []const u8) !void {
    try testing.expect(v == .text);
    try testing.expectEqualStrings(s, v.text);
}

/// Runs `f(allocator, args…)` with an allocator failing at `first`, `first + 1`, …
/// until it succeeds: every failure must come out as OutOfMemory with nothing
/// leaked (`first`: the first allocation to fail).
fn expectOnlyOutOfMemory(first: usize, comptime f: anytype, args: anytype) !void {
    var idx = first;
    while (idx < 100_000) : (idx += 1) {
        var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = idx, .resize_fail_index = 0 });
        if (@call(.auto, f, .{fa.allocator()} ++ args)) |_| {
            try testing.expect(!fa.has_induced_failure);
            return;
        } else |err| {
            if (err != error.OutOfMemory) return err;
            try testing.expectEqual(fa.allocated_bytes, fa.freed_bytes);
        }
    }
    return error.TestUnexpectedResult;
}

// ── value.zig: flags, dispatch ──────────────────────────────────────────────

test "reg* types: an OID in binary, a name in text, no server text from the value" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const regs = [_]u32{ oid.regproc, oid.regprocedure, oid.regoper, oid.regoperator, oid.regclass, oid.regtype, oid.regconfig, oid.regdictionary, oid.regnamespace, oid.regrole, oid.regcollation, oid.regdatabase };
    for (regs) |t| {
        try testing.expect(pgtypes.isReg(t));
        try testing.expect(pgtypes.supports(t));
        try testing.expect(!pgtypes.textIsServers(t));
        const bin = try pgtypes.decode(a, t, .binary, "\x00\x00\x04\xeb");
        try testing.expect(bin == .oid);
        try testing.expectEqual(@as(u32, 1259), bin.oid);
        try expectText(try pgtypes.decode(a, t, .text, "pg_class"), "pg_class");
    }
    try testing.expect(!pgtypes.isReg(oid.oid));
    try testing.expect(!pgtypes.isReg(oid.text));
}

test "supports and textIsServers: unknown OIDs, money, arrays, _record" {
    // Not in the catalog: no binary codec, the text is whatever the server wrote.
    try testing.expect(!pgtypes.supports(16384));
    try testing.expect(pgtypes.textIsServers(16384));
    // money's text is the locale's; an array of it inherits that.
    try testing.expect(!pgtypes.textIsServers(oid.money));
    try testing.expect(!pgtypes.textIsServers(oid._money));
    try testing.expect(!pgtypes.textIsServers(oid._regclass));
    try testing.expect(pgtypes.textIsServers(oid._int4));
    // An array of anonymous rows reads like any array.
    try testing.expect(pgtypes.supports(oid._record));
    try testing.expect(pgtypes.textIsServers(oid._record));
    // A type with no codec.
    try testing.expect(!pgtypes.supports(oid.aclitem));
    try testing.expect(!pgtypes.supports(oid._aclitem));
    try testing.expect(pgtypes.textIsServers(oid.aclitem));
}

test "lookup finds every catalog entry, the last one included" {
    for (pgtypes.catalog.types) |t| {
        const found = pgtypes.lookup(t.oid) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(t.oid, found.oid);
    }
    try testing.expect(pgtypes.lookup(0) == null);
    try testing.expect(pgtypes.lookup(std.math.maxInt(u32)) == null);
}

test "anyarray and anycompatiblearray: the element type is in the binary header, text passes through" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 70001, .name = "mood", .kind = .{ .enumeration = &.{ "sad", "ok" } } });
    // {1,2} as int4: ndim 1, flags 0, element OID 23, dim (2, lower 1), two items.
    const ints = "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x17\x00\x00\x00\x02\x00\x00\x00\x01" ++
        "\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x02";
    // {sad} as the user enum 70001.
    var enum_arr: [27]u8 = undefined;
    std.mem.writeInt(i32, enum_arr[0..4], 1, .big);
    std.mem.writeInt(i32, enum_arr[4..8], 0, .big);
    std.mem.writeInt(u32, enum_arr[8..12], 70001, .big);
    std.mem.writeInt(i32, enum_arr[12..16], 1, .big);
    std.mem.writeInt(i32, enum_arr[16..20], 1, .big);
    std.mem.writeInt(i32, enum_arr[20..24], 3, .big);
    @memcpy(enum_arr[24..27], "sad");
    for ([_]u32{ oid.anyarray, oid.anycompatiblearray }) |t| {
        try testing.expect(pgtypes.supports(t));
        const v = try pgtypes.decode(a, t, .binary, ints);
        try testing.expectEqual(oid.int4, v.array.elem);
        try testing.expectEqual(@as(usize, 2), v.array.items.len);
        try testing.expectEqual(@as(i32, 1), v.array.items[0].?.int4);
        try testing.expectEqual(@as(i32, 2), v.array.items[1].?.int4);
        // Text names no element type: the elements stay text.
        const tv = try pgtypes.decode(a, t, .text, "{1,2}");
        try testing.expectEqual(@as(usize, 2), tv.array.items.len);
        try expectText(tv.array.items[0].?, "1");
        // The shortest valid input: the 12-byte header of an empty array.
        var hdr: [12]u8 = @splat(0);
        std.mem.writeInt(u32, hdr[8..12], oid.int4, .big);
        const e = try pgtypes.decode(a, t, .binary, &hdr);
        try testing.expectEqual(@as(usize, 0), e.array.items.len);
        try testing.expectError(error.InvalidBinary, pgtypes.decode(a, t, .binary, hdr[0..11]));
        try testing.expectError(error.InvalidBinary, pgtypes.decode(a, t, .binary, hdr[0..0]));
        // An element type this module has no codec for.
        std.mem.writeInt(u32, hdr[8..12], oid.aclitem, .big);
        try testing.expectError(error.UnsupportedType, pgtypes.decode(a, t, .binary, &hdr));
        // A user-defined element type needs the registry.
        const uv = try reg.decode(a, t, .binary, &enum_arr);
        try expectText(uv.array.items[0].?, "sad");
        try testing.expectError(error.UnsupportedType, pgtypes.decode(a, t, .binary, &enum_arr));
    }
}

test "decode: a type with no codec is its text, binary is refused; name is refused past 63 bytes in binary" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectText(try pgtypes.decode(a, oid.aclitem, .text, "=r/10"), "=r/10");
    try testing.expectError(error.UnsupportedType, pgtypes.decode(a, oid.aclitem, .binary, "x"));
    // An anonymous row names its field types in binary only: its text passes through.
    try expectText(try pgtypes.decode(a, oid.record, .text, "(1,\"a b\")"), "(1,\"a b\")");
    const long: [64]u8 = @splat('a');
    try testing.expectError(error.InvalidBinary, pgtypes.decode(a, oid.name, .binary, &long));
    try expectText(try pgtypes.decode(a, oid.name, .binary, long[0..63]), long[0..63]);
}

test "formatText of money is the stable rendering: two decimals, no symbol" {
    const pos = try formatted(testing.allocator, .{ .money = 12345 });
    defer testing.allocator.free(pos);
    try testing.expectEqualStrings("123.45", pos);
    const neg = try formatted(testing.allocator, .{ .money = -5 });
    defer testing.allocator.free(neg);
    try testing.expectEqualStrings("-0.05", neg);
}

test "Registry flags of every kind of user type" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try reg.addMany(&.{
        .{ .oid = 70001, .name = "mood", .kind = .{ .enumeration = &.{"sad"} } },
        .{ .oid = 70002, .name = "d_int", .kind = .{ .domain = oid.int4 } },
        .{ .oid = 70003, .name = "d_money", .kind = .{ .domain = oid.money } },
        .{ .oid = 70004, .name = "r_int", .kind = .{ .range = .{ .sub = oid.int4, .canonical = false } } },
        .{ .oid = 70005, .name = "r_money", .kind = .{ .range = .{ .sub = oid.money, .canonical = false } } },
        .{ .oid = 70006, .name = "r_text", .kind = .{ .range = .{ .sub = oid.text, .canonical = false } } },
        .{ .oid = 70007, .name = "mr_text", .kind = .{ .multirange = 70006 } },
        .{ .oid = 70008, .name = "c_ok", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.int4 }, .{ .name = "b", .type = oid.text } } } },
        .{ .oid = 70009, .name = "c_nocodec", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.aclitem }, .{ .name = "b", .type = oid.int4 } } } },
        .{ .oid = 70010, .name = "c_money", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.money }, .{ .name = "b", .type = oid.int4 } } } },
        .{ .oid = 70011, .name = "mr_int", .kind = .{ .multirange = 70004 } },
    });
    const Expect = struct { t: u32, supported: bool, text_servers: bool };
    const cases = [_]Expect{
        .{ .t = 70001, .supported = true, .text_servers = true },
        // A domain is its base type.
        .{ .t = 70002, .supported = true, .text_servers = true },
        .{ .t = 70003, .supported = true, .text_servers = false },
        // A range needs an ordered subtype.
        .{ .t = 70004, .supported = true, .text_servers = true },
        .{ .t = 70005, .supported = false, .text_servers = false },
        .{ .t = 70006, .supported = false, .text_servers = true },
        .{ .t = 70007, .supported = false, .text_servers = true },
        .{ .t = 70011, .supported = true, .text_servers = true },
        // A composite is as supported and as server-textual as its weakest attribute.
        .{ .t = 70008, .supported = true, .text_servers = true },
        .{ .t = 70009, .supported = false, .text_servers = true },
        .{ .t = 70010, .supported = true, .text_servers = false },
    };
    for (cases) |c| {
        try testing.expectEqual(c.supported, reg.supports(c.t));
        try testing.expectEqual(c.text_servers, reg.textIsServers(c.t));
    }
    // A range this module cannot order, and a multirange of it, are their text.
    try expectText(try reg.decode(a, 70006, .text, "[a,c)"), "[a,c)");
    try expectText(try reg.decode(a, 70007, .text, "{[a,c)}"), "{[a,c)}");
    try testing.expectError(error.UnsupportedType, reg.decode(a, 70006, .binary, "\x02"));
    try testing.expectError(error.UnsupportedType, reg.decode(a, 70007, .binary, "\x00\x00\x00\x00"));
}

test "a registry type under a built-in OID decides the flags of the arrays of it" {
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    // A hand-made registry is consulted before the catalog (as `decode` does).
    try reg.addMany(&.{
        .{ .oid = oid.aclitem, .name = "shadow_acl", .kind = .{ .composite = &.{.{ .name = "a", .type = oid.int4 }} } },
        .{ .oid = oid.int4, .name = "shadow_i4", .kind = .{ .composite = &.{.{ .name = "m", .type = oid.money }} } },
    });
    try testing.expect(!pgtypes.supports(oid._aclitem));
    try testing.expect(reg.supports(oid._aclitem));
    try testing.expect(pgtypes.textIsServers(oid._int4));
    try testing.expect(!reg.textIsServers(oid._int4));
}

test "Registry.add copies the names, the labels and the attribute names" {
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    var name = "mood".*;
    var l0 = "sad".*;
    var l1 = "ok".*;
    const labels = [_][]const u8{ &l0, &l1 };
    var cname = "comp".*;
    var an = "attr".*;
    const attrs = [_]Registry.Attribute{.{ .name = &an, .type = oid.int4 }};
    try reg.add(.{ .oid = 70001, .name = &name, .kind = .{ .enumeration = &labels } });
    try reg.addMany(&.{.{ .oid = 70002, .name = &cname, .kind = .{ .composite = &attrs } }});
    @memset(&name, 'x');
    @memset(&l0, 'x');
    @memset(&l1, 'x');
    @memset(&cname, 'x');
    @memset(&an, 'x');
    try testing.expectEqualStrings("mood", reg.get(70001).?.name);
    try testing.expectEqualStrings("sad", reg.get(70001).?.kind.enumeration[0]);
    try testing.expectEqualStrings("ok", reg.get(70001).?.kind.enumeration[1]);
    try testing.expectEqualStrings("comp", reg.get(70002).?.name);
    try testing.expectEqualStrings("attr", reg.get(70002).?.kind.composite[0].name);
}

// ── map.zig: rows and conversions ───────────────────────────────────────────

fn pairRegistry(gpa: Allocator) !Registry {
    var reg: Registry = .init(gpa);
    errdefer reg.deinit();
    try reg.addMany(&.{
        .{ .oid = 70003, .name = "pair", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.int4 }, .{ .name = "b", .type = oid.text } } } },
        .{ .oid = 70004, .name = "_pair", .kind = .{ .array = 70003 } },
        .{ .oid = 70005, .name = "outer", .kind = .{ .composite = &.{ .{ .name = "inner", .type = 70003 }, .{ .name = "tag", .type = oid.text } } } },
    });
    return reg;
}

test "scan: composites by attribute name need the registry at every layer" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg = try pairRegistry(testing.allocator);
    defer reg.deinit();
    // The struct's fields are in the reverse order of the attributes: by position
    // they would not convert at all.
    const P = struct { b: []const u8, a: i32 };
    const Outer = struct { tag: []const u8, inner: P };
    const R = struct { p: ?P, o: Outer, ps: []const P };
    const cols = [_]pg.query.Field{ field("p", 70003, .text), field("o", 70005, .text), field("ps", 70004, .text) };
    const vals = [_]?[]const u8{ "(5,x)", "(\"(7,y)\",t)", "{\"(1,u)\",\"(2,v)\"}" };
    const row: pg.conn.Row = .{ .values = &vals, .raw = undefined };
    const r = try pgtypes.scan(R, a, &reg, &cols, row);
    try testing.expectEqual(@as(i32, 5), r.p.?.a);
    try testing.expectEqualStrings("x", r.p.?.b);
    try testing.expectEqual(@as(i32, 7), r.o.inner.a);
    try testing.expectEqualStrings("y", r.o.inner.b);
    try testing.expectEqualStrings("t", r.o.tag);
    try testing.expectEqual(@as(usize, 2), r.ps.len);
    try testing.expectEqual(@as(i32, 2), r.ps[1].a);
    try testing.expectEqualStrings("v", r.ps[1].b);
    // The same through the values and through `as` of a decoded value.
    const r2 = try pgtypes.map.scanValues(R, a, &reg, &cols, &vals);
    try testing.expectEqual(@as(i32, 5), r2.p.?.a);
    const v = try reg.decode(a, 70003, .text, "(5,x)");
    try testing.expectEqual(@as(i32, 5), (try as(?P, a, &reg, v)).?.a);
    try testing.expect((try as(?P, a, &reg, null)) == null);
}

test "scan: a row shorter than its columns reads the missing values as NULL" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]pg.query.Field{ field("x", oid.int4, .text), field("y", oid.int4, .text) };
    const vals = [_]?[]const u8{"1"};
    const r = try pgtypes.map.scanValues(struct { x: i32, y: ?i32 }, a, null, &cols, &vals);
    try testing.expectEqual(@as(i32, 1), r.x);
    try testing.expectEqual(@as(?i32, null), r.y);
    try testing.expectError(error.UnexpectedNull, pgtypes.map.scanValues(struct { x: i32, y: i32 }, a, null, &cols, &vals));
}

test "as: a record into a struct takes the attributes it names, whatever else the record has" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg = try pairRegistry(testing.allocator);
    defer reg.deinit();
    const v = try reg.decode(a, 70003, .text, "(5,x)");
    // The record has more fields than the struct: fine by name, refused by position.
    try testing.expectEqual(@as(i32, 5), (try as(struct { a: i32 }, a, &reg, v)).a);
    try testing.expectError(error.TypeMismatch, as(struct { a: i32 }, a, null, v));
    // The registry says the type has two attributes but the record carries one field.
    const short = Value{ .record = .{ .type = 70003, .fields = &.{.{ .type = oid.int4, .value = .{ .int4 = 5 } }} } };
    try testing.expectError(error.MissingColumn, as(struct { a: i32, b: []const u8 }, a, &reg, short));
    try testing.expectEqual(@as(i32, 5), (try as(struct { a: i32 }, a, &reg, short)).a);
}

test "as: a Value of another kind is a TypeMismatch" {
    const a = testing.allocator;
    const Mood = enum { sad, ok };
    try testing.expectEqual(true, try as(bool, a, null, .{ .bool = true }));
    try testing.expectError(error.TypeMismatch, as(bool, a, null, .{ .int4 = 1 }));
    try testing.expectEqual(Mood.ok, try as(Mood, a, null, .{ .text = "ok" }));
    try testing.expectError(error.TypeMismatch, as(Mood, a, null, .{ .text = "nope" }));
    try testing.expectError(error.TypeMismatch, as(Mood, a, null, .{ .int4 = 1 }));
    try testing.expectError(error.TypeMismatch, as([16]u8, a, null, .{ .int4 = 1 }));
    try testing.expectError(error.TypeMismatch, as([6]u8, a, null, .{ .int4 = 1 }));
    try testing.expectError(error.TypeMismatch, as([6]u8, a, null, .{ .macaddr8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 } }));
    try testing.expectError(error.TypeMismatch, as([8]u8, a, null, .{ .int4 = 1 }));
    try testing.expectError(error.TypeMismatch, as([8]u8, a, null, .{ .macaddr = .{ 1, 2, 3, 4, 5, 6 } }));
    try testing.expectError(error.TypeMismatch, as(decimal.BigDecimal, a, null, .{ .int4 = 1 }));
    try testing.expectError(error.TypeMismatch, as(decimal.Decimal, a, null, .{ .int4 = 1 }));
}

test "as: every integer kind converts, a multi-dimensional array does not" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(i64, -5), try as(i64, a, null, .{ .int2 = -5 }));
    try testing.expectEqual(@as(i64, -6), try as(i64, a, null, .{ .int4 = -6 }));
    try testing.expectEqual(@as(i64, -7), try as(i64, a, null, .{ .int8 = -7 }));
    try testing.expectEqual(@as(u32, 7), try as(u32, a, null, .{ .oid = 7 }));
    try testing.expectEqual(@as(u64, 9), try as(u64, a, null, .{ .oid8 = 9 }));
    try testing.expectError(error.OutOfRange, as(i8, a, null, .{ .oid = 200 }));
    const flat = try pgtypes.decode(a, oid._int4, .text, "{1,2}");
    const items = try as([]const i32, a, null, flat);
    try testing.expectEqualSlices(i32, &.{ 1, 2 }, items);
    const grid = try pgtypes.decode(a, oid._int4, .text, "{{1,2},{3,4}}");
    try testing.expectError(error.TypeMismatch, as([]const i32, a, null, grid));
}

test "as: numeric into Decimal keeps exactly 12 fractional digits, BigDecimal refuses a numeric it cannot parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const twelve = try pgtypes.decode(a, oid.numeric, .text, "0.123456789012");
    try testing.expectEqual(try decimal.Decimal.parse("0.123456789012"), try as(decimal.Decimal, a, null, twelve));
    const thirteen = try pgtypes.decode(a, oid.numeric, .text, "0.1234567890123");
    try testing.expectError(error.OutOfRange, as(decimal.Decimal, a, null, thirteen));
    // 100001 integer digits are a valid numeric, past what BigDecimal parses.
    const digits = try a.alloc(u8, 100_001);
    @memset(digits, '0');
    digits[0] = '1';
    const huge = try pgtypes.decode(a, oid.numeric, .text, digits);
    try testing.expectError(error.OutOfRange, as(decimal.BigDecimal, a, null, huge));
}

// ── map.zig: parameters ─────────────────────────────────────────────────────

test "bind: the OID each Value kind is sent under, and bindFor accepts it for that OID" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const Case = struct { v: Value, t: u32 };
    const cases = [_]Case{
        .{ .v = .{ .int2 = 1 }, .t = oid.int2 },
        .{ .v = .{ .oid = 1 }, .t = oid.oid },
        .{ .v = .{ .oid8 = 1 }, .t = oid.oid8 },
        .{ .v = .{ .float4 = 1.5 }, .t = oid.float4 },
        .{ .v = .{ .char = 'a' }, .t = oid.char },
        .{ .v = .{ .bytea = "ab" }, .t = oid.bytea },
        .{ .v = .{ .uuid = @splat(1) }, .t = oid.uuid },
        .{ .v = try pgtypes.decode(a, oid.numeric, .text, "1.5"), .t = oid.numeric },
        .{ .v = .{ .money = 150 }, .t = oid.money },
        .{ .v = try pgtypes.decode(a, oid.varbit, .text, "101"), .t = oid.varbit },
        .{ .v = .{ .jsonb = "{}" }, .t = oid.jsonb },
        .{ .v = .{ .jsonpath = "$" }, .t = oid.jsonpath },
        .{ .v = .{ .pg_lsn = 1 }, .t = oid.pg_lsn },
        .{ .v = try pgtypes.decode(a, oid.tid, .text, "(5,7)"), .t = oid.tid },
        .{ .v = .{ .macaddr = .{ 1, 2, 3, 4, 5, 6 } }, .t = oid.macaddr },
        .{ .v = .{ .macaddr8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 } }, .t = oid.macaddr8 },
        .{ .v = try pgtypes.decode(a, oid.point, .text, "(1.5,-2)"), .t = oid.point },
        .{ .v = try pgtypes.decode(a, oid.line, .text, "{1,-1,0}"), .t = oid.line },
        .{ .v = try pgtypes.decode(a, oid.lseg, .text, "[(0,0),(1,0.1)]"), .t = oid.lseg },
        .{ .v = try pgtypes.decode(a, oid.box, .text, "(2,3),(0,0)"), .t = oid.box },
        .{ .v = try pgtypes.decode(a, oid.path, .text, "((0,0),(1,1),(2,0))"), .t = oid.path },
        .{ .v = try pgtypes.decode(a, oid.polygon, .text, "((0,0),(1,1),(2,0))"), .t = oid.polygon },
        .{ .v = try pgtypes.decode(a, oid.circle, .text, "<(1,2),3>"), .t = oid.circle },
        .{ .v = .{ .date = 1 }, .t = oid.date },
        .{ .v = .{ .time = 1 }, .t = oid.time },
        .{ .v = try pgtypes.decode(a, oid.timetz, .text, "12:00:00+05:30"), .t = oid.timetz },
        .{ .v = .{ .timestamp = 1 }, .t = oid.timestamp },
        .{ .v = .{ .timestamptz = 1 }, .t = oid.timestamptz },
        .{ .v = .{ .int2vector = &.{ 1, 2 } }, .t = oid.int2vector },
        .{ .v = .{ .oidvector = &.{ 1, 2 } }, .t = oid.oidvector },
        .{ .v = try pgtypes.decode(a, oid.pg_snapshot, .text, "10:20:10,12,15"), .t = oid.pg_snapshot },
    };
    for (cases) |c| {
        var b = try pgtypes.bind(gpa, .{c.v});
        defer b.deinit(gpa);
        try testing.expectEqual(c.t, b.types[0]);
        try testing.expectEqual(Format.binary, b.formats[0]);
        var s = try pgtypes.bindFor(gpa, &.{c.t}, .{c.v});
        defer s.deinit(gpa);
        try testing.expectEqual(Format.binary, s.formats[0]);
    }
}

test "bindFor: a Value goes to every OID of its family and to no other" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const Case = struct { v: Value, t: u32 };
    const oidv: Value = .{ .oid = 5 };
    const oid8v: Value = .{ .oid8 = 5 };
    const snap = try pgtypes.decode(a, oid.pg_snapshot, .text, "10:20:10,12,15");
    const bits = try pgtypes.decode(a, oid.varbit, .text, "101");
    const cases = [_]Case{
        .{ .v = oidv, .t = oid.oid },
        .{ .v = oidv, .t = oid.xid },
        .{ .v = oidv, .t = oid.cid },
        .{ .v = oidv, .t = oid.regclass },
        .{ .v = oid8v, .t = oid.oid8 },
        .{ .v = oid8v, .t = oid.xid8 },
        .{ .v = snap, .t = oid.pg_snapshot },
        .{ .v = snap, .t = oid.txid_snapshot },
        .{ .v = bits, .t = oid.bit },
        .{ .v = bits, .t = oid.varbit },
    };
    for (cases) |c| {
        var b = try pgtypes.bindFor(gpa, &.{c.t}, .{c.v});
        defer b.deinit(gpa);
        try testing.expectEqual(Format.binary, b.formats[0]);
        try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int2}, .{c.v}));
    }
}

test "bindFor: a range, a multirange or a record goes only to its own type" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const r4 = try pgtypes.decode(a, oid.int4range, .text, "[1,5)");
    const r8 = try pgtypes.decode(a, oid.int8range, .text, "[1,5)");
    {
        var b = try pgtypes.bindFor(gpa, &.{ oid.int4range, oid.int8range }, .{ r4, r8 });
        defer b.deinit(gpa);
        try testing.expectEqual(Format.binary, b.formats[0]);
        try testing.expectEqual(Format.binary, b.formats[1]);
    }
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int4range}, .{r8}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int8range}, .{r4}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int4}, .{r4}));
    const m4 = try pgtypes.decode(a, oid.int4multirange, .text, "{[1,5)}");
    const m8 = try pgtypes.decode(a, oid.int8multirange, .text, "{[1,5)}");
    {
        var b = try pgtypes.bindFor(gpa, &.{ oid.int4multirange, oid.int8multirange }, .{ m4, m8 });
        defer b.deinit(gpa);
        try testing.expectEqual(Format.binary, b.formats[0]);
    }
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int4multirange}, .{m8}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int8multirange}, .{m4}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int4}, .{m4}));
    // The user-defined range's multirange, through the registry.
    var reg: Registry = .init(gpa);
    defer reg.deinit();
    try reg.addMany(&.{
        .{ .oid = 70005, .name = "floatrange", .kind = .{ .range = .{ .sub = oid.float8, .canonical = false } } },
        .{ .oid = 70006, .name = "floatmultirange", .kind = .{ .multirange = 70005 } },
        .{ .oid = 70003, .name = "pair", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.int4 }, .{ .name = "b", .type = oid.text } } } },
    });
    const um = try reg.decode(a, 70006, .text, "{}");
    var ub = try pgtypes.bindForIn(gpa, &reg, &.{70006}, .{um});
    defer ub.deinit(gpa);
    try testing.expectEqual(Format.binary, ub.formats[0]);
    try testing.expectError(error.TypeMismatch, pgtypes.bindForIn(gpa, &reg, &.{oid.int4multirange}, .{um}));
    // A record: its own composite type, no other.
    const rec = try reg.decode(a, 70003, .text, "(5,x)");
    var rb = try pgtypes.bindForIn(gpa, &reg, &.{70003}, .{rec});
    defer rb.deinit(gpa);
    try testing.expectEqual(Format.binary, rb.formats[0]);
    try testing.expectError(error.TypeMismatch, pgtypes.bindForIn(gpa, &reg, &.{oid.int4}, .{rec}));
}

test "bindFor: arrays of records, and slices for types with their own form" {
    const gpa = testing.allocator;
    // An array of anonymous rows is a parameter type.
    const rows = Value{ .array = .{ .elem = oid.record, .dims = &.{}, .items = &.{} } };
    var b = try pgtypes.bindFor(gpa, &.{oid._record}, .{rows});
    defer b.deinit(gpa);
    try testing.expectEqual(Format.binary, b.formats[0]);
    // int2vector, oidvector, point, name have an element OID in the catalog but
    // are not arrays here: a slice does not go to them.
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int2vector}, .{@as([]const i16, &.{ 1, 2 })}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.oidvector}, .{@as([]const u32, &.{ 1, 2 })}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.point}, .{@as([]const f64, &.{ 1, 2 })}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.name}, .{@as([]const []const u8, &.{"a"})}));
    // Their own Values do.
    var v = try pgtypes.bindFor(gpa, &.{ oid.int2vector, oid.oidvector }, .{ Value{ .int2vector = &.{ 1, 2 } }, Value{ .oidvector = &.{ 1, 2 } } });
    defer v.deinit(gpa);
    try testing.expectEqual(Format.binary, v.formats[0]);
    try testing.expectEqual(Format.binary, v.formats[1]);
}

test "bindFor: strings and enum tags inside an array need a text-like element type" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const Mood = enum { sad, ok };
    const strs: []const []const u8 = &.{ "a", "b c" };
    const moods: []const Mood = &.{ .ok, .sad };
    const types = [_]u32{ oid._varchar, oid._bpchar, oid._name, oid._text };
    var b = try pgtypes.bindFor(gpa, &types, .{ strs, strs, strs, moods });
    defer b.deinit(gpa);
    for (types, 0..) |t, i| {
        try testing.expectEqual(Format.binary, b.formats[i]);
        const arr = try pgtypes.decode(a, t, .binary, b.values[i].?);
        try testing.expectEqual(@as(usize, 2), arr.array.items.len);
        if (i < 3) try expectText(arr.array.items[1].?, "b c") else try expectText(arr.array.items[0].?, "ok");
    }
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid._int4}, .{strs}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid._int4}, .{moods}));
}

test "bindForIn: a domain chain of 32 steps is followed, 33 is refused" {
    const gpa = testing.allocator;
    var reg: Registry = .init(gpa);
    defer reg.deinit();
    // 80001 -> 80002 -> … -> 80033 -> int4: 33 domains from 80001, 32 from 80002.
    var i: u32 = 0;
    while (i < 33) : (i += 1) {
        const base: u32 = if (i == 32) oid.int4 else 80002 + i;
        try reg.add(.{ .oid = 80001 + i, .name = "d", .kind = .{ .domain = base } });
    }
    var ok = try pgtypes.bindForIn(gpa, &reg, &.{80002}, .{@as(i32, 7)});
    defer ok.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x07", ok.values[0].?);
    try testing.expectEqual(Format.binary, ok.formats[0]);
    try testing.expectError(error.TypeMismatch, pgtypes.bindForIn(gpa, &reg, &.{80001}, .{@as(i32, 7)}));
}

test "bindFor: the count, an optional, NULL" {
    const gpa = testing.allocator;
    try testing.expectError(error.WrongCount, pgtypes.bindFor(gpa, &.{oid.int4}, .{ 1, 2 }));
    try testing.expectError(error.WrongCount, pgtypes.bindFor(gpa, &.{ oid.int4, oid.int4 }, .{1}));
    // An optional takes the parameter's type like the value inside it.
    var b = try pgtypes.bindFor(gpa, &.{ oid.int2, oid.int2 }, .{ @as(?i64, 7), @as(?i64, null) });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x00\x07", b.values[0].?);
    try testing.expect(b.values[1] == null);
    try testing.expectEqual(Format.binary, b.formats[1]);
    // A literal null: no value, binary, no type of its own.
    var n = try pgtypes.bind(gpa, .{null});
    defer n.deinit(gpa);
    try testing.expect(n.values[0] == null);
    try testing.expectEqual(Format.binary, n.formats[0]);
    try testing.expectEqual(@as(u32, 0), n.types[0]);
}

fn floatBytes(comptime F: type, f: F) [@sizeOf(F)]u8 {
    var b: [@sizeOf(F)]u8 = undefined;
    const U = @Int(.unsigned, @bitSizeOf(F));
    std.mem.writeInt(U, &b, @as(U, @bitCast(f)), .big);
    return b;
}

test "bindFor: an integer into a float4/float8 keeps its value and its sign, exactly or not at all" {
    const gpa = testing.allocator;
    // Every width and signedness, positive and negative, one with trailing
    // zero bits (the exactness test reads from the lowest set bit), a literal.
    var b = try pgtypes.bindFor(gpa, &.{
        oid.float8, oid.float8, oid.float8, oid.float8, oid.float8, oid.float8, oid.float8,
        oid.float4, oid.float4, oid.float4, oid.float8,
    }, .{
        @as(i32, 5),                      @as(i32, -5),      @as(u64, 6),
        @as(i64, -(@as(i64, 3) << 40)),   @as(i256, -12345), @as(u256, 1) << 100,
        @as(i128, std.math.minInt(i128)), @as(i16, 1),       @as(i16, -300),
        @as(u32, 1) << 24,                -7,
    });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u8, &floatBytes(f64, 5), b.values[0].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, -5), b.values[1].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, 6), b.values[2].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, -3298534883328.0), b.values[3].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, -12345), b.values[4].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, 1267650600228229401496703205376.0), b.values[5].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, -170141183460469231731687303715884105728.0), b.values[6].?);
    try testing.expectEqualSlices(u8, &floatBytes(f32, 1), b.values[7].?);
    try testing.expectEqualSlices(u8, &floatBytes(f32, -300), b.values[8].?);
    try testing.expectEqualSlices(u8, &floatBytes(f32, 16777216), b.values[9].?);
    try testing.expectEqualSlices(u8, &floatBytes(f64, -7), b.values[10].?);
    // Not exactly representable: refused, either sign, either float.
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float4}, .{@as(i32, 16777217)}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float4}, .{@as(i32, -16777217)}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float8}, .{(@as(i64, 1) << 53) + 1}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float8}, .{-(@as(i256, 1) << 53) - 1}));
    // A magnitude past u128 is refused whatever its width or sign.
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float8}, .{@as(u256, 1) << 128}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float8}, .{-(@as(i256, 1) << 128)}));
}

test "bindFor: an integer that does not fit, a zero, a very wide integer into a float" {
    const gpa = testing.allocator;
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.int8}, .{@as(u64, std.math.maxInt(u64))}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.oid}, .{@as(i64, -1)}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.oid}, .{@as(u64, 1) << 32}));
    var o = try pgtypes.bindFor(gpa, &.{oid.oid}, .{@as(u64, 4294967295)});
    defer o.deinit(gpa);
    try testing.expectEqualSlices(u8, "\xff\xff\xff\xff", o.values[0].?);
    // Zero is exact in every float.
    var z = try pgtypes.bindFor(gpa, &.{ oid.float4, oid.float8, oid.float8 }, .{ @as(i32, 0), @as(i64, 0), @as(i256, 0) });
    defer z.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00", z.values[0].?);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00\x00\x00\x00\x00", z.values[1].?);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00\x00\x00\x00\x00", z.values[2].?);
    // 2^200 + 1 is not a float8, and it is far wider than the exactness test reads.
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.float8}, .{(@as(i256, 1) << 200) + 1}));
}

test "bindFor: Decimal and BigDecimal go only to numeric, and only when numeric holds them" {
    const gpa = testing.allocator;
    const dec = try decimal.Decimal.parse("1.50");
    var big = try decimal.BigDecimal.parse(gpa, "12.5");
    defer big.deinit();
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int4}, .{dec}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.text}, .{dec}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.int4}, .{big}));
    try testing.expectError(error.TypeMismatch, pgtypes.bindFor(gpa, &.{oid.float8}, .{big}));
    var ok = try pgtypes.bindFor(gpa, &.{ oid.numeric, oid.numeric }, .{ dec, big });
    defer ok.deinit(gpa);
    try testing.expectEqual(Format.binary, ok.formats[0]);
    try testing.expectEqual(Format.binary, ok.formats[1]);
    // 1E+2000000000 has no plain form BigDecimal writes; 1E+200000 has one past numeric's 131072 digits.
    var huge = try decimal.BigDecimal.parse(gpa, "1E+2000000000");
    defer huge.deinit();
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.numeric}, .{huge}));
    var wide = try decimal.BigDecimal.parse(gpa, "1E+200000");
    defer wide.deinit();
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.numeric}, .{wide}));
}

fn bindForBigProbe(gpa: Allocator, big: decimal.BigDecimal) !void {
    var b = try pgtypes.bindFor(gpa, &.{oid.numeric}, .{big});
    b.deinit(gpa);
}

fn bindIntsProbe(gpa: Allocator, ints: []const i32) !void {
    var b = try pgtypes.bind(gpa, .{ints});
    b.deinit(gpa);
}

test "bind and bindFor: a failed allocation is OutOfMemory, and nothing leaks" {
    var ints: [300]i32 = undefined;
    for (&ints, 0..) |*x, i| x.* = @intCast(i);
    // From the first allocation: the result's own three arrays included (they
    // leaked when the second or third failed; found by the audit).
    try expectOnlyOutOfMemory(0, bindIntsProbe, .{@as([]const i32, &ints)});
    var big = try decimal.BigDecimal.parse(testing.allocator, "12.5");
    defer big.deinit();
    try expectOnlyOutOfMemory(0, bindForBigProbe, .{big});
}

test "bindFor: DateParts into date refuses a time of day, an offset, into timestamp an offset" {
    const gpa = testing.allocator;
    const base: datefmt.DateParts = .{ .year = 2000, .month = 1, .day = 2 };
    var minute = base;
    minute.minute = 1;
    var second = base;
    second.second = 1;
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.date}, .{minute}));
    try testing.expectError(error.OutOfRange, pgtypes.bindFor(gpa, &.{oid.date}, .{second}));
    var b = try pgtypes.bindFor(gpa, &.{oid.date}, .{base});
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x01", b.values[0].?);
}

test "bind: the OID chosen from the Zig type" {
    const gpa = testing.allocator;
    const base: datefmt.DateParts = .{ .year = 2000, .month = 1, .day = 2 };
    var off = base;
    off.off_min = 60;
    const decs = [_]decimal.Decimal{try decimal.Decimal.parse("1.5")};
    const dps = [_]datefmt.DateParts{base};
    const uuid: [16]u8 = @splat(1);
    var b = try pgtypes.bind(gpa, .{
        5,
        @as(i64, 5),
        @as(u63, 5),
        @as(u64, 5),
        uuid,
        off,
        base,
        @as([]const i32, &.{}),
        @as([]const bool, &.{ true, false }),
        @as([]const f32, &.{1.5}),
        @as([]const f64, &.{1.5}),
        @as([]const decimal.Decimal, &decs),
        @as([]const datefmt.DateParts, &dps),
    });
    defer b.deinit(gpa);
    const want = [_]u32{ oid.int8, oid.int8, oid.int8, oid.numeric, oid.uuid, oid.timestamptz, oid.timestamp, oid._int4, oid._bool, oid._float4, oid._float8, oid._numeric, oid._timestamp };
    try testing.expectEqualSlices(u32, &want, b.types);
    for (b.formats) |f| try testing.expectEqual(Format.binary, f);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17", b.values[7].?);
    // An array of types with no OID of their own for it is refused, empty or not.
    try testing.expectError(error.TypeMismatch, pgtypes.bind(gpa, .{@as([]const [8]u8, &.{})}));
    try testing.expectError(error.TypeMismatch, pgtypes.bind(gpa, .{@as([]const [8]u8, &.{@as([8]u8, @splat(1))})}));
}

test "bind and bindFor: an array's wire form and its element conversions" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var b = try pgtypes.bind(gpa, .{@as([]const i32, &.{ 1, 2 })});
    defer b.deinit(gpa);
    // ndim 1, no nulls, element OID 23, one dimension of 2 starting at 1, two items.
    try testing.expectEqualSlices(
        u8,
        "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x17\x00\x00\x00\x02\x00\x00\x00\x01" ++
            "\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x02",
        b.values[0].?,
    );
    // The elements are converted to the parameter's element type, with or without NULLs.
    var s = try pgtypes.bindFor(gpa, &.{ oid._int4, oid._int4 }, .{ @as([]const ?i64, &.{ 5, null }), @as([]const i64, &.{6}) });
    defer s.deinit(gpa);
    const first = try pgtypes.decode(a, oid._int4, .binary, s.values[0].?);
    try testing.expectEqual(@as(i32, 5), first.array.items[0].?.int4);
    try testing.expect(first.array.items[1] == null);
    const second = try pgtypes.decode(a, oid._int4, .binary, s.values[1].?);
    try testing.expectEqual(@as(i32, 6), second.array.items[0].?.int4);
}

test "bind: a record Value of a user type goes as text under its own OID" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var reg = try pairRegistry(testing.allocator);
    defer reg.deinit();
    const rec = try reg.decode(a, 70003, .text, "(5,x)");
    // Without the registry the composite has no codec: its text, under its own OID.
    var b = try pgtypes.bind(gpa, .{rec});
    defer b.deinit(gpa);
    try testing.expectEqual(@as(u32, 70003), b.types[0]);
    try testing.expectEqual(Format.text, b.formats[0]);
}

test "resultFormats: user types through the registry, anyarray as text" {
    const gpa = testing.allocator;
    var reg: Registry = .init(gpa);
    defer reg.deinit();
    try reg.add(.{ .oid = 70001, .name = "mood", .kind = .{ .enumeration = &.{"sad"} } });
    const cols = [_]pg.query.Field{
        field("a", 70001, .text),
        field("b", oid.anyarray, .text),
        field("c", oid.anycompatiblearray, .text),
        field("d", oid.int4, .text),
    };
    const with = try pgtypes.map.resultFormats(gpa, &reg, &cols);
    defer gpa.free(with);
    try testing.expectEqualSlices(Format, &.{ .binary, .text, .text, .binary }, with);
    const without = try pgtypes.map.resultFormats(gpa, null, &cols);
    defer gpa.free(without);
    try testing.expectEqualSlices(Format, &.{ .text, .text, .text, .binary }, without);
}
