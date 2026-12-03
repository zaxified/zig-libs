// SPDX-License-Identifier: MIT
//! Killing tests for the P3.h5 delta mutation audit, through the public API.
const std = @import("std");
const testing = std.testing;
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const pgtypes = @import("root.zig");
const Value = pgtypes.Value;
const oid = pgtypes.oid;
const ts = pgtypes.textsearch;

test {
    _ = Value;
    _ = oid;
}

// ── forked-child panic check (as in sweep_test.zig) ─────────────────────────

const expectPanicMessage = @import("sweep_test.zig").expectPanicMessage;

// Needles live in consts, never inline in the call (the child's stack trace
// prints that source line).
const nul_msg = "a tsvector/tsquery word holds a NUL byte";
const count_msg = "with more than 2^31-1 entries";
const positions_msg = "lexeme with more than 65535 positions";
const links_msg = "build it with tsquery.link";

fn sinkWriter(sink: []u8) Writer.Discarding {
    return .init(sink);
}

fn encVecNul() void {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    const lex = [_]ts.Lexeme{.{ .word = "a\x00b" }};
    ts.tsvector.encodeBinary(&d.writer, .{ .lexemes = &lex }) catch {};
}

fn encQueryNul() void {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    const items = [_]ts.Item{.{ .operand = .{ .word = "a\x00b" } }};
    const links = [_]ts.TsQuery.Link{.{ .parent = 1 }};
    ts.tsquery.encodeBinary(&d.writer, .{ .items = &items, .links = &links }) catch {};
}

/// A slice claiming 2^31 entries over memory that is never touched: the count
/// check runs before any entry is read.
fn encVecCount() void {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    var addr: usize = 0x10000;
    var len: usize = @as(usize, 1) << 31;
    _ = .{ &addr, &len };
    const p: [*]const ts.Lexeme = @ptrFromInt(addr);
    ts.tsvector.encodeBinary(&d.writer, .{ .lexemes = p[0..len] }) catch {};
}

fn encQueryCount() void {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    var addr: usize = 0x10000;
    var len: usize = @as(usize, 1) << 31;
    _ = .{ &addr, &len };
    const p: [*]const ts.Item = @ptrFromInt(addr);
    ts.tsquery.encodeBinary(&d.writer, .{ .items = p[0..len], .links = &.{} }) catch {};
}

const many_pos: [65536]ts.Position = @splat(.{ .pos = 1 });

fn encVecPositions() void {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    const lex = [_]ts.Lexeme{.{ .word = "a", .positions = &many_pos }};
    ts.tsvector.encodeBinary(&d.writer, .{ .lexemes = &lex }) catch {};
}

test "textsearch: encodeBinary checked panics (NUL word, counts, positions)" {
    try expectPanicMessage(encVecNul, nul_msg);
    try expectPanicMessage(encQueryNul, nul_msg);
    try expectPanicMessage(encVecCount, count_msg);
    try expectPanicMessage(encQueryCount, count_msg);
    try expectPanicMessage(encVecPositions, positions_msg);
}

test "textsearch: 65535 positions are encodable, 65536 are not" {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    const lex = [_]ts.Lexeme{.{ .word = "a", .positions = many_pos[0..65535] }};
    try ts.tsvector.encodeBinary(&d.writer, .{ .lexemes = &lex });
    // 4 (count) + "a\0" + 2 (position count) + 2 per position
    try testing.expectEqual(@as(u64, 4 + 2 + 2 + 2 * 65535), d.fullCount());
}

// ── formatText of a hand-built query whose links are wrong ──────────────────

fn fmt(items: []const ts.Item, links: []const ts.TsQuery.Link) void {
    var sink: [64]u8 = undefined;
    var d = sinkWriter(&sink);
    ts.tsquery.formatText(&d.writer, .{ .items = items, .links = links }) catch {};
}

const Item = ts.Item;
const Link = ts.TsQuery.Link;
const opd: Item = .{ .operand = .{ .word = "a" } };
const op_not: Item = .{ .operator = .{ .op = .not } };
const op_and: Item = .{ .operator = .{ .op = .@"and" } };

// links longer than items
fn badLinksLen() void {
    fmt(&.{opd}, &.{ .{ .parent = 1 }, .{ .parent = 1 } });
}
// the first item's parent is not the root
fn badRoot() void {
    fmt(&.{opd}, &.{.{ .parent = 5 }});
}
// a stray item whose parent is past it / is itself
fn badParentPast() void {
    fmt(&.{ op_not, opd, opd }, &.{ .{ .parent = 3 }, .{ .parent = 0 }, .{ .parent = 7 } });
}
fn badParentSelf() void {
    fmt(&.{ op_not, opd, opd }, &.{ .{ .parent = 3 }, .{ .parent = 0 }, .{ .parent = 2 } });
}
// an operator in the last place
fn badOperatorLast() void {
    fmt(&.{ opd, op_not }, &.{ .{ .parent = 2 }, .{ .parent = 0 } });
}
// `!` whose next item does not point back
fn badNotChild() void {
    fmt(&.{ op_not, op_not, opd }, &.{ .{ .parent = 3 }, .{ .parent = 0 }, .{ .parent = 0 } });
}
// a binary operator whose left is its right operand (would loop for ever)
fn badLeftIsRight() void {
    fmt(&.{ op_and, opd, opd }, &.{ .{ .parent = 3, .left = 1 }, .{ .parent = 0 }, .{ .parent = 0 } });
}
// left at n
fn badLeftAtN() void {
    fmt(&.{ op_and, opd, opd }, &.{ .{ .parent = 3, .left = 3 }, .{ .parent = 0 }, .{ .parent = 0 } });
}
// left whose parent is not the operator
fn badLeftParent() void {
    fmt(&.{ op_and, opd, opd }, &.{ .{ .parent = 3, .left = 2 }, .{ .parent = 0 }, .{ .parent = 1 } });
}

test "textsearch: formatText refuses links that are not its items' (checked panic)" {
    try expectPanicMessage(badLinksLen, links_msg);
    try expectPanicMessage(badRoot, links_msg);
    try expectPanicMessage(badParentPast, links_msg);
    try expectPanicMessage(badParentSelf, links_msg);
    try expectPanicMessage(badOperatorLast, links_msg);
    try expectPanicMessage(badNotChild, links_msg);
    try expectPanicMessage(badLeftIsRight, links_msg);
    try expectPanicMessage(badLeftAtN, links_msg);
    try expectPanicMessage(badLeftParent, links_msg);
}

// ── helpers ─────────────────────────────────────────────────────────────────

fn rep(comptime c: u8, comptime n: usize) *const [n]u8 {
    const r = comptime blk: {
        const arr: [n]u8 = @splat(c);
        break :blk arr;
    };
    return &r;
}

fn vecText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try ts.tsvector.formatText(&aw.writer, try ts.tsvector.decodeText(a, s));
    return aw.written();
}

fn queryText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try ts.tsquery.formatText(&aw.writer, try ts.tsquery.decodeText(a, s));
    return aw.written();
}

fn expectVecRefused(a: Allocator, s: []const u8) !void {
    if (ts.tsvector.decodeText(a, s)) |_| {
        std.debug.print("tsvector accepted {s}\n", .{s});
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(error.InvalidText, e);
}

fn expectQueryRefused(a: Allocator, s: []const u8) !void {
    if (ts.tsquery.decodeText(a, s)) |_| {
        std.debug.print("tsquery accepted {s}\n", .{s});
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(error.InvalidText, e);
}

// ── tsvector text ───────────────────────────────────────────────────────────

test "tsvector text: whitespace is the six ASCII blanks, nothing else" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // form feed separates (and is skipped around words)
    try testing.expectEqualStrings("", try vecText(a, "\x0c"));
    try testing.expectEqualStrings("'a' 'b'", try vecText(a, "\x0ca\x0cb\x0c"));
    // 0x1c (file separator) is not a blank
    try testing.expectEqualStrings("'a\x1cb'", try vecText(a, "a\x1cb"));
}

test "tsvector text: positions deduplicated and sorted for any input shape" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a dropped duplicate must not leave a gap
    try testing.expectEqualStrings("'a':1,2", try vecText(a, "a:1,1,2"));
    try testing.expectEqualStrings("'a':1,2,3", try vecText(a, "a:1,1,2,2,3,3"));
    // many equal keys: equal positions must end adjacent whatever the sort does
    var aw: Writer.Allocating = .init(a);
    try aw.writer.writeAll("a:");
    for (0..600) |k| {
        if (k > 0) try aw.writer.writeByte(',');
        try aw.writer.print("{d}", .{k % 3 + 1});
    }
    try testing.expectEqualStrings("'a':1,2,3", try vecText(a, aw.written()));
    var bw: Writer.Allocating = .init(a);
    try bw.writer.writeAll("a:");
    for (0..300) |k| {
        if (k > 0) try bw.writer.writeByte(',');
        try bw.writer.writeAll("5");
    }
    try testing.expectEqualStrings("'a':5", try vecText(a, bw.written()));
    var cw: Writer.Allocating = .init(a);
    try cw.writer.writeAll("a:");
    var seen: [51]bool = @splat(false);
    var x: u32 = 12345;
    for (0..2000) |k| {
        x = x *% 1103515245 +% 12345;
        const v = (x >> 16) % 50 + 1;
        seen[v] = true;
        if (k > 0) try cw.writer.writeByte(',');
        try cw.writer.print("{d}", .{v});
    }
    var want: Writer.Allocating = .init(a);
    try want.writer.writeAll("'a':");
    var first = true;
    for (1..51) |v| if (seen[v]) {
        if (!first) try want.writer.writeByte(',');
        first = false;
        try want.writer.print("{d}", .{v});
    };
    try testing.expectEqualStrings(want.written(), try vecText(a, cw.written()));
}

test "tsvector text: a quoted backslash at the end, position numbers past 16383 (observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectVecRefused(a, "'a\\");
    // The server (19.0, observed 2026-12-02): the number saturates at 2^63-1,
    // then is a C int; a positive one past 16383 is 16383, any other keeps its
    // low 14 bits; 0 is refused.
    const cases = [_]struct { in: []const u8, out: ?[]const u8 }{
        .{ .in = "a:16384", .out = "'a':16383" },
        .{ .in = "a:2147483647", .out = "'a':16383" },
        .{ .in = "a:2147483648", .out = null },
        .{ .in = "a:2147483649", .out = "'a':1" },
        .{ .in = "a:4294967295", .out = "'a':16383" },
        .{ .in = "a:4294967296", .out = null },
        .{ .in = "a:4294967298", .out = "'a':2" },
        .{ .in = "a:6442450944", .out = null },
        .{ .in = "a:9223372036854775806", .out = "'a':16382" },
        .{ .in = "a:9223372036854775807", .out = "'a':16383" },
        .{ .in = "a:9223372036854775808", .out = "'a':16383" },
        .{ .in = "a:90000000004950000000", .out = "'a':16383" },
        .{ .in = "a:99999999999999999999999", .out = "'a':16383" },
        .{ .in = "a:18446744073709551617", .out = "'a':16383" },
    };
    for (cases) |c| {
        if (c.out) |o| try testing.expectEqualStrings(o, try vecText(a, c.in)) else try expectVecRefused(a, c.in);
    }
}

test "tsvector binary: the copies of a repeated word keep their input order" {
    // The module's documented rule (SPEC Limits): the server's own order of
    // equal words past a dozen lexemes comes from its unstable sort.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var aw: Writer.Allocating = .init(a);
    try aw.writer.writeInt(i32, 40, .big);
    for (0..40) |k| {
        try aw.writer.writeAll(if (k % 2 == 0) "a" else "b");
        try aw.writer.writeByte(0);
        try aw.writer.writeInt(u16, 1, .big);
        try aw.writer.writeInt(u16, @intCast(k + 1), .big);
    }
    const v = try ts.tsvector.decodeBinary(a, aw.written());
    for (v.lexemes, 0..) |lx, i| {
        const want: usize = if (i < 20) 2 * i + 1 else 2 * (i - 20) + 2;
        try testing.expectEqual(@as(u14, @intCast(want)), lx.positions[0].pos);
    }
}

// ── tsvector binary ─────────────────────────────────────────────────────────

fn vecBin(a: Allocator, word: []const u8, np: usize) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try aw.writer.writeInt(i32, 1, .big);
    try aw.writer.writeAll(word);
    try aw.writer.writeByte(0);
    try aw.writer.writeInt(u16, @intCast(np), .big);
    for (1..np + 1) |k| try aw.writer.writeInt(u16, @intCast(k), .big);
    return aw.written();
}

test "tsvector binary: short input, limits of a word and of the positions" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "", "\x00", "\x00\x00", "\x00\x00\x00" }) |bad|
        try testing.expectError(error.InvalidBinary, ts.tsvector.decodeBinary(a, bad));
    // one byte where the position count wants two
    try testing.expectError(error.InvalidBinary, ts.tsvector.decodeBinary(a, "\x00\x00\x00\x01a\x00\x00"));
    // a word of 2047 bytes, not 2048
    const w2047 = try vecBin(a, rep('x', 2047), 0);
    try testing.expectEqual(@as(usize, 1), (try ts.tsvector.decodeBinary(a, w2047)).lexemes.len);
    try testing.expectError(error.InvalidBinary, ts.tsvector.decodeBinary(a, try vecBin(a, rep('x', 2048), 0)));
    // 256 positions, not 257
    const p256 = try ts.tsvector.decodeBinary(a, try vecBin(a, "a", 256));
    try testing.expectEqual(@as(usize, 256), p256.lexemes[0].positions.len);
    try testing.expectError(error.InvalidBinary, ts.tsvector.decodeBinary(a, try vecBin(a, "a", 257)));
}

// ── tsquery text ────────────────────────────────────────────────────────────

test "tsquery text: backslash inside quotes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectQueryRefused(a, "'a\\");
    try testing.expectEqualStrings("'ab'", try queryText(a, "'a\\b'"));
    try testing.expectEqualStrings("'e''f'", try queryText(a, "'e\\'f'"));
}

test "tsquery text: phrase operator syntax" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "a <-", // the arrow cut short at the end
        "a <-x b", // `<-` not followed by `>`
        "a <-x",
        "a <5", // digits to the end
        "a <",
        "a <> b", // no digits
        "a <2 b", // no closing `>`
        "a <99999999999> b", // a distance past u32
        "a <4294967301> b", // 2^32 + 5: must not wrap to 5
        "a <16385> b",
    }) |bad| try expectQueryRefused(a, bad);
    try testing.expectEqualStrings("'a' <16384> 'b'", try queryText(a, "a <16384> b"));
}

test "tsquery text: an operator missing its operand leaves nothing behind" {
    // testing.allocator: a refusal must not have allocated the result first
    for ([_][]const u8{ "a &", "!", "a & !", "a & b |", "a <-> " }) |bad| {
        try testing.expectError(error.InvalidText, ts.tsquery.decodeText(testing.allocator, bad));
    }
}

// ── tsquery binary ──────────────────────────────────────────────────────────

test "tsquery binary: short input, bad counts, bad operator codes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "", "\x00", "\x00\x00", "\x00\x00\x00", "\xff\xff\xff\xff", "\x80\x00\x00\x00" }) |bad|
        try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, bad));
    // an item count the bytes cannot hold is refused before anything is allocated
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(testing.allocator, "\x00\x00\xff\xff"));
    // one byte where an item wants two (kind and a second byte)
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x02\x01\x00\x00a\x00\x02"));
    // an operand cut after its kind
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x01\x01\x00"));
    // an unknown operator code is refused, not read as `!`
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x02\x02\x05\x01\x00\x00a\x00"));
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x02\x02\x00\x01\x00\x00a\x00"));
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x02\x02\xff\x01\x00\x00a\x00"));
    // a phrase operator cut before its distance
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x01\x02\x04"));
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x01\x02\x04\x00"));
    // a lone `!`
    try testing.expectError(error.InvalidBinary, ts.tsquery.decodeBinary(a, "\x00\x00\x00\x01\x02\x01"));
}

// ── link ────────────────────────────────────────────────────────────────────

test "tsquery link: an operator short of operands is null and leaks nothing" {
    const lone_not = [_]Item{op_not};
    try testing.expect((try ts.link(testing.allocator, &lone_not)) == null);
    const lone_and = [_]Item{op_and};
    try testing.expect((try ts.link(testing.allocator, &lone_and)) == null);
    const one_operand = [_]Item{ op_and, opd };
    try testing.expect((try ts.link(testing.allocator, &one_operand)) == null);
}
