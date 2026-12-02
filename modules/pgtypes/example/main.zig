// SPDX-License-Identifier: MIT

//! What a `pg` consumer does with `pgtypes`, offline: the bytes below are what
//! a PostgreSQL 19.0 server sends for these values (they are rows of the
//! module's live transcripts). Each column arrives with its type OID and
//! format; `pgtypes.decode` picks the codec, `formatText` writes the server's
//! text form, `encodeBinary` the binary form to send back as a parameter.
//! A per-type codec is also used directly, and a value the server's receive
//! function would refuse is refused here too. Runs under a leak-checking
//! allocator.
//!
//! Built by `zig build check-examples` against the published module (`deps`
//! only: `pg`).

const std = @import("std");
const pgtypes = @import("pgtypes");
const pg = @import("pg");

/// A check that survives every optimize mode (a debug assert would vanish in
/// the release lanes, which run the examples too).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

/// One column of a result row as `pg.Rows` hands it over.
const Column = struct { type_oid: u32, format: pgtypes.Format, bytes: []const u8 };

pub fn main() !void {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    var arena: std.heap.ArenaAllocator = .init(da.allocator());
    defer arena.deinit();
    const a = arena.allocator();

    // A row mixing formats, as `Args.result_formats` = {binary, text, binary, text, binary} asks.
    const row = [_]Column{
        .{ .type_oid = pgtypes.oid.int8, .format = .binary, .bytes = &.{ 0, 0, 0, 0xe8, 0xd4, 0xa5, 0x10, 0 } },
        .{ .type_oid = pgtypes.oid.float8, .format = .text, .bytes = "1.234567890123456e+15" },
        .{ .type_oid = pgtypes.oid.uuid, .format = .binary, .bytes = &.{ 0xa0, 0xee, 0xbc, 0x99, 0x9c, 0x0b, 0x4e, 0xf8, 0xbb, 0x6d, 0x6b, 0xb9, 0xbd, 0x38, 0x0a, 0x11 } },
        .{ .type_oid = pgtypes.oid.bytea, .format = .text, .bytes = "\\x00ff7f80" },
        .{ .type_oid = pgtypes.oid.char, .format = .binary, .bytes = &.{0x80} },
    };
    var out: std.Io.Writer.Allocating = .init(a);
    for (row) |col| {
        const v = try pgtypes.decode(a, col.type_oid, col.format, col.bytes);
        out.clearRetainingCapacity();
        try pgtypes.formatText(&out.writer, v);
        std.debug.print("{s:<6} {t:<6} -> {t}: {s}\n", .{ pgtypes.lookup(col.type_oid).?.name, col.format, v, out.written() });
    }
    must((try pgtypes.decode(a, pgtypes.oid.int8, .binary, row[0].bytes)).int8 == 1_000_000_000_000, @src());
    const f = try pgtypes.decode(a, pgtypes.oid.float8, .text, row[1].bytes);
    must(f.float8 == 1234567890123456, @src());
    // "char" 0x80 is `\200` in the server's text.
    out.clearRetainingCapacity();
    try pgtypes.formatText(&out.writer, try pgtypes.decode(a, pgtypes.oid.char, .binary, row[4].bytes));
    must(std.mem.eql(u8, out.written(), "\\200"), @src());

    // A parameter: the binary form, as the server itself would send it.
    out.clearRetainingCapacity();
    try pgtypes.encodeBinary(&out.writer, .{ .float8 = 0.1 });
    must(std.mem.eql(u8, out.written(), &.{ 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a }), @src());

    // A codec alone, over the bytes of one value.
    const n = try pgtypes.scalar.int4.decodeText("-2147483648");
    must(n == std.math.minInt(i32), @src());
    must(pgtypes.scalar.int4.decodeText("+1") == error.InvalidText, @src()); // not the server's output form

    // What the server's receive function refuses is refused: int4 is exactly 4 bytes.
    must(pgtypes.decode(a, pgtypes.oid.int4, .binary, &.{ 0, 0, 1 }) == error.InvalidBinary, @src());
    // An array: lower bounds and NULLs as the server writes them.
    const arr = try pgtypes.decode(a, pgtypes.oid._int4, .text, "[0:2]={1,NULL,3}");
    must(arr.array.dims[0].lower == 0 and arr.array.items[1] == null, @src());

    // A user-defined type: its OID comes from the server's catalog
    // (`Registry.load` over a connection); here it is added by hand.
    var reg: pgtypes.Registry = .init(da.allocator());
    defer reg.deinit();
    const mood: u32 = 16385;
    try reg.add(.{ .oid = mood, .name = "mood", .kind = .{ .enumeration = &.{ "sad", "ok", "happy" } } });
    try reg.add(.{ .oid = 16397, .name = "comp", .kind = .{ .composite = &.{
        .{ .name = "a", .type = pgtypes.oid.int4 },
        .{ .name = "d", .type = mood },
    } } });
    const rec = try reg.decode(a, 16397, .text, "(7,happy)");
    must(rec.record.fields[0].value.?.int4 == 7, @src());
    must(std.mem.eql(u8, rec.record.fields[1].value.?.text, "happy"), @src());
    must(reg.decode(a, mood, .text, "angry") == error.InvalidText, @src()); // not a label of the type

    // L2: a row into a struct by column name. Over a live connection the
    // columns are `rows.columns()` and the row `rows.next()` (`pgtypes.scan`);
    // `resultFormats(st.columns())` asks for binary where a codec exists.
    const Account = struct { id: i64, owner: []const u8, tags: []const ?[]const u8, mood: enum { sad, ok, happy }, note: ?[]const u8 = null };
    const cols = [_]pg.query.Field{
        .{ .name = "id", .table_oid = 0, .column = 0, .type_oid = pgtypes.oid.int8, .type_size = 8, .type_modifier = -1, .format = .binary },
        .{ .name = "owner", .table_oid = 0, .column = 0, .type_oid = pgtypes.oid.text, .type_size = -1, .type_modifier = -1, .format = .text },
        .{ .name = "tags", .table_oid = 0, .column = 0, .type_oid = pgtypes.oid._text, .type_size = -1, .type_modifier = -1, .format = .text },
        .{ .name = "mood", .table_oid = 0, .column = 0, .type_oid = mood, .type_size = 4, .type_modifier = -1, .format = .text },
    };
    const acct = try pgtypes.map.scanValues(Account, a, &reg, &cols, &.{ row[0].bytes, "ann", "{vip,NULL}", "ok" });
    must(acct.id == 1_000_000_000_000 and acct.tags[1] == null and acct.mood == .ok and acct.note == null, @src());

    // Zig values as parameters: each with its type OID, binary where it can be.
    var params = try pgtypes.bind(da.allocator(), .{ @as(i32, 7), "text goes as text", @as(?f64, null) });
    defer params.deinit(da.allocator());
    must(params.types[0] == pgtypes.oid.int4 and params.formats[1] == .text and params.values[2] == null, @src());
    _ = params.args(); // a `pg.conn.Args` for `Conn.query`

    // A type without a codec (aclitem): its text passes through, its binary
    // form is refused. A caller type can still carry it, with `pgDecode` /
    // `pgEncode` (`map.zig`'s header).
    must(std.mem.eql(u8, (try pgtypes.decode(a, pgtypes.oid.aclitem, .text, "=r/postgres")).text, "=r/postgres"), @src());
    must(pgtypes.decode(a, pgtypes.oid.aclitem, .binary, "") == error.UnsupportedType, @src());
    std.debug.print("pgtypes example: ok\n", .{});
}
