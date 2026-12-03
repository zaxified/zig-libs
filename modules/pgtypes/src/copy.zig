// SPDX-License-Identifier: MIT

//! PostgreSQL's binary COPY format (`COPY … (FORMAT binary)`): rows of Zig
//! values written into a `pg.conn.CopyIn` stream and read from a
//! `pg.conn.CopyOut` stream, typed by the caller's column types (the format
//! carries none), as pgx's `CopyFrom` and rust-postgres' `binary_copy` do.
//!
//! The layout is the documented one (the COPY reference page, "Binary
//! Format"): an 11-byte signature, a 32-bit flags field (bits 16..31 are
//! critical: a reader stops at one it does not know; bit 16 was WITH OIDS,
//! gone since PostgreSQL 12), a 32-bit header-extension length and that many
//! bytes; then per row a 16-bit field count and per field a 32-bit length
//! (-1: NULL) and the value in its binary form; a field count of -1 ends the
//! data. All integers big-endian.
//!
//! A value is converted to its column's type as `map.bindForIn` converts a
//! parameter (`map.encodeTo`); one this module would send as text (a string
//! for a non-bytea column) is read with the type's text reader and written in
//! its binary form, so `"2026-12-03"` fills a date column. A type without a
//! binary codec here is `error.NotBinary` (COPY's binary format has no text
//! fallback). Rows read decode as `map.column` decodes a column: nothing in
//! the result points into the stream; what a field allocates comes from the
//! allocator given (an arena per row or per COPY, as for `map.scan`).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Reader = std.Io.Reader;

const map = @import("map.zig");
const value = @import("value.zig");
const Registry = @import("registry.zig").Registry;

/// The first 11 bytes of the binary COPY format.
pub const signature = "PGCOPY\n\xff\r\n\x00";

pub const WriteError = map.BindError || Writer.Error || error{
    /// The column's type has no binary form in this module, or a string
    /// is not that type's text.
    NotBinary,
};

/// Rows into a binary COPY FROM STDIN: `begin`, `row` per row, `end`, then
/// the CopyIn's `finish`.
pub const BinaryWriter = struct {
    w: *Writer,
    /// The columns' type OIDs, in the COPY's column order.
    types: []const u32,
    reg: ?*const Registry = null,
    /// Per-row scratch (the encoded values), reset after each row.
    arena: std.heap.ArenaAllocator,

    pub fn init(gpa: Allocator, w: *Writer, types: []const u32, reg: ?*const Registry) BinaryWriter {
        return .{ .w = w, .types = types, .reg = reg, .arena = .init(gpa) };
    }

    pub fn deinit(bw: *BinaryWriter) void {
        bw.arena.deinit();
        bw.* = undefined;
    }

    /// The header: signature, no flags, no extension.
    pub fn begin(bw: *BinaryWriter) Writer.Error!void {
        try bw.w.writeAll(signature);
        try bw.w.writeInt(u32, 0, .big);
        try bw.w.writeInt(u32, 0, .big);
    }

    /// One row: a tuple (or struct) with one value per column, in column
    /// order; null or an optional's null is NULL.
    pub fn row(bw: *BinaryWriter, tuple: anytype) WriteError!void {
        const names = @typeInfo(@TypeOf(tuple)).@"struct".field_names;
        if (names.len != bw.types.len) return error.WrongCount;
        if (names.len > std.math.maxInt(i16)) return error.WrongCount;
        defer _ = bw.arena.reset(.retain_capacity);
        try bw.w.writeInt(i16, @intCast(names.len), .big);
        inline for (names, 0..) |name, i| try bw.field(@field(tuple, name), bw.types[i]);
    }

    fn field(bw: *BinaryWriter, x: anytype, t: u32) WriteError!void {
        const a = bw.arena.allocator();
        // Into the row's scratch buffer first: the length goes before it.
        var buf: Writer.Allocating = .init(a);
        const e = map.encodeTo(&buf.writer, a, bw.reg, x, t) catch |err| return switch (err) {
            error.WriteFailed => error.OutOfMemory, // a growing buffer
            else => |b| b,
        };
        if (e.is_null) return bw.w.writeInt(i32, -1, .big);
        const bin: []const u8 = switch (e.format) {
            .binary => buf.written(),
            // Text for this type: through its own text reader into its
            // binary form.
            .text => blk: {
                if (!value.supportsIn(bw.reg, t)) return error.NotBinary;
                const v = value.decodeIn(a, bw.reg, t, .text, buf.written()) catch |err| return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.NotBinary,
                };
                var out: Writer.Allocating = .init(a);
                value.encodeBinary(&out.writer, v) catch return error.OutOfMemory;
                break :blk out.written();
            },
        };
        const len = std.math.cast(i32, bin.len) orelse return error.OutOfRange;
        try bw.w.writeInt(i32, len, .big);
        try bw.w.writeAll(bin);
    }

    /// The trailer (a field count of -1).
    pub fn end(bw: *BinaryWriter) Writer.Error!void {
        try bw.w.writeInt(i16, -1, .big);
    }
};

pub const ReadError = map.ScanError || Reader.Error || error{
    /// Not the binary COPY signature.
    BadSignature,
    /// A critical flag this reader does not know (WITH OIDS among them).
    UnsupportedFlags,
    /// A row whose field count is not the number of columns given (or of
    /// the struct's fields), or a negative length other than -1.
    MalformedRow,
};

/// Rows out of a binary COPY TO STDOUT: `begin`, then `next` until null.
/// After an error the stream stands inside a row: stop reading.
pub const BinaryReader = struct {
    r: *Reader,
    /// The columns' type OIDs, in the COPY's column order.
    types: []const u32,
    reg: ?*const Registry = null,
    /// A field's bytes, when they do not fit the reader's buffer.
    scratch: std.ArrayList(u8) = .empty,
    scratch_gpa: Allocator,

    pub fn init(gpa: Allocator, r: *Reader, types: []const u32, reg: ?*const Registry) BinaryReader {
        return .{ .r = r, .types = types, .reg = reg, .scratch_gpa = gpa };
    }

    pub fn deinit(br: *BinaryReader) void {
        br.scratch.deinit(br.scratch_gpa);
        br.* = undefined;
    }

    /// The header: the signature, the flags, the extension skipped.
    pub fn begin(br: *BinaryReader) ReadError!void {
        var sig: [signature.len]u8 = undefined;
        try br.r.readSliceAll(&sig);
        if (!std.mem.eql(u8, &sig, signature)) return error.BadSignature;
        const flags = try br.r.takeInt(u32, .big);
        if (flags >> 16 != 0) return error.UnsupportedFlags;
        const ext = try br.r.takeInt(u32, .big);
        try br.r.discardAll(ext);
    }

    /// The next row as `T` (a struct with one field per column, in column
    /// order), or null after the trailer. Fields are decoded as
    /// `map.column` decodes them, with `gpa`.
    pub fn next(br: *BinaryReader, comptime T: type, gpa: Allocator) ReadError!?T {
        const count = try br.r.takeInt(i16, .big);
        if (count == -1) return null;
        const info = @typeInfo(T).@"struct";
        if (count != br.types.len or count != info.field_names.len) return error.MalformedRow;
        var out: T = undefined;
        inline for (info.field_names, info.field_types, 0..) |name, F, j| {
            const bytes = try br.fieldBytes();
            @field(out, name) = try map.column(F, gpa, br.reg, br.types[j], .binary, bytes);
        }
        return out;
    }

    /// The next row's values as they are (null: NULL), each allocated from
    /// `gpa`; false after the trailer. `out` gets one slot per column.
    pub fn nextRaw(br: *BinaryReader, gpa: Allocator, out: *std.ArrayList(?[]const u8)) ReadError!bool {
        const count = try br.r.takeInt(i16, .big);
        if (count == -1) return false;
        if (count != br.types.len) return error.MalformedRow;
        out.clearRetainingCapacity();
        // Each value is copied out of the stream: the next field's read may
        // move the reader's buffer.
        for (0..@intCast(count)) |_| {
            const len = try br.r.takeInt(i32, .big);
            if (len == -1) {
                try out.append(gpa, null);
                continue;
            }
            if (len < 0) return error.MalformedRow;
            const v = try gpa.alloc(u8, @intCast(len));
            errdefer gpa.free(v);
            try br.r.readSliceAll(v);
            try out.append(gpa, v);
        }
        return true;
    }

    fn fieldBytes(br: *BinaryReader) ReadError!?[]const u8 {
        const len = try br.r.takeInt(i32, .big);
        if (len == -1) return null;
        if (len < 0) return error.MalformedRow;
        const n: usize = @intCast(len);
        br.scratch.clearRetainingCapacity();
        try br.scratch.resize(br.scratch_gpa, n);
        try br.r.readSliceAll(br.scratch.items);
        return br.scratch.items;
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;
const oid = @import("gen/types.zig").oid;

test "the documented layout: signature, flags, extension, a row, NULL, the trailer" {
    var buf: Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    var bw: BinaryWriter = .init(testing.allocator, &buf.writer, &.{ oid.int4, oid.text }, null);
    defer bw.deinit();
    try bw.begin();
    try bw.row(.{ @as(i32, 7), "ab" });
    try bw.row(.{ @as(?i32, null), @as(?[]const u8, null) });
    try bw.end();
    try testing.expectEqualSlices(u8, "PGCOPY\n\xff\r\n\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++
        "\x00\x02" ++ "\x00\x00\x00\x04\x00\x00\x00\x07" ++ "\x00\x00\x00\x02ab" ++
        "\x00\x02" ++ "\xff\xff\xff\xff" ++ "\xff\xff\xff\xff" ++
        "\xff\xff", buf.written());
}

test "values converted to their columns' types, strings through the type's text reader; read back" {
    const Row = struct { id: i64, day: @import("datefmt").DateParts, doc: []const u8, raw: []const u8, n: ?f64, tags: []const []const u8 };
    const types = [_]u32{ oid.int8, oid.date, oid.jsonb, oid.bytea, oid.float8, oid._text };
    var buf: Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    var bw: BinaryWriter = .init(testing.allocator, &buf.writer, &types, null);
    defer bw.deinit();
    try bw.begin();
    // An i32 into int8; a date given as text; jsonb as text (version byte
    // added); a string into bytea as it is; NULL; a text array.
    try bw.row(.{ @as(i32, 42), "2026-12-03", "{\"a\": 1}", "\x00\x01", @as(?f64, null), @as([]const []const u8, &.{ "x", "y" }) });
    try bw.end();
    try testing.expectError(error.WrongCount, bw.row(.{@as(i32, 1)}));
    try testing.expectError(error.NotBinary, bw.row(.{ @as(i32, 1), "not a date", "{}", "", @as(?f64, null), @as([]const []const u8, &.{}) }));

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var r: Reader = .fixed(buf.written());
    var br: BinaryReader = .init(testing.allocator, &r, &types, null);
    defer br.deinit();
    try br.begin();
    const got = (try br.next(Row, arena.allocator())).?;
    try testing.expectEqual(@as(i64, 42), got.id);
    try testing.expectEqual(@as(i32, 2026), got.day.year);
    try testing.expectEqual(@as(u32, 12), got.day.month);
    try testing.expectEqual(@as(u32, 3), got.day.day);
    try testing.expectEqualStrings("{\"a\": 1}", got.doc);
    try testing.expectEqualSlices(u8, "\x00\x01", got.raw);
    try testing.expectEqual(@as(?f64, null), got.n);
    try testing.expectEqual(@as(usize, 2), got.tags.len);
    try testing.expectEqualStrings("y", got.tags[1]);
    try testing.expectEqual(@as(?Row, null), try br.next(Row, arena.allocator()));
}

test "the reader refuses another signature, a critical flag, a row of the wrong width, a negative length; skips the extension" {
    const types = [_]u32{oid.int4};
    const cases = [_]struct { []const u8, anyerror }{
        .{ "PGCOPY\n\xff\r\n\x01" ++ "\x00\x00\x00\x00\x00\x00\x00\x00", error.BadSignature },
        .{ signature ++ "\x00\x01\x00\x00" ++ "\x00\x00\x00\x00", error.UnsupportedFlags },
        .{ signature ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x02", error.MalformedRow },
        .{ signature ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x01\xff\xff\xff\xfe", error.MalformedRow },
        .{ signature ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x01\x00\x00\x00\x04\x00", error.EndOfStream },
    };
    const One = struct { a: i32 };
    for (cases) |c| {
        var r: Reader = .fixed(c[0]);
        var br: BinaryReader = .init(testing.allocator, &r, &types, null);
        defer br.deinit();
        const res = blk: {
            br.begin() catch |e| break :blk e;
            _ = br.next(One, testing.allocator) catch |e| break :blk e;
            break :blk error.NoError;
        };
        try testing.expectEqual(c[1], res);
    }
    // Low (non-critical) flag bits and a header extension are passed over.
    var r: Reader = .fixed(signature ++ "\x00\x00\x00\x01" ++ "\x00\x00\x00\x03xyz" ++ "\x00\x01\x00\x00\x00\x04\x00\x00\x00\x05" ++ "\xff\xff");
    var br: BinaryReader = .init(testing.allocator, &r, &types, null);
    defer br.deinit();
    try br.begin();
    try testing.expectEqual(@as(i32, 5), (try br.next(One, testing.allocator)).?.a);
    try testing.expectEqual(@as(?One, null), try br.next(One, testing.allocator));
}

test "nextRaw: each row's values as they are" {
    var buf: Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    var bw: BinaryWriter = .init(testing.allocator, &buf.writer, &.{ oid.int2, oid.text }, null);
    defer bw.deinit();
    try bw.begin();
    try bw.row(.{ @as(i16, 3), @as(?[]const u8, null) });
    try bw.end();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var vals: std.ArrayList(?[]const u8) = .empty;
    var r: Reader = .fixed(buf.written());
    var br: BinaryReader = .init(testing.allocator, &r, &.{ oid.int2, oid.text }, null);
    defer br.deinit();
    try br.begin();
    try testing.expect(try br.nextRaw(arena.allocator(), &vals));
    try testing.expectEqualSlices(u8, "\x00\x03", vals.items[0].?);
    try testing.expectEqual(@as(?[]const u8, null), vals.items[1]);
    try testing.expect(!try br.nextRaw(arena.allocator(), &vals));
}

test "nextRaw: one slot per column on every row; a wrong width and a negative length refused" {
    const head = signature ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00";
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var vals: std.ArrayList(?[]const u8) = .empty;
    {
        var r: Reader = .fixed(head ++ "\x00\x01\x00\x00\x00\x01a" ++ "\x00\x01\xff\xff\xff\xff" ++ "\xff\xff");
        var br: BinaryReader = .init(testing.allocator, &r, &.{oid.text}, null);
        defer br.deinit();
        try br.begin();
        try testing.expect(try br.nextRaw(arena.allocator(), &vals));
        try testing.expect(try br.nextRaw(arena.allocator(), &vals));
        try testing.expectEqual(@as(usize, 1), vals.items.len);
        try testing.expectEqual(@as(?[]const u8, null), vals.items[0]);
    }
    for ([_][]const u8{ "\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00", "\x00\x01\xff\xff\xff\xfe" }) |rest| {
        var r: Reader = .fixed(try std.mem.concat(arena.allocator(), u8, &.{ head, rest }));
        var br: BinaryReader = .init(testing.allocator, &r, &.{oid.text}, null);
        defer br.deinit();
        try br.begin();
        try testing.expectError(error.MalformedRow, br.nextRaw(arena.allocator(), &vals));
    }
}

test "next: the row width must equal both the columns given and the struct's fields" {
    const row2 = signature ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x02" ++ "\x00\x00\x00\x04\x00\x00\x00\x01" ++ "\x00\x00\x00\x04\x00\x00\x00\x02";
    const One = struct { a: i32 };
    const Two = struct { a: i32, b: i32 };
    {
        // Two columns, a struct of one.
        var r: Reader = .fixed(row2);
        var br: BinaryReader = .init(testing.allocator, &r, &.{ oid.int4, oid.int4 }, null);
        defer br.deinit();
        try br.begin();
        try testing.expectError(error.MalformedRow, br.next(One, testing.allocator));
    }
    {
        // One column given, a struct of two, a row of two.
        var r: Reader = .fixed(row2);
        var br: BinaryReader = .init(testing.allocator, &r, &.{oid.int4}, null);
        defer br.deinit();
        try br.begin();
        try testing.expectError(error.MalformedRow, br.next(Two, testing.allocator));
    }
}

test "a string for a type with no binary form is refused, not written as its text" {
    var buf: Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    var bw: BinaryWriter = .init(testing.allocator, &buf.writer, &.{oid.aclitem}, null);
    defer bw.deinit();
    try bw.begin();
    try testing.expectError(error.NotBinary, bw.row(.{"postgres=arwdDxtm/postgres"}));
}
