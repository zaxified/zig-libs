// SPDX-License-Identifier: MIT

//! The query differential's script and its result summary, shared by the two
//! sides so that they cannot format differently: `pgoracle exec` runs a
//! script through libpq inside the container, `interop.zig` runs it through
//! `pg.conn`, and both print one summary line per operation.
//!
//! A script is one operation per line, fields tab-separated, text as hex:
//!
//!     C   <conninfo>                         connect (closing the previous)
//!     Q   <sql>                              PQexec
//!     X   <sql> <types> <values> <formats> <result format>   PQexecParams
//!     P   <name> <sql> <types>               PQprepare
//!     E   <name> <values> <formats> <result format>          PQexecPrepared
//!     DS  <name>    DP <name>                PQdescribePrepared / Portal
//!     CS  <name>    CP <name>                PQclosePrepared / Portal
//!
//! `types` and `formats` are comma lists of numbers ("-" for none),
//! `values` a comma list of hex ("~" for NULL, "-" for none).

const std = @import("std");

pub const Op = union(enum) {
    connect: []const u8,
    query: []const u8,
    exec_params: struct { sql: []const u8, types: []u32, values: []?[]u8, formats: []u16, result_format: u16 },
    prepare: struct { name: []const u8, sql: []const u8, types: []u32 },
    exec_prepared: struct { name: []const u8, values: []?[]u8, formats: []u16, result_format: u16 },
    describe_prepared: []const u8,
    describe_portal: []const u8,
    close_prepared: []const u8,
    close_portal: []const u8,
};

/// Parses a script; everything is allocated in `a` (an arena).
pub fn parse(a: std.mem.Allocator, text: []const u8) ![]Op {
    var ops: std.ArrayList(Op) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const kind = f.next().?;
        if (std.mem.eql(u8, kind, "C")) {
            try ops.append(a, .{ .connect = try unhex(a, f.next().?) });
        } else if (std.mem.eql(u8, kind, "Q")) {
            try ops.append(a, .{ .query = try unhex(a, f.next() orelse "") });
        } else if (std.mem.eql(u8, kind, "X")) {
            try ops.append(a, .{ .exec_params = .{
                .sql = try unhex(a, f.next().?),
                .types = try numbers(u32, a, f.next().?),
                .values = try values(a, f.next().?),
                .formats = try numbers(u16, a, f.next().?),
                .result_format = try std.fmt.parseInt(u16, f.next().?, 10),
            } });
        } else if (std.mem.eql(u8, kind, "P")) {
            try ops.append(a, .{ .prepare = .{ .name = try unhex(a, f.next().?), .sql = try unhex(a, f.next().?), .types = try numbers(u32, a, f.next().?) } });
        } else if (std.mem.eql(u8, kind, "E")) {
            try ops.append(a, .{ .exec_prepared = .{
                .name = try unhex(a, f.next().?),
                .values = try values(a, f.next().?),
                .formats = try numbers(u16, a, f.next().?),
                .result_format = try std.fmt.parseInt(u16, f.next().?, 10),
            } });
        } else if (std.mem.eql(u8, kind, "DS")) {
            try ops.append(a, .{ .describe_prepared = try unhex(a, f.next() orelse "") });
        } else if (std.mem.eql(u8, kind, "DP")) {
            try ops.append(a, .{ .describe_portal = try unhex(a, f.next() orelse "") });
        } else if (std.mem.eql(u8, kind, "CS")) {
            try ops.append(a, .{ .close_prepared = try unhex(a, f.next() orelse "") });
        } else if (std.mem.eql(u8, kind, "CP")) {
            try ops.append(a, .{ .close_portal = try unhex(a, f.next() orelse "") });
        } else return error.UnknownOperation;
    }
    return ops.toOwnedSlice(a);
}

fn unhex(a: std.mem.Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

fn numbers(comptime T: type, a: std.mem.Allocator, s: []const u8) ![]T {
    if (std.mem.eql(u8, s, "-")) return &.{};
    var list: std.ArrayList(T) = .empty;
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |n| try list.append(a, try std.fmt.parseInt(T, n, 10));
    return list.toOwnedSlice(a);
}

fn values(a: std.mem.Allocator, s: []const u8) ![]?[]u8 {
    if (std.mem.eql(u8, s, "-")) return &.{};
    var list: std.ArrayList(?[]u8) = .empty;
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |v| try list.append(a, if (std.mem.eql(u8, v, "~")) null else try unhex(a, v));
    return list.toOwnedSlice(a);
}

/// The error and notice field codes compared, in this order (libpq's
/// PG_DIAG_* letters).
pub const error_codes = "SVCMDHPpqWstcdnFLR";

/// The ParameterStatus values printed after each operation.
pub const watched_parameters = [_][]const u8{ "application_name", "DateStyle", "TimeZone", "client_encoding", "standard_conforming_strings" };

/// A value longer than this is printed as its length and SHA-256.
const max_printed_value = 512;

fn value(w: *std.Io.Writer, v: ?[]const u8) !void {
    const bytes = v orelse return w.writeAll("~");
    if (bytes.len > max_printed_value) {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &h, .{});
        return w.print("#{d}:{x}", .{ bytes.len, &h });
    }
    try w.print("{x}", .{bytes});
}

/// One operation's summary. `r` answers, duck-typed:
///   status() []const u8 (libpq's PGRES_* name), nfields() usize,
///   ntuples() usize, fieldName(i), fieldType(i) u32, fieldSize(i) i32,
///   fieldMod(i) i32, fieldFormat(i) u32, fieldTable(i) u32,
///   fieldColumn(i) i32, nparams() usize, paramType(i) u32,
///   value(row, col) ?[]const u8, cmdStatus() []const u8,
///   cmdTuples() []const u8, oid() u32, errorField(code) ?[]const u8.
/// A null `r` is "no result" (libpq's NULL PGresult).
/// The table OID and the inserted OID are printed only as zero or not:
/// they differ between runs.
pub fn summary(w: *std.Io.Writer, r: anytype) !void {
    try w.print("{s} nf={d} nt={d} f=", .{ r.status(), r.nfields(), r.ntuples() });
    for (0..r.nfields()) |i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{x}:{d}:{d}:{d}:{d}:{s}:{d}", .{ r.fieldName(i), r.fieldType(i), r.fieldSize(i), r.fieldMod(i), r.fieldFormat(i), if (r.fieldTable(i) == 0) "0" else "t", r.fieldColumn(i) });
    }
    try w.writeAll(" p=");
    for (0..r.nparams()) |i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{d}", .{r.paramType(i)});
    }
    try w.writeAll(" v=");
    for (0..r.ntuples()) |row| {
        if (row != 0) try w.writeByte('|');
        for (0..r.nfields()) |col| {
            if (col != 0) try w.writeByte(',');
            try value(w, r.value(row, col));
        }
    }
    try w.print(" cmd={x} tup={s} oid={s} e=", .{ r.cmdStatus(), r.cmdTuples(), if (r.oid() == 0) "0" else "nz" });
    var first = true;
    for (error_codes) |code| if (r.errorField(code)) |v| {
        if (!first) try w.writeByte(',');
        first = false;
        try w.print("{c}={x}", .{ code, v });
    };
}

/// After the summary: the notices of the operation, its notifications, the
/// transaction status and the watched parameters. Ends the line.
pub fn trailer(w: *std.Io.Writer, notices: []const []const u8, notifies: []const []const u8, tx: u8, params: []const ?[]const u8) !void {
    try w.writeAll(" n=");
    for (notices, 0..) |n, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll(n);
    }
    try w.writeAll(" y=");
    for (notifies, 0..) |n, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll(n);
    }
    try w.print(" tx={c} ps=", .{tx});
    for (params, 0..) |p, i| {
        if (i != 0) try w.writeByte(',');
        if (p) |v| try w.print("{x}", .{v}) else try w.writeByte('~');
    }
    try w.writeByte('\n');
}
