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
//!     S<op> …                                PQsend… of any request above
//!                                            but C (SQ, SX, SP, SE, SDS, …)
//!     G                                      PQgetResult
//!     PE  PX                                 PQenter / PQexitPipelineMode
//!     PS  PSS                                PQpipelineSync / PQsendPipelineSync
//!     PF  FL                                 PQsendFlushRequest / PQflush
//!     V   <verbosity> <context>              PQsetErrorVerbosity +
//!                                            PQsetErrorContextVisibility
//!                                            (libpq's enum numbers)
//!     PD  <data>                             PQputCopyData
//!     PN  <message or ->                     PQputCopyEnd (- for NULL: CopyDone)
//!     RS                                     PQsetSingleRowMode (OK / FAIL)
//!     RC  <n>                                PQsetChunkedRowsMode (OK / FAIL)
//!     GD  <0|1>                              PQgetCopyData (1: async); prints
//!                                            COPYDATA <hex>, COPYNONE (0),
//!                                            COPYEND (-1) or COPYERR (-2)
//!     W   <ms>                               sleep (the whole reply arrives,
//!                                            so what libpq has read is fixed)
//!     EP  <password> <user> <algorithm or ->  PQencryptPasswordConn; prints `EP <secret>
//!                                            em=…`, a SCRAM secret as its shape only
//!                                            (the salt is random)
//!     CPW <user> <password>                  PQchangePassword (a result, or NULL)
//!     TR  <flags>                            PQtrace (to a file on libpq's side)
//!                                            + PQsetTraceFlags
//!     TU                                     PQuntrace; prints `TRACE <hex>`, the
//!                                            text traced since TR
//!     LO  <func> <a1> <a2> <a3> <data>       a large-object call (`LoFunc`):
//!                                            numbers, `$` for the OID the last
//!                                            creat/create/import gave, `@` for
//!                                            the last open's descriptor; data
//!                                            hex or `-`. Prints `LO <result>
//!                                            <data or -> em=<PQerrorMessage>`
//!                                            (a new OID as `nz` or 0); import
//!                                            and export go through a file on
//!                                            libpq's side, a reader / writer
//!                                            on this module's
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
    /// The request, sent with its PQsend… form.
    send: *const Op,
    get_result,
    pipeline_enter,
    pipeline_exit,
    pipeline_sync,
    send_pipeline_sync,
    flush_request,
    single_row_mode,
    chunked_rows_mode: i32,
    flush,
    wait: u32,
    error_settings: struct { verbosity: u2, context: u2 },
    put_copy_data: []const u8,
    put_copy_end: ?[]const u8,
    get_copy_data: bool,
    large_object: struct { func: LoFunc, args: [3]i64, data: []const u8 },
    trace_on: u32,
    trace_off,
    encrypt_password: struct { password: []const u8, user: []const u8, algorithm: ?[]const u8 },
    change_password: struct { user: []const u8, password: []const u8 },
};

/// A password secret for printing: MD5 as it is, SCRAM as
/// `SCRAM-SHA-256$<iterations>:<salt bytes>$<key bytes>:<key bytes>`.
pub fn secretShape(w: *std.Io.Writer, secret: []const u8) !void {
    const prefix = "SCRAM-SHA-256$";
    if (!std.mem.startsWith(u8, secret, prefix)) return w.print("{s}", .{secret});
    var it = std.mem.tokenizeAny(u8, secret[prefix.len..], ":$");
    const iter = it.next() orelse "";
    var lens: [3]usize = .{ 0, 0, 0 };
    for (&lens) |*l| {
        const part = it.next() orelse "";
        l.* = std.base64.standard.Decoder.calcSizeForSlice(part) catch 999;
    }
    try w.print("{s}{s}:{d}${d}:{d}", .{ prefix, iter, lens[0], lens[1], lens[2] });
}

pub const LoFunc = enum { open, close, read, write, lseek, lseek64, creat, create, tell, tell64, truncate, truncate64, unlink, import, import_oid, @"export" };

/// `$` and `@` in an LO operation's arguments.
pub const last_oid = std.math.minInt(i64);
pub const last_fd = std.math.minInt(i64) + 1;

/// The registers an LO script keeps; `arg` resolves `$` and `@`.
pub const LoState = struct {
    oid: u32 = 0,
    fd: i32 = -1,

    pub fn arg(s: LoState, v: i64) i64 {
        return if (v == last_oid) s.oid else if (v == last_fd) s.fd else v;
    }
};

/// The LO operation's summary line (before the trailer).
pub fn loSummary(w: *std.Io.Writer, func: LoFunc, result: i64, data: ?[]const u8, conn_error: []const u8) !void {
    try w.writeAll("LO ");
    switch (func) {
        .creat, .import => try w.writeAll(if (result == 0) "0" else "nz"),
        else => try w.print("{d}", .{result}),
    }
    if (data) |d| try w.print(" {x}", .{d}) else try w.writeAll(" -");
    try w.print(" em={x}", .{conn_error});
}

const simple_ops = [_]struct { []const u8, Op }{
    .{ "G", .get_result },
    .{ "PE", .pipeline_enter },
    .{ "PX", .pipeline_exit },
    .{ "PS", .pipeline_sync },
    .{ "PSS", .send_pipeline_sync },
    .{ "PF", .flush_request },
    .{ "FL", .flush },
    .{ "RS", .single_row_mode },
};

/// Parses a script; everything is allocated in `a` (an arena).
pub fn parse(a: std.mem.Allocator, text: []const u8) ![]Op {
    var ops: std.ArrayList(Op) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        try ops.append(a, try parseLine(a, line));
    }
    return ops.toOwnedSlice(a);
}

fn parseLine(a: std.mem.Allocator, line: []const u8) !Op {
    var f = std.mem.splitScalar(u8, line, '\t');
    const kind = f.next().?;
    for (simple_ops) |so| if (std.mem.eql(u8, kind, so[0])) return so[1];
    if (std.mem.eql(u8, kind, "RC")) return .{ .chunked_rows_mode = try std.fmt.parseInt(i32, f.next().?, 10) };
    if (std.mem.eql(u8, kind, "W")) return .{ .wait = try std.fmt.parseInt(u32, f.next().?, 10) };
    if (std.mem.eql(u8, kind, "PD")) return .{ .put_copy_data = try unhex(a, f.next() orelse "") };
    if (std.mem.eql(u8, kind, "PN")) {
        const m = f.next().?;
        return .{ .put_copy_end = if (std.mem.eql(u8, m, "-")) null else try unhex(a, m) };
    }
    if (std.mem.eql(u8, kind, "EP")) {
        const pw = try unhex(a, f.next().?);
        const user = try unhex(a, f.next().?);
        const alg = f.next().?;
        return .{ .encrypt_password = .{ .password = pw, .user = user, .algorithm = if (std.mem.eql(u8, alg, "-")) null else try unhex(a, alg) } };
    }
    if (std.mem.eql(u8, kind, "CPW")) return .{ .change_password = .{ .user = try unhex(a, f.next().?), .password = try unhex(a, f.next().?) } };
    if (std.mem.eql(u8, kind, "TR")) return .{ .trace_on = try std.fmt.parseInt(u32, f.next().?, 10) };
    if (std.mem.eql(u8, kind, "TU")) return .trace_off;
    if (std.mem.eql(u8, kind, "LO")) {
        const func = std.meta.stringToEnum(LoFunc, f.next().?) orelse return error.UnknownOperation;
        var args: [3]i64 = undefined;
        for (&args) |*x| {
            const t = f.next().?;
            x.* = if (std.mem.eql(u8, t, "$")) last_oid else if (std.mem.eql(u8, t, "@")) last_fd else try std.fmt.parseInt(i64, t, 10);
        }
        const d = f.next() orelse "-";
        return .{ .large_object = .{ .func = func, .args = args, .data = if (std.mem.eql(u8, d, "-")) "" else try unhex(a, d) } };
    }
    if (std.mem.eql(u8, kind, "GD")) return .{ .get_copy_data = std.mem.eql(u8, f.next().?, "1") };
    if (std.mem.eql(u8, kind, "V")) return .{ .error_settings = .{ .verbosity = try std.fmt.parseInt(u2, f.next().?, 10), .context = try std.fmt.parseInt(u2, f.next().?, 10) } };
    if (kind.len > 1 and kind[0] == 'S') {
        const inner = try a.create(Op);
        inner.* = try parseLine(a, line[1..]);
        switch (inner.*) {
            .query, .exec_params, .prepare, .exec_prepared, .describe_prepared, .describe_portal, .close_prepared, .close_portal => {},
            else => return error.UnknownOperation,
        }
        return .{ .send = inner };
    }
    if (std.mem.eql(u8, kind, "C")) {
        return .{ .connect = try unhex(a, f.next().?) };
    } else if (std.mem.eql(u8, kind, "Q")) {
        return .{ .query = try unhex(a, f.next() orelse "") };
    } else if (std.mem.eql(u8, kind, "X")) {
        return .{ .exec_params = .{
            .sql = try unhex(a, f.next().?),
            .types = try numbers(u32, a, f.next().?),
            .values = try values(a, f.next().?),
            .formats = try numbers(u16, a, f.next().?),
            .result_format = try std.fmt.parseInt(u16, f.next().?, 10),
        } };
    } else if (std.mem.eql(u8, kind, "P")) {
        return .{ .prepare = .{ .name = try unhex(a, f.next().?), .sql = try unhex(a, f.next().?), .types = try numbers(u32, a, f.next().?) } };
    } else if (std.mem.eql(u8, kind, "E")) {
        return .{ .exec_prepared = .{
            .name = try unhex(a, f.next().?),
            .values = try values(a, f.next().?),
            .formats = try numbers(u16, a, f.next().?),
            .result_format = try std.fmt.parseInt(u16, f.next().?, 10),
        } };
    } else if (std.mem.eql(u8, kind, "DS")) {
        return .{ .describe_prepared = try unhex(a, f.next() orelse "") };
    } else if (std.mem.eql(u8, kind, "DP")) {
        return .{ .describe_portal = try unhex(a, f.next() orelse "") };
    } else if (std.mem.eql(u8, kind, "CS")) {
        return .{ .close_prepared = try unhex(a, f.next() orelse "") };
    } else if (std.mem.eql(u8, kind, "CP")) {
        return .{ .close_portal = try unhex(a, f.next() orelse "") };
    } else return error.UnknownOperation;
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
///   cmdTuples() []const u8, oid() u32, errorField(code) ?[]const u8,
///   errorMessage() []const u8 (PQresultErrorMessage),
///   verboseMessage(allocator) ![]const u8 (PQresultVerboseErrorMessage,
///   verbose with context always).
/// A null `r` is "no result" (libpq's NULL PGresult).
/// The table OID and the inserted OID are printed only as zero or not:
/// they differ between runs.
pub fn summary(w: *std.Io.Writer, a: std.mem.Allocator, r: anytype) !void {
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
    // The texts. A field-less error is the client's own (a lost
    // connection): its wording is the library's, not compared.
    if (fieldlessError(r)) return w.writeAll(" m=*");
    try w.print(" m={x}", .{r.errorMessage()});
    const st = r.status();
    if (std.mem.eql(u8, st, "PGRES_FATAL_ERROR") or std.mem.eql(u8, st, "PGRES_NONFATAL_ERROR"))
        try w.print(" vm={x}", .{try r.verboseMessage(a)});
}

pub fn fieldlessError(r: anytype) bool {
    return std.mem.eql(u8, r.status(), "PGRES_FATAL_ERROR") and r.errorField('S') == null;
}

/// Whether the connection's error text (PQerrorMessage) is printed after
/// the operation: when it gave an error result with fields.
pub fn showsConnError(r: anytype) bool {
    return std.mem.eql(u8, r.status(), "PGRES_FATAL_ERROR") and r.errorField('S') != null;
}

/// After the summary: the notices of the operation, its notifications, the
/// transaction status and the watched parameters. Ends the line.
/// `tx` is the transaction status (I, A, T, E, U: libpq's PQTRANS_*), `pl`
/// the pipeline status (0 off, 1 on, 2 aborted).
/// `conn_error` is PQerrorMessage when `showsConnError`, else null.
pub fn trailer(w: *std.Io.Writer, notices: []const []const u8, notifies: []const []const u8, tx: u8, pl: u8, params: []const ?[]const u8, conn_error: ?[]const u8) !void {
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
    try w.print(" tx={c} pl={d} ps=", .{ tx, pl });
    for (params, 0..) |p, i| {
        if (i != 0) try w.writeByte(',');
        if (p) |v| try w.print("{x}", .{v}) else try w.writeByte('~');
    }
    if (conn_error) |e| try w.print(" em={x}", .{e});
    try w.writeByte('\n');
}
