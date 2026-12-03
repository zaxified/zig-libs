// SPDX-License-Identifier: MIT

//! The libpq side of `bench-pg` (tools/bench.zig): the pinned image's own
//! `libpq.so.5`, `dlopen`ed inside its container, timed with the same
//! `benchkit.timeIt` as this module's side.
//!
//!     libpq_bench <work dir> <workload>
//!
//! prints `workload \t ns/op \t cycles/op \t count` (benchkit's foreign
//! format) and, on stderr, which libpq it measured. The workloads, their SQL
//! and their counts are `bench_work.zig`'s. `bench.zig` builds it for glibc
//! (`dlopen` needs a dynamic libc) and runs it with `--network host`, so it
//! reaches the bench's server on 127.0.0.1 as this module's side does.

const std = @import("std");
const benchkit = @import("benchkit");
const work = @import("bench_work.zig");

const PGconn = opaque {};
const PGresult = opaque {};

const CONNECTION_OK = 0;
const PGRES_COMMAND_OK = 1;
const PGRES_TUPLES_OK = 2;
const PGRES_COPY_OUT = 3;
const PGRES_COPY_IN = 4;
const PGRES_PIPELINE_SYNC = 10;
const PGRES_TUPLES_CHUNK = 12;

const Lq = struct {
    libVersion: *const fn () callconv(.c) c_int,
    connectdb: *const fn ([*:0]const u8) callconv(.c) ?*PGconn,
    status: *const fn (?*PGconn) callconv(.c) c_int,
    errorMessage: *const fn (?*PGconn) callconv(.c) ?[*:0]const u8,
    finish: *const fn (?*PGconn) callconv(.c) void,
    exec: *const fn (?*PGconn, [*:0]const u8) callconv(.c) ?*PGresult,
    prepare: *const fn (?*PGconn, [*:0]const u8, [*:0]const u8, c_int, ?[*]const u32) callconv(.c) ?*PGresult,
    execPrepared: *const fn (?*PGconn, [*:0]const u8, c_int, ?[*]const ?[*:0]const u8, ?[*]const c_int, ?[*]const c_int, c_int) callconv(.c) ?*PGresult,
    sendQueryPrepared: *const fn (?*PGconn, [*:0]const u8, c_int, ?[*]const ?[*:0]const u8, ?[*]const c_int, ?[*]const c_int, c_int) callconv(.c) c_int,
    setChunkedRowsMode: *const fn (?*PGconn, c_int) callconv(.c) c_int,
    getResult: *const fn (?*PGconn) callconv(.c) ?*PGresult,
    resultStatus: *const fn (?*const PGresult) callconv(.c) c_int,
    resultErrorMessage: *const fn (?*const PGresult) callconv(.c) [*:0]const u8,
    ntuples: *const fn (?*const PGresult) callconv(.c) c_int,
    nfields: *const fn (?*const PGresult) callconv(.c) c_int,
    getlength: *const fn (?*const PGresult, c_int, c_int) callconv(.c) c_int,
    getvalue: *const fn (?*const PGresult, c_int, c_int) callconv(.c) [*]const u8,
    getisnull: *const fn (?*const PGresult, c_int, c_int) callconv(.c) c_int,
    clear: *const fn (?*PGresult) callconv(.c) void,
    putCopyData: *const fn (?*PGconn, [*]const u8, c_int) callconv(.c) c_int,
    putCopyEnd: *const fn (?*PGconn, ?[*:0]const u8) callconv(.c) c_int,
    getCopyData: *const fn (?*PGconn, *?[*]u8, c_int) callconv(.c) c_int,
    freemem: *const fn (?*anyopaque) callconv(.c) void,
    enterPipelineMode: *const fn (?*PGconn) callconv(.c) c_int,
    exitPipelineMode: *const fn (?*PGconn) callconv(.c) c_int,
    pipelineSync: *const fn (?*PGconn) callconv(.c) c_int,

    fn load(lib: *std.DynLib) !Lq {
        var l: Lq = undefined;
        inline for (comptime std.meta.fieldNames(Lq)) |field_name| {
            const name = "PQ" ++ field_name;
            @field(l, field_name) = lib.lookup(@FieldType(Lq, field_name), name) orelse {
                std.debug.print("libpq_bench: libpq has no symbol {s}\n", .{name});
                return error.MissingSymbol;
            };
        }
        return l;
    }
};

const Ctx = struct {
    l: *const Lq,
    conn: *PGconn,
    op: work.Op,
    copy: work.CopyData,
    conninfo_tls: [:0]const u8,
};

fn fail(l: *const Lq, conn: ?*PGconn, what: []const u8) noreturn {
    const msg = if (l.errorMessage(conn)) |m| std.mem.span(m) else "";
    std.debug.print("libpq_bench: {s} failed: {s}\n", .{ what, msg });
    std.process.exit(1);
}

fn expectStatus(l: *const Lq, conn: *PGconn, r: ?*PGresult, want: c_int, what: []const u8) void {
    if (l.resultStatus(r) != want) {
        std.debug.print("libpq_bench: {s}: {s}\n", .{ what, if (r != null) std.mem.span(l.resultErrorMessage(r)) else std.mem.span(l.errorMessage(conn) orelse "") });
        std.process.exit(1);
    }
}

/// The value bytes of every row of `r`.
fn valueBytes(l: *const Lq, r: ?*PGresult) u64 {
    var n: u64 = 0;
    const rows = l.ntuples(r);
    const cols = l.nfields(r);
    var i: c_int = 0;
    while (i < rows) : (i += 1) {
        var j: c_int = 0;
        while (j < cols) : (j += 1) {
            if (l.getisnull(r, i, j) != 0) continue;
            const len: usize = @intCast(l.getlength(r, i, j));
            std.mem.doNotOptimizeAway(l.getvalue(r, i, j)[0..len]);
            n += len;
        }
    }
    return n;
}

fn once(ctx: *Ctx) u64 {
    const l = ctx.l;
    const c = ctx.conn;
    switch (ctx.op) {
        .point_select => {
            const vals = [_]?[*:0]const u8{work.point_id};
            const r = l.execPrepared(c, work.point_name, 1, &vals, null, null, 0);
            defer l.clear(r);
            expectStatus(l, c, r, PGRES_TUPLES_OK, "point_select");
            return valueBytes(l, r);
        },
        .rows_10k_collect, .rows_100k_collect => {
            const vals = [_]?[*:0]const u8{@ptrCast(ctx.op.rowCount().ptr)};
            const r = l.execPrepared(c, work.rows_name, 1, &vals, null, null, 0);
            defer l.clear(r);
            expectStatus(l, c, r, PGRES_TUPLES_OK, "rows");
            return valueBytes(l, r);
        },
        .rows_10k_stream, .rows_100k_stream => {
            const vals = [_]?[*:0]const u8{@ptrCast(ctx.op.rowCount().ptr)};
            if (l.sendQueryPrepared(c, work.rows_name, 1, &vals, null, null, 0) != 1) fail(l, c, "PQsendQueryPrepared");
            if (l.setChunkedRowsMode(c, work.chunk_rows) != 1) fail(l, c, "PQsetChunkedRowsMode");
            var n: u64 = 0;
            while (l.getResult(c)) |r| {
                defer l.clear(r);
                const st = l.resultStatus(r);
                if (st != PGRES_TUPLES_CHUNK and st != PGRES_TUPLES_OK) expectStatus(l, c, r, PGRES_TUPLES_CHUNK, "stream");
                n += valueBytes(l, r);
            }
            return n;
        },
        .copy_out_100k => {
            const r = l.exec(c, work.copy_out_sql);
            expectStatus(l, c, r, PGRES_COPY_OUT, "COPY TO");
            l.clear(r);
            var n: u64 = 0;
            while (true) {
                var buf: ?[*]u8 = null;
                const len = l.getCopyData(c, &buf, 0);
                if (len == -1) break;
                if (len < 0) fail(l, c, "PQgetCopyData");
                n += @intCast(len);
                l.freemem(buf);
            }
            const end = l.getResult(c);
            expectStatus(l, c, end, PGRES_COMMAND_OK, "COPY TO end");
            l.clear(end);
            std.debug.assert(l.getResult(c) == null);
            return n;
        },
        .copy_in_100k => {
            const r = l.exec(c, work.copy_in_sql);
            expectStatus(l, c, r, PGRES_COPY_IN, "COPY FROM");
            l.clear(r);
            var n: u64 = 0;
            for (0..work.copy_rows) |i| {
                const line = ctx.copy.line(i);
                if (l.putCopyData(c, line.ptr, @intCast(line.len)) != 1) fail(l, c, "PQputCopyData");
                n += line.len;
            }
            if (l.putCopyEnd(c, null) != 1) fail(l, c, "PQputCopyEnd");
            const end = l.getResult(c);
            expectStatus(l, c, end, PGRES_COMMAND_OK, "COPY FROM end");
            l.clear(end);
            std.debug.assert(l.getResult(c) == null);
            return n;
        },
        .pipeline_insert_10k => {
            if (l.enterPipelineMode(c) != 1) fail(l, c, "PQenterPipelineMode");
            const vals = [_]?[*:0]const u8{ @ptrCast(work.insert_values[0].ptr), @ptrCast(work.insert_values[1].ptr) };
            for (0..work.pipeline_n) |_| {
                if (l.sendQueryPrepared(c, work.insert_name, 2, &vals, null, null, 0) != 1) fail(l, c, "PQsendQueryPrepared");
            }
            if (l.pipelineSync(c) != 1) fail(l, c, "PQpipelineSync");
            var n: u64 = 0;
            for (0..work.pipeline_n) |_| {
                const r = l.getResult(c);
                expectStatus(l, c, r, PGRES_COMMAND_OK, "INSERT");
                l.clear(r);
                n += 1;
                if (l.getResult(c) != null) fail(l, c, "a query's results");
            }
            const s = l.getResult(c);
            expectStatus(l, c, s, PGRES_PIPELINE_SYNC, "sync");
            l.clear(s);
            if (l.exitPipelineMode(c) != 1) fail(l, c, "PQexitPipelineMode");
            return n;
        },
        .connect_scram_tls => {
            const c2 = l.connectdb(ctx.conninfo_tls);
            if (l.status(c2) != CONNECTION_OK) fail(l, c2, "connect");
            l.finish(c2);
            return 1;
        },
    }
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 3) {
        std.debug.print("usage: libpq_bench <work dir> <workload>\n", .{});
        return 2;
    }
    const op = std.meta.stringToEnum(work.Op, args[2]) orelse {
        std.debug.print("libpq_bench: unknown workload {s}\n", .{args[2]});
        return 2;
    };
    var dir = try std.Io.Dir.cwd().openDir(io, args[1], .{});
    defer dir.close(io);
    const ci = try a.dupeSentinel(u8, std.mem.trimEnd(u8, try dir.readFileAlloc(io, work.conninfo_file, a, .limited(4096)), "\n"), 0);
    const tls_raw = std.mem.trimEnd(u8, try dir.readFileAlloc(io, work.conninfo_tls_file, a, .limited(4096)), "\n");
    const tls = try a.dupeSentinel(u8, try work.withRoot(a, tls_raw, args[1]), 0);

    var lib = std.DynLib.open("libpq.so.5") catch |e| {
        std.debug.print("libpq_bench: cannot dlopen libpq.so.5: {s}\n", .{@errorName(e)});
        return 2;
    };
    defer lib.close();
    const l = try Lq.load(&lib);
    const v = l.libVersion();
    std.debug.print("libpq {d}.{d}\n", .{ @divTrunc(v, 10000), @mod(v, 10000) });

    const conn = l.connectdb(ci) orelse fail(&l, null, "connect");
    defer l.finish(conn);
    if (l.status(conn) != CONNECTION_OK) fail(&l, conn, "connect");
    for (work.session_setup) |sql| {
        const r = l.exec(conn, @ptrCast(sql.ptr));
        expectStatus(&l, conn, r, PGRES_COMMAND_OK, sql);
        l.clear(r);
    }
    inline for (.{ .{ work.point_name, work.point_sql, 1 }, .{ work.rows_name, work.rows_sql, 1 }, .{ work.insert_name, work.insert_sql, 2 } }) |p| {
        const r = l.prepare(conn, p[0], p[1], p[2], null);
        expectStatus(&l, conn, r, PGRES_COMMAND_OK, "prepare");
        l.clear(r);
    }
    var ctx: Ctx = .{ .l = &l, .conn = conn, .op = op, .copy = try work.CopyData.init(a), .conninfo_tls = tls };
    const cyc: benchkit.Cycles = .open();
    defer cyc.close();
    const row = benchkit.timeIt(io, cyc, once, .{&ctx}, false);

    var buf: [256]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buf);
    try stdout.interface.print("{s}\t{d:.1}\t{d:.1}\t{d}\n", .{ @tagName(op), row.ns, row.cycles, row.count });
    try stdout.interface.flush();
    return 0;
}
