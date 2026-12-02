// SPDX-License-Identifier: MIT

//! The workloads of `bench-pg`, shared by both sides: `bench.zig` (this
//! module, in-process) and `libpq_bench.zig` (libpq, in the pinned image's
//! container). Both send the same SQL with the same values and return the
//! same count, which `benchkit` compares.

const std = @import("std");

pub const Op = enum {
    /// One prepared statement, one row by primary key.
    point_select,
    /// 10,000 / 100,000 rows of three columns, the whole result kept
    /// (ours: `Rows.collect`; libpq: PQexecPrepared's PGresult).
    rows_10k_collect,
    rows_100k_collect,
    /// The same rows read as they arrive (ours: `Rows.next`; libpq: its
    /// chunked-rows mode, `chunk_rows` rows per PGresult, the fastest way it
    /// streams).
    rows_10k_stream,
    rows_100k_stream,
    /// COPY TO STDOUT of `copy_rows` rows, every message read.
    copy_out_100k,
    /// COPY FROM STDIN of `copy_rows` lines, one write per line; the server
    /// parses them and keeps none (`WHERE false`).
    copy_in_100k,
    /// `pipeline_n` prepared INSERTs in one pipeline, one sync, every result read.
    pipeline_insert_10k,
    /// A new connection: SCRAM-SHA-256 over TLS (verify-full against the
    /// fixture CA), then closed.
    connect_scram_tls,

    pub fn rowCount(op: Op) []const u8 {
        return switch (op) {
            .rows_10k_collect, .rows_10k_stream => "10000",
            else => "100000",
        };
    }
};

/// Created once by `bench.zig` on the server: 1,000 rows with a primary key.
pub const table_setup = [_][]const u8{
    "DROP TABLE IF EXISTS bench_pt",
    "CREATE TABLE bench_pt AS SELECT i AS id, 'name-' || i AS name, i * 2 AS v FROM generate_series(1, 1000) i",
    "ALTER TABLE bench_pt ADD PRIMARY KEY (id)",
    "DROP ROLE IF EXISTS bench_scram",
    "SET password_encryption = 'scram-sha-256'",
    "CREATE ROLE bench_scram LOGIN PASSWORD '" ++ scram_password ++ "'",
};

/// A throwaway credential of the bench's own server.
pub const scram_password = "bench-pw";

/// Run by each side on its own connection before timing.
pub const session_setup = [_][]const u8{
    "CREATE TEMP TABLE bench_ins (a int, b text)",
    "CREATE TEMP TABLE bench_copy (a int, b text, c int)",
};

pub const point_name = "bench_point";
pub const point_sql = "SELECT id, name, v FROM bench_pt WHERE id = $1";
pub const point_id = "42";

pub const rows_name = "bench_rows";
pub const rows_sql = "SELECT i, 'row-' || i AS name, i * 2 AS v FROM generate_series(1, $1::int) i";

pub const insert_name = "bench_ins";
pub const insert_sql = "INSERT INTO bench_ins VALUES ($1, $2)";
pub const insert_values = [_][]const u8{ "7", "seven" };
pub const pipeline_n = 10_000;

pub const chunk_rows = 1000;

pub const copy_rows = 100_000;
pub const copy_out_sql = "COPY (SELECT i, 'row-' || i, i * 2 FROM generate_series(1, 100000) i) TO STDOUT";
pub const copy_in_sql = "COPY bench_copy FROM STDIN WHERE false";

/// The COPY FROM data: `copy_rows` lines, and where each one ends.
pub const CopyData = struct {
    bytes: []u8,
    ends: []usize,

    pub fn init(a: std.mem.Allocator) !CopyData {
        var aw: std.Io.Writer.Allocating = .init(a);
        const ends = try a.alloc(usize, copy_rows);
        for (0..copy_rows) |i| {
            try aw.writer.print("{d}\trow-{d}\t{d}\n", .{ i, i, i * 2 });
            ends[i] = aw.written().len;
        }
        return .{ .bytes = try aw.toOwnedSlice(), .ends = ends };
    }

    pub fn line(d: CopyData, i: usize) []const u8 {
        const start = if (i == 0) 0 else d.ends[i - 1];
        return d.bytes[start..d.ends[i]];
    }
};

/// Files in the work directory (mounted at /w in the container).
pub const conninfo_file = "conninfo";
/// The TLS connection string with `{R}` for the directory holding `ca.pem`.
pub const conninfo_tls_file = "conninfo_tls";

/// `text` with every `{R}` replaced by `dir`.
pub fn withRoot(a: std.mem.Allocator, text: []const u8, dir: []const u8) ![]u8 {
    return std.mem.replaceOwned(u8, a, text, "{R}", dir);
}
