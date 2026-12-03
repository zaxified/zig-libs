// SPDX-License-Identifier: MIT

//! Comparative benchmark: `pgtypes` against jackc/pgx v5 `pgtype` (Go), the
//! program behind the `**Performance:**` line of the maturity card
//! (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-pgtypes` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Run from the
//! repository root. Arguments filter workloads. Needs go 1.26 and
//! github.com/jackc/pgx/v5 v5.11.0 in the module cache (pinned by
//! `tools/go_bench/go.mod`/`go.sum`; `GOPROXY=off`).
//!
//! The card's behaviour reference, the PostgreSQL server's own `*recv`/`*send`
//! functions, runs inside the server and is not callable as a library. The
//! speed reference is therefore the library closest in shape (SPEC § field):
//! pgx's `pgtype`, binary codecs per OID with typed scan targets, as
//! dataframe's card measures speed against pandas while polars decides its
//! semantics.
//!
//! What it measures: the work between a row's raw values and the caller's
//! typed fields, and back. Both sides read the same binary values, which
//! this program writes into the work directory (`<workload>.bin`, a u32
//! big-endian length before each value), 1000 rows per operation:
//!   scan_scalars  int4, int8, float8, bool
//!   scan_text     text (8-40 bytes), uuid
//!   scan_numeric  numeric (1-15 integer digits, 0-6 fractional, mixed signs)
//!   scan_time     timestamptz, date, interval
//!   scan_array    int4[] of 16 elements
//!   bind          int4, int8, float8, text, numeric, timestamptz, uuid,
//!                 int4[] as one row's parameters
//! Columns have names of the lengths a schema has (`id`, `account_id`,
//! `created_at`, …). Ours: `pgtypes.scanValues` into a struct (by column name, the bytes
//! copied into an arena reset per operation) and `pgtypes.map.bindFor` for a
//! prepared statement's parameter types. pgx: a `Map.PlanScan` plan per
//! column (what `pgx.Rows.Scan` caches) into Go values (int32, string,
//! [16]byte, `pgtype.Numeric`, `time.Time`, `pgtype.Interval`, []int32), and
//! `Map.Encode` per parameter into one buffer per row (what pgx's extended
//! query builder does). Dates and timestamps map into `datefmt.DateParts` here
//! and into `time.Time` there, numeric into the module's `Numeric` and into
//! `pgtype.Numeric` (a big.Int and an exponent): each side's native type.
//! The count both sides report: a checksum of the decoded values (scan) or
//! the bytes encoded (bind; a numeric parameter counts 1, since pgx sends a
//! trailing zero digit that the server's form, which this module writes,
//! strips); it must agree.
//!
//! Ratios by wall time (the Go side has no cycle counter). Measure inside a
//! CPU shield (qap `bench/shield.sh`); BENCH_ROUNDS (default 3) rounds,
//! alternating the sides per workload.

const std = @import("std");
const bench = @import("benchkit");
const pgtypes = @import("pgtypes");
const pg = @import("pg");
const datefmt = @import("datefmt");

const bench_name = "bench-pgtypes";
const work_dir = ".zig-cache/bench-pgtypes";
const go_dir = "modules/pgtypes/tools/go_bench";
const rust_manifest = "modules/pgtypes/tools/rust_bench/Cargo.toml";
const rust_target = work_dir ++ "/rust-target";
const rust_exe = rust_target ++ "/release/rust_bench";
const n_rows = 1000;

const Op = enum { scan_scalars, scan_text, scan_numeric, scan_time, scan_array, bind, value_scalars, value_text, value_numeric, value_array, value_bind };

/// The codec-level rows (`value_*`), against rust-postgres `postgres-types`:
/// it is codecs only (`FromSql::from_sql` over one value's bytes, `ToSql`
/// into one buffer), with no row type to fill from bytes outside a live
/// connection. Ours at that level: `map.column` per value (the typed decode
/// `scan` runs per column, without the column-name search) and
/// `map.encodeTo` per parameter into one buffer kept across rows (what
/// `ToSql` does into a `BytesMut`).
fn isValueLevel(op: Op) bool {
    return @backingInt(op) >= @backingInt(Op.value_scalars);
}

const Scalars = struct { id: i32, account_id: i64, amount: f64, active: bool };
const Texts = struct { title: []const u8, ref: [16]u8 };
const Nums = struct { price: pgtypes.numeric.Numeric };
const Times = struct { created_at: datefmt.DateParts, birth_date: datefmt.DateParts, duration: pgtypes.time.Interval };
const Arrs = struct { samples: []const i32 };

const BindRow = struct { i32, i64, f64, []const u8, pgtypes.numeric.Numeric, datefmt.DateParts, [16]u8, []const i32 };
const bind_types = [_]u32{ pgtypes.oid.int4, pgtypes.oid.int8, pgtypes.oid.float8, pgtypes.oid.text, pgtypes.oid.numeric, pgtypes.oid.timestamptz, pgtypes.oid.uuid, pgtypes.oid._int4 };

/// One workload's rows: the columns and each row's values.
const Table = struct {
    columns: []const pg.query.Field,
    rows: []const []const ?[]const u8,
};

const Ctx = struct {
    op: Op,
    arena: std.heap.ArenaAllocator,
    tables: std.EnumArray(Op, Table),
    bind_rows: []const BindRow,
    /// value_bind's one buffer for a row's parameters, kept across rows.
    out: std.Io.Writer.Allocating,
};

/// A workload that stopped decoding measures nothing; never time past it.
fn fail(e: anyerror) noreturn {
    std.debug.panic("bench-pgtypes: {t}", .{e});
}

fn field(name: []const u8, type_oid: u32) pg.query.Field {
    return .{ .name = name, .table_oid = 0, .column = 0, .type_oid = type_oid, .type_size = -1, .type_modifier = -1, .format = .binary };
}

fn once(ctx: *Ctx) u64 {
    _ = ctx.arena.reset(.retain_capacity);
    // Each workload is a function of its own, never inlined here: one
    // function holding them all let a new workload move the code of the
    // others (scan_scalars went 0.82× → 1.05× pgx when the value_* rows
    // came in, with its own code unchanged).
    switch (ctx.op) {
        inline else => |op| return @call(.never_inline, work, .{ op, ctx }),
    }
}

fn work(comptime op: Op, ctx: *Ctx) u64 {
    const a = ctx.arena.allocator();
    const t = ctx.tables.get(op);
    var sum: u64 = 0;
    switch (op) {
        .scan_scalars => for (t.rows) |r| {
            const x = pgtypes.map.scanValues(Scalars, a, null, t.columns, r) catch |e| fail(e);
            sum +%= @bitCast(@as(i64, x.id) +% x.account_id +% @as(i64, @intFromFloat(x.amount)));
            if (x.active) sum +%= 1;
        },
        .scan_text => for (t.rows) |r| {
            const x = pgtypes.map.scanValues(Texts, a, null, t.columns, r) catch |e| fail(e);
            sum +%= x.title.len + x.ref[0];
        },
        .scan_numeric => for (t.rows) |r| {
            const x = pgtypes.map.scanValues(Nums, a, null, t.columns, r) catch |e| fail(e);
            sum +%= 1;
            if (x.price.sign == .neg) sum +%= 1000;
        },
        .scan_time => for (t.rows) |r| {
            const x = pgtypes.map.scanValues(Times, a, null, t.columns, r) catch |e| fail(e);
            sum +%= 1 + @as(u64, @intCast(x.duration.months));
        },
        .scan_array => for (t.rows) |r| {
            const x = pgtypes.map.scanValues(Arrs, a, null, t.columns, r) catch |e| fail(e);
            for (x.samples) |v| sum +%= @bitCast(@as(i64, v));
        },
        .value_scalars => for (t.rows) |r| {
            const id = pgtypes.map.column(i32, a, null, pgtypes.oid.int4, .binary, r[0]) catch |e| fail(e);
            const account_id = pgtypes.map.column(i64, a, null, pgtypes.oid.int8, .binary, r[1]) catch |e| fail(e);
            const amount = pgtypes.map.column(f64, a, null, pgtypes.oid.float8, .binary, r[2]) catch |e| fail(e);
            const active = pgtypes.map.column(bool, a, null, pgtypes.oid.bool, .binary, r[3]) catch |e| fail(e);
            sum +%= @bitCast(@as(i64, id) +% account_id +% @as(i64, @intFromFloat(amount)));
            if (active) sum +%= 1;
        },
        .value_text => for (t.rows) |r| {
            const title = pgtypes.map.column([]const u8, a, null, pgtypes.oid.text, .binary, r[0]) catch |e| fail(e);
            const ref = pgtypes.map.column([16]u8, a, null, pgtypes.oid.uuid, .binary, r[1]) catch |e| fail(e);
            sum +%= title.len + ref[0];
        },
        .value_numeric => for (t.rows) |r| {
            const price = pgtypes.map.column(pgtypes.numeric.Numeric, a, null, pgtypes.oid.numeric, .binary, r[0]) catch |e| fail(e);
            sum +%= 1;
            if (price.sign == .neg) sum +%= 1000;
        },
        .value_array => for (t.rows) |r| {
            const samples = pgtypes.map.column([]const i32, a, null, pgtypes.oid._int4, .binary, r[0]) catch |e| fail(e);
            for (samples) |v| sum +%= @bitCast(@as(i64, v));
        },
        .value_bind => for (ctx.bind_rows) |row| {
            ctx.out.clearRetainingCapacity();
            var num_len: usize = 0;
            inline for (0..bind_types.len) |i| {
                const before = ctx.out.written().len;
                _ = pgtypes.map.encodeTo(&ctx.out.writer, a, null, row[i], bind_types[i]) catch |e| fail(e);
                if (i == 4) num_len = ctx.out.written().len - before;
            }
            sum +%= ctx.out.written().len - num_len + 1;
        },
        .bind => for (ctx.bind_rows) |row| {
            const b = pgtypes.map.bindFor(a, &bind_types, row) catch |e| fail(e);
            // numeric (parameter 4) counts 1: pgx sends a trailing zero digit
            // the server's form, which this module writes, strips.
            for (b.values, 0..) |v, i| sum +%= if (i == 4) 1 else v.?.len;
        },
    }
    return sum;
}

/// Writes `<work dir>/<op>.bin` and returns the rows over the same bytes:
/// slices of one buffer, as the Go side reads them and as `pg`'s rows point
/// into its receive buffer.
fn table(arena: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, op: Op, columns: []const pg.query.Field, values: []const pgtypes.Value) !Table {
    var file: std.Io.Writer.Allocating = .init(arena);
    // The caller's `&.{ … }` lives in its frame; the table outlives it.
    const cols = try arena.dupe(pg.query.Field, columns);
    const spans = try arena.alloc([2]usize, values.len);
    for (values, spans) |v, *span| {
        try file.writer.writeInt(u32, 0, .big);
        const at = file.writer.end;
        try pgtypes.encodeBinary(&file.writer, v);
        const len = file.writer.end - at;
        std.mem.writeInt(u32, file.writer.buffer[at - 4 ..][0..4], @intCast(len), .big);
        span.* = .{ at, len };
    }
    const bytes = file.written();
    const rows = try arena.alloc([]const ?[]const u8, values.len / columns.len);
    for (rows, 0..) |*row, i| {
        const r = try arena.alloc(?[]const u8, columns.len);
        for (r, spans[i * columns.len ..][0..columns.len]) |*slot, span| slot.* = bytes[span[0]..][0..span[1]];
        row.* = r;
    }
    try dir.writeFile(io, .{ .sub_path = try arena.print("{t}.bin", .{op}), .data = bytes });
    return .{ .columns = cols, .rows = rows };
}

fn setup(arena: std.mem.Allocator, io: std.Io, dir: std.Io.Dir) !Ctx {
    var prng = std.Random.DefaultPrng.init(0x9a7e_5eed);
    const r = prng.random();
    var ctx: Ctx = .{ .op = .scan_scalars, .arena = .init(std.heap.page_allocator), .tables = undefined, .bind_rows = undefined, .out = .init(std.heap.page_allocator) };

    var vs: std.ArrayList(pgtypes.Value) = .empty;
    for (0..n_rows) |_| try vs.appendSlice(arena, &.{
        .{ .int4 = r.int(i32) },
        .{ .int8 = r.int(i64) },
        .{ .float8 = @floatFromInt(r.intRangeAtMost(i64, -1_000_000_000, 1_000_000_000)) },
        .{ .bool = r.boolean() },
    });
    ctx.tables.set(.scan_scalars, try table(arena, io, dir, .scan_scalars, &.{ field("id", pgtypes.oid.int4), field("account_id", pgtypes.oid.int8), field("amount", pgtypes.oid.float8), field("active", pgtypes.oid.bool) }, vs.items));

    vs = .empty;
    for (0..n_rows) |_| {
        const s = try arena.alloc(u8, r.intRangeAtMost(usize, 8, 40));
        for (s) |*ch| ch.* = 'a' + r.uintLessThan(u8, 26);
        var u: [16]u8 = undefined;
        r.bytes(&u);
        try vs.appendSlice(arena, &.{ .{ .text = s }, .{ .uuid = u } });
    }
    ctx.tables.set(.scan_text, try table(arena, io, dir, .scan_text, &.{ field("title", pgtypes.oid.text), field("ref", pgtypes.oid.uuid) }, vs.items));

    vs = .empty;
    for (0..n_rows) |_| {
        var text: std.Io.Writer.Allocating = .init(arena);
        const w = &text.writer;
        if (r.boolean()) try w.writeByte('-');
        try w.print("{d}", .{r.uintLessThan(u64, std.math.pow(u64, 10, r.intRangeAtMost(u6, 1, 15)))});
        const frac = r.uintAtMost(u6, 6);
        if (frac > 0) try w.print(".{d:0>[1]}", .{ r.uintLessThan(u64, std.math.pow(u64, 10, frac)), frac });
        try vs.append(arena, .{ .numeric = try pgtypes.numeric.numeric.decodeText(arena, text.written()) });
    }
    ctx.tables.set(.scan_numeric, try table(arena, io, dir, .scan_numeric, &.{field("price", pgtypes.oid.numeric)}, vs.items));

    vs = .empty;
    const year_us: i64 = 365 * 86_400 * 1_000_000;
    for (0..n_rows) |_| try vs.appendSlice(arena, &.{
        .{ .timestamptz = r.intRangeAtMost(i64, -30 * year_us, 70 * year_us) },
        .{ .date = r.intRangeAtMost(i32, -30 * 365, 70 * 365) },
        .{ .interval = .{ .months = r.intRangeAtMost(i32, 0, 240), .days = r.intRangeAtMost(i32, 0, 30), .micros = r.intRangeAtMost(i64, 0, 86_400_000_000) } },
    });
    ctx.tables.set(.scan_time, try table(arena, io, dir, .scan_time, &.{ field("created_at", pgtypes.oid.timestamptz), field("birth_date", pgtypes.oid.date), field("duration", pgtypes.oid.interval) }, vs.items));

    vs = .empty;
    const dims = [_]pgtypes.container.Dim{.{ .len = 16, .lower = 1 }};
    for (0..n_rows) |_| {
        const items = try arena.alloc(?pgtypes.Value, 16);
        for (items) |*it| it.* = .{ .int4 = r.int(i32) };
        try vs.append(arena, .{ .array = .{ .elem = pgtypes.oid.int4, .dims = &dims, .items = items } });
    }
    ctx.tables.set(.scan_array, try table(arena, io, dir, .scan_array, &.{field("samples", pgtypes.oid._int4)}, vs.items));
    ctx.tables.set(.bind, .{ .columns = &.{}, .rows = &.{} });
    ctx.tables.set(.value_scalars, ctx.tables.get(.scan_scalars));
    ctx.tables.set(.value_text, ctx.tables.get(.scan_text));
    ctx.tables.set(.value_numeric, ctx.tables.get(.scan_numeric));
    ctx.tables.set(.value_array, ctx.tables.get(.scan_array));
    ctx.tables.set(.value_bind, .{ .columns = &.{}, .rows = &.{} });

    // bind: the scan workloads' values, decoded once here, the way pgx's side
    // decodes them before its timing.
    const rows = try arena.alloc(BindRow, n_rows);
    for (rows, 0..) |*b, i| {
        const sc = try pgtypes.map.scanValues(Scalars, arena, null, ctx.tables.get(.scan_scalars).columns, ctx.tables.get(.scan_scalars).rows[i]);
        const tx = try pgtypes.map.scanValues(Texts, arena, null, ctx.tables.get(.scan_text).columns, ctx.tables.get(.scan_text).rows[i]);
        const nu = try pgtypes.map.scanValues(Nums, arena, null, ctx.tables.get(.scan_numeric).columns, ctx.tables.get(.scan_numeric).rows[i]);
        const tm = try pgtypes.map.scanValues(Times, arena, null, ctx.tables.get(.scan_time).columns, ctx.tables.get(.scan_time).rows[i]);
        const ar = try pgtypes.map.scanValues(Arrs, arena, null, ctx.tables.get(.scan_array).columns, ctx.tables.get(.scan_array).rows[i]);
        b.* = .{ sc.id, sc.account_id, sc.amount, tx.title, nu.price, tm.created_at, tx.ref, ar.samples };
    }
    ctx.bind_rows = rows;
    return ctx;
}

/// Build the Rust side (rust-postgres `postgres-types`) once, offline
/// against the pinned `Cargo.lock` (its crates fetched and their build-time
/// code reviewed before the first build, 2026-12-03).
fn rustBuild(arena: std.mem.Allocator, io: std.Io, environ: *const std.process.Environ.Map) !void {
    var env = try environ.clone(arena);
    try env.put("CARGO_NET_OFFLINE", "true");
    std.debug.print("{s}: building the Rust side ...\n", .{bench_name});
    const res = std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--offline", "--locked", "--manifest-path", rust_manifest, "--target-dir", rust_target },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t}) -- BENCH_FAST=0 skips the Rust side\n", .{ bench_name, e });
        return error.RustBuildFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.RustBuildFailed;
    }
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |x| try std.fmt.parseInt(usize, x, 10) else 3;

    var ctx = try setup(arena, io, dir);
    const exe = try bench.goBuild(arena, io, bench_name, init.environ_map, .{ .exe = "go", .dir = go_dir, .abs = abs });
    const use_fast = if (init.environ_map.get("BENCH_FAST")) |v| !std.mem.eql(u8, v, "0") else true;
    if (use_fast) try rustBuild(arena, io, init.environ_map);

    const W = bench.Work(Op);
    var ws: [@typeInfo(Op).@"enum".field_names.len]W = undefined;
    // The scan_* and bind rows against pgx (the reference, the same typed
    // row API); the value_* rows against postgres-types, for the fastest
    // ratio only. postgres-types has no interval codec: no value_time row.
    var n_ws: usize = 0;
    inline for (@typeInfo(Op).@"enum".field_names) |name| {
        const op = @field(Op, name);
        if (!isValueLevel(op)) {
            ws[n_ws] = .{ .name = name, .op = op, .ref = name, .wall_only = true };
            n_ws += 1;
        } else if (use_fast) {
            ws[n_ws] = .{ .name = name, .op = op, .ref = name, .ref_exe = 1, .wall_only = true, .fast_only = true };
            n_ws += 1;
        }
    }

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{ exe, rust_exe }, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws[0..n_ws], w);
    try w.print("reference: {s}\nworst ours/pgx = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (s.worst_fast) |f| try w.print("fastest: {s}\nworst ours/fastest = {d:.3}\n", .{ std.mem.trimEnd(u8, s.alt_banner, "\n"), f });
    if (filters.len == 0) {
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× pgx v5.11.0 pgtype (Go 1.26.8) · ", .{ s.best_ref, s.worst_ref });
        if (s.worst_fast) |f|
            try w.print("fastest {d:.2}× (postgres-types 0.2.14 / rust_decimal 1.43.0, Rust; measured <today>)\n", .{f})
        else
            try w.writeAll("fastest ? (measured <today>)\n");
    }
    try w.flush();
    return 0;
}
