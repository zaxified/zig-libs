// SPDX-License-Identifier: MIT

//! LIVE black-box oracle for `pgtypes`: the PostgreSQL server of the pinned
//! release, in its container, driven through `pg` (this collection's client,
//! itself held to libpq by `modules/pg/tools/interop.zig`).
//!
//! ## What it does
//!
//!   - **Catalog.** Reads `pg_type` (with `pg_range`) of the running server and
//!     renders `src/gen/types.zig`. Fails when the committed file differs.
//!   - **User types.** Creates enums, composites (one with a dropped
//!     column), domains and a range of float8, loads them into a
//!     `Registry`, and records it (`src/testdata/types.tsv`).
//!   - **Values.** For each type, a corpus of SQL expressions: the server
//!     returns each value twice, in text and in binary. Ours must agree four
//!     ways: `decode(binary)` formats to the server's text; it encodes back to
//!     the server's binary byte for byte; `decode(text)` encodes to the same
//!     binary; and the binary sent back as a parameter is accepted.
//!   - **Mapping.** A prepared row of many types scanned into a struct with
//!     text results and with `resultFormats` (binary where a codec exists);
//!     the same values bound as parameters (`bindFor` over the statement's
//!     parameter types), sent, and scanned back. Each must equal the
//!     expected Zig values.
//!   - **Receive.** Random byte strings (deterministic seed), sent as a binary
//!     parameter of each type: the server's receive function accepts or
//!     refuses each, and ours must decide the same; where both accept, ours
//!     formats to the server's text.
//!
//! `--capture` writes the values and receive transcripts to `src/testdata/`
//! (and the catalog to `src/gen/`), which `src/replay_test.zig` replays with
//! no server.
//!
//! ## Usage
//!
//!     zig build interop-pgtypes                 # check against the live server
//!     zig build interop-pgtypes -- --capture    # ...and rewrite the recorded files
//!
//! ## What it needs
//!
//!   - `podman` (rootless) and the pinned image (the same digest as
//!     `modules/pg/tools/interop.zig`; pulled if missing).
//!
//! The server runs on a loopback port of the host network with trust
//! authentication. PostgreSQL is a black box here (PostgreSQL License): it is
//! not distributed with the module, and nothing it prints is copied except
//! these observed values.

const std = @import("std");
const pg = @import("pg");
const pgtypes = @import("pgtypes");
const decimal = @import("decimal");
const datefmt = @import("datefmt");
const net = std.Io.net;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";
const gen_types = "modules/pgtypes/src/gen/types.zig";
const values_file = "modules/pgtypes/src/testdata/values.tsv";
const recv_file = "modules/pgtypes/src/testdata/recv.tsv";
const types_file = "modules/pgtypes/src/testdata/types.tsv";

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    var capture = false;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else {
            std.debug.print("interop-pgtypes: unknown argument {s} (--capture)\n", .{a});
            return 2;
        }
    }

    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-pgtypes: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pgtypes: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-pgtypes: step server\n", .{});
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);
    const ci = try std.fmt.allocPrint(gpa, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=pgtypes", .{server.port});
    defer gpa.free(ci);
    var p = try pg.conninfo.parse(gpa, ci);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, .none, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, .none);
    defer cfg.deinit();
    const c = try pg.conn.connect(gpa, io, &cfg, null);
    defer c.close();

    var bad: usize = 0;

    std.debug.print("interop-pgtypes: step catalog\n", .{});
    {
        const rendered = try renderCatalog(gpa, c);
        defer gpa.free(rendered);
        bad += try compareOrWrite(gpa, io, gen_types, rendered, capture);
    }

    std.debug.print("interop-pgtypes: step user types\n", .{});
    var reg: pgtypes.Registry = .init(gpa);
    defer reg.deinit();
    {
        for (user_ddl) |sql| _ = c.exec(sql, .{}) catch |e| {
            std.debug.print("FAIL: {s}: {t}{f}\n", .{ sql, e, serverMessage(c) });
            return e;
        };
        try reg.load(c, &user_types);
        const rendered = try renderRegistry(gpa, &reg);
        defer gpa.free(rendered);
        bad += try compareOrWrite(gpa, io, types_file, rendered, capture);
    }

    std.debug.print("interop-pgtypes: step values\n", .{});
    {
        var rec: std.Io.Writer.Allocating = .init(gpa);
        defer rec.deinit();
        const n, const diff = try valuesStep(gpa, c, &reg, &rec.writer);
        std.debug.print("interop-pgtypes: values: {d} checked, {d} differ\n", .{ n, diff });
        bad += diff;
        bad += try compareOrWrite(gpa, io, values_file, rec.written(), capture);
    }

    std.debug.print("interop-pgtypes: step mapping\n", .{});
    {
        const n, const diff = try mappingStep(gpa, c, &reg);
        std.debug.print("interop-pgtypes: mapping: {d} checked, {d} differ\n", .{ n, diff });
        bad += diff;
    }

    std.debug.print("interop-pgtypes: step copy\n", .{});
    {
        const n, const diff = try copyStep(gpa, c);
        std.debug.print("interop-pgtypes: copy: {d} checked, {d} differ\n", .{ n, diff });
        bad += diff;
    }

    std.debug.print("interop-pgtypes: step receive\n", .{});
    {
        var rec: std.Io.Writer.Allocating = .init(gpa);
        defer rec.deinit();
        const n, const diff = try recvStep(gpa, c, &reg, &rec.writer);
        std.debug.print("interop-pgtypes: receive: {d} checked, {d} differ\n", .{ n, diff });
        bad += diff;
        bad += try compareOrWrite(gpa, io, recv_file, rec.written(), capture);
    }

    if (bad != 0) {
        std.debug.print("interop-pgtypes: FAIL ({d})\n", .{bad});
        return 1;
    }
    std.debug.print("interop-pgtypes: ok\n", .{});
    return 0;
}

/// Writes `data` to `path` with `--capture`; otherwise counts 1 when the
/// committed file differs.
fn compareOrWrite(gpa: std.mem.Allocator, io: std.Io, path: []const u8, data: []const u8, capture: bool) !usize {
    if (capture) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data });
        std.debug.print("interop-pgtypes: wrote {s}\n", .{path});
        return 0;
    }
    const committed = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 20)) catch |e| {
        std.debug.print("FAIL: {s}: {t} (run with --capture)\n", .{ path, e });
        return 1;
    };
    defer gpa.free(committed);
    if (std.mem.eql(u8, committed, data)) return 0;
    std.debug.print("FAIL: {s} differs from the live server (review, then --capture)\n", .{path});
    return 1;
}

// ── catalog ────────────────────────────────────────────────────────────────

const catalog_sql =
    \\SELECT t.oid, t.typname, t.typtype, t.typcategory, t.typlen, t.typelem, t.typarray, t.typdelim,
    \\       (t.typsend::oid <> 0 AND t.typreceive::oid <> 0), coalesce(r.rngsubtype, m.rngtypid, 0)
    \\FROM pg_type t
    \\LEFT JOIN pg_range r ON r.rngtypid = t.oid
    \\LEFT JOIN pg_range m ON m.rngmultitypid = t.oid
    \\WHERE t.oid < 16384 AND t.typnamespace = 'pg_catalog'::regnamespace AND t.typtype IN ('b','r','m','p')
    \\ORDER BY t.oid
;

fn renderCatalog(gpa: std.mem.Allocator, c: *pg.conn.Conn) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    // Not a ParameterStatus (only `server_version` is): asked for.
    var vrows = try c.query("SHOW server_version_num", .{});
    defer vrows.deinit();
    const version = try gpa.dupe(u8, ((try vrows.next()) orelse return error.NoServerVersion).get(0) orelse return error.NoServerVersion);
    defer gpa.free(version);
    while (try vrows.next()) |_| {}
    try w.print(
        \\// SPDX-License-Identifier: MIT
        \\
        \\// GENERATED by modules/pgtypes/tools/interop.zig (`zig build interop-pgtypes -- --capture`) -- do not hand-edit.
        \\// Observed from the pg_type catalog of the running server (server_version_num {s}) in
        \\// {s}.
        \\// A black-box observation of the pinned release, not a copy of PostgreSQL source.
        \\
        \\pub const server_version_num: u32 = {s};
        \\
        \\pub const Type = struct {{
        \\    oid: u32,
        \\    name: []const u8,
        \\    /// pg_type.typtype: 'b' base, 'r' range, 'm' multirange, 'p' pseudo.
        \\    kind: u8,
        \\    /// pg_type.typcategory ('A' array, 'N' numeric, 'S' string, ...).
        \\    category: u8,
        \\    /// pg_type.typlen: the size in bytes, -1 variable length, -2 a C string.
        \\    len: i16,
        \\    /// An array's element type, 0 otherwise.
        \\    elem: u32,
        \\    /// The type's array type, 0 for none.
        \\    array: u32,
        \\    /// The delimiter between array elements in text.
        \\    delim: u8,
        \\    /// The type has binary send and receive functions.
        \\    binary: bool,
        \\    /// A range's subtype, a multirange's range type; 0 otherwise.
        \\    sub: u32,
        \\}};
        \\
        \\/// Every base, range, multirange and pseudo type of `pg_catalog`, by OID.
        \\pub const types = [_]Type{{
        \\
    , .{ version, image, version });
    var res = try c.query(catalog_sql, .{});
    defer res.deinit();
    var names: std.ArrayList(struct { []u8, []u8 }) = .empty;
    defer {
        for (names.items) |n| {
            gpa.free(n[0]);
            gpa.free(n[1]);
        }
        names.deinit(gpa);
    }
    while (try res.next()) |row| {
        var f: [10][]const u8 = undefined;
        for (&f, 0..) |*x, i| x.* = row.get(i) orelse return error.UnexpectedNull;
        try w.print("    .{{ .oid = {s}, .name = \"{s}\", .kind = '{s}', .category = '{s}', .len = {s}, .elem = {s}, .array = {s}, .delim = '{s}', .binary = {s}, .sub = {s} }},\n", .{
            f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], if (std.mem.eql(u8, f[8], "t")) "true" else "false", f[9],
        });
        try names.append(gpa, .{ try gpa.dupe(u8, f[1]), try gpa.dupe(u8, f[0]) });
    }
    try w.writeAll("};\n\n/// The OID of each type in `types`, by its name.\npub const oid = struct {\n");
    for (names.items) |n| try w.print("    pub const {f}: u32 = {s};\n", .{ std.zig.fmtId(n[0]), n[1] });
    try w.writeAll("};\n");
    return aw.toOwnedSlice();
}

// ── user types ─────────────────────────────────────────────────────────────

const user_ddl = [_][]const u8{
    "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy', 'a b', '')",
    "CREATE TYPE comp AS (a int4, b text, c float8, d mood, e int4[])",
    "CREATE DOMAIN posint AS int4",
    // A domain over box takes box's array delimiter `;`.
    "CREATE DOMAIN dbox AS box",
    "CREATE DOMAIN blob AS bytea",
    "CREATE TYPE floatrange AS RANGE (subtype = float8)",
    "CREATE TYPE nested AS (x comp, y posint, z floatrange, w mood[])",
    "CREATE TABLE tdrop (a int4, b text, c int8)",
    "ALTER TABLE tdrop DROP COLUMN b",
    "CREATE TYPE empty_comp AS ()",
    // Contrib extensions with a binary form (extension.zig), one composite of them.
    "CREATE EXTENSION hstore",
    "CREATE EXTENSION ltree",
    "CREATE EXTENSION cube",
    "CREATE EXTENSION citext",
    "CREATE TYPE extcomp AS (h hstore, c cube, l ltree, t citext)",
    // pg_stats' value lists are anyarray: a small table, sampled whole.
    "CREATE TABLE stats_src (i int4, t text)",
    "INSERT INTO stats_src SELECT g % 3, CASE g % 3 WHEN 0 THEN 'a b' WHEN 1 THEN '' ELSE 'x' END FROM generate_series(1, 30) g",
    "ANALYZE stats_src",
};

/// Loaded with what they are built from and their array types.
const user_types = [_][]const u8{ "mood", "comp", "posint", "nested", "tdrop", "empty_comp", "floatmultirange", "dbox", "blob", "hstore", "ltree", "lquery", "ltxtquery", "cube", "citext", "extcomp" };

/// `oid<TAB>name<TAB>kind<TAB>delimiter<TAB>…` per type, sorted by OID: enum labels;
/// composite `name:oid` per attribute; the base, element, range type; a
/// range's subtype and canonical flag. `src/replay_test.zig` reads it back.
fn renderRegistry(gpa: std.mem.Allocator, reg: *const pgtypes.Registry) ![]u8 {
    var oids: std.ArrayList(u32) = .empty;
    defer oids.deinit(gpa);
    var it = reg.types.keyIterator();
    while (it.next()) |k| try oids.append(gpa, k.*);
    std.mem.sort(u32, oids.items, {}, std.sort.asc(u32));
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    for (oids.items) |o| {
        const u = reg.get(o).?;
        try w.print("{d}\t{s}\t{t}\t{c}", .{ o, u.name, u.kind, u.delim });
        switch (u.kind) {
            .enumeration => |ls| for (ls) |l| try w.print("\t{s}", .{l}),
            .composite => |attrs| for (attrs) |at| try w.print("\t{s}:{d}", .{ at.name, at.type }),
            .domain, .array, .multirange => |x| try w.print("\t{d}", .{x}),
            .range => |x| try w.print("\t{d}\t{d}", .{ x.sub, @intFromBool(x.canonical) }),
            .extension => |e| try w.print("\t{t}", .{e}),
        }
        try w.writeByte('\n');
    }
    return aw.toOwnedSlice();
}

// ── values ─────────────────────────────────────────────────────────────────

/// Per type, SQL expressions the server evaluates to a value of it.
const value_corpus = [_]struct { []const u8, []const []const u8 }{
    .{ "bool", &.{ "true", "false" } },
    .{ "int2", &.{ "0", "1", "-1", "32767", "-32768" } },
    .{ "int4", &.{ "0", "42", "-42", "2147483647", "-2147483648" } },
    .{ "int8", &.{ "0", "9223372036854775807", "-9223372036854775808", "1000000000000" } },
    .{ "oid", &.{ "0", "1259", "4294967295" } },
    .{ "xid", &.{ "'0'", "'3'", "'4294967295'" } },
    .{ "cid", &.{ "'0'", "'4294967295'" } },
    .{ "oid8", &.{ "'0'", "'18446744073709551615'" } },
    .{ "xid8", &.{ "'0'", "'18446744073709551615'" } },
    .{ "regclass", &.{ "'pg_class'", "'pg_type'", "99999" } },
    .{ "regtype", &.{ "'int4'", "'text[]'" } },
    .{ "regproc", &.{ "'now'", "0" } },
    .{ "regnamespace", &.{"'pg_catalog'"} },
    .{ "regrole", &.{"'postgres'"} },
    .{ "float8", &.{
        "0",                "'-0'",  "1",           "0.1",                    "1.5",         "123456789012345",
        "1234567890123456", "1e15",  "1e16",        "0.0001",                 "0.00001",     "0.000123",
        "1.5e-5",           "1e100", "1e-100",      "1.7976931348623157e308", "5e-324",      "2.2250738585072014e-308",
        "100",              "1e21",  "'NaN'",       "'Infinity'",             "'-Infinity'", "123456789",
        "-2.5",             "pi()",  "1/3::float8", "2^53",                   "-1e-310",
    } },
    .{ "float4", &.{
        "0",            "'-0'",           "1",     "0.1",   "1234567",    "12345678",    "123456", "1e6",   "0.0001", "0.00001",
        "3.4028235e38", "1.17549435e-38", "1e-45", "'NaN'", "'Infinity'", "'-Infinity'", "pi()",   "-7.25",
    } },
    .{ "text", &.{ "''", "'abc'", "'žluťoučký kůň'", "E'tab\\there\\nline'", "repeat('x', 1000)" } },
    .{ "varchar", &.{ "''", "'abc'" } },
    .{ "bpchar", &.{ "'ab'::char(5)", "'abc'" } },
    .{ "name", &.{ "''", "'pg_class'", "repeat('n', 63)", "repeat('n', 70)" } },
    .{ "refcursor", &.{"'c1'"} },
    .{ "char", &.{ "'a'", "'\\'", "(0)::\"char\"", "(-128)::\"char\"", "(-1)::\"char\"", "(127)::\"char\"" } },
    .{ "bytea", &.{ "'\\x'", "'\\x00ff7f80'", "'abc'::bytea", "decode(repeat('ab', 300), 'hex')" } },
    .{ "uuid", &.{ "'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'", "'00000000-0000-0000-0000-000000000000'", "'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF'" } },
    .{ "numeric", &.{
        "0",                        "'0.000'",                                  "12.3400",  "-0.0001",    "'NaN'",         "'Infinity'",
        "'-Infinity'",              "1e20",                                     "10000",    "12345678.9", "-0.5",          "9999.9999",
        "0.00001",                  "123456789012345678901234567890.123456789", "-1",       "1e-20",      "2^64::numeric", "1/3::numeric",
        "'1000000'::numeric(10,2)", "round(2.5)",                               "'-0.000'",
    } },
    .{ "money", &.{ "1000.5", "-0.01", "0", "92233720368547758.07" } },
    .{ "bit", &.{ "B'101'", "B'10110001101'", "B'11111111'", "B'100000000'" } },
    .{ "varbit", &.{ "B''", "B'1'", "B'10110001101'", "B'0000000000000000'" } },
    .{ "json", &.{ "'{\"b\" : 1}'", "'[1, 2.50, null]'", "'\"x\"'" } },
    .{ "jsonb", &.{ "'{\"b\":1,\"a\":[1,2.50,null]}'", "'[]'", "'\"\\u00e9\"'", "'1e3'" } },
    .{ "jsonpath", &.{ "'$.a[*] ? (@ > 1)'", "'strict $.x'", "'$'" } },
    .{ "xml", &.{ "'<a>x</a>'", "'text only'" } },
    .{ "pg_lsn", &.{ "'16/B374D848'", "'0/1'", "'FFFFFFFF/FFFFFFFF'", "'0/0'" } },
    .{ "tid", &.{ "'(5,7)'", "'(0,0)'", "'(4294967295,65535)'" } },
    .{ "inet", &.{
        "'192.168.1.5/24'", "'192.168.1.5'",         "'0.0.0.0/0'",       "'::ffff:1.2.3.4'", "'2001:db8::1/64'", "'2001:0:0:1::1'",
        "'::'",             "'1:0:0:0:0:0:0:8'",     "'1:0:2:3:4:5:6:7'", "'::1.2.3.4'",      "'::1'",            "'1::'",
        "'fe80::1/10'",     "'1:2:3:4:5:6:7:8/128'",
    } },
    .{ "cidr", &.{ "'10.0.0.0/8'", "'10.0.0.0/32'", "'0.0.0.0/0'", "'2001:db8::/32'", "'::/0'", "'192.168.1'" } },
    .{ "macaddr", &.{ "'08:00:2b:01:02:03'", "'FF:FF:FF:FF:FF:FF'" } },
    .{ "macaddr8", &.{ "'08:00:2b:01:02:03:04:05'", "'08:00:2b:01:02:03'" } },
    .{ "point", &.{ "'(1.5,-2)'", "'(1e300,-0.0)'", "'(NaN,Infinity)'", "'(0.1,1e-5)'" } },
    .{ "line", &.{ "'{1,-1,0}'", "'{0,1,-3}'", "'{1.5,0,1e300}'" } },
    .{ "lseg", &.{ "'[(0,0),(1,0.1)]'", "'[(-1,-1),(-1,-1)]'" } },
    .{ "box", &.{ "'(0,0),(2,3)'", "'(2,3),(0,0)'", "'(5,-1),(-2,4)'" } },
    .{ "path", &.{ "'((0,0),(1,1),(2,0))'", "'[(0,0),(1,1)]'", "'((1,2))'", "'[(1e-300,-5)]'" } },
    .{ "polygon", &.{ "'((0,0),(1,1),(2,0))'", "'((1,2))'", "'((0,0),(0,1),(1,1),(1,0))'" } },
    .{ "circle", &.{ "'<(1,2),3>'", "'<(0,0),0>'", "'<(-1.5,2e10),0.25>'" } },
    .{ "date", &.{
        "'2000-01-01'",    "'0044-03-15 BC'", "'10000-01-01'", "'infinity'",   "'-infinity'",  "'4714-11-24 BC'",
        "'5874897-12-31'", "'0001-01-01 BC'", "'0001-01-01'",  "'1999-12-31'", "'2024-02-29'", "'1970-01-01'",
    } },
    .{ "time", &.{ "'24:00'", "'12:34:56.789'", "'00:00:00.000001'", "'00:00'", "'23:59:59.999999'", "'01:02:03.1'" } },
    .{ "timetz", &.{ "'12:00+05:30'", "'12:00-08'", "'12:00+05:30:15'", "'00:00+15:59'", "'24:00-15:59'", "'01:02:03.5+00'" } },
    .{ "timestamp", &.{
        "'2000-01-01 00:00:00.5'",        "'0044-03-15 12:00 BC'", "'2000-01-01 00:00:01'",        "'infinity'",            "'-infinity'",
        "'294276-12-31 23:59:59.999999'", "'4714-11-24 00:00 BC'", "'1969-12-31 23:59:59.999999'", "'0001-01-01 00:00 BC'",
    } },
    .{ "timestamptz", &.{
        "'2000-01-01 00:00+02'",        "'2000-01-01 00:00+00'",             "'infinity'",               "'-infinity'", "'0044-03-15 12:00+00 BC'",
        "'2024-07-01 12:34:56.789-07'", "'294276-12-31 23:59:59.999999+00'", "'4714-11-24 00:00+00 BC'",
    } },
    .{ "interval", &.{
        "'1 year 2 mons 3 days 04:05:06.789'", "'-1 year -2 mons +3 days -04:05:06'", "'0'",                        "'1 day'",
        "'-1 day'",                            "'00:00:00.000001'",                   "'-00:00:01'",                "'1 mon -1 day'",
        "'-1 mon 1 day 01:00'",                "'100 years'",                         "'1 day -01:00:00'",          "'infinity'",
        "'-infinity'",                         "'-1 year'",                           "'2 days'",                   "'3 mons'",
        "'-3 mons -00:00:01'",                 "'2562047788:00:54.775807'",           "'-1 days 01:00'",            "'-1 days -01:00'",
        "'1 year -1 mon'",                     "'-178956970 years -7 mons'",          "'-2562047788:00:54.775807'", "'12 mons'",
    } },
    .{ "_int4", &.{
        "'{1,2,3}'",                   "'[0:2]={1,2,3}'",           "'{}'",                              "'{NULL,1}'",
        "'{{1,2},{3,4}}'",             "'[-5:-4][3:3]={{7},{8}}'",  "array_fill(7, ARRAY[1,1,1,1,1,1])", "'[2147483645:2147483646]={1,2}'",
        "'{{NULL,NULL},{NULL,NULL}}'", "array_fill(1, ARRAY[0,3])",
    } },
    .{ "_text", &.{
        "ARRAY['a b','','NULL','nuLL','x\"y','a\\b','{','}',',',NULL,'ž',E'\\t',' x','x ','null1']",
        "ARRAY[ARRAY['a','b'],ARRAY[NULL,'c d']]",
        "'{}'",
    } },
    .{ "_box", &.{"ARRAY['(2,3),(0,0)'::box,'(1,1),(0,0)']"} },
    .{ "_float8", &.{"ARRAY[1.5,'NaN','-Infinity',1e300,-0.0,1e-5]::float8[]"} },
    .{ "_float4", &.{"ARRAY[1.5,'NaN',1e-5]::float4[]"} },
    .{ "_numeric", &.{"ARRAY[1.50,'NaN',NULL,-0.001,'Infinity']::numeric[]"} },
    .{ "_bool", &.{"'{t,f,NULL}'"} },
    .{ "_int2", &.{"'{-32768,32767}'"} },
    .{ "_int8", &.{"'[3:3]={9223372036854775807}'"} },
    .{ "_oid", &.{"'{0,4294967295}'"} },
    .{ "_bytea", &.{"ARRAY['\\x'::bytea,'\\x00ff'::bytea,NULL]"} },
    .{ "_char", &.{"ARRAY['a'::\"char\",'\\'::\"char\",(0)::\"char\",(-1)::\"char\",'\"'::\"char\"]"} },
    .{ "_name", &.{"ARRAY['pg_class'::name,'']"} },
    .{ "_uuid", &.{"ARRAY['a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid]"} },
    .{ "_date", &.{"ARRAY['2000-01-01'::date,'infinity',NULL,'0044-03-15 BC']"} },
    .{ "_time", &.{"ARRAY['12:34:56.789'::time]"} },
    .{ "_timetz", &.{"ARRAY['12:00+05:30'::timetz]"} },
    .{ "_timestamp", &.{"ARRAY['2000-01-01 00:00:00.5'::timestamp,'-infinity']"} },
    .{ "_timestamptz", &.{"ARRAY['2000-01-01 00:00+00'::timestamptz,'0044-03-15 12:00+00 BC']"} },
    .{ "_interval", &.{"ARRAY['1 day'::interval,'-1 year -2 mons','0']"} },
    .{ "_inet", &.{"'{192.168.1.5/24,::1,::1.2.3.4}'"} },
    .{ "_cidr", &.{"'{10.0.0.0/8}'"} },
    .{ "_macaddr", &.{"ARRAY['08:00:2b:01:02:03'::macaddr]"} },
    .{ "_json", &.{"ARRAY['{\"a\" : 1}'::json,'[1, 2]']"} },
    .{ "_jsonb", &.{"ARRAY['{\"a\": 1}'::jsonb,'[]','\"x y\"']"} },
    .{ "_jsonpath", &.{"ARRAY['$.a'::jsonpath]"} },
    .{ "_xml", &.{"ARRAY['<a>x</a>'::xml]"} },
    .{ "_bit", &.{"ARRAY[B'101'::bit(3)]"} },
    .{ "_varbit", &.{"ARRAY[B''::varbit,B'1']"} },
    .{ "_pg_lsn", &.{"ARRAY['16/B374D848'::pg_lsn]"} },
    .{ "_tid", &.{"ARRAY['(5,7)'::tid]"} },
    .{ "_point", &.{"ARRAY[point(1,2),point(-0.5,1e300)]"} },
    .{ "_line", &.{"ARRAY['{1,-1,0}'::line]"} },
    .{ "_lseg", &.{"ARRAY['[(0,0),(1,0.1)]'::lseg]"} },
    .{ "_path", &.{"ARRAY['((0,0),(1,1))'::path,'[(1,2)]']"} },
    .{ "_polygon", &.{"ARRAY['((0,0),(1,1),(2,0))'::polygon]"} },
    .{ "_circle", &.{"ARRAY['<(1,2),3>'::circle]"} },
    .{ "_regclass", &.{"ARRAY['pg_class'::regclass,'pg_type']"} },
    .{ "_money", &.{"ARRAY[1.5::money]"} },
    .{ "_int4range", &.{"ARRAY[int4range(1,5),'empty',NULL]"} },
    .{ "_tsrange", &.{"ARRAY['[2000-01-01,2000-01-02)'::tsrange]"} },
    .{ "_int4multirange", &.{"ARRAY['{[1,3),[5,7)}'::int4multirange,'{}']"} },
    .{ "int4range", &.{
        "int4range(1,10,'[]')", "'empty'",             "'(,5]'",                             "'(1,5)'", "'[1,)'",
        "'(,)'",                "int4range(5,5,'[]')", "int4range(-2147483648, 2147483647)", "'(3,4)'", "'[-2147483648,-2147483647]'",
    } },
    .{ "int8range", &.{ "int8range(1, 9223372036854775807)", "'[-9223372036854775808,0]'", "'empty'" } },
    .{ "numrange", &.{
        "'(1.5,2.5]'",                           "'[1,1]'", "'(,)'",        "numrange(1.50, 1.5, '[]')", "numrange('-Infinity', 'Infinity')",
        "numrange(-0.001, 123456789.123456789)", "'empty'", "'(1.0,1.00)'",
    } },
    .{ "daterange", &.{
        "daterange('2000-01-01','infinity','[]')", "'[2000-01-01,2000-01-05]'", "daterange('-infinity','2000-01-01')", "'(2000-01-01,2000-01-02)'",
        "'(2000-01-01,2000-01-03)'",               "'[0044-03-15 BC,)'",
    } },
    .{ "tsrange", &.{ "'[2000-01-01,2000-01-02)'", "tsrange('-infinity','infinity')", "'(,2000-01-01 00:00:00.5]'", "'empty'" } },
    .{ "tstzrange", &.{ "'[2000-01-01 00:00+00,2000-01-02 00:00+00)'", "'(,)'" } },
    .{ "int4multirange", &.{ "'{[1,3),[3,5),[7,8]}'", "'{}'", "'{[1,3),(3,5]}'", "'{(,5),[10,)}'", "'{(,)}'", "'{empty,[1,2]}'", "'{[5,6],[1,2],[3,3]}'" } },
    .{ "int8multirange", &.{"'{[1,2],[4,5]}'"} },
    .{ "nummultirange", &.{ "'{(1,3],(3,5)}'", "'{[1,1]}'", "'{[1,2),[2.0,3)}'", "'{(1,2),(2,3)}'" } },
    .{ "datemultirange", &.{"'{[2000-01-01,2000-01-03),[2000-01-03,infinity]}'"} },
    .{ "tsmultirange", &.{"'{[2000-01-01,2000-01-02),(2000-01-03,)}'"} },
    .{ "tstzmultirange", &.{"'{[2000-01-01 00:00+00,2000-01-02 00:00+00)}'"} },
    .{ "unknown", &.{"'abc'"} },
    .{ "int2vector", &.{ "'1 2 -3'", "''", "'32767 -32768 0'" } },
    .{ "oidvector", &.{ "'1 4294967295'", "''", "'0'" } },
    .{ "_int2vector", &.{"ARRAY['1 2'::int2vector, '', NULL]"} },
    .{ "_oidvector", &.{"ARRAY['23 25'::oidvector]"} },
    .{ "pg_snapshot", &.{ "'10:20:10,12,15'", "'1:1:'", "'10:20:'", "'18446744073709551614:18446744073709551615:18446744073709551614'" } },
    .{ "txid_snapshot", &.{ "'10:20:10,12,15'", "'1:1:'", "'3:3:'" } },
    .{ "_pg_snapshot", &.{"ARRAY['10:20:12'::pg_snapshot, NULL]"} },
    .{ "void", &.{"pg_sleep(0)"} },
    .{ "anyarray", &.{
        "SELECT most_common_vals FROM pg_stats WHERE tablename = 'stats_src' AND attname = 'i'",
        "SELECT most_common_vals FROM pg_stats WHERE tablename = 'stats_src' AND attname = 't'",
    } },
    .{ "cstring", &.{ "'abc'", "''" } },
    .{ "tsvector", &.{
        "'a fat cat'",                                                               "''",                                                                                                   "'a:1A b:2,3'",                "$$'b':3A,1 'a' 'it''s':2C 'x\\\\y'$$",
        "$$'c' 'bb' 'a' 'ab' 'B'$$",                                                 "'a:16383,16384,20000'",                                                                                "'a:1,1A,1 b:5C,5 a:2'",       "$$ x\\'y 'p q' e\\ f :1 ::2$$",
        "to_tsvector('english', 'The quick brown foxes jumped over the lazy dogs')", "(SELECT ('a:' || string_agg(i::text, ',' ORDER BY i DESC))::tsvector FROM generate_series(1, 300) i)", "repeat('x', 2047)::tsvector", "'a:1A2 b:12A3,4 c:4294967297'",
        "E'\\u00e9t\\u00e9:1 caf\\u00e9'",
    } },
    .{ "tsquery", &.{
        "'fat & (cat | !rat)'",                                      "$$'a' & ( 'b' | !'c':*AB ) <-> 'd' <2> 'e'$$",       "''",
        "'a & (b & c)'",                                             "'(a | b) | c'",                                      "'a <-> (b <-> c)'",
        "'(a <2> b) <-> c'",                                         "'!(a | b) <-> !c'",                                  "'!!a & b'",
        "'a:*A <0> b <16384> c'",                                    "$$'it''s' & x\\y & 'a\\\\b'$$",                      "'a:abcd | b:D | c:*'",
        "to_tsquery('english', 'quick & (fox | !dog) <-> jumps:*')", "phraseto_tsquery('english', 'the quick brown fox')", "(repeat('a <-> (', 2000) || 'a' || repeat(')', 2000))::tsquery",
        "('a & ' || repeat('!', 31) || 'b')::tsquery",               "repeat('x', 2046)::tsquery",                         "(repeat('!(', 40) || 'a' || repeat(')', 40))::tsquery",
    } },
    .{ "_tsvector", &.{ "ARRAY['a b'::tsvector, '', NULL]", "'{}'", "ARRAY[$$'a''b':1A 'c\\\\d'$$::tsvector]" } },
    .{ "_tsquery", &.{"ARRAY['a & b'::tsquery, '', NULL, '!(a | b)']"} },
    // No codec: the text passes through (an array's elements one by one).
    .{ "aclitem", &.{ "makeaclitem(10, 10, 'SELECT', false)", "makeaclitem(10, 10, 'SELECT,INSERT,UPDATE', true)", "makeaclitem(0, 10, 'USAGE', false)" } },
    .{ "_aclitem", &.{ "ARRAY[makeaclitem(10, 10, 'SELECT,UPDATE', true)]", "ARRAY[makeaclitem(10, 10, 'SELECT', false), NULL, makeaclitem(0, 10, 'USAGE', true)]" } },
    .{ "record", &.{
        "ROW(1, 'a', NULL, 2.5::float8)",            "ROW()",
        "ROW(5::posint, 'happy'::mood, ARRAY[1,2])", "ROW(ROW(1, 'x y'), '(a)', '', 'NULL')",
        "ROW('a\"b\\c', E'\\t', '{}', '[x]')",
    } },
    .{ "mood", &.{ "'sad'", "'happy'", "'a b'", "''" } },
    .{ "_mood", &.{ "ARRAY['ok', 'a b', '', NULL]::mood[]", "'{}'" } },
    .{ "comp", &.{
        "ROW(1, 'x y', NULL, 'ok', ARRAY[1,2])",        "ROW(NULL, '', 1.5, 'sad', '{}')",
        "ROW(1, 'a\"b\\c,()[]{} x', 2, 'happy', NULL)", "ROW(NULL, NULL, NULL, NULL, NULL)",
        "ROW(-1, E'\\t', 'NaN', 'a b', '[0:0]={7}')",   "ROW(1, 'NULL', '-Infinity', '', NULL)",
    } },
    .{ "_comp", &.{ "ARRAY[ROW(1, 'x', NULL, 'ok', NULL)::comp, NULL, ROW(NULL, NULL, NULL, NULL, NULL)::comp]", "'{}'" } },
    .{ "posint", &.{ "5", "-2147483648" } },
    .{ "hstore", &.{
        "''",                "'b=>1, aa=>2, a=>3'", "'a=>NULL, b=>null, c=>\"NULL\"'", "$$\"a b\"=>\"c\\\"d\\\\e\", ,x=>,y$$",
        "'a=>1, a=>2'",
        "hstore(ARRAY['k', 'é'], ARRAY[NULL, 'ü'])",
        "$$a\\=b=>NU\\LL$$", "hstore('', '')",
    } },
    .{ "_hstore", &.{"ARRAY['a=>1'::hstore, NULL, '']"} },
    .{ "ltree", &.{ "''", "'Top.Science.Astronomy'", "'a_b-c.d1'", "text2ltree('x.y.z')" } },
    .{ "_ltree", &.{"ARRAY['a.b'::ltree, '', NULL]"} },
    .{ "lquery", &.{ "'*.Astronomy|Bio*.!x{1,2}'", "'Top.*{0,2}.Astro*'" } },
    .{ "ltxtquery", &.{ "'Europe & Russia*@ & !Transport'", "'a | b'" } },
    .{ "cube", &.{
        "'(1,2),(3,4)'",                                                "'(1,2),(1,2)'", "'1'",                "'()'",            "'(nan)'",
        "'(inf),(-infinity)'",                                          "'(-0)'",        "'(1e308),(1e-320)'", "'[(3,4),(1,2)]'", "cube(array_fill(0.5::float8, ARRAY[100]))",
        "cube(ARRAY[0.1, 1.0000000000000002], ARRAY[-1e-300, 5e-324])",
    } },
    .{ "_cube", &.{"ARRAY['(1,2)'::cube, NULL, '(0),(1)']"} },
    .{ "citext", &.{ "'AbC'", "''", "'a b\"c'" } },
    .{ "_citext", &.{"ARRAY['A'::citext, NULL, 'b c']"} },
    .{ "extcomp", &.{ "ROW('a=>1', '(1,2)', 'a.b', 'X')", "ROW(NULL, NULL, '', '')" } },
    .{ "_posint", &.{"ARRAY[1, NULL]::posint[]"} },
    .{ "dbox", &.{"'((1,1),(0,0))'"} },
    .{ "_dbox", &.{ "ARRAY['((1,1),(0,0))', '((2,3),(0,-1))', NULL]::dbox[]", "'{}'" } },
    .{ "blob", &.{"'\\x00ff'"} },
    .{ "floatrange", &.{
        "floatrange(1.5, 2.5)",                 "floatrange(2, 2)", "floatrange('-Infinity', 'NaN', '[]')", "'(1.5,2.5]'",
        "'empty'",                              "'(,)'",            "floatrange(1e300, 'Infinity', '[)')",  "'[-0,0]'",
        "floatrange(0.1, 0.30000000000000004)",
    } },
    .{ "_floatrange", &.{"ARRAY['[1,2)'::floatrange, 'empty']"} },
    .{ "floatmultirange", &.{ "'{[1,2],[2,3)}'", "'{(1,2),(2,3)}'", "'{}'", "'{[NaN,NaN],(,0)}'" } },
    .{ "nested", &.{
        "ROW(ROW(1, 'a', NULL, NULL, NULL)::comp, 2, '[1,2)', ARRAY['ok']::mood[])",
        "ROW(NULL, NULL, NULL, NULL)",
        "ROW(ROW(NULL, 'x\"y', NULL, 'a b', '{1}')::comp, NULL, 'empty', '{}')",
    } },
    .{ "_nested", &.{"ARRAY[ROW(ROW(1, 'a', NULL, NULL, NULL)::comp, 2, '[1,2)', '{}')::nested]"} },
    .{ "tdrop", &.{ "ROW(1, 2)", "ROW(NULL, 9223372036854775807)" } },
    .{ "empty_comp", &.{"ROW()::empty_comp"} },
};

fn typeOid(reg: *const pgtypes.Registry, name: []const u8) !u32 {
    for (pgtypes.catalog.types) |t| if (std.mem.eql(u8, t.name, name)) return t.oid;
    var it = reg.types.valueIterator();
    while (it.next()) |u| if (std.mem.eql(u8, u.name, name)) return u.oid;
    return error.UnknownType;
}

/// Records `oid<TAB>text hex<TAB>binary hex` per value.
fn valuesStep(gpa: std.mem.Allocator, c: *pg.conn.Conn, reg: *const pgtypes.Registry, rec: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var n: usize = 0;
    var bad: usize = 0;
    for (value_corpus) |entry| {
        const t = try typeOid(reg, entry[0]);
        for (entry[1]) |expr| {
            const sql = try std.fmt.allocPrint(a, "SELECT x, x FROM (SELECT ({s})::\"{s}\" AS x) s", .{ expr, entry[0] });
            // A type without a codec may have no binary output (aclitem): text only.
            const second: pg.wire.Format = if (reg.supports(t)) .binary else .text;
            var rows = c.query(sql, .{ .result_formats = &.{ .text, second } }) catch |e| {
                std.debug.print("FAIL: values {s} {s}: {t}{f}\n", .{ entry[0], expr, e, serverMessage(c) });
                bad += 1;
                continue;
            };
            defer rows.deinit();
            const row = (rows.next() catch |e| {
                std.debug.print("FAIL: values {s} {s}: {t}{f}\n", .{ entry[0], expr, e, serverMessage(c) });
                bad += 1;
                continue;
            }) orelse return error.NoRow;
            const text = try a.dupe(u8, row.get(0).?);
            const bin = try a.dupe(u8, row.get(1).?);
            while (try rows.next()) |_| {}
            n += 1;
            try rec.print("{d}\t{x}\t{x}\n", .{ t, text, bin });
            if (try checkValue(a, reg, t, text, bin)) |why| {
                bad += 1;
                std.debug.print("FAIL: values {s} {s}: {s}\n  text   {s}\n  binary {x}\n", .{ entry[0], expr, why, text, bin });
                continue;
            }
            // The binary sent back as a parameter is accepted and reads as
            // the same text (an anonymous record is not taken as a parameter).
            if (t == pgtypes.oid.record or t == pgtypes.oid.anyarray or !reg.supports(t)) continue;
            if (holdsEmptyVector(try reg.decode(a, t, .binary, bin))) continue;
            const back = try sendBinary(a, c, t, entry[0], bin);
            if (back == null or !std.mem.eql(u8, back.?, text)) {
                bad += 1;
                std.debug.print("FAIL: values {s} {s}: our binary sent back reads as {?s}, not {s}\n", .{ entry[0], expr, back, text });
            }
        }
    }
    return .{ n, bad };
}

/// The checks `src/replay_test.zig` repeats with no server. Null when all
/// hold, else why not.
pub fn checkValue(a: std.mem.Allocator, reg: *const pgtypes.Registry, t: u32, text: []const u8, bin: []const u8) !?[]const u8 {
    // No codec: the text passes through and formats back unchanged.
    if (!reg.supports(t)) {
        const vt = reg.decode(a, t, .text, text) catch |e| return try std.fmt.allocPrint(a, "decode(text): {t}", .{e});
        var w: std.Io.Writer.Allocating = .init(a);
        try pgtypes.formatText(&w.writer, vt);
        if (!std.mem.eql(u8, w.written(), text)) return try std.fmt.allocPrint(a, "formatText(decode(text)) = {s}", .{w.written()});
        return null;
    }
    const vb = reg.decode(a, t, .binary, bin) catch |e| return try std.fmt.allocPrint(a, "decode(binary): {t}", .{e});
    var w2: std.Io.Writer.Allocating = .init(a);
    try pgtypes.encodeBinary(&w2.writer, vb);
    if (!std.mem.eql(u8, w2.written(), bin)) return try std.fmt.allocPrint(a, "encodeBinary(decode(binary)) = {x}", .{w2.written()});
    // A reg* type's text is a name, money's the locale's: only the binary round trip.
    if (!reg.textIsServers(t)) return null;
    var w1: std.Io.Writer.Allocating = .init(a);
    try pgtypes.formatText(&w1.writer, vb);
    if (!std.mem.eql(u8, w1.written(), text)) return try std.fmt.allocPrint(a, "formatText(decode(binary)) = {s}", .{w1.written()});
    // An anonymous record's text does not name its field types, anyarray's
    // not its element type.
    if (t == pgtypes.oid.record or t == pgtypes.oid.anyarray) return null;
    const vt = reg.decode(a, t, .text, text) catch |e| {
        // The server's text input refuses its own text of a long run of
        // `!` (more than 32 operators pending; textsearch.zig).
        if (e == error.InvalidText and (t == pgtypes.oid.tsquery or t == pgtypes.oid._tsquery) and std.mem.indexOf(u8, text, &@as([30]u8, @splat('!'))) != null) return null;
        return try std.fmt.allocPrint(a, "decode(text): {t}", .{e});
    };
    var w3: std.Io.Writer.Allocating = .init(a);
    try pgtypes.encodeBinary(&w3.writer, vt);
    if (std.mem.eql(u8, w3.written(), bin)) return null;
    // A tsquery's text does not say how `&` and `|` group: its text reads
    // back to the same text instead.
    if (t == pgtypes.oid.tsquery or t == pgtypes.oid._tsquery) {
        var w4: std.Io.Writer.Allocating = .init(a);
        try pgtypes.formatText(&w4.writer, vt);
        if (std.mem.eql(u8, w4.written(), text)) return null;
    }
    return try std.fmt.allocPrint(a, "encodeBinary(decode(text)) = {x}", .{w3.written()});
}

/// An empty int2vector/oidvector, alone or in an array: the server's send
/// writes it, its receive refuses it (system.zig), so ours reads it and the
/// server does not take it back.
fn holdsEmptyVector(v: pgtypes.Value) bool {
    return switch (v) {
        .int2vector => |x| x.len == 0,
        .oidvector => |x| x.len == 0,
        .array => |arr| for (arr.items) |it| {
            if (it) |e| if (holdsEmptyVector(e)) break true;
        } else false,
        else => false,
    };
}

/// `SELECT $1::type` with `bytes` as a binary parameter: the server's text of
/// it, or null when the server refused it.
fn sendBinary(a: std.mem.Allocator, c: *pg.conn.Conn, t: u32, type_name: []const u8, bytes: []const u8) !?[]const u8 {
    const sql = try std.fmt.allocPrint(a, "SELECT $1::\"{s}\"", .{type_name});
    var rows = c.query(sql, .{ .values = &.{bytes}, .types = &.{t}, .formats = &.{.binary} }) catch |e| switch (e) {
        error.ServerError => return null,
        else => return e,
    };
    defer rows.deinit();
    const row = (rows.next() catch |e| switch (e) {
        error.ServerError => return null,
        else => return e,
    }) orelse return error.NoRow;
    const out = try a.dupe(u8, row.get(0) orelse "");
    while (try rows.next()) |_| {}
    return out;
}

fn serverMessage(c: *pg.conn.Conn) std.fmt.Alt(*pg.conn.Conn, writeServerMessage) {
    return .{ .data = c };
}

fn writeServerMessage(c: *pg.conn.Conn, w: *std.Io.Writer) std.Io.Writer.Error!void {
    if (c.serverError()) |se| try w.print(" ({s})", .{se.messageText()});
}

// ── mapping ────────────────────────────────────────────────────────────────

const Mood = enum { sad, ok, happy };

const Comp = struct { a: ?i32, b: ?[]const u8, c: ?f64, d: ?Mood, e: ?[]const ?i32 };

const Mapped = struct {
    i: i32,
    big: i64,
    small: ?i16,
    f: f64,
    t: []const u8,
    b: bool,
    u: [16]u8,
    d: decimal.Decimal,
    ts: datefmt.DateParts,
    day: datefmt.DateParts,
    arr: []const ?i32,
    tags: []const []const u8,
    m: Mood,
    c: Comp,
    net: pgtypes.network.Inet,
    iv: pgtypes.time.Interval,
    defaulted: u8 = 3,
};

const expected: Mapped = .{
    .i = 42,
    .big = std.math.maxInt(i64),
    .small = null,
    .f = 1.5,
    .t = "žluť \"x\"",
    .b = true,
    .u = .{ 0xa0, 0xee, 0xbc, 0x99, 0x9c, 0x0b, 0x4e, 0xf8, 0xbb, 0x6d, 0x6b, 0xb9, 0xbd, 0x38, 0x0a, 0x11 },
    .d = .{ .raw = 12_345_000_000_000 },
    .ts = .{ .year = 2024, .month = 2, .day = 29, .hour = 12, .minute = 34, .second = 56, .nanosecond = 789_000_000, .off_min = 0 },
    .day = .{ .year = 2000, .month = 1, .day = 2 },
    .arr = &.{ 1, null, 3 },
    .tags = &.{ "x", "y z", "" },
    .m = .happy,
    .c = .{ .a = 1, .b = "q", .c = null, .d = .ok, .e = &.{5} },
    .net = .{ .addr = .{ .v4 = .{ 10, 1, 2, 3 } }, .bits = 8, .is_cidr = false },
    .iv = .{ .micros = 7_200_000_000, .days = 1, .months = 0 },
};

const mapped_sql =
    \\SELECT 42::int4 AS i, 9223372036854775807::int8 AS big, NULL::int2 AS small, 1.5::float8 AS f,
    \\  'žluť "x"'::text AS t, true AS b, 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid AS u,
    \\  12.345::numeric AS d, '2024-02-29 12:34:56.789+00'::timestamptz AS ts, '2000-01-02'::date AS day,
    \\  ARRAY[1,NULL,3] AS arr, ARRAY['x','y z',''] AS tags, 'happy'::mood AS m,
    \\  ROW(1,'q',NULL,'ok',ARRAY[5])::comp AS c, '10.1.2.3/8'::inet AS net,
    \\  '1 day 2 hours'::interval AS iv, makeaclitem(10, 10, 'SELECT', false) AS not_mapped
;

const bound_sql =
    \\SELECT $1::int4 AS i, $2::int8 AS big, $3::int2 AS small, $4::float8 AS f, $5::text AS t,
    \\  $6::bool AS b, $7::uuid AS u, $8::numeric AS d, $9::timestamptz AS ts, $10::date AS day,
    \\  $11::int4[] AS arr, $12::text[] AS tags, $13::mood AS m, $14::comp AS c, $15::inet AS net,
    \\  $16::interval AS iv
;

/// Scans the one row of `st` run with `args` (result formats from
/// `formats`, null for all text).
fn scanOne(a: std.mem.Allocator, st: *pg.conn.Statement, reg: *const pgtypes.Registry, args: pg.conn.Args, binary: bool) !Mapped {
    var full = args;
    if (binary) full.result_formats = try pgtypes.resultFormats(a, reg, st.columns());
    var rows = try st.query(full);
    defer rows.deinit();
    const row = (try rows.next()) orelse return error.NoRow;
    const out = try pgtypes.scan(Mapped, a, reg, rows.columns(), row);
    while (try rows.next()) |_| {}
    return out;
}

fn sameMapped(got: Mapped) bool {
    std.testing.expectEqualDeep(expected, got) catch return false;
    return true;
}

fn mappingStep(gpa: std.mem.Allocator, c: *pg.conn.Conn, reg: *const pgtypes.Registry) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var n: usize = 0;
    var bad: usize = 0;
    {
        var st = try c.prepare(mapped_sql, .{});
        defer st.deinit();
        defer st.close(.{}) catch {};
        for ([_]bool{ false, true }) |binary| {
            n += 1;
            const got = try scanOne(a, &st, reg, .{}, binary);
            if (!sameMapped(got)) {
                bad += 1;
                std.debug.print("FAIL: mapping: scan of the typed row (binary results: {}) differs\n", .{binary});
            }
        }
        // `not_mapped` (aclitem) has no codec: text, the rest binary.
        const f = try pgtypes.resultFormats(a, reg, st.columns());
        n += 1;
        if (f[f.len - 1] != .text or f[0] != .binary or f[13] != .binary) {
            bad += 1;
            std.debug.print("FAIL: mapping: resultFormats {any}\n", .{f});
        }
    }
    {
        var st = try c.prepare(bound_sql, .{});
        defer st.deinit();
        defer st.close(.{}) catch {};
        const e = expected;
        var b = try pgtypes.bindFor(gpa, st.paramTypes(), .{
            e.i,  e.big, e.small, e.f,    e.t,            e.b,             e.u,   e.d,
            e.ts, e.day, e.arr,   e.tags, @as(Mood, e.m), "(1,q,,ok,{5})", e.net, e.iv,
        });
        defer b.deinit(gpa);
        for ([_]bool{ false, true }) |binary| {
            n += 1;
            const got = try scanOne(a, &st, reg, b.args(), binary);
            if (!sameMapped(got)) {
                bad += 1;
                std.debug.print("FAIL: mapping: bound parameters scanned back (binary results: {}) differ\n", .{binary});
            }
        }
    }
    {
        // Domain parameters: the server names the domain's own OID in
        // ParameterDescription; `bindForIn` converts to the base type. A
        // string for a bytea (domain) parameter goes as raw binary.
        var st = try c.prepare("SELECT $1::posint + 1 AS a, $2::blob AS b, length($3::bytea) AS c, $4::dbox[] AS d", .{});
        defer st.deinit();
        defer st.close(.{}) catch {};
        const pt = st.paramTypes();
        n += 1;
        if (pt[0] != try typeOid(reg, "posint") or pt[1] != try typeOid(reg, "blob")) {
            bad += 1;
            std.debug.print("FAIL: mapping: parameter types {any} are not the domains'\n", .{pt});
        }
        const boxes = [_]pgtypes.Value{ .{ .box = .{ .high = .{ .x = 1, .y = 1 }, .low = .{ .x = 0, .y = 0 } } }, .{ .box = .{ .high = .{ .x = 2, .y = 3 }, .low = .{ .x = 0, .y = -1 } } } };
        var b = try pgtypes.bindForIn(gpa, reg, pt, .{ @as(i64, 41), "a\x00\\b", "\x00\x01\x02", @as([]const pgtypes.Value, &boxes) });
        defer b.deinit(gpa);
        var rows = try st.query(b.args());
        defer rows.deinit();
        const row = (try rows.next()) orelse return error.NoRow;
        const S = struct { a: i32, b: []const u8, c: i32, d: pgtypes.Value };
        const got = try pgtypes.scan(S, a, reg, rows.columns(), row);
        while (try rows.next()) |_| {}
        var dw: std.Io.Writer.Allocating = .init(a);
        try pgtypes.formatText(&dw.writer, got.d);
        n += 1;
        if (got.a != 42 or !std.mem.eql(u8, got.b, "a\x00\\b") or got.c != 3 or !std.mem.eql(u8, dw.written(), "{(1,1),(0,0);(2,3),(0,-1)}")) {
            bad += 1;
            std.debug.print("FAIL: mapping: domain parameters gave {any} / {s}\n", .{ got, dw.written() });
        }
    }
    {
        // Extension parameters: an hstore and a cube Value, ltree strings in
        // an array (the version byte added), a citext string; back as
        // Values and strings.
        var st = try c.prepare("SELECT $1::hstore AS h, $2::cube AS c, $3::ltree[] AS l, $4::citext AS t, $5::lquery AS q", .{});
        defer st.deinit();
        defer st.close(.{}) catch {};
        const pt = st.paramTypes();
        const pairs = [_]pgtypes.extension.Pair{ .{ .key = "a", .value = null }, .{ .key = "bb", .value = "x\"y" } };
        const h: pgtypes.Value = .{ .hstore = .{ .pairs = &pairs } };
        const cb: pgtypes.Value = .{ .cube = .{ .coords = &.{ 1, 2, 3, 4 }, .point = false } };
        var b = try pgtypes.bindForIn(gpa, reg, pt, .{ h, cb, @as([]const []const u8, &.{ "a.b", "c" }), "MiXeD", "*.a" });
        defer b.deinit(gpa);
        const formats = try pgtypes.resultFormats(gpa, reg, st.columns());
        defer gpa.free(formats);
        var args = b.args();
        args.result_formats = formats;
        var rows = try st.query(args);
        defer rows.deinit();
        const row = (try rows.next()) orelse return error.NoRow;
        const S = struct { h: pgtypes.extension.Hstore, c: pgtypes.extension.Cube, l: []const []const u8, t: []const u8, q: []const u8 };
        const got = try pgtypes.scan(S, a, reg, rows.columns(), row);
        while (try rows.next()) |_| {}
        var hw: std.Io.Writer.Allocating = .init(a);
        try pgtypes.formatText(&hw.writer, .{ .hstore = got.h });
        var cw: std.Io.Writer.Allocating = .init(a);
        try pgtypes.formatText(&cw.writer, .{ .cube = got.c });
        n += 1;
        const ok = std.mem.eql(u8, hw.written(), "\"a\"=>NULL, \"bb\"=>\"x\\\"y\"") and std.mem.eql(u8, cw.written(), "(1, 2),(3, 4)") and
            got.l.len == 2 and std.mem.eql(u8, got.l[0], "a.b") and std.mem.eql(u8, got.l[1], "c") and std.mem.eql(u8, got.t, "MiXeD") and std.mem.eql(u8, got.q, "*.a");
        if (!ok or formats[0] != .binary or b.formats[0] != .binary or b.formats[2] != .binary) {
            bad += 1;
            std.debug.print("FAIL: mapping: extension parameters gave {s} / {s} / {any} (formats {any}, sent {any})\n", .{ hw.written(), cw.written(), got, formats, b.formats });
        }
    }
    {
        // Caller codecs: a binary one over point, a text one over aclitem
        // (no codec here); bound, then scanned back in the formats
        // `resultFormatsFor` picks.
        var st = try c.prepare("SELECT $1::point AS p, $2::aclitem AS acl, $3::point[] AS ps, $4::aclitem[] AS acls", .{});
        defer st.deinit();
        defer st.close(.{}) catch {};
        const p: HookPt = .{ .x = 1.5, .y = -0.25 };
        const acl: HookAcl = .{ .text = "=r/postgres" };
        var b = try pgtypes.bindFor(gpa, st.paramTypes(), .{ p, acl, @as([]const HookPt, &.{ p, .{ .x = 3, .y = 4 } }), @as([]const HookAcl, &.{acl}) });
        defer b.deinit(gpa);
        const S = struct { p: HookPt, acl: HookAcl, ps: []const HookPt, acls: []const HookAcl };
        const formats = try pgtypes.resultFormatsFor(S, a, reg, st.columns());
        var args = b.args();
        args.result_formats = formats;
        var rows = try st.query(args);
        defer rows.deinit();
        const row = (try rows.next()) orelse return error.NoRow;
        const got = try pgtypes.scan(S, a, reg, rows.columns(), row);
        while (try rows.next()) |_| {}
        n += 1;
        const ok = std.meta.eql(got.p, p) and std.mem.eql(u8, got.acl.text, acl.text) and got.ps.len == 2 and std.meta.eql(got.ps[1], HookPt{ .x = 3, .y = 4 }) and
            got.acls.len == 1 and std.mem.eql(u8, got.acls[0].text, acl.text);
        if (!ok or b.formats[0] != .binary or b.formats[1] != .text or formats[0] != .binary or formats[1] != .text) {
            bad += 1;
            std.debug.print("FAIL: mapping: caller codecs gave {any} (formats {any}, sent {any})\n", .{ got, formats, b.formats });
        }
    }
    return .{ n, bad };
}

/// A caller codec over point, binary both ways.
const HookPt = struct {
    x: f64,
    y: f64,
    pub const pg_oid = pgtypes.oid.point;
    pub const pg_binary = true;

    pub fn pgDecode(_: std.mem.Allocator, type_oid: u32, format: pgtypes.Format, bytes: []const u8) pgtypes.map.ScanError!HookPt {
        if (type_oid != pgtypes.oid.point or format != .binary) return error.TypeMismatch;
        if (bytes.len != 16) return error.InvalidBinary;
        return .{ .x = @bitCast(std.mem.readInt(u64, bytes[0..8], .big)), .y = @bitCast(std.mem.readInt(u64, bytes[8..16], .big)) };
    }

    pub fn pgEncode(self: HookPt, w: *std.Io.Writer, type_oid: u32, format: pgtypes.Format) pgtypes.map.EncodeError!void {
        if (type_oid != pgtypes.oid.point) return error.TypeMismatch;
        switch (format) {
            .text => try w.print("({d},{d})", .{ self.x, self.y }),
            .binary => {
                try w.writeInt(u64, @bitCast(self.x), .big);
                try w.writeInt(u64, @bitCast(self.y), .big);
            },
        }
    }
};

/// A caller codec over aclitem, which has no codec in the module: text.
const HookAcl = struct {
    text: []const u8,

    pub fn pgDecode(gpa: std.mem.Allocator, type_oid: u32, format: pgtypes.Format, bytes: []const u8) pgtypes.map.ScanError!HookAcl {
        if (type_oid != pgtypes.oid.aclitem or format != .text) return error.TypeMismatch;
        return .{ .text = try gpa.dupe(u8, bytes) };
    }

    pub fn pgEncode(self: HookAcl, w: *std.Io.Writer, type_oid: u32, _: pgtypes.Format) pgtypes.map.EncodeError!void {
        if (type_oid != pgtypes.oid.aclitem) return error.TypeMismatch;
        try w.writeAll(self.text);
    }
};

// ── receive ────────────────────────────────────────────────────────────────

/// How a receive input is drawn: random bytes of one of the lengths, or a
/// well-formed header around random content (so the server's checks past
/// the length are reached).
const Gen = enum { random, numeric, bits, inet, jsonb, path, polygon, date, time, timetz, timestamp, interval, array_int4, array_text, array_label, range_int4, range_int8, range_num, range_date, range_ts, range_float, multirange, multirange_float, label, record, vector, snapshot, tsvector, tsquery, hstore, cube };

/// The types whose receive function is compared, with the lengths drawn.
/// The character types, json, xml, citext and the ltree types are left out:
/// ours passes their bytes through, the server checks them (encoding,
/// syntax; SPEC.md).
const recv_corpus = [_]struct { []const u8, Gen, []const usize }{
    .{ "bool", .random, &.{ 0, 1, 1, 1, 2 } },
    .{ "int2", .random, &.{ 0, 1, 2, 2, 3 } },
    .{ "int4", .random, &.{ 3, 4, 4, 4, 5 } },
    .{ "int8", .random, &.{ 7, 8, 8, 8, 9 } },
    .{ "oid", .random, &.{ 3, 4, 4, 5 } },
    .{ "xid", .random, &.{ 4, 4, 5 } },
    .{ "cid", .random, &.{ 4, 4, 3 } },
    .{ "oid8", .random, &.{ 8, 8, 7 } },
    .{ "xid8", .random, &.{ 8, 8, 9 } },
    .{ "regclass", .random, &.{ 4, 4, 3 } },
    .{ "float4", .random, &.{ 3, 4, 4, 4, 4, 5 } },
    .{ "float8", .random, &.{ 7, 8, 8, 8, 8, 9 } },
    .{ "char", .random, &.{ 0, 1, 1, 1, 2 } },
    .{ "name", .random, &.{ 0, 5, 63, 64, 70 } },
    .{ "bytea", .random, &.{ 0, 1, 7, 33 } },
    .{ "uuid", .random, &.{ 15, 16, 16, 17 } },
    .{ "numeric", .numeric, &.{ 0, 1, 2, 3, 5 } },
    .{ "money", .random, &.{ 7, 8, 8, 9 } },
    .{ "bit", .bits, &.{ 0, 1, 7, 8, 9, 30 } },
    .{ "varbit", .bits, &.{ 0, 1, 7, 8, 9, 30 } },
    .{ "jsonb", .jsonb, &.{1} },
    .{ "jsonpath", .jsonb, &.{1} },
    .{ "pg_lsn", .random, &.{ 7, 8, 8, 9 } },
    .{ "tid", .random, &.{ 5, 6, 6, 7 } },
    .{ "inet", .inet, &.{ 4, 16 } },
    .{ "cidr", .inet, &.{ 4, 16 } },
    .{ "macaddr", .random, &.{ 5, 6, 6, 7 } },
    .{ "macaddr8", .random, &.{ 6, 7, 8, 8, 9 } },
    .{ "point", .random, &.{ 15, 16, 16, 17 } },
    .{ "line", .random, &.{ 24, 24, 23 } },
    .{ "lseg", .random, &.{ 32, 32, 31 } },
    .{ "box", .random, &.{ 32, 32, 33 } },
    .{ "circle", .random, &.{ 24, 24, 25 } },
    .{ "path", .path, &.{ 0, 1, 2, 3 } },
    .{ "polygon", .polygon, &.{ 0, 1, 2, 3 } },
    .{ "date", .date, &.{ 3, 4, 4, 4, 5 } },
    .{ "time", .time, &.{ 7, 8, 8, 8, 9 } },
    .{ "timetz", .timetz, &.{ 11, 12, 12, 12, 13 } },
    .{ "timestamp", .timestamp, &.{ 7, 8, 8, 8, 9 } },
    .{ "timestamptz", .timestamp, &.{ 7, 8, 8, 8, 9 } },
    .{ "interval", .interval, &.{ 15, 16, 16, 16, 17 } },
    .{ "_int4", .array_int4, &.{0} },
    .{ "_text", .array_text, &.{0} },
    .{ "int4range", .range_int4, &.{0} },
    .{ "int8range", .range_int8, &.{0} },
    .{ "numrange", .range_num, &.{0} },
    .{ "numrange", .range_num, &.{0} },
    .{ "daterange", .range_date, &.{0} },
    .{ "tsrange", .range_ts, &.{0} },
    .{ "tstzrange", .range_ts, &.{0} },
    .{ "int4multirange", .multirange, &.{ 0, 1, 2, 3, 4, 5 } },
    .{ "mood", .label, &.{0} },
    .{ "_mood", .array_label, &.{0} },
    .{ "posint", .random, &.{ 3, 4, 4, 5 } },
    .{ "comp", .record, &.{0} },
    .{ "tdrop", .record, &.{0} },
    .{ "nested", .record, &.{0} },
    .{ "floatrange", .range_float, &.{0} },
    .{ "floatmultirange", .multirange_float, &.{ 0, 1, 2, 3, 4 } },
    .{ "int2vector", .vector, &.{ 0, 1, 2, 3 } },
    .{ "oidvector", .vector, &.{ 0, 1, 2, 3 } },
    .{ "pg_snapshot", .snapshot, &.{ 0, 1, 2, 3 } },
    .{ "txid_snapshot", .snapshot, &.{ 0, 1, 2 } },
    .{ "tsvector", .tsvector, &.{ 0, 1, 2, 3, 4 } },
    .{ "tsquery", .tsquery, &.{ 0, 1, 2, 3, 5, 9 } },
    .{ "hstore", .hstore, &.{ 0, 1, 2, 3, 4 } },
    .{ "cube", .cube, &.{ 0, 1, 2, 3, 100, 101 } },
};

/// Labels drawn for an enum: the type's own and some it does not have.
const labels = [_][]const u8{ "sad", "ok", "happy", "a b", "", "bad", "SAD", "ok " };

/// A value near one of `marks` (within `spread`), or anywhere.
/// Binary COPY both ways: rows written with `copy.BinaryWriter` go in with
/// `COPY … FROM STDIN (FORMAT binary)` (the server's receive functions read
/// them), come back with `COPY … TO STDOUT (FORMAT binary)` read by
/// `copy.BinaryReader`, and must equal what was written; the server's text of
/// each row must equal the text of the values written.
fn copyStep(gpa: std.mem.Allocator, c: *pg.conn.Conn) !struct { usize, usize } {
    const O = pgtypes.oid;
    const CopyRow = struct {
        id: i32,
        small: ?i16,
        big: i64,
        f: ?f64,
        ok: bool,
        name: ?[]const u8,
        raw: []const u8,
        doc: []const u8,
        u: [16]u8,
        day: datefmt.DateParts,
        at: datefmt.DateParts,
        nums: []const i32,
    };
    const types = [_]u32{ O.int4, O.int2, O.int8, O.float8, O.bool, O.text, O.bytea, O.jsonb, O.uuid, O.date, O.timestamp, O._int4 };
    _ = try c.exec("DROP TABLE IF EXISTS pgt_copy", .{});
    _ = try c.exec("CREATE TABLE pgt_copy (id int4, small int2, big int8, f float8, ok bool, name text, raw bytea, doc jsonb, u uuid, day date, at timestamp, nums int4[])", .{});

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var prng: std.Random.DefaultPrng = .init(20261203);
    const rnd = prng.random();
    const n_rows = 300;
    var rows: std.ArrayList(CopyRow) = .empty;
    for (0..n_rows) |i| {
        var u: [16]u8 = undefined;
        rnd.bytes(&u);
        const nums = try a.alloc(i32, rnd.uintLessThan(usize, 4));
        for (nums) |*x| x.* = rnd.int(i32);
        const raw = try a.alloc(u8, rnd.uintLessThan(usize, 40));
        rnd.bytes(raw);
        try rows.append(a, .{
            .id = @intCast(i),
            .small = if (i % 7 == 0) null else rnd.int(i16),
            .big = rnd.int(i64),
            .f = if (i % 5 == 0) null else @as(f64, @floatFromInt(rnd.int(i32))) / 64.0,
            .ok = rnd.boolean(),
            .name = if (i % 11 == 0) null else try std.fmt.allocPrint(a, "n\u{e9}{d}\t'\"", .{i}),
            .raw = raw,
            .doc = try std.fmt.allocPrint(a, "{{\"k\": {d}, \"s\": \"\u{4e2d}\"}}", .{i}),
            .u = u,
            .day = .{ .year = 1990 + @as(i32, @intCast(i % 60)), .month = @intCast(1 + i % 12), .day = @intCast(1 + i % 28) },
            .at = .{ .year = 2000 + @as(i32, @intCast(i % 30)), .month = @intCast(1 + i % 12), .day = @intCast(1 + i % 28), .hour = @intCast(i % 24), .minute = @intCast(i % 60), .second = @intCast(i % 60), .nanosecond = @as(u32, @intCast(i % 1000)) * 1000 },
            .nums = nums,
        });
    }

    var n: usize = 0;
    var bad: usize = 0;
    {
        var ci = try c.copyIn("COPY pgt_copy FROM STDIN (FORMAT binary)", .{});
        defer ci.deinit();
        var bw: pgtypes.copy.BinaryWriter = .init(gpa, ci.writer(), &types, null);
        defer bw.deinit();
        try bw.begin();
        for (rows.items, 0..) |r, i| {
            // Every other date goes as text, read by the date type's own reader.
            if (i % 2 == 0) {
                const day = try std.fmt.allocPrint(a, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(r.day.year)), r.day.month, r.day.day });
                try bw.row(.{ r.id, r.small, r.big, r.f, r.ok, r.name, r.raw, r.doc, r.u, day, r.at, r.nums });
            } else try bw.row(.{ r.id, r.small, r.big, r.f, r.ok, r.name, r.raw, r.doc, r.u, r.day, r.at, r.nums });
        }
        try bw.end();
        const done = ci.finish() catch |e| {
            std.debug.print("FAIL copy in: {t}{f}\n", .{ e, serverMessage(c) });
            return .{ n, bad + 1 };
        };
        if (done.rowsAffected() != n_rows) {
            std.debug.print("DIFF copy in: {s}\n", .{done.tag()});
            bad += 1;
        }
    }
    {
        var co = try c.copyOut("COPY (SELECT * FROM pgt_copy ORDER BY id) TO STDOUT (FORMAT binary)", .{});
        defer co.deinit();
        var br: pgtypes.copy.BinaryReader = .init(gpa, co.reader(), &types, null);
        defer br.deinit();
        try br.begin();
        var i: usize = 0;
        while (try br.next(CopyRow, a)) |got| : (i += 1) {
            n += 1;
            if (i >= rows.items.len or !sameCopyRow(rows.items[i], got)) {
                std.debug.print("DIFF copy out row {d}\n", .{i});
                bad += 1;
            }
        }
        _ = try co.finish();
        if (i != n_rows) bad += 1;
    }
    // The server's text of what it stored, against ours of what was sent.
    {
        var rs = try c.query("SELECT id, small::text, big::text, f::text, ok::text, name, encode(raw, 'hex'), doc::text, u::text, day::text, at::text, nums::text FROM pgt_copy ORDER BY id", .{});
        defer rs.deinit();
        var i: usize = 0;
        while (try rs.next()) |row| : (i += 1) {
            const r = rows.items[i];
            const want = [_]?[]const u8{
                try std.fmt.allocPrint(a, "{d}", .{r.id}),
                if (r.small) |x| try std.fmt.allocPrint(a, "{d}", .{x}) else null,
                try std.fmt.allocPrint(a, "{d}", .{r.big}),
                null, // float text: compared through the binary round trip above
                if (r.ok) "true" else "false",
                r.name,
                try std.fmt.allocPrint(a, "{x}", .{r.raw}),
                null, // jsonb's text is the server's normal form
                try std.fmt.allocPrint(a, "{x}-{x}-{x}-{x}-{x}", .{ r.u[0..4], r.u[4..6], r.u[6..8], r.u[8..10], r.u[10..16] }),
                try std.fmt.allocPrint(a, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(r.day.year)), r.day.month, r.day.day }),
                null, // timestamp: through the round trip
                null, // int4[]: through the round trip
            };
            for (want, 0..) |w, k| {
                const w1 = w orelse if (k == 1 or k == 5) null else continue;
                n += 1;
                const got = row.get(k);
                const same = if (w1) |x| (got != null and std.mem.eql(u8, x, got.?)) else got == null;
                if (!same) {
                    std.debug.print("DIFF copy text row {d} col {d}: want {?s} got {?s}\n", .{ i, k, w1, got });
                    bad += 1;
                }
            }
        }
    }
    _ = try c.exec("DROP TABLE pgt_copy", .{});
    return .{ n, bad };
}

fn sameCopyRow(x: anytype, y: @TypeOf(x)) bool {
    inline for (@typeInfo(@TypeOf(x)).@"struct".field_names) |name| {
        const F = @TypeOf(@field(x, name));
        const a = @field(x, name);
        const b = @field(y, name);
        const eq = switch (@typeInfo(F)) {
            .optional => if (a) |av| (if (b) |bv| eqlAny(av, bv) else false) else b == null,
            else => eqlAny(a, b),
        };
        if (!eq) return false;
    }
    return true;
}

fn eqlAny(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    return switch (@typeInfo(T)) {
        .pointer => |p| std.mem.eql(p.child, a, b),
        .array => std.mem.eql(u8, &a, &b),
        .@"struct" => std.meta.eql(a, b),
        else => a == b,
    };
}

fn near(comptime T: type, rnd: std.Random, marks: []const i128, spread: i128) T {
    if (rnd.uintLessThan(u8, 8) == 0) return rnd.int(T);
    const m = pick(i128, rnd, marks);
    const off = rnd.intRangeAtMost(i128, -spread, spread);
    return @intCast(std.math.clamp(m + off, std.math.minInt(T), std.math.maxInt(T)));
}

fn pick(comptime T: type, rnd: std.Random, from: []const T) T {
    return from[rnd.uintLessThan(usize, from.len)];
}

/// One receive input for `gen` (type `t`); `n` is the drawn length or count.
fn genInput(a: std.mem.Allocator, rnd: std.Random, reg: *const pgtypes.Registry, t: u32, gen: Gen, n: usize) ![]u8 {
    switch (gen) {
        .label => return a.dupe(u8, pick([]const u8, rnd, &labels)),
        .array_label => return arrayInput(a, rnd, .label, reg.get(t).?.kind.array),
        .record => return recordInput(a, rnd, reg, reg.get(t).?.kind.composite),
        .random => {
            const b = try a.alloc(u8, n);
            rnd.bytes(b);
            return b;
        },
        .numeric => {
            // ndigits n (sometimes off by one), a small weight, a sign from the
            // valid set or not, a dscale mostly small, digits mostly < 10000.
            const b = try a.alloc(u8, 8 + 2 * n);
            const nd: i16 = @intCast(if (rnd.uintLessThan(u8, 8) == 0) n + 1 else n);
            std.mem.writeInt(i16, b[0..2], nd, .big);
            std.mem.writeInt(i16, b[2..4], rnd.intRangeAtMost(i16, -6, 6), .big);
            const signs = [_]u16{ 0, 0, 0x4000, 0x4000, 0xC000, 0xD000, 0xF000, 0x8000, 0x1234 };
            std.mem.writeInt(u16, b[4..6], signs[rnd.uintLessThan(usize, signs.len)], .big);
            const dscale: u16 = if (rnd.uintLessThan(u8, 10) == 0) rnd.int(u16) else rnd.uintLessThan(u16, 30);
            std.mem.writeInt(u16, b[6..8], dscale, .big);
            for (0..n) |i| {
                const d: u16 = if (rnd.uintLessThan(u8, 12) == 0) rnd.int(u16) else rnd.uintLessThan(u16, 10000);
                std.mem.writeInt(u16, b[8 + 2 * i ..][0..2], d, .big);
            }
            return b;
        },
        .bits => {
            // The bit count n with its byte count, sometimes one byte off;
            // padding bits random.
            var nbytes = (n + 7) / 8;
            if (rnd.uintLessThan(u8, 6) == 0) nbytes += 1;
            const b = try a.alloc(u8, 4 + nbytes);
            std.mem.writeInt(i32, b[0..4], if (rnd.uintLessThan(u8, 20) == 0) -1 else @intCast(n), .big);
            rnd.bytes(b[4..]);
            return b;
        },
        .inet => {
            // family 2/3 (or another), bits up to the width + 2, the cidr flag
            // 0/1/other, the address length right or not; addresses with few
            // bits set, so host bits under a mask are sometimes clear.
            const fams = [_]u8{ 2, 2, 3, 3, 1, 4 };
            const fam = fams[rnd.uintLessThan(usize, fams.len)];
            const width: usize = if (fam == 3) 16 else 4;
            const nb: usize = if (rnd.uintLessThan(u8, 8) == 0) n else width;
            const b = try a.alloc(u8, 4 + nb);
            b[0] = fam;
            b[1] = @intCast(rnd.uintAtMost(usize, width * 8 + 2));
            b[2] = pick(u8, rnd, &.{ 0, 1, 2 });
            b[3] = @intCast(nb);
            for (b[4..]) |*x| x.* = if (rnd.boolean()) 0 else rnd.int(u8);
            return b;
        },
        .jsonb => {
            const b = try a.alloc(u8, 2);
            b[0] = pick(u8, rnd, &.{ 0, 1, 1, 2 });
            b[1] = '1';
            return b;
        },
        .date, .time, .timetz, .timestamp, .interval => {
            // The right size n (or not) holding a value near the edges of
            // the type's range or its special values.
            const b = try a.alloc(u8, n);
            rnd.bytes(b);
            const day: i128 = 86_400_000_000;
            switch (gen) {
                .date => if (n == 4) std.mem.writeInt(i32, b[0..4], near(i32, rnd, &.{ -2451545, 2145031949, 0, std.math.maxInt(i32), std.math.minInt(i32) }, 3), .big),
                .time, .timetz => if (n >= 8) {
                    std.mem.writeInt(i64, b[0..8], near(i64, rnd, &.{ 0, day, day / 2 }, 3), .big);
                    if (n == 12) std.mem.writeInt(i32, b[8..12], near(i32, rnd, &.{ 0, 57540, -57540, 19800 }, 61), .big);
                },
                .timestamp => if (n == 8) std.mem.writeInt(i64, b[0..8], near(i64, rnd, &.{ -2451545 * day, 106741024 * day, 0, std.math.maxInt(i64), std.math.minInt(i64) }, 3), .big),
                .interval => if (n == 16) {
                    std.mem.writeInt(i64, b[0..8], near(i64, rnd, &.{ 0, std.math.maxInt(i64), std.math.minInt(i64) }, 2), .big);
                    std.mem.writeInt(i32, b[8..12], near(i32, rnd, &.{ 0, std.math.maxInt(i32), std.math.minInt(i32) }, 2), .big);
                    std.mem.writeInt(i32, b[12..16], near(i32, rnd, &.{ 0, std.math.maxInt(i32), std.math.minInt(i32), 13, -13 }, 2), .big);
                },
                else => unreachable,
            }
            return b;
        },
        .path, .polygon => {
            // A point count n written as n or n±1, points random floats or
            // small integers, the path's closed byte 0/1/2.
            const hdr: usize = if (gen == .path) 5 else 4;
            const b = try a.alloc(u8, hdr + 16 * n);
            if (gen == .path) b[0] = pick(u8, rnd, &.{ 0, 1, 2 });
            const claimed: i64 = @as(i64, @intCast(n)) + pick(i64, rnd, &.{ 0, 0, 0, 1, -1 });
            std.mem.writeInt(i32, b[hdr - 4 ..][0..4], @intCast(claimed), .big);
            var i: usize = hdr;
            while (i < b.len) : (i += 8) {
                const f: f64 = if (rnd.boolean()) @floatFromInt(rnd.intRangeAtMost(i8, -3, 3)) else @bitCast(rnd.int(u64));
                std.mem.writeInt(u64, b[i..][0..8], @bitCast(f), .big);
            }
            return b;
        },
        .vector => {
            // The array header of int2vector/oidvector: ndim 1 (or 0, 2),
            // flags 0 (or 1), the element OID right (or int4), n elements
            // (claimed n or n+1) with lower bound 0 (or 1), each of the
            // element's size (or not).
            const is_oid = t == pgtypes.oid.oidvector;
            const size: i32 = if (is_oid) 4 else 2;
            var b: std.ArrayList(u8) = .empty;
            const ndim = pick(i32, rnd, &.{ 1, 1, 1, 1, 1, 0, 2 });
            try putInt(a, &b, i32, ndim);
            try putInt(a, &b, i32, pick(i32, rnd, &.{ 0, 0, 0, 0, 1 }));
            try putInt(a, &b, u32, if (rnd.uintLessThan(u8, 10) == 0) pgtypes.oid.int4 else if (is_oid) pgtypes.oid.oid else pgtypes.oid.int2);
            if (ndim == 0 and rnd.boolean()) return b.toOwnedSlice(a);
            try putInt(a, &b, i32, @as(i32, @intCast(n)) + pick(i32, rnd, &.{ 0, 0, 0, 0, 1 }));
            try putInt(a, &b, i32, pick(i32, rnd, &.{ 0, 0, 0, 0, 1 }));
            for (0..n) |_| {
                const len = if (rnd.uintLessThan(u8, 10) == 0) size + 2 else size;
                try putInt(a, &b, i32, len);
                for (0..@intCast(len)) |_| try b.append(a, rnd.int(u8));
            }
            return b.toOwnedSlice(a);
        },
        .snapshot => {
            // nxip claimed n (or n±1), xmin/xmax small and close (or at the
            // u64 edge), each listed transaction near them: in or out of
            // [xmin, xmax), in order or not, repeated or not.
            var b: std.ArrayList(u8) = .empty;
            try putInt(a, &b, i32, @as(i32, @intCast(n)) + pick(i32, rnd, &.{ 0, 0, 0, 0, 0, 1, -1 }));
            const base: u64 = pick(u64, rnd, &.{ 0, 1, 10, std.math.maxInt(u64) - 8 });
            const xmin = base + rnd.uintAtMost(u64, 3);
            const xmax = xmin -| 1 + rnd.uintAtMost(u64, 6);
            try putInt(a, &b, u64, xmin);
            try putInt(a, &b, u64, xmax);
            for (0..n) |_| try putInt(a, &b, u64, (xmin -| 1) + rnd.uintAtMost(u64, 6));
            return b.toOwnedSlice(a);
        },
        .tsvector => return tsvectorInput(a, rnd, n),
        .hstore => {
            // n pairs (the count sometimes off) of short keys that order and
            // repeat, sometimes a NULL key, a negative value length, a
            // length past the end.
            var b: std.ArrayList(u8) = .empty;
            try putInt(a, &b, i32, @as(i32, @intCast(n)) + pick(i32, rnd, &.{ 0, 0, 0, 0, 0, 1, -1 }));
            for (0..n) |_| {
                const key = pick([]const u8, rnd, &.{ "a", "b", "aa", "", "a b", "\"", "x" });
                if (rnd.uintLessThan(u8, 25) == 0) try putInt(a, &b, i32, -1) else {
                    try putInt(a, &b, i32, @as(i32, @intCast(key.len)) + (if (rnd.uintLessThan(u8, 30) == 0) @as(i32, 5) else 0));
                    try b.appendSlice(a, key);
                }
                if (rnd.uintLessThan(u8, 5) == 0) {
                    try putInt(a, &b, i32, pick(i32, rnd, &.{ -1, -1, -2 }));
                } else {
                    const val = pick([]const u8, rnd, &.{ "1", "", "NULL", "x\\y" });
                    try putInt(a, &b, i32, @intCast(val.len));
                    try b.appendSlice(a, val);
                }
            }
            return b.toOwnedSlice(a);
        },
        .cube => {
            // A header of dimension n (bit 31 a point; sometimes another
            // bit), then the corners' coordinates, one too few or many
            // sometimes; small values that tie, or NaN, ±0, infinities.
            var b: std.ArrayList(u8) = .empty;
            const point = rnd.boolean();
            const extra: u32 = if (rnd.uintLessThan(u8, 30) == 0) 0x4000_0000 else 0;
            try putInt(a, &b, u32, @as(u32, @intCast(n)) | extra | (if (point) @as(u32, 0x8000_0000) else 0));
            const count: usize = (if (point) n else 2 * n) + pick(usize, rnd, &.{ 0, 0, 0, 0, 0, 0, 1 });
            for (0..count) |_| try putInt(a, &b, u64, @bitCast(pick(f64, rnd, &.{ 0, 1, 1, 2, -0.0, std.math.nan(f64), std.math.inf(f64), 0.1 })));
            return b.toOwnedSlice(a);
        },
        .tsquery => return tsqueryInput(a, rnd, n),
        .array_int4 => return arrayInput(a, rnd, .int4, pgtypes.oid.int4),
        .array_text => return arrayInput(a, rnd, .text, pgtypes.oid.text),
        .range_int4, .range_int8, .range_num, .range_date, .range_ts, .range_float => return rangeInput(a, rnd, gen, false),
        .multirange, .multirange_float => {
            // n ranges of small int4 bounds (so they overlap, touch and
            // order), the count sometimes off by one.
            var b: std.ArrayList(u8) = .empty;
            const claimed: i32 = @as(i32, @intCast(n)) + pick(i32, rnd, &.{ 0, 0, 0, 0, 1, -1 });
            try putInt(a, &b, i32, claimed);
            for (0..n) |_| {
                const r = try rangeInput(a, rnd, if (gen == .multirange) .range_int4 else .range_float, true);
                try putInt(a, &b, i32, @intCast(r.len));
                try b.appendSlice(a, r);
            }
            return b.toOwnedSlice(a);
        },
    }
}

/// Words drawn for tsvector/tsquery: short ones that order and repeat,
/// sometimes empty, at the length limits, or with a byte the text quotes.
fn tsWord(a: std.mem.Allocator, rnd: std.Random, b: *std.ArrayList(u8), max: usize) !void {
    switch (rnd.uintLessThan(u8, 40)) {
        0 => {},
        1 => for (0..max) |_| try b.append(a, 'x'),
        2 => for (0..max + 1) |_| try b.append(a, 'x'),
        3 => try b.appendSlice(a, "it's"),
        4 => try b.appendSlice(a, "x\\y"),
        else => try b.appendSlice(a, pick([]const u8, rnd, &.{ "a", "b", "c", "ab", "bb", "B", "fat", "cat" })),
    }
    try b.append(a, 0);
}

/// A tsvector: n lexemes (the count sometimes off), mostly in order, a few
/// positions each (sometimes past 256, out of order, repeated, or 0).
fn tsvectorInput(a: std.mem.Allocator, rnd: std.Random, n: usize) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    try putInt(a, &b, i32, @as(i32, @intCast(n)) + pick(i32, rnd, &.{ 0, 0, 0, 0, 0, 1, -1 }));
    const sorted = [_][]const u8{ "a", "ab", "b", "bb", "c", "cat", "fat", "it's" };
    var at: usize = 0;
    for (0..n) |_| {
        if (rnd.uintLessThan(u8, 6) == 0) {
            try tsWord(a, rnd, &b, pgtypes.textsearch.max_vector_word);
        } else {
            at = @min(at + rnd.uintAtMost(usize, 2), sorted.len - 1);
            try b.appendSlice(a, sorted[at]);
            try b.append(a, 0);
        }
        const np: u16 = switch (rnd.uintLessThan(u8, 20)) {
            0 => 256,
            1 => 257,
            else => rnd.uintAtMost(u16, 3),
        };
        try putInt(a, &b, u16, np);
        var pos: u16 = rnd.uintAtMost(u16, 2);
        for (0..np) |_| {
            pos = switch (rnd.uintLessThan(u8, 12)) {
                0 => pos,
                1 => pos -| 1,
                2 => 16383,
                3 => 16384,
                else => pos + 1 + rnd.uintAtMost(u16, 2),
            };
            try putInt(a, &b, u16, (@as(u16, rnd.int(u2)) << 14) | (pos & 0x3fff));
        }
    }
    return b.toOwnedSlice(a);
}

/// A tsquery of n items: mostly a well-formed tree in the wire's order
/// (operator, right, left), sometimes an operand short or over, a bad
/// operator code, weight, prefix flag or distance.
fn tsqueryInput(a: std.mem.Allocator, rnd: std.Random, n: usize) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    try putInt(a, &b, i32, @as(i32, @intCast(n)) + pick(i32, rnd, &.{ 0, 0, 0, 0, 0, 1, -1 }));
    // `need`: subtrees still owed. A binary operator owes one more, `!` as
    // many, an operand one less; an operand while others can still follow
    // (an operand left over) is drawn rarely.
    var need: usize = 1;
    for (0..n) |i| {
        const left = n - i;
        const can_bin = need + 2 <= left;
        const can_not = need + 1 <= left;
        const r = rnd.uintLessThan(u8, 20);
        if (can_bin and r < 10) {
            try b.append(a, 2);
            const code = if (rnd.uintLessThan(u8, 25) == 0) pick(u8, rnd, &.{ 0, 5, 255 }) else pick(u8, rnd, &.{ 2, 3, 4 });
            try b.append(a, code);
            if (code == 4) try putInt(a, &b, u16, pick(u16, rnd, &.{ 0, 1, 1, 2, 16384, 16385, 65535 }));
            need += 1;
        } else if (can_not and (r < 17 or need == 1)) {
            try b.appendSlice(a, &.{ 2, 1 });
        } else {
            try b.append(a, if (rnd.uintLessThan(u8, 40) == 0) 3 else 1);
            try b.append(a, if (rnd.uintLessThan(u8, 20) == 0) pick(u8, rnd, &.{ 16, 255 }) else rnd.uintAtMost(u8, 15));
            try b.append(a, if (rnd.uintLessThan(u8, 20) == 0) pick(u8, rnd, &.{ 2, 255 }) else rnd.uintAtMost(u8, 1));
            try tsWord(a, rnd, &b, pgtypes.textsearch.max_query_word);
            need -|= 1;
        }
    }
    return b.toOwnedSlice(a);
}

fn putInt(a: std.mem.Allocator, b: *std.ArrayList(u8), comptime T: type, v: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, v, .big);
    try b.appendSlice(a, &buf);
}

/// An array header (ndim mostly 0..3, sometimes 6, 7 or -1; flags 0/1/2;
/// the element OID right or not; dimension lengths 0..3 or huge; lower
/// bounds near 1, 0 and the i32 edges), then as many elements as the
/// dimensions say (sometimes one more or less), some NULL, some of a wrong
/// length (int4), text of printable ASCII.
fn arrayInput(a: std.mem.Allocator, rnd: std.Random, kind: enum { int4, text, label }, elem: u32) ![]u8 {
    const int4 = kind == .int4;
    var b: std.ArrayList(u8) = .empty;
    const ndim = pick(i32, rnd, &.{ 0, 1, 1, 1, 1, 2, 2, 3, 6, 7, -1 });
    try putInt(a, &b, i32, ndim);
    try putInt(a, &b, i32, pick(i32, rnd, &.{ 0, 0, 0, 1, 1, 2 }));
    try putInt(a, &b, u32, if (rnd.uintLessThan(u8, 10) == 0) pgtypes.oid.int8 else elem);
    var total: usize = 1;
    const nd: usize = @intCast(std.math.clamp(ndim, 0, 7));
    for (0..nd) |_| {
        const len: i32 = if (rnd.uintLessThan(u8, 12) == 0) pick(i32, rnd, &.{ -1, 1 << 28, std.math.maxInt(i32) }) else rnd.intRangeAtMost(i32, 0, 3);
        try putInt(a, &b, i32, len);
        try putInt(a, &b, i32, near(i32, rnd, &.{ 1, 0, -1, std.math.maxInt(i32), std.math.minInt(i32) }, 2));
        total *= @intCast(std.math.clamp(len, 0, 4));
    }
    if (nd == 0) total = 0;
    var count = total;
    switch (rnd.uintLessThan(u8, 10)) {
        0 => count += 1,
        1 => count -|= 1,
        else => {},
    }
    for (0..count) |_| {
        if (rnd.uintLessThan(u8, 5) == 0) {
            try putInt(a, &b, i32, -1);
            continue;
        }
        if (kind == .label) {
            const l = pick([]const u8, rnd, &labels);
            try putInt(a, &b, i32, @intCast(l.len));
            try b.appendSlice(a, l);
            continue;
        }
        const len: i32 = if (int4)
            (if (rnd.uintLessThan(u8, 15) == 0) pick(i32, rnd, &.{ 3, 5, -2 }) else 4)
        else
            rnd.intRangeAtMost(i32, 0, 5);
        try putInt(a, &b, i32, len);
        for (0..@intCast(@max(len, 0))) |_| try b.append(a, if (int4) rnd.int(u8) else 0x20 + rnd.uintLessThan(u8, 0x5f));
    }
    return b.toOwnedSlice(a);
}

/// A record of a composite's attributes: the field count right (sometimes
/// one off or 0), each field's type OID right (sometimes another), some
/// NULL, values drawn per type (int4/int8/float8 of the right size or not,
/// text, enum labels, int4 arrays, nested composites, float ranges).
fn recordInput(a: std.mem.Allocator, rnd: std.Random, reg: *const pgtypes.Registry, attrs: []const pgtypes.Registry.Attribute) anyerror![]u8 {
    var b: std.ArrayList(u8) = .empty;
    const claimed: i32 = switch (rnd.uintLessThan(u8, 24)) {
        0 => 0,
        1 => @as(i32, @intCast(attrs.len)) + 1,
        2 => @as(i32, @intCast(attrs.len)) - 1,
        else => @intCast(attrs.len),
    };
    try putInt(a, &b, i32, claimed);
    for (0..@intCast(@max(claimed, 0))) |i| {
        const t: u32 = if (i < attrs.len) attrs[i].type else pgtypes.oid.int4;
        try putInt(a, &b, u32, if (rnd.uintLessThan(u8, 15) == 0) pick(u32, rnd, &.{ pgtypes.oid.int8, pgtypes.oid.text, 0 }) else t);
        if (rnd.uintLessThan(u8, 5) == 0) {
            try putInt(a, &b, i32, -1);
            continue;
        }
        const v = try fieldInput(a, rnd, reg, t);
        try putInt(a, &b, i32, @intCast(v.len));
        try b.appendSlice(a, v);
    }
    return b.toOwnedSlice(a);
}

fn fieldInput(a: std.mem.Allocator, rnd: std.Random, reg: *const pgtypes.Registry, t: u32) anyerror![]u8 {
    const o = pgtypes.oid;
    if (t == o.int4 or t == o.int8 or t == o.float8) {
        const size: usize = if (t == o.int4) 4 else 8;
        const n = if (rnd.uintLessThan(u8, 15) == 0) size - 1 else size;
        const v = try a.alloc(u8, n);
        rnd.bytes(v);
        return v;
    }
    if (t == o.text) {
        const v = try a.alloc(u8, rnd.uintAtMost(usize, 5));
        for (v) |*c| c.* = 0x20 + rnd.uintLessThan(u8, 0x5f);
        return v;
    }
    // Mostly well-formed nested values, so whole records pass and their
    // text is compared.
    if (t == o._int4) return if (rnd.boolean()) a.dupe(u8, "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x17\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x07") else arrayInput(a, rnd, .int4, o.int4);
    const u = reg.get(t) orelse return error.UnknownType;
    return switch (u.kind) {
        .enumeration => a.dupe(u8, if (rnd.uintLessThan(u8, 5) == 0) pick([]const u8, rnd, &labels) else pick([]const u8, rnd, labels[0..5])),
        .composite => |attrs| recordInput(a, rnd, reg, attrs),
        .domain => |base| fieldInput(a, rnd, reg, base),
        .range => rangeInput(a, rnd, .range_float, false),
        .array => |elem| arrayInput(a, rnd, .label, elem),
        else => error.UnknownType,
    };
}

/// A range: flags mostly a valid combination (sometimes any byte), the
/// bounds the flags say are present (sometimes not), values near each
/// other so equal, crossed and adjacent bounds come up. `small`: int4
/// bounds in 0..8 (for multiranges).
fn rangeInput(a: std.mem.Allocator, rnd: std.Random, gen: Gen, small: bool) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    const flags: u8 = if (rnd.uintLessThan(u8, 8) == 0) rnd.int(u8) else pick(u8, rnd, &.{ 0x00, 0x02, 0x02, 0x04, 0x06, 0x06, 0x01, 0x08, 0x10, 0x18, 0x0a, 0x14, 0x03, 0x20 });
    try b.append(a, flags);
    var lower = flags & 0x09 == 0;
    var upper = flags & 0x11 == 0;
    if (rnd.uintLessThan(u8, 15) == 0) lower = !lower;
    if (rnd.uintLessThan(u8, 15) == 0) upper = !upper;
    const day: i64 = 86_400_000_000;
    const base: i64 = if (small) rnd.intRangeAtMost(i64, 0, 8) else switch (gen) {
        .range_int4, .range_date => near(i32, rnd, &.{ 0, std.math.maxInt(i32), std.math.minInt(i32), -2451545, 2145031949 }, 2),
        .range_int8 => near(i64, rnd, &.{ 0, std.math.maxInt(i64), std.math.minInt(i64) }, 2),
        .range_ts => near(i64, rnd, &.{ 0, std.math.maxInt(i64), std.math.minInt(i64), -2451545 * day, 106741024 * day }, 2),
        .range_float => rnd.intRangeAtMost(i64, -3, 3),
        else => 0,
    };
    for ([_]bool{ lower, upper }, 0..) |present, i| {
        if (!present) continue;
        const v: i64 = if (i == 0) base else base +| rnd.intRangeAtMost(i64, -2, if (small) 4 else 3);
        switch (gen) {
            .range_int4, .range_date => {
                const len: i32 = if (rnd.uintLessThan(u8, 20) == 0) 3 else 4;
                try putInt(a, &b, i32, len);
                const x: i32 = @intCast(std.math.clamp(v, std.math.minInt(i32), std.math.maxInt(i32)));
                var buf: [4]u8 = undefined;
                std.mem.writeInt(i32, &buf, x, .big);
                try b.appendSlice(a, buf[0..@intCast(len)]);
            },
            .range_int8, .range_ts => {
                try putInt(a, &b, i32, 8);
                try putInt(a, &b, i64, v);
            },
            .range_float => {
                // Small integers (so bounds meet), signed zeros, NaN, the
                // infinities, or any bits.
                const f: f64 = switch (rnd.uintLessThan(u8, 8)) {
                    0 => pick(f64, rnd, &.{ 0.0, -0.0, std.math.nan(f64), std.math.inf(f64), -std.math.inf(f64) }),
                    1 => @bitCast(rnd.int(u64)),
                    else => @floatFromInt(v),
                };
                try putInt(a, &b, i32, if (rnd.uintLessThan(u8, 20) == 0) 7 else 8);
                try putInt(a, &b, u64, @bitCast(f));
            },
            .range_num => {
                // 0..2 digits of 0, 1, 1234, 5000 or 9999, weight -1..1, any
                // sign code incl. NaN and the infinities, dscale 0..3 (so
                // digits past dscale, which the server cuts before it orders
                // the bounds, are common).
                const nd = rnd.uintAtMost(usize, 2);
                try putInt(a, &b, i32, @intCast(8 + 2 * nd));
                try putInt(a, &b, i16, @intCast(nd));
                try putInt(a, &b, i16, rnd.intRangeAtMost(i16, -1, 1));
                try putInt(a, &b, u16, pick(u16, rnd, &.{ 0, 0, 0, 0x4000, 0x4000, 0xC000, 0xD000, 0xF000 }));
                try putInt(a, &b, u16, rnd.uintAtMost(u16, 3));
                for (0..nd) |_| try putInt(a, &b, u16, pick(u16, rnd, &.{ 0, 1, 1, 1234, 5000, 9999 }));
            },
            else => unreachable,
        }
    }
    return b.toOwnedSlice(a);
}

const recv_rounds = 40;

/// Records `oid<TAB>binary hex<TAB>text hex` per input, the text `-` when the
/// server refused it.
fn recvStep(gpa: std.mem.Allocator, c: *pg.conn.Conn, reg: *const pgtypes.Registry, rec: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var prng: std.Random.DefaultPrng = .init(0x9e3779b97f4a7c15);
    const rnd = prng.random();
    var n: usize = 0;
    var bad: usize = 0;
    for (recv_corpus) |entry| {
        const t = try typeOid(reg, entry[0]);
        for (0..recv_rounds) |round| {
            const len = entry[2][round % entry[2].len];
            const bytes = try genInput(a, rnd, reg, t, entry[1], len);
            // The name type takes text in the server's encoding: keep it ASCII
            // without NUL, so only the length decides.
            if (t == pgtypes.oid.name) for (bytes) |*b| {
                b.* = 0x21 + b.* % 0x5e;
            };
            const theirs = try sendBinary(a, c, t, entry[0], bytes);
            n += 1;
            if (theirs) |s| try rec.print("{d}\t{x}\t{x}\n", .{ t, bytes, s }) else try rec.print("{d}\t{x}\t-\n", .{ t, bytes });
            if (try checkRecv(a, reg, t, bytes, theirs)) |why| {
                bad += 1;
                std.debug.print("FAIL: receive {s} {x}: {s} (server: {?s})\n", .{ entry[0], bytes, why, theirs });
            }
        }
    }
    return .{ n, bad };
}

/// Null when ours decides as the server did (`theirs` null: refused).
pub fn checkRecv(a: std.mem.Allocator, reg: *const pgtypes.Registry, t: u32, bytes: []const u8, theirs: ?[]const u8) !?[]const u8 {
    const v = reg.decode(a, t, .binary, bytes) catch |e| {
        if (theirs == null) return null;
        return try std.fmt.allocPrint(a, "refused ({t}), the server accepted", .{e});
    };
    if (theirs == null) {
        if (holdsEmptyVector(v)) return null;
        return "accepted, the server refused";
    }
    if (!reg.textIsServers(t)) return null; // a name, or the locale's money
    var w: std.Io.Writer.Allocating = .init(a);
    try pgtypes.formatText(&w.writer, v);
    if (!std.mem.eql(u8, w.written(), theirs.?)) return try std.fmt.allocPrint(a, "formats as {s}", .{w.written()});
    return null;
}

// ── server ─────────────────────────────────────────────────────────────────

const Server = struct {
    id: []u8,
    port: u16,

    fn start(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !Server {
        const port = try freePort(io);
        var port_arg: [16]u8 = undefined;
        const port_set = try std.fmt.bufPrint(&port_arg, "port={d}", .{port});
        const raw_id = try run(gpa, io, env, &.{
            "podman", "run",                      "-d",  "--rm", "--network",                  "host", "-e",     "POSTGRES_HOST_AUTH_METHOD=trust",
            "-e",     "POSTGRES_PASSWORD=unused", image, "-c",   "listen_addresses=127.0.0.1", "-c",   port_set,
        });
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        errdefer {
            kill(gpa, io, env, id);
            gpa.free(id);
        }
        // initdb and a temporary socket-only server run first; the final
        // server is the one that answers a query over TCP.
        for (0..300) |_| {
            if (ready(gpa, io, port)) return .{ .id = id, .port = port };
            try io.sleep(.fromMilliseconds(200), .awake);
        }
        return error.ServerNotReady;
    }

    fn stop(s: *Server, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) void {
        kill(gpa, io, env, s.id);
        gpa.free(s.id);
    }

    fn kill(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, id: []const u8) void {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
            std.debug.print("interop-pgtypes: could not remove container {s}\n", .{id});
        }
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    fn ready(gpa: std.mem.Allocator, io: std.Io, port: u16) bool {
        var buf: [128]u8 = undefined;
        const ci = std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable connect_timeout=2", .{port}) catch return false;
        var p = pg.conninfo.parse(gpa, ci) catch return false;
        defer p.deinit();
        var r = pg.config.resolve(gpa, &p, .none, null) catch return false;
        defer r.deinit();
        var cfg = pg.Config.fromResolved(gpa, &r, .none) catch return false;
        defer cfg.deinit();
        const c = pg.conn.connect(gpa, io, &cfg, null) catch return false;
        defer c.close();
        _ = c.exec("SELECT 1", .{}) catch return false;
        return true;
    }
};

fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const res = try std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } } });
    defer gpa.free(res.stderr);
    errdefer gpa.free(res.stdout);
    switch (res.term) {
        .exited => |code| if (code == 0) return res.stdout,
        else => {},
    }
    std.debug.print("interop-pgtypes: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
