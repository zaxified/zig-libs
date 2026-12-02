// SPDX-License-Identifier: MIT

//! LIVE black-box oracle for `pgtypes`: the PostgreSQL server of the pinned
//! release, in its container, driven through `pg` (this collection's client,
//! itself held to libpq by `modules/pg/tools/interop.zig`).
//!
//! ## What it does
//!
//!   - **Catalog.** Reads `pg_type` (with `pg_range`) of the running server and
//!     renders `src/gen/types.zig`. Fails when the committed file differs.
//!   - **Values.** For each type, a corpus of SQL expressions: the server
//!     returns each value twice, in text and in binary. Ours must agree four
//!     ways: `decode(binary)` formats to the server's text; it encodes back to
//!     the server's binary byte for byte; `decode(text)` encodes to the same
//!     binary; and the binary sent back as a parameter is accepted.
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
const net = std.Io.net;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";
const gen_types = "modules/pgtypes/src/gen/types.zig";
const values_file = "modules/pgtypes/src/testdata/values.tsv";
const recv_file = "modules/pgtypes/src/testdata/recv.tsv";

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

    std.debug.print("interop-pgtypes: step values\n", .{});
    {
        var rec: std.Io.Writer.Allocating = .init(gpa);
        defer rec.deinit();
        const n, const diff = try valuesStep(gpa, c, &rec.writer);
        std.debug.print("interop-pgtypes: values: {d} checked, {d} differ\n", .{ n, diff });
        bad += diff;
        bad += try compareOrWrite(gpa, io, values_file, rec.written(), capture);
    }

    std.debug.print("interop-pgtypes: step receive\n", .{});
    {
        var rec: std.Io.Writer.Allocating = .init(gpa);
        defer rec.deinit();
        const n, const diff = try recvStep(gpa, c, &rec.writer);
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
};

fn typeOid(name: []const u8) !u32 {
    for (pgtypes.catalog.types) |t| if (std.mem.eql(u8, t.name, name)) return t.oid;
    return error.UnknownType;
}

/// Records `oid<TAB>text hex<TAB>binary hex` per value.
fn valuesStep(gpa: std.mem.Allocator, c: *pg.conn.Conn, rec: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var n: usize = 0;
    var bad: usize = 0;
    for (value_corpus) |entry| {
        const t = try typeOid(entry[0]);
        for (entry[1]) |expr| {
            const sql = try std.fmt.allocPrint(a, "SELECT x, x FROM (SELECT ({s})::\"{s}\" AS x) s", .{ expr, entry[0] });
            var rows = c.query(sql, .{ .result_formats = &.{ .text, .binary } }) catch |e| {
                std.debug.print("FAIL: values {s} {s}: {t}{f}\n", .{ entry[0], expr, e, serverMessage(c) });
                bad += 1;
                continue;
            };
            defer rows.deinit();
            const row = (try rows.next()) orelse return error.NoRow;
            const text = try a.dupe(u8, row.get(0).?);
            const bin = try a.dupe(u8, row.get(1).?);
            while (try rows.next()) |_| {}
            n += 1;
            try rec.print("{d}\t{x}\t{x}\n", .{ t, text, bin });
            if (try checkValue(a, t, text, bin)) |why| {
                bad += 1;
                std.debug.print("FAIL: values {s} {s}: {s}\n  text   {s}\n  binary {x}\n", .{ entry[0], expr, why, text, bin });
                continue;
            }
            // The binary sent back as a parameter is accepted and reads as the same text.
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
pub fn checkValue(a: std.mem.Allocator, t: u32, text: []const u8, bin: []const u8) !?[]const u8 {
    const vb = pgtypes.decode(a, t, .binary, bin) catch |e| return try std.fmt.allocPrint(a, "decode(binary): {t}", .{e});
    const vt = pgtypes.decode(a, t, .text, text) catch |e| return try std.fmt.allocPrint(a, "decode(text): {t}", .{e});
    var w2: std.Io.Writer.Allocating = .init(a);
    try pgtypes.encodeBinary(&w2.writer, vb);
    if (!std.mem.eql(u8, w2.written(), bin)) return try std.fmt.allocPrint(a, "encodeBinary(decode(binary)) = {x}", .{w2.written()});
    // A reg* type's text is a name, not its OID: only the binary round trip.
    if (pgtypes.isReg(t)) return null;
    var w1: std.Io.Writer.Allocating = .init(a);
    try pgtypes.formatText(&w1.writer, vb);
    if (!std.mem.eql(u8, w1.written(), text)) return try std.fmt.allocPrint(a, "formatText(decode(binary)) = {s}", .{w1.written()});
    var w3: std.Io.Writer.Allocating = .init(a);
    try pgtypes.encodeBinary(&w3.writer, vt);
    if (!std.mem.eql(u8, w3.written(), bin)) return try std.fmt.allocPrint(a, "encodeBinary(decode(text)) = {x}", .{w3.written()});
    return null;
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

// ── receive ────────────────────────────────────────────────────────────────

/// The types whose receive function is compared on random bytes, with the
/// lengths drawn. The character types are left out: ours passes their bytes
/// through, the server checks them against its encoding (SPEC.md).
const recv_corpus = [_]struct { []const u8, []const usize }{
    .{ "bool", &.{ 0, 1, 1, 1, 2 } },
    .{ "int2", &.{ 0, 1, 2, 2, 3 } },
    .{ "int4", &.{ 3, 4, 4, 4, 5 } },
    .{ "int8", &.{ 7, 8, 8, 8, 9 } },
    .{ "oid", &.{ 3, 4, 4, 5 } },
    .{ "xid", &.{ 4, 4, 5 } },
    .{ "cid", &.{ 4, 4, 3 } },
    .{ "oid8", &.{ 8, 8, 7 } },
    .{ "xid8", &.{ 8, 8, 9 } },
    .{ "regclass", &.{ 4, 4, 3 } },
    .{ "float4", &.{ 3, 4, 4, 4, 4, 5 } },
    .{ "float8", &.{ 7, 8, 8, 8, 8, 9 } },
    .{ "char", &.{ 0, 1, 1, 1, 2 } },
    .{ "name", &.{ 0, 5, 63, 64, 70 } },
    .{ "bytea", &.{ 0, 1, 7, 33 } },
    .{ "uuid", &.{ 15, 16, 16, 17 } },
};

const recv_rounds = 40;

/// Records `oid<TAB>binary hex<TAB>text hex` per input, the text `-` when the
/// server refused it.
fn recvStep(gpa: std.mem.Allocator, c: *pg.conn.Conn, rec: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var prng: std.Random.DefaultPrng = .init(0x9e3779b97f4a7c15);
    const rnd = prng.random();
    var n: usize = 0;
    var bad: usize = 0;
    for (recv_corpus) |entry| {
        const t = try typeOid(entry[0]);
        for (0..recv_rounds) |round| {
            const len = entry[1][round % entry[1].len];
            const bytes = try a.alloc(u8, len);
            rnd.bytes(bytes);
            // The name type takes text in the server's encoding: keep it ASCII
            // without NUL, so only the length decides.
            if (t == pgtypes.oid.name) for (bytes) |*b| {
                b.* = 0x21 + b.* % 0x5e;
            };
            const theirs = try sendBinary(a, c, t, entry[0], bytes);
            n += 1;
            if (theirs) |s| try rec.print("{d}\t{x}\t{x}\n", .{ t, bytes, s }) else try rec.print("{d}\t{x}\t-\n", .{ t, bytes });
            if (try checkRecv(a, t, bytes, theirs)) |why| {
                bad += 1;
                std.debug.print("FAIL: receive {s} {x}: {s} (server: {?s})\n", .{ entry[0], bytes, why, theirs });
            }
        }
    }
    return .{ n, bad };
}

/// Null when ours decides as the server did (`theirs` null: refused).
pub fn checkRecv(a: std.mem.Allocator, t: u32, bytes: []const u8, theirs: ?[]const u8) !?[]const u8 {
    const v = pgtypes.decode(a, t, .binary, bytes) catch |e| {
        if (theirs == null) return null;
        return try std.fmt.allocPrint(a, "refused ({t}), the server accepted", .{e});
    };
    if (theirs == null) return "accepted, the server refused";
    if (pgtypes.isReg(t)) return null; // its text is a name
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
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-t", "0", id })) |o| gpa.free(o) else |_| {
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
