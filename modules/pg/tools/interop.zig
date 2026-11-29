// SPDX-License-Identifier: MIT

//! LIVE black-box oracle for `pg`: libpq of the pinned release, run inside the
//! pinned PostgreSQL container, observed through `tools/pgoracle.zig`.
//!
//! ## What it does today
//!
//! It produces the tables the module is bound to from the RUNNING libpq of
//! the pinned release, never from PostgreSQL's source files (modules/pg/NOTICE):
//!
//!   - `src/gen/conndefaults.zig`: every connection option `PQconndefaults()`
//!     reports (keyword, environment variable, compiled-in default, display
//!     flag). The connection-string parser is held to this list.
//!   - `src/gen/exports.zig`: every function and object libpq exports (its
//!     dynamic symbol table). The coverage ledger maps each one to this module,
//!     or to a reasoned refusal.
//!
//! It also checks that the container's `PQlibVersion()` is the version the
//! module pins (`pg.libpq_version`), so a pin and an image cannot drift apart.
//!
//! ## Usage
//!
//!     zig build interop-pg                 # regenerate in memory, fail if the committed files differ
//!     zig build interop-pg -- --capture    # ...and rewrite them
//!
//! A bump of the pin is: change `image` below and the `libpq_*` constants in
//! `src/root.zig`, then run with `--capture` and review the diff of `src/gen/`.
//!
//! ## What it needs
//!
//!   - `podman` (rootless). The image, pulled once:
//!
//!         podman pull docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e
//!
//!     That is the multi-architecture index of the official `postgres` image
//!     whose libpq is the module's pin (`pg.libpq_version`); `tools/libpq-bump.sh`
//!     rewrites it. ⚠ The image's libpq is NOT always its server's version: the
//!     Debian images take `libpq5` from PGDG, which ships the newest major for
//!     every server (postgres:18.7 carried libpq 19.0 on 2026-11-29). That is
//!     why this program checks `PQlibVersion()` against the pin and the bump
//!     tool checks the image's `libpq5` before it changes anything.
//!   - `zig` on PATH (or `ZIG=<path>`): `pgoracle` is built here for glibc into
//!     the droppable `.zig-cache/pg-interop/`, because `dlopen` needs a dynamic libc
//!     and this program does not link one.
//!
//! The container runs with `--network none`: nothing in it talks to anything.
//! libpq and PostgreSQL are black boxes here, PostgreSQL License; neither is
//! distributed with the module, and nothing they print is copied except these
//! observed values.

const std = @import("std");
const pg = @import("pg");

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";
const oracle_src = "modules/pg/tools/pgoracle.zig";
const work_dir = ".zig-cache/pg-interop";
const oracle_bin = work_dir ++ "/pgoracle";
const gen_conndefaults = "modules/pg/src/gen/conndefaults.zig";
const gen_exports = "modules/pg/src/gen/exports.zig";

/// Bounds the silence of each child (`std.process.run` applies it per read).
const peer_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(180), .clock = .awake } };

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    var capture = false;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else {
            std.debug.print("interop-pg: unknown argument {s} (only --capture)\n", .{a});
            return 2;
        }
    }

    std.debug.print("interop-pg: step preflight\n", .{});
    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-pg: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);

    std.debug.print("interop-pg: step image\n", .{});
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pg: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-pg: step build pgoracle\n", .{});
    try std.Io.Dir.cwd().createDirPath(io, work_dir);
    const zig = env.get("ZIG") orelse "zig";
    gpa.free(try run(gpa, io, env, &.{
        zig,                         "build-exe",   oracle_src,   "-lc", "-target", "native-linux-gnu.2.36", "-OReleaseSafe",
        "-femit-bin=" ++ oracle_bin, "--cache-dir", ".zig-cache",
    }));
    const bin_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, oracle_bin, gpa);
    defer gpa.free(bin_abs);
    const mount = try std.fmt.allocPrint(gpa, "{s}:/pgoracle:ro", .{bin_abs});
    defer gpa.free(mount);

    std.debug.print("interop-pg: step oracle\n", .{});
    const version_out = try oracle(gpa, io, env, mount, "version");
    defer gpa.free(version_out);
    const lib_version = std.fmt.parseInt(u32, std.mem.trim(u8, version_out, " \n"), 10) catch {
        std.debug.print("interop-pg: PQlibVersion printed {s}\n", .{version_out});
        return 1;
    };
    const pinned = try pinnedLibVersion();
    if (lib_version != pinned) {
        std.debug.print("FAIL: the image's libpq is {d}, the module pins {s} ({d}) — bump one of them\n", .{ lib_version, pg.libpq_version, pinned });
        return 1;
    }
    const defaults_out = try oracle(gpa, io, env, mount, "conndefaults");
    defer gpa.free(defaults_out);
    const exports_out = try oracle(gpa, io, env, mount, "exports");
    defer gpa.free(exports_out);

    std.debug.print("interop-pg: step tables\n", .{});
    const conndefaults_zig = try renderConndefaults(gpa, lib_version, defaults_out);
    defer gpa.free(conndefaults_zig);
    const exports_zig = try renderExports(gpa, lib_version, exports_out);
    defer gpa.free(exports_zig);

    var bad: usize = 0;
    for ([_]struct { []const u8, []const u8 }{
        .{ gen_conndefaults, conndefaults_zig },
        .{ gen_exports, exports_zig },
    }) |f| {
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f[0], .data = f[1] });
            std.debug.print("interop-pg: wrote {s}\n", .{f[0]});
            continue;
        }
        const committed = std.Io.Dir.cwd().readFileAlloc(io, f[0], gpa, .limited(1 << 20)) catch |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ f[0], @errorName(e) });
            bad += 1;
            continue;
        };
        defer gpa.free(committed);
        if (!std.mem.eql(u8, committed, f[1])) {
            std.debug.print("FAIL: {s} differs from what libpq {d} reports — run `zig build interop-pg -- --capture` and review the diff\n", .{ f[0], lib_version });
            bad += 1;
        }
    }
    if (bad != 0) return 1;
    std.debug.print("interop-pg: OK — libpq {d}, {d} connection options, {d} exports\n", .{ lib_version, countLines(defaults_out), countLines(exports_out) });
    return 0;
}

/// `pg.libpq_version` ("19.0") as libpq's PQlibVersion number (190000).
fn pinnedLibVersion() !u32 {
    var it = std.mem.splitScalar(u8, pg.libpq_version, '.');
    const major = try std.fmt.parseInt(u32, it.next() orelse return error.BadPin, 10);
    const minor = try std.fmt.parseInt(u32, it.next() orelse return error.BadPin, 10);
    if (it.next() != null) return error.BadPin;
    return major * 10000 + minor;
}

fn oracle(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, mount: []const u8, cmd: []const u8) ![]u8 {
    return run(gpa, io, env, &.{
        "podman",       "run",       "--rm", "--network", "none", "--security-opt", "label=disable",
        "--entrypoint", "/pgoracle", "-v",   mount,       image,  cmd,
    });
}

fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const r = std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = peer_timeout }) catch |e| {
        std.debug.print("`{s} {s}`: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", @errorName(e) });
        return e;
    };
    defer gpa.free(r.stderr);
    switch (r.term) {
        .exited => |code| if (code == 0) return r.stdout,
        else => {},
    }
    std.debug.print("`{s} {s}` failed: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", r.stderr });
    gpa.free(r.stdout);
    return error.PeerCommandFailed;
}

fn countLines(s: []const u8) usize {
    return std.mem.count(u8, s, "\n");
}

const header =
    \\// SPDX-License-Identifier: MIT
    \\
    \\// GENERATED by modules/pg/tools/interop.zig (`zig build interop-pg -- --capture`) -- do not hand-edit.
    \\// Observed from the running libpq (PQlibVersion {d}) in
    \\// {s}.
    \\// A black-box observation of the pinned release, not a copy of PostgreSQL source.
    \\
    \\
;

fn nullable(w: *std.Io.Writer, field: []const u8) !void {
    if (std.mem.eql(u8, field, "\\N")) try w.writeAll("null") else try w.print("\"{f}\"", .{std.zig.fmtString(field)});
}

fn renderConndefaults(gpa: std.mem.Allocator, lib_version: u32, tsv: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    try w.print(header, .{ lib_version, image });
    try w.print(
        \\pub const lib_version: u32 = {d};
        \\
        \\pub const Option = struct {{
        \\    keyword: []const u8,
        \\    /// The environment variable libpq reads for it, if any.
        \\    envvar: ?[]const u8,
        \\    /// libpq's compiled-in default, if any.
        \\    compiled: ?[]const u8,
        \\    /// "" ordinary, "*" a secret (password), "D" a debug option.
        \\    dispchar: ?[]const u8,
        \\}};
        \\
        \\pub const options = [_]Option{{
        \\
    , .{lib_version});
    var lines = std.mem.splitScalar(u8, tsv, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const kw = f.next() orelse return error.BadOracleLine;
        const envvar = f.next() orelse return error.BadOracleLine;
        const compiled = f.next() orelse return error.BadOracleLine;
        const dispchar = f.next() orelse return error.BadOracleLine;
        if (f.next() != null or kw.len == 0) return error.BadOracleLine;
        try w.print("    .{{ .keyword = \"{f}\", .envvar = ", .{std.zig.fmtString(kw)});
        try nullable(w, envvar);
        try w.writeAll(", .compiled = ");
        try nullable(w, compiled);
        try w.writeAll(", .dispchar = ");
        try nullable(w, dispchar);
        try w.writeAll(" },\n");
    }
    try w.writeAll("};\n");
    return aw.toOwnedSlice();
}

fn renderExports(gpa: std.mem.Allocator, lib_version: u32, list: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    try w.print(header, .{ lib_version, image });
    try w.print(
        \\pub const lib_version: u32 = {d};
        \\
        \\/// libpq's exported functions and objects, sorted.
        \\pub const names = [_][]const u8{{
        \\
    , .{lib_version});
    var lines = std.mem.splitScalar(u8, list, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        try w.print("    \"{f}\",\n", .{std.zig.fmtString(line)});
    }
    try w.writeAll("};\n");
    return aw.toOwnedSlice();
}
