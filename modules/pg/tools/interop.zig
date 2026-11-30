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
//! And it runs **server sessions**: PostgreSQL of the same image on a
//! loopback port, driven with this module's own encoders, every reply decoded
//! by this module's decoder. Three servers: trust (the protocol session below),
//! password and md5 (a startup through `pg.startup`, which must really be
//! challenged with that method; `session_password.bin`, `session_md5.bin`). The session is a 3.2
//! startup with one unknown `_pq_.` option, a simple query, an error, an
//! extended-protocol round trip in binary, and LISTEN + NOTIFY. `--capture`
//! records the server's bytes to `src/testdata/session_trust.bin`, which
//! `src/session_replay.zig` replays with no server. The check compares the
//! live message sequence with the recorded one (the bytes differ run to run:
//! process id, cancel key).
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
/// The password of the `postgres` user in the password and md5 servers: a
/// throwaway test credential, also known to the replay tests.
const test_password = "pw-zig-libs";

const conninfo_corpus = work_dir ++ "/conninfo.in";
const conninfo_verdicts = "modules/pg/src/testdata/conninfo_libpq.txt";

const Auth = enum {
    trust,
    password,
    md5,
    scram,

    /// The pg_hba method name.
    fn hba(a: Auth) []const u8 {
        return switch (a) {
            .scram => "scram-sha-256",
            else => @tagName(a),
        };
    }
};

const Session = struct { auth: Auth, path: []const u8 };
const sessions = [_]Session{
    .{ .auth = .trust, .path = "modules/pg/src/testdata/session_trust.bin" },
    .{ .auth = .password, .path = "modules/pg/src/testdata/session_password.bin" },
    .{ .auth = .md5, .path = "modules/pg/src/testdata/session_md5.bin" },
    .{ .auth = .scram, .path = "modules/pg/src/testdata/session_scram.bin" },
};
const net = std.Io.net;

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

    std.debug.print("interop-pg: step conninfo differential\n", .{});
    const corpus = try conninfoCorpus(gpa);
    defer {
        for (corpus) |c| gpa.free(c);
        gpa.free(corpus);
    }
    {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        for (corpus) |c| try aw.writer.print("{x}\n", .{c});
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = conninfo_corpus, .data = aw.written() });
    }
    const corpus_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, conninfo_corpus, gpa);
    defer gpa.free(corpus_abs);
    const corpus_mount = try std.fmt.allocPrint(gpa, "{s}:/conninfo.in:ro", .{corpus_abs});
    defer gpa.free(corpus_mount);
    const verdicts_out = try run(gpa, io, env, &.{
        "podman",       "run",          "--rm", "--network", "none", "--security-opt", "label=disable",
        "--entrypoint", "/pgoracle",    "-v",   mount,       "-v",   corpus_mount,     image,
        "conninfo",     "/conninfo.in",
    });
    defer gpa.free(verdicts_out);
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        var lines = std.mem.splitScalar(u8, verdicts_out, '\n');
        var mismatches: usize = 0;
        for (corpus) |input| {
            const libpq = lines.next() orelse return error.OracleShort;
            try recorded.writer.print("{x}\t{s}\n", .{ input, libpq });
            const ours = try pg.conninfo.oracleLine(gpa, input);
            defer gpa.free(ours);
            if (!std.mem.eql(u8, ours, libpq)) {
                if (mismatches < 10) std.debug.print("FAIL: conninfo {f}\n  libpq {s}\n  ours  {s}\n", .{ std.zig.fmtString(input), libpq, ours });
                mismatches += 1;
            }
        }
        if (mismatches != 0) {
            std.debug.print("FAIL: {d} of {d} connection strings parse differently from libpq\n", .{ mismatches, corpus.len });
            bad += 1;
        }
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = conninfo_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s} ({d} inputs)\n", .{ conninfo_verdicts, corpus.len });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, conninfo_verdicts, gpa, .limited(16 << 20))) |committed| {
            defer gpa.free(committed);
            if (!std.mem.eql(u8, committed, recorded.written())) {
                std.debug.print("FAIL: {s} differs from libpq's live verdicts — run with --capture and review\n", .{conninfo_verdicts});
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ conninfo_verdicts, @errorName(e) });
            bad += 1;
        }
        std.debug.print("interop-pg: conninfo: {d} inputs, {d} differ\n", .{ corpus.len, mismatches });
    }

    var session_messages: usize = 0;
    for (sessions) |sess| {
        std.debug.print("interop-pg: step server session ({s})\n", .{@tagName(sess.auth)});
        var server = try Server.start(gpa, io, env, sess.auth);
        defer server.stop(gpa, io, env);
        const transcript = switch (sess.auth) {
            .trust => try session(gpa, io, server.port),
            .password => try authSession(gpa, io, server.port, .password),
            .md5 => try authSession(gpa, io, server.port, .md5),
            .scram => try authSession(gpa, io, server.port, .scram_sha_256),
        };
        defer gpa.free(transcript);
        session_messages += try messageCount(transcript);

        // The session's bytes differ run to run (process id, cancel key, salt),
        // so the check compares the message sequence; --capture keeps the bytes.
        const live_tags = try tagSequence(gpa, transcript);
        defer gpa.free(live_tags);
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = sess.path, .data = transcript });
            std.debug.print("interop-pg: wrote {s} ({d} bytes, messages {s})\n", .{ sess.path, transcript.len, live_tags });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, sess.path, gpa, .limited(1 << 20))) |committed| {
            defer gpa.free(committed);
            const committed_tags = try tagSequence(gpa, committed);
            defer gpa.free(committed_tags);
            if (!std.mem.eql(u8, live_tags, committed_tags)) {
                std.debug.print("FAIL: {s}: the server answered with {s}, the committed transcript has {s}\n", .{ sess.path, live_tags, committed_tags });
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ sess.path, @errorName(e) });
            bad += 1;
        }
    }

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
    std.debug.print("interop-pg: OK — libpq {d}, {d} connection options, {d} exports; {d} server sessions, {d} messages decoded\n", .{ lib_version, countLines(defaults_out), countLines(exports_out), sessions.len, session_messages });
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

// ── the server session ──────────────────────────────────────────────────────

/// PostgreSQL of the pinned image on a loopback port, trust authentication
/// (the session exercises the protocol, not authentication).
const Server = struct {
    id: []u8,
    port: u16,

    fn start(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, auth: Auth) !Server {
        const port = try freePort(io);
        var port_arg: [16]u8 = undefined;
        const port_set = try std.fmt.bufPrint(&port_arg, "port={d}", .{port});
        var auth_arg: [64]u8 = undefined;
        const auth_set = try std.fmt.bufPrint(&auth_arg, "POSTGRES_HOST_AUTH_METHOD={s}", .{auth.hba()});
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(gpa);
        try argv.appendSlice(gpa, &.{ "podman", "run", "-d", "--rm", "--network", "host", "-e", auth_set, "-e", "POSTGRES_PASSWORD=" ++ test_password });
        // initdb's own pg_hba lines come first and trust 127.0.0.1, so the
        // method goes to initdb (--auth-host), not only to the image's appended
        // line. md5 also needs the password STORED as md5 (initdb sets it);
        // otherwise the server answers an md5 line with SCRAM.
        switch (auth) {
            .trust => {},
            .password => try argv.appendSlice(gpa, &.{ "-e", "POSTGRES_INITDB_ARGS=--auth-host=password" }),
            .md5 => try argv.appendSlice(gpa, &.{ "-e", "POSTGRES_INITDB_ARGS=--auth-host=md5 -c password_encryption=md5" }),
            .scram => try argv.appendSlice(gpa, &.{ "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256" }),
        }
        try argv.appendSlice(gpa, &.{ image, "-c", "listen_addresses=127.0.0.1", "-c", port_set });
        const raw_id = try run(gpa, io, env, argv.items);
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        errdefer {
            kill(gpa, io, env, id);
            gpa.free(id);
        }
        // initdb and a temporary socket-only server run first; TCP answers only
        // once the final server is up.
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
            std.debug.print("interop-pg: could not remove container {s}\n", .{id});
        }
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    /// The final server answers a startup with an Authentication message
    /// (trust: AuthenticationOk); while starting up it answers ErrorResponse.
    fn ready(gpa: std.mem.Allocator, io: std.Io, port: u16) bool {
        _ = gpa;
        var c = Conn.open(io, port) catch return false;
        defer c.close(io);
        c.wire(io);
        c.startup(&.{ .{ .name = "user", .value = "postgres" }, .{ .name = "database", .value = "postgres" } }) catch return false;
        const h = c.reader.interface.takeArray(pg.frame.header_len) catch return false;
        return h[0] == 'R';
    }
};

/// A raw protocol connection: our encoders out, every backend byte recorded.
const Conn = struct {
    stream: net.Stream,
    rbuf: [1 << 16]u8 = undefined,
    wbuf: [1 << 12]u8 = undefined,
    reader: net.Stream.Reader = undefined,
    writer: net.Stream.Writer = undefined,

    fn open(io: std.Io, port: u16) !Conn {
        const addr = try net.IpAddress.parse("127.0.0.1", port);
        return .{ .stream = try addr.connect(io, .{ .mode = .stream }) };
    }

    /// The reader and writer point into the struct, so they are set up once it
    /// has its final address.
    fn wire(c: *Conn, io: std.Io) void {
        c.reader = c.stream.reader(io, &c.rbuf);
        c.writer = c.stream.writer(io, &c.wbuf);
    }

    fn close(c: *Conn, io: std.Io) void {
        c.stream.close(io);
    }

    fn startup(c: *Conn, params: []const pg.wire.StartupParam) !void {
        try pg.wire.writeStartup(&c.writer.interface, .v3_2, params);
        try c.writer.interface.flush();
    }

    /// Reads whole messages, appending their bytes to `out`, until
    /// ReadyForQuery. During `startup` an ErrorResponse also ends it (the
    /// server closes the connection after one); after startup an error is
    /// followed by ReadyForQuery like any other reply. Returns the tag of the
    /// last message.
    fn readUntilReady(c: *Conn, gpa: std.mem.Allocator, out: *std.ArrayList(u8), phase: enum { startup, query }) !u8 {
        while (true) {
            const h = try c.reader.interface.takeArray(pg.frame.header_len);
            const hdr = try pg.frame.parseHeader(h);
            if (hdr.payload_len > c.rbuf.len - pg.frame.header_len) return error.MessageTooLarge;
            const payload = try c.reader.interface.take(hdr.payload_len);
            try out.appendSlice(gpa, h);
            try out.appendSlice(gpa, payload);
            // Our own decoder must accept every message the real server sends.
            const m = try pg.wire.decode(.{ .tag = hdr.tag, .payload = payload });
            switch (m) {
                .ready_for_query => return 'Z',
                .error_response => if (phase == .startup) return 'E',
                else => {},
            }
        }
    }
};

/// The scripted exchange. Returns every byte the server sent, in order.
fn session(gpa: std.mem.Allocator, io: std.Io, port: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var c = try Conn.open(io, port);
    defer c.close(io);
    c.wire(io);
    const w = &c.writer.interface;

    // 1. Startup at 3.2 with one protocol option the server cannot know, so it
    //    answers with NegotiateProtocolVersion naming it.
    try c.startup(&.{
        .{ .name = "user", .value = "postgres" },
        .{ .name = "database", .value = "postgres" },
        .{ .name = "application_name", .value = "pg-interop" },
        .{ .name = "_pq_.zig_libs_unknown", .value = "1" },
    });
    if (try c.readUntilReady(gpa, &out, .startup) != 'Z') return error.StartupRefused;

    // 2. A simple query: an int4, a NULL and an empty string.
    try pg.wire.writeQuery(w, "SELECT 1::int4 AS n, NULL::text AS t, ''::text AS e");
    try w.flush();
    _ = try c.readUntilReady(gpa, &out, .query);

    // 3. An error.
    try pg.wire.writeQuery(w, "SELECT * FROM no_such_table");
    try w.flush();
    _ = try c.readUntilReady(gpa, &out, .query);

    // 4. The extended protocol, binary in and out: $1 = int8 5, result 5 + 1.
    try pg.wire.writeParse(w, "", "SELECT $1::int8 + 1 AS r", &.{20});
    try pg.wire.writeBind(w, "", "", &.{.binary}, &.{"\x00\x00\x00\x00\x00\x00\x00\x05"}, &.{.binary});
    try pg.wire.writeDescribe(w, .portal, "");
    try pg.wire.writeExecute(w, "", 0);
    try pg.wire.writeSync(w);
    try w.flush();
    _ = try c.readUntilReady(gpa, &out, .query);

    // 5. LISTEN and NOTIFY on the same connection.
    try pg.wire.writeQuery(w, "LISTEN ch; NOTIFY ch, 'hi'");
    try w.flush();
    _ = try c.readUntilReady(gpa, &out, .query);

    try pg.wire.writeTerminate(w);
    try w.flush();
    return out.toOwnedSlice(gpa);
}

/// Startup driven by this module's state machine against a server that asks
/// for a password (cleartext or md5): every reply the machine writes goes to
/// the server, every server byte is recorded. Then one query and Terminate.
fn authSession(gpa: std.mem.Allocator, io: std.Io, port: u16, expect: pg.startup.Method) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var c = try Conn.open(io, port);
    defer c.close(io);
    c.wire(io);
    const w = &c.writer.interface;
    var s = pg.startup.Startup.init(gpa, .{
        .params = &.{ .{ .name = "user", .value = "postgres" }, .{ .name = "database", .value = "postgres" } },
        .password = test_password,
        .io = io,
    });
    defer s.deinit();
    try s.begin(w);
    try w.flush();
    while (true) {
        const h = try c.reader.interface.takeArray(pg.frame.header_len);
        const hdr = try pg.frame.parseHeader(h);
        if (hdr.payload_len > c.rbuf.len - pg.frame.header_len) return error.MessageTooLarge;
        const payload = try c.reader.interface.take(hdr.payload_len);
        try out.appendSlice(gpa, h);
        try out.appendSlice(gpa, payload);
        const msg = try pg.wire.decode(.{ .tag = hdr.tag, .payload = payload });
        const ev = s.handle(msg, w) catch |e| {
            if (s.serverError()) |se| std.debug.print("interop-pg: server refused the startup: {s} {s}\n", .{ se.code, se.message });
            return e;
        };
        try w.flush();
        if (ev == .ready) break;
    }
    // The server must really have challenged with the method under test; a
    // pg_hba line that trusts loopback would otherwise record nothing useful.
    if (s.method != expect or !s.used_password) {
        std.debug.print("FAIL: expected a {s} challenge, the server used {s}\n", .{ @tagName(expect), if (s.method) |m| @tagName(m) else "none" });
        return error.WrongAuthMethod;
    }
    try pg.wire.writeQuery(w, "SELECT current_user");
    try w.flush();
    _ = try c.readUntilReady(gpa, &out, .query);
    try pg.wire.writeTerminate(w);
    try w.flush();
    return out.toOwnedSlice(gpa);
}

fn messageCount(stream: []const u8) !usize {
    var n: usize = 0;
    var rest = stream;
    while (rest.len > 0) switch (try pg.frame.next(rest, pg.frame.max_payload_len)) {
        .need => return error.TruncatedTranscript,
        .message => |m| {
            n += 1;
            rest = rest[m.consumed..];
        },
    };
    return n;
}

/// The message tags of a recorded stream, e.g. "vRSSSKZ…".
fn tagSequence(gpa: std.mem.Allocator, stream: []const u8) ![]u8 {
    var tags: std.ArrayList(u8) = .empty;
    errdefer tags.deinit(gpa);
    var rest = stream;
    while (rest.len > 0) switch (try pg.frame.next(rest, pg.frame.max_payload_len)) {
        .need => return error.TruncatedTranscript,
        .message => |m| {
            try tags.append(gpa, m.msg.tag);
            rest = rest[m.consumed..];
        },
    };
    return tags.toOwnedSlice(gpa);
}

// ── the connection-string corpus ────────────────────────────────────────────

/// Hand-picked edge cases, then seeded random strings from both grammars.
/// Deterministic, so the recorded verdicts can be checked again.
fn conninfoCorpus(gpa: std.mem.Allocator) ![][]u8 {
    const hand = [_][]const u8{
        "",                                  " ",                                   "host=h",
        "host = h port=1",                   "host",                                "host =",
        "host= ",                            "a b=c",                               "host='h",
        "host='h' port=1",                   "host='h'port=1",                      "host=\\'x",
        "options='-c a=b'",                  "dbname= user=u",                      "dbname=''",
        "password=a\\",                      "password='a\\'b'",                    "requiressl=1",
        "requiressl=0",                      "requiressl=",                         "nosuch=1",
        "HOST=h",                            "host=a host=b",                       "\thost=h\n",
        "host=h\x0bport=1",                  "host=h\x0cport=1",                    "host=h\rport=1",
        "postgresql://",                     "postgres://",                         "postgresql:/",
        "postgresql://h",                    "postgresql://h:5432/db",              "postgresql://u@h",
        "postgresql://u:p@h",                "postgresql://u:@h",                   "postgresql://:p@h",
        "postgresql://@h",                   "postgresql://u:p:q@h",                "postgresql://h/d@x",
        "postgresql://h1,h2",                "postgresql://h1:1,h2:2",              "postgresql://h1,,h2",
        "postgresql://,",                    "postgresql://h1:1,",                  "postgresql://[::1]",
        "postgresql://[::1]:5432",           "postgresql://[::1]x",                 "postgresql://[::1",
        "postgresql://[]",                   "postgresql://[::1],[fe80::1%25eth0]", "postgresql://h/",
        "postgresql://h?",                   "postgresql://h?sslmode=require",      "postgresql://h?ssl=true",
        "postgresql://h?ssl=false",          "postgresql://h?ssl=TRUE",             "postgresql://h?a",
        "postgresql://h?a=b=c",              "postgresql://h?host=x",               "postgresql://h?&host=x",
        "postgresql://h?host=x&",            "postgresql://h?host=x&&port=1",       "postgresql://h?%68ost=x",
        "postgresql://h?requiressl=1",       "postgresql://h/%20db",                "postgresql://h/ db",
        "postgresql://h/d b",                "postgresql://h/db ",                  "postgresql://h/%zz",
        "postgresql://h/%4",                 "postgresql://h/%",                    "postgresql://h/%00",
        "postgresql://h/%2f",                "postgresql://%2Fvar%2Frun",           "postgresql://u%40x@h",
        "postgresql://h:port",               "postgresql://h:",                     "postgresql://:5432",
        "postgresql://h?options=-c%20a%3Db", "postgresql://h?application_name= a ", "postgresql://h?application_name=a b",
        "postgresql://h/db?dbname=other",    "postgresql:///db",                    "postgresql://h#frag",
        "postgresql://u@h@x/d",              "postgresql://h?=x",                   "postgresql://h?host",
    };
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |c| gpa.free(c);
        out.deinit(gpa);
    }
    for (hand) |h| try out.append(gpa, try gpa.dupe(u8, h));

    const kv_tokens = [_][]const u8{
        "host", "port", "dbname", "user",   "password", "options", "sslmode", "requiressl", "application_name", "nosuch",
        "=",    "=",    " ",      " ",      "\t",       "\n",      "'",       "'",          "\\",               "\\'",
        "a",    "5432", "x y",    "-c a=b", "1",        "0",       "",        "==",
    };
    const uri_tokens = [_][]const u8{
        "u",   ":",    "p",    "@",          "[",   "]",   "::1",  "h1",      ",",       "/",
        "db",  "?",    "&",    "=",          "%20", "%2F", "%00",  "%zz",     "%4",      " ",
        "ssl", "true", "host", "requiressl", "1",   "a",   "port", "sslmode", "require", "x",
    };
    var prng = std.Random.DefaultPrng.init(0x7067_636f_6e6e);
    const rand = prng.random();
    for (0..3000) |k| {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(gpa);
        const uri = k % 2 == 1;
        if (uri) try buf.appendSlice(gpa, if (rand.boolean()) "postgresql://" else "postgres://");
        if (!uri and rand.uintLessThan(u8, 10) < 7) {
            // Well-formed-ish pairs: blanks, keyword, '=', a plain, quoted or escaped value.
            const keywords = [_][]const u8{ "host", "port", "dbname", "user", "password", "options", "sslmode", "requiressl", "application_name", "target_session_attrs" };
            const blanks = [_][]const u8{ "", " ", "  ", "\t", "\n", " \r " };
            const values = [_][]const u8{ "a", "5432", "''", "'x y'", "'it\\'s'", "a\\ b", "\\", "'-c a=b'", "x=y", "'a'b", "1", "0", "", "'\\\\'" };
            for (0..1 + rand.uintLessThan(usize, 4)) |_| {
                try buf.appendSlice(gpa, blanks[rand.uintLessThan(usize, blanks.len)]);
                try buf.appendSlice(gpa, keywords[rand.uintLessThan(usize, keywords.len)]);
                try buf.appendSlice(gpa, blanks[rand.uintLessThan(usize, blanks.len)]);
                try buf.append(gpa, '=');
                try buf.appendSlice(gpa, blanks[rand.uintLessThan(usize, blanks.len)]);
                try buf.appendSlice(gpa, values[rand.uintLessThan(usize, values.len)]);
                try buf.append(gpa, ' ');
            }
        } else {
            const n = rand.uintLessThan(usize, 14);
            for (0..n) |_| {
                const toks: []const []const u8 = if (uri) &uri_tokens else &kv_tokens;
                try buf.appendSlice(gpa, toks[rand.uintLessThan(usize, toks.len)]);
            }
        }
        try out.append(gpa, try buf.toOwnedSlice(gpa));
    }
    return out.toOwnedSlice(gpa);
}
