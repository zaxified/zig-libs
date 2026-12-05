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
const script = @import("query_script.zig");
const enc = @import("enc_corpus.zig");
const oauth_fake = @import("oauth_fake.zig");
const framing_fake = @import("framing_fake.zig");
const unitext = @import("unitext");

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
const config_verdicts = "modules/pg/src/testdata/config_libpq.txt";
const tlsname_verdicts = "modules/pg/src/testdata/tlsname_libpq.txt";
const tls_fixtures = "modules/pg/src/testdata/tls";
const tls_verdicts = "modules/pg/src/testdata/tls_libpq.txt";
const query_verdicts = "modules/pg/src/testdata/query_libpq.txt";
const target_verdicts = "modules/pg/src/testdata/target_libpq.txt";
/// SHA-256 and line count of libpq's encoding facts and escape digests (the
/// outputs themselves are megabytes; the step compares them live).
const encoding_verdicts = "modules/pg/src/testdata/encoding_libpq.txt";
/// libpq's character lengths and validity maps (`enc_corpus.validityAll`).
const encoding_rules = "modules/pg/src/testdata/encoding_rules_libpq.txt";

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
    var only_encodings = false;
    var only_api = false;
    var only_query = false;
    var only_gss = false;
    var only_peer = false;
    var only_framing = false;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else if (std.mem.eql(u8, a, "--only=encodings")) only_encodings = true else if (std.mem.eql(u8, a, "--only=api")) only_api = true else if (std.mem.eql(u8, a, "--only=query")) only_query = true else if (std.mem.eql(u8, a, "--only=gss")) only_gss = true else if (std.mem.eql(u8, a, "--only=peer")) only_peer = true else if (std.mem.eql(u8, a, "--only=framing")) only_framing = true else {
            std.debug.print("interop-pg: unknown argument {s} (--capture, --only=encodings, --only=api, --only=query, --only=gss, --only=peer, --only=framing)\n", .{a});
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
    // The sync ledger as a gate of the interop lane: an upstream libpq commit
    // nobody has resolved fails the run. `--capture` (the bump's own step, which
    // runs while the bump's commits are still `open`) is exempt.
    if (!capture) {
        var open: usize = 0;
        for (pg.libpq_sync.entries) |e| {
            if (e.disposition == .open) {
                std.debug.print("FAIL: libpq sync ledger: {s} ({s}) is still open — resolve it in src/libpq_sync.zig\n", .{ e.commit, e.tag });
                open += 1;
            }
        }
        if (open != 0) return 1;
    }
    if (only_gss or only_peer or only_framing) {
        var bad_steps: usize = 0;
        if (only_gss) {
            std.debug.print("interop-pg: step Kerberos / GSS (KDC, pg_hba gss lines, gssencmode)\n", .{});
            var recorded: std.Io.Writer.Allocating = .init(gpa);
            defer recorded.deinit();
            const n, const mismatches = try gssMatrix(gpa, io, env, mount, &recorded.writer);
            std.debug.print("interop-pg: Kerberos / GSS: {d} outcomes, {d} differ\n", .{ n, mismatches });
            if (mismatches != 0) bad_steps += 1;
            if (!try verdictFile(gpa, io, gss_verdicts, recorded.written(), capture)) bad_steps += 1;
        }
        if (only_framing) {
            std.debug.print("interop-pg: step framing (a stand-in server: lengths, pieces, unknown types)\n", .{});
            var recorded: std.Io.Writer.Allocating = .init(gpa);
            defer recorded.deinit();
            const n, const mismatches = try framingMatrix(gpa, io, env, mount, &recorded.writer);
            std.debug.print("interop-pg: framing: {d} outcomes, {d} differ\n", .{ n, mismatches });
            if (mismatches != 0) bad_steps += 1;
            if (!try verdictFile(gpa, io, framing_verdicts, recorded.written(), capture)) bad_steps += 1;
        }
        if (only_peer) {
            std.debug.print("interop-pg: step requirepeer (Unix socket, one user ID, three passwd files)\n", .{});
            var recorded: std.Io.Writer.Allocating = .init(gpa);
            defer recorded.deinit();
            const n, const mismatches = try peerMatrix(gpa, io, env, mount, &recorded.writer);
            std.debug.print("interop-pg: requirepeer: {d} outcomes, {d} differ\n", .{ n, mismatches });
            if (mismatches != 0) bad_steps += 1;
            if (!try verdictFile(gpa, io, peer_verdicts, recorded.written(), capture)) bad_steps += 1;
        }
        return if (bad_steps == 0) 0 else 1;
    }
    if (only_query) {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try queryDifferential(gpa, io, env, mount, &recorded.writer);
        std.debug.print("interop-pg: query differential: {d} results, {d} differ\n", .{ n, mismatches });
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = query_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s}\n", .{query_verdicts});
        }
        return if (mismatches == 0) 0 else 1;
    }
    if (only_api) {
        // The query API against libpq's shape on a live server (also part
        // of the query differential).
        var server = try Server.start(gpa, io, env, .trust);
        defer server.stop(gpa, io, env);
        const ci = try std.fmt.allocPrint(gpa, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=pgq", .{server.port});
        defer gpa.free(ci);
        const n, const api_bad = try apiCheck(gpa, io, ci);
        std.debug.print("interop-pg: query API vs libpq's shape: {d} checks, {d} differences\n", .{ n, api_bad });
        return if (api_bad == 0) 0 else 1;
    }
    if (only_encodings) {
        std.debug.print("interop-pg: step encodings and escaping\n", .{});
        return if (try encodingStep(gpa, io, env, mount, capture)) 0 else 1;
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

    std.debug.print("interop-pg: step effective options (scenarios)\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        var inputs: usize = 0;
        var mismatches: usize = 0;
        for (scenarios) |sc| try runScenario(gpa, io, env, mount, sc, &recorded.writer, &inputs, &mismatches);
        if (mismatches != 0) {
            std.debug.print("FAIL: {d} of {d} effective-option results differ from libpq\n", .{ mismatches, inputs });
            bad += 1;
        }
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = config_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s} ({d} inputs in {d} scenarios)\n", .{ config_verdicts, inputs, scenarios.len });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, config_verdicts, gpa, .limited(16 << 20))) |committed| {
            defer gpa.free(committed);
            if (!std.mem.eql(u8, committed, recorded.written())) {
                try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work_dir ++ "/config_live.txt", .data = recorded.written() });
                std.debug.print("FAIL: {s} differs from libpq's live results (live copy: " ++ work_dir ++ "/config_live.txt) — run with --capture and review\n", .{config_verdicts});
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ config_verdicts, @errorName(e) });
            bad += 1;
        }
        std.debug.print("interop-pg: effective options: {d} inputs, {d} differ\n", .{ inputs, mismatches });
    }

    std.debug.print("interop-pg: step verify-full host names (TLS server)\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try hostNameDifferential(gpa, io, env, mount, &recorded.writer);
        if (mismatches != 0) {
            std.debug.print("FAIL: {d} of {d} verify-full verdicts differ from libpq\n", .{ mismatches, n });
            bad += 1;
        }
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = tlsname_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s} ({d} verdicts)\n", .{ tlsname_verdicts, n });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, tlsname_verdicts, gpa, .limited(1 << 20))) |committed| {
            defer gpa.free(committed);
            if (!std.mem.eql(u8, committed, recorded.written())) {
                std.debug.print("FAIL: {s} differs from libpq's live verdicts — run with --capture and review\n", .{tlsname_verdicts});
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ tlsname_verdicts, @errorName(e) });
            bad += 1;
        }
        std.debug.print("interop-pg: verify-full host names: {d} verdicts, {d} differ\n", .{ n, mismatches });
    }

    std.debug.print("interop-pg: step TLS connection matrix\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try tlsMatrix(gpa, io, env, mount, &recorded.writer);
        if (mismatches != 0) {
            std.debug.print("FAIL: {d} of {d} TLS connection outcomes differ from libpq\n", .{ mismatches, n });
            bad += 1;
        }
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = tls_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s} ({d} outcomes)\n", .{ tls_verdicts, n });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, tls_verdicts, gpa, .limited(1 << 20))) |committed| {
            defer gpa.free(committed);
            if (!std.mem.eql(u8, committed, recorded.written())) {
                std.debug.print("FAIL: {s} differs from libpq's live outcomes — run with --capture and review\n", .{tls_verdicts});
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ tls_verdicts, @errorName(e) });
            bad += 1;
        }
        std.debug.print("interop-pg: TLS connection matrix: {d} outcomes, {d} differ\n", .{ n, mismatches });
    }

    std.debug.print("interop-pg: step query differential\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try queryDifferential(gpa, io, env, mount, &recorded.writer);
        if (mismatches != 0) {
            std.debug.print("FAIL: {d} of {d} query results differ from libpq\n", .{ mismatches, n });
            bad += 1;
        }
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = query_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s} ({d} results)\n", .{ query_verdicts, n });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, query_verdicts, gpa, .limited(16 << 20))) |committed| {
            defer gpa.free(committed);
            if (!std.mem.eql(u8, committed, recorded.written())) {
                try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work_dir ++ "/query_live.txt", .data = recorded.written() });
                std.debug.print("FAIL: {s} differs from libpq's live results (live copy: " ++ work_dir ++ "/query_live.txt) — run with --capture and review\n", .{query_verdicts});
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ query_verdicts, @errorName(e) });
            bad += 1;
        }
        std.debug.print("interop-pg: query differential: {d} results, {d} differ\n", .{ n, mismatches });
    }

    std.debug.print("interop-pg: step target_session_attrs (primary, standby, read-only)\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try targetDifferential(gpa, io, env, mount, &recorded.writer);
        if (mismatches != 0) {
            std.debug.print("FAIL: {d} of {d} target_session_attrs outcomes differ from libpq\n", .{ mismatches, n });
            bad += 1;
        }
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = target_verdicts, .data = recorded.written() });
            std.debug.print("interop-pg: wrote {s} ({d} outcomes)\n", .{ target_verdicts, n });
        } else if (std.Io.Dir.cwd().readFileAlloc(io, target_verdicts, gpa, .limited(1 << 20))) |committed| {
            defer gpa.free(committed);
            if (!std.mem.eql(u8, committed, recorded.written())) {
                std.debug.print("FAIL: {s} differs from libpq's live outcomes — run with --capture and review\n", .{target_verdicts});
                bad += 1;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ target_verdicts, @errorName(e) });
            bad += 1;
        }
        std.debug.print("interop-pg: target_session_attrs: {d} outcomes, {d} differ\n", .{ n, mismatches });
    }

    std.debug.print("interop-pg: step Kerberos / GSS (KDC, pg_hba gss lines, gssencmode)\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try gssMatrix(gpa, io, env, mount, &recorded.writer);
        std.debug.print("interop-pg: Kerberos / GSS: {d} outcomes, {d} differ\n", .{ n, mismatches });
        if (mismatches != 0) bad += 1;
        if (!try verdictFile(gpa, io, gss_verdicts, recorded.written(), capture)) bad += 1;
    }

    std.debug.print("interop-pg: step requirepeer (Unix socket, one user ID, several passwd files)\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try peerMatrix(gpa, io, env, mount, &recorded.writer);
        std.debug.print("interop-pg: requirepeer: {d} outcomes, {d} differ\n", .{ n, mismatches });
        if (mismatches != 0) bad += 1;
        if (!try verdictFile(gpa, io, peer_verdicts, recorded.written(), capture)) bad += 1;
    }

    std.debug.print("interop-pg: step framing (a stand-in server: lengths, pieces, unknown types)\n", .{});
    {
        var recorded: std.Io.Writer.Allocating = .init(gpa);
        defer recorded.deinit();
        const n, const mismatches = try framingMatrix(gpa, io, env, mount, &recorded.writer);
        std.debug.print("interop-pg: framing: {d} outcomes, {d} differ\n", .{ n, mismatches });
        if (mismatches != 0) bad += 1;
        if (!try verdictFile(gpa, io, framing_verdicts, recorded.written(), capture)) bad += 1;
    }

    std.debug.print("interop-pg: step encodings and escaping\n", .{});
    if (!try encodingStep(gpa, io, env, mount, capture)) bad += 1;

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
        // A capture keeps a recorded session whose message sequence is unchanged:
        // its bytes differ every run (process id, cancel key, salt, nonce), and
        // rewriting it would only churn the diff.
        const unchanged = blk: {
            const committed = std.Io.Dir.cwd().readFileAlloc(io, sess.path, gpa, .limited(1 << 20)) catch break :blk false;
            defer gpa.free(committed);
            const tags = tagSequence(gpa, committed) catch break :blk false;
            defer gpa.free(tags);
            break :blk std.mem.eql(u8, tags, live_tags);
        };
        if (capture and unchanged) {
            std.debug.print("interop-pg: kept {s} (same message sequence {s})\n", .{ sess.path, live_tags });
        } else if (capture) {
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

/// A recorded verdict file against the live one (`capture` rewrites it): true when they agree.
fn verdictFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8, live: []const u8, capture: bool) !bool {
    if (capture) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = live });
        std.debug.print("interop-pg: wrote {s}\n", .{path});
        return true;
    }
    const committed = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(16 << 20)) catch |e| {
        std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ path, @errorName(e) });
        return false;
    };
    defer gpa.free(committed);
    if (!std.mem.eql(u8, committed, live)) {
        std.debug.print("FAIL: {s} differs from libpq's live outcomes — run with --capture and review\n", .{path});
        return false;
    }
    return true;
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
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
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

// ── effective options: scenarios ────────────────────────────────────────────

const Scenario = struct {
    name: []const u8,
    vars: []const [2][]const u8 = &.{},
    /// Files under /cfg in the container (path relative to /cfg, content),
    /// mode 0644 unless listed in `private`.
    files: []const [2][]const u8 = &.{},
    /// Files (paths relative to /cfg) given mode 0600.
    private: []const []const u8 = &.{},
    /// Directories to create under /cfg.
    dirs: []const []const u8 = &.{},
    /// Locales compiled in the container first (`localedef -i <0> -f <1>
    /// <2>`): the image has only C and en_US.UTF-8, and libpq's
    /// client_encoding=auto asks the C library about the locale.
    locales: []const [3][]const u8 = &.{},
    /// Scripted LDAP servers on the host (`FakeLdap`), one per entry; `@P<i>@`
    /// in the files becomes the i-th one's port. The oracle then runs on the
    /// host network, our side gets `pg.ldapservice`, and the results are not
    /// recorded (the offline replay has no server to ask).
    ldap: []const LdapReply = &.{},
    /// The connection strings to resolve; null: `effective_inputs`.
    inputs: ?[]const []const u8 = null,
};

/// What a scripted LDAP server answers a search with.
const LdapReply = struct {
    /// One list of values per entry (an entry with `null` has no attribute).
    entries: []const ?[]const []const u8 = &.{},
    /// The SearchResultDone result code.
    code: u8 = 0,
};

/// A scripted LDAPv3 server for libldap (in the oracle) and `pg.ldapservice`
/// alike: answers any BindRequest with success, any SearchRequest with the
/// configured entries (attribute `pgconn`) and done, echoing the request's
/// message id; one connection after another until stopped. BER written here
/// by hand (RFC 4511 §4.1.1, §4.2.2, §4.5.2), not with the `ldap` module.
const FakeLdap = struct {
    server: std.Io.net.Server,
    reply: LdapReply,
    task: ?std.Io.Future(void) = null,
    /// Set by `stop` before the cancel request: `Future.cancel` signals only the
    /// next cancelation point, and a session that sees `error.Canceled` in a
    /// read just returns, so the loop in `serve` would block in `accept` for
    /// good (the CI hang of 2026-12-05: a client connection still open when the
    /// scenario ended; locally every client had closed first).
    stopping: std.atomic.Value(bool) = .init(false),

    fn start(io: std.Io, reply: LdapReply) !*FakeLdap {
        const f = try std.heap.page_allocator.create(FakeLdap);
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        f.* = .{ .server = try addr.listen(io, .{ .reuse_address = true }), .reply = reply };
        f.task = try io.concurrent(serve, .{ f, io });
        return f;
    }
    fn stop(f: *FakeLdap, io: std.Io) void {
        f.stopping.store(true, .seq_cst);
        if (f.task) |*t| t.cancel(io);
        f.server.deinit(io);
        std.heap.page_allocator.destroy(f);
    }
    fn port(f: *const FakeLdap) u16 {
        return f.server.socket.address.getPort();
    }
    fn serve(f: *FakeLdap, io: std.Io) void {
        while (true) {
            if (f.stopping.load(.seq_cst)) return;
            const conn = f.server.accept(io) catch return;
            f.session(io, conn);
            conn.close(io);
        }
    }
    fn session(f: *FakeLdap, io: std.Io, conn: std.Io.net.Stream) void {
        var rb: [8192]u8 = undefined;
        var wb: [8192]u8 = undefined;
        var r = conn.reader(io, &rb);
        var w = conn.writer(io, &wb);
        while (true) {
            var msg: [8192]u8 = undefined;
            const m = readBer(&r.interface, &msg) catch return;
            // LDAPMessage: SEQUENCE { messageID INTEGER, protocolOp [APPLICATION n] ... }
            var at = berHeaderLen(m);
            if (at >= m.len or m[at] != 0x02) return;
            const id_len = m[at + 1];
            const id = m[at + 2 ..][0..id_len];
            at += 2 + id_len;
            if (at >= m.len) return;
            switch (m[at]) {
                0x60 => writeMsg(&w.interface, id, 0x61, &.{ 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 }) catch return,
                0x63 => {
                    for (f.reply.entries) |e| {
                        var body: std.Io.Writer.Allocating = .init(std.heap.page_allocator);
                        defer body.deinit();
                        writeTlv(&body.writer, 0x04, "cn=s") catch return;
                        var attrs: std.Io.Writer.Allocating = .init(std.heap.page_allocator);
                        defer attrs.deinit();
                        if (e) |values| {
                            var set: std.Io.Writer.Allocating = .init(std.heap.page_allocator);
                            defer set.deinit();
                            for (values) |v| writeTlv(&set.writer, 0x04, v) catch return;
                            var attr: std.Io.Writer.Allocating = .init(std.heap.page_allocator);
                            defer attr.deinit();
                            writeTlv(&attr.writer, 0x04, "pgconn") catch return;
                            writeTlv(&attr.writer, 0x31, set.written()) catch return;
                            writeTlv(&attrs.writer, 0x30, attr.written()) catch return;
                        }
                        writeTlv(&body.writer, 0x30, attrs.written()) catch return;
                        writeMsg(&w.interface, id, 0x64, body.written()) catch return;
                    }
                    writeMsg(&w.interface, id, 0x65, &.{ 0x0a, 0x01, f.reply.code, 0x04, 0x00, 0x04, 0x00 }) catch return;
                },
                0x42 => return, // UnbindRequest
                else => {},
            }
            w.interface.flush() catch return;
        }
    }
    fn berHeaderLen(m: []const u8) usize {
        return if (m[1] & 0x80 == 0) 2 else 2 + (m[1] & 0x7f);
    }
    fn readBer(r: *std.Io.Reader, buf: []u8) ![]u8 {
        buf[0] = try r.takeByte();
        buf[1] = try r.takeByte();
        var n: usize = 2;
        var len: usize = buf[1];
        if (len & 0x80 != 0) {
            const k = len & 0x7f;
            if (k > 4) return error.TooLong;
            len = 0;
            for (0..k) |_| {
                buf[n] = try r.takeByte();
                len = len << 8 | buf[n];
                n += 1;
            }
        }
        if (n + len > buf.len) return error.TooLong;
        try r.readSliceAll(buf[n..][0..len]);
        return buf[0 .. n + len];
    }
    fn writeTlv(w: *std.Io.Writer, tag: u8, content: []const u8) !void {
        try w.writeByte(tag);
        if (content.len < 0x80) {
            try w.writeByte(@intCast(content.len));
        } else if (content.len <= 0xff) {
            try w.writeAll(&.{ 0x81, @intCast(content.len) });
        } else {
            try w.writeAll(&.{ 0x82, @intCast(content.len >> 8), @truncate(content.len) });
        }
        try w.writeAll(content);
    }
    fn writeMsg(w: *std.Io.Writer, id: []const u8, op: u8, op_content: []const u8) !void {
        var inner: std.Io.Writer.Allocating = .init(std.heap.page_allocator);
        defer inner.deinit();
        try writeTlv(&inner.writer, 0x02, id);
        try writeTlv(&inner.writer, op, op_content);
        try writeTlv(w, 0x30, inner.written());
    }
};

const long_line = "host=" ++ @as([1100]u8, @splat('h'));

const scenarios = [_]Scenario{
    .{ .name = "clean" },
    .{ .name = "environment", .vars = &.{
        .{ "PGHOST", "envhost" },        .{ "PGPORT", "6543" },       .{ "PGUSER", "envuser" },
        .{ "PGDATABASE", "envdb" },      .{ "PGSSLMODE", "require" }, .{ "PGAPPNAME", "envapp" },
        .{ "PGCONNECT_TIMEOUT", "7" },   .{ "PGOPTIONS", "-c x=y" },  .{ "PGTARGETSESSIONATTRS", "read-write" },
        .{ "PGCLIENTENCODING", "auto" }, .{ "PGREQUIRESSL", "1" },
    } },
    .{ .name = "requiressl", .vars = &.{.{ "PGREQUIRESSL", "1" }} },
    .{ .name = "empty-values", .vars = &.{ .{ "PGHOST", "" }, .{ "PGPORT", "" }, .{ "PGUSER", "" }, .{ "PGSSLMODE", "" }, .{ "PGDATABASE", "" } } },
    .{ .name = "c-locale", .vars = &.{ .{ "LANG", "C" }, .{ "PGCLIENTENCODING", "auto" } } },
    // client_encoding=auto under locales of other character sets. LANGUAGE=en
    // keeps libpq's messages English (the oracle tells a connection attempt by
    // them); it does not touch LC_CTYPE, which is what is tested.
    .{ .name = "c-utf8-locale", .vars = &.{ .{ "LANG", "C.UTF-8" }, .{ "PGCLIENTENCODING", "auto" } } },
    .{ .name = "latin2-locale", .vars = &.{ .{ "LANGUAGE", "en" }, .{ "LANG", "cs_CZ.ISO-8859-2" }, .{ "PGCLIENTENCODING", "auto" } }, .locales = &.{.{ "cs_CZ", "ISO-8859-2", "cs_CZ.ISO-8859-2" }} },
    .{ .name = "koi8r-locale", .vars = &.{ .{ "LANGUAGE", "en" }, .{ "LC_ALL", "ru_RU.KOI8-R" }, .{ "LANG", "C" }, .{ "PGCLIENTENCODING", "auto" } }, .locales = &.{.{ "ru_RU", "KOI8-R", "ru_RU.KOI8-R" }} },
    .{ .name = "eucjp-locale", .vars = &.{ .{ "LANGUAGE", "en" }, .{ "LC_CTYPE", "ja_JP.EUC-JP" }, .{ "PGCLIENTENCODING", "auto" } }, .locales = &.{.{ "ja_JP", "EUC-JP", "ja_JP.EUC-JP" }} },
    // LDAP service entries (libpq's ldapServiceLookup) against scripted servers.
    .{
        .name = "ldap",
        .vars = &.{.{ "PGSERVICEFILE", "/cfg/pg_service.conf" }},
        .files = &.{.{ "pg_service.conf", "[ok]\nldap://127.0.0.1:@P0@/dc=x?pgconn?sub?(cn=s)\n" ++
            "[none]\nldap://127.0.0.1:@P1@/dc=x?pgconn?sub?(cn=s)\n" ++
            "[many]\nldap://127.0.0.1:@P2@/dc=x?pgconn?one?(cn=s)\n" ++
            "[novalue]\nldap://127.0.0.1:@P3@/dc=x?pgconn?base?(cn=s)\n" ++
            "[refused]\nldap://127.0.0.1:@P4@/dc=x?pgconn?sub?(cn=s)\n" ++
            "[badtext]\nldap://127.0.0.1:@P5@/dc=x?pgconn?sub?(cn=s)\n" ++
            "[noeq]\nldap://127.0.0.1:@P6@/dc=x?pgconn?sub?(cn=s)\n" ++
            "[unterminated]\nldap://127.0.0.1:@P7@/dc=x?pgconn?sub?(cn=s)\n" ++
            "[down]\nldap://127.0.0.1:1/dc=x?pgconn?sub?(cn=s)\nhost=fallback\n" ++
            "[badurl]\nldap://127.0.0.1/dc=x?pgconn\n" ++
            "[badport]\nldap://127.0.0.1:99999/dc=x?pgconn?sub?f\n" ++
            "[twoattrs]\nldap://127.0.0.1:@P0@/dc=x?a,b?sub?f\n" }},
        .ldap = &.{
            .{ .entries = &.{&.{ "host=ldaphost port = 6000", "dbname='my \\'db\\'' options='-c x=1'\nuser=" }} },
            .{},
            .{ .entries = &.{ &.{"host=a"}, &.{"host=b"} } },
            .{ .entries = &.{null} },
            .{ .code = 32 },
            .{ .entries = &.{&.{"nosuch=1"}} },
            .{ .entries = &.{&.{"host"}} },
            .{ .entries = &.{&.{"host='x"}} },
        },
        .inputs = &.{ "service=ok", "service=ok port=1 dbname=given", "service=none", "service=many", "service=novalue", "service=refused", "service=badtext", "service=noeq", "service=unterminated", "service=down", "service=badurl", "service=badport", "service=twoattrs" },
    },
    // A character set PostgreSQL has no encoding for: libpq cannot tell.
    .{ .name = "tis620-locale", .vars = &.{ .{ "LANGUAGE", "en" }, .{ "LANG", "th_TH.TIS-620" }, .{ "PGCLIENTENCODING", "auto" } }, .locales = &.{.{ "th_TH", "TIS-620", "th_TH.TIS-620" }} },
    .{ .name = "service-file", .vars = &.{ .{ "PGSERVICEFILE", "/cfg/pg_service.conf" }, .{ "PGSERVICE", "base" } }, .files = &.{.{
        "pg_service.conf",
        "# a comment\n" ++
            "[base]\nhost=svchost\nport=7777\ndbname=svcdb\n" ++
            "  [other]  \n  user=svcuser\t\nsslmode=disable\n\n" ++
            "[bad]\nnosuch=1\n" ++
            "[nested]\nservice=base\n" ++
            "[syntax]\njusttext\n" ++
            "[spaces]\nhost = x\n" ++
            "[long]\n" ++ long_line ++ "\n" ++
            "[base2] trailing\nport=5555\n" ++
            "[requiressl]\nrequiressl=1\n",
    }} },
    .{ .name = "service-missing-file", .vars = &.{.{ "PGSERVICEFILE", "/cfg/nope.conf" }} },
    .{
        .name = "password-file",
        .vars = &.{.{ "PGPASSFILE", "/cfg/pgpass" }},
        .files = &.{
            .{ "pgpass", "# comment:*:*:*:no\n" ++
                "localhost:5432:root:root:localpw\n" ++
                "h:*:*:*:hpw\n" ++
                "h2:6000:db2:u2:pw\\:with\\\\colon:ignored\n" ++
                "*:*:*:u3:wildpw\r\n" ++
                "h\\:x:*:*:*:escapedhost\n" ++
                "127.0.0.1:5432:*:*:addrpw\n" ++
                "/tmp:5432:*:*:tmppw\n" ++
                "h3:5432:*:*:\n" ++
                " h4:*:*:*:leadingspace\n" ++
                "h5\\\n" },
            .{ "pgpass_open", "*:*:*:*:openpw\n" },
        },
        .private = &.{"pgpass"},
        .dirs = &.{"pgpassdir"},
    },
    .{ .name = "service-sysconf-and-home", .vars = &.{ .{ "PGSYSCONFDIR", "/cfg/sys" }, .{ "HOME", "/cfg/home" } }, .files = &.{
        .{ "sys/pg_service.conf", "[base]\nport=8888\n[sysonly]\nhost=syshost\n" },
        .{ "home/.pg_service.conf", "[base]\nport=9999\n[homeonly]\nhost=homehost\n" },
    } },
};

/// The connection strings every scenario is checked with.
/// Keyword and value arrays (PQconnectStartParams), each scenario's too:
/// empty and null values, unknown keywords, `requiressl` (no option here),
/// and expand_dbname over the first `dbname` with a value.
const ParamsInput = struct { expand: bool, pairs: []const struct { []const u8, ?[]const u8 } };
const effective_params_inputs = [_]ParamsInput{
    .{ .expand = false, .pairs = &.{ .{ "host", "h" }, .{ "port", "6000" }, .{ "dbname", "d" }, .{ "user", "u" } } },
    .{ .expand = false, .pairs = &.{ .{ "host", "a" }, .{ "host", "b" }, .{ "host", "" } } },
    .{ .expand = false, .pairs = &.{ .{ "nonsense", "" }, .{ "host", "h" } } },
    .{ .expand = false, .pairs = &.{ .{ "nonsense", null }, .{ "host", "h" } } },
    .{ .expand = false, .pairs = &.{.{ "nonsense", "x" }} },
    .{ .expand = false, .pairs = &.{.{ "requiressl", "1" }} },
    .{ .expand = false, .pairs = &.{ .{ "options", " -c x='y z' " }, .{ "host", "h" } } },
    .{ .expand = false, .pairs = &.{ .{ "dbname", "host=h port=1" }, .{ "user", "u" } } },
    .{ .expand = true, .pairs = &.{.{ "dbname", "host=h port=1 user=u dbname=d" }} },
    .{ .expand = true, .pairs = &.{ .{ "host", "a" }, .{ "port", "1" }, .{ "dbname", "host=b port=2 user=u" }, .{ "port", "3" } } },
    .{ .expand = true, .pairs = &.{.{ "dbname", "postgresql://u@h:7/d?sslmode=disable&application_name=x" }} },
    .{ .expand = true, .pairs = &.{.{ "dbname", "postgres://" }} },
    .{ .expand = true, .pairs = &.{ .{ "dbname", null }, .{ "dbname", "host=h" } } },
    .{ .expand = true, .pairs = &.{ .{ "dbname", "" }, .{ "dbname", "host=h" } } },
    .{ .expand = true, .pairs = &.{ .{ "dbname", "plain" }, .{ "dbname", "host=h" } } },
    .{ .expand = true, .pairs = &.{ .{ "dbname", "host=h" }, .{ "dbname", "later" } } },
    .{ .expand = true, .pairs = &.{ .{ "dbname", "host=h" }, .{ "host", "" } } },
    .{ .expand = true, .pairs = &.{ .{ "host", "h1,h2" }, .{ "dbname", "port=1,2" } } },
    .{ .expand = true, .pairs = &.{.{ "dbname", "requiressl=1 host=h" }} },
    .{ .expand = true, .pairs = &.{.{ "dbname", "bogus=1" }} },
    .{ .expand = true, .pairs = &.{.{ "dbname", "host='h" }} },
    .{ .expand = true, .pairs = &.{.{ "dbname", "=" }} },
    .{ .expand = true, .pairs = &.{.{ "dbname", "service=base" }} },
    .{ .expand = true, .pairs = &.{ .{ "service", "base" }, .{ "dbname", "port=9" } } },
    .{ .expand = true, .pairs = &.{ .{ "dbname", "port=9" }, .{ "service", "other" } } },
    .{ .expand = true, .pairs = &.{ .{ "user", "first" }, .{ "dbname", "user=second" }, .{ "password", "pw" } } },
};

/// `config.effectiveParamsLine`'s spec of a ParamsInput.
fn paramsSpec(a: std.mem.Allocator, in: ParamsInput) ![]u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try w.writer.writeAll(if (in.expand) "1" else "0");
    for (in.pairs) |kv| {
        try w.writer.print("\t{x}=", .{kv[0]});
        if (kv[1]) |v| try w.writer.print("{x}", .{v}) else try w.writer.writeByte('~');
    }
    return w.written();
}

const effective_inputs = [_][]const u8{
    "",                                                                  "host=h",                                                          "host=h port=1",
    "host=a,b,c port=1",                                                 "host=a,b,c port=1,2,3",                                           "host=a,b,c port=1,2",
    "host=a,,/tmp,@abs",                                                 "hostaddr=127.0.0.1",                                              "hostaddr=127.0.0.1,::1 host=a,b",
    "hostaddr=127.0.0.1 host=a,b",                                       "hostaddr=not-an-address",                                         "user=u",
    "user= dbname=",                                                     "dbname=d",                                                        "password=p",
    "passfile=/x/.pgpass",                                               "password=p passfile=",                                            "service=base",
    "service=base port=1",                                               "service=other host=h",                                            "service=bad",
    "service=nested",                                                    "service=syntax",                                                  "service=spaces",
    "service=long",                                                      "service=base2",                                                   "service=requiressl",
    "service=missing",                                                   "service=sysonly",                                                 "service=homeonly",
    "sslmode=disable",                                                   "sslmode=verify-full",                                             "sslmode=strict",
    "sslmode=",                                                          "requiressl=1 sslmode=disable",                                    "sslnegotiation=direct",
    "sslnegotiation=direct sslmode=require",                             "sslnegotiation=other",                                            "sslrootcert=system",
    "sslrootcert=system sslmode=require",                                "sslrootcert=system sslmode=verify-full",                          "ssl_min_protocol_version=TLSv1.3",
    "ssl_min_protocol_version=tlsv1.3 ssl_max_protocol_version=TLSv1.2", "ssl_min_protocol_version=TLSv1.1 ssl_max_protocol_version=TLSv1", "ssl_max_protocol_version=TLSv9",
    "ssl_min_protocol_version=",                                         "sslcertmode=require",                                             "sslcertmode=never",
    "gssencmode=require",                                                "gssencmode=maybe",                                                "channel_binding=require",
    "channel_binding=sometimes",                                         "require_auth=password",                                           "require_auth=password,md5,scram-sha-256",
    "require_auth=!password,!md5",                                       "require_auth=password,!md5",                                      "require_auth=!password,md5",
    "require_auth=md5,md5",                                              "require_auth=!none",                                              "require_auth=none,none",
    "require_auth=!none,!none",                                          "require_auth=gss,sspi",                                           "require_auth=oauth",
    "require_auth=kerberos",                                             "require_auth=",                                                   "require_auth=password,",
    "target_session_attrs=standby",                                      "target_session_attrs=writable",                                   "load_balance_hosts=random host=a,b",
    "load_balance_hosts=round-robin",                                    "min_protocol_version=3.2",                                        "min_protocol_version=latest max_protocol_version=3.0",
    "max_protocol_version=3.1",                                          "max_protocol_version=latest",                                     "min_protocol_version=3.0 max_protocol_version=3.2",
    "scram_client_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",     "scram_client_key=abc",                                            "scram_server_key=AAAA",
    "client_encoding=auto",                                              "client_encoding=LATIN1",                                          "postgresql://u@h1,h2:5433/db?sslmode=require",
    "postgresql:///?host=%2Ftmp&port=6000",                              "connect_timeout=10 keepalives=0",                                 "options='-c search_path=s'",
    "host=h2 port=6000 dbname=db2 user=u2",                              "host=h2 port=6001 dbname=db2 user=u2",                            "host=zz user=u3",
    "host=h:x",                                                          "host=/tmp",                                                       "host=/var/run/postgresql",
    "host=h3",                                                           "host=h4",                                                         "host= h4",
    "host=h5",                                                           "host=h password=given",                                           "host=h passfile=/cfg/pgpass_open",
    "host=h passfile=/cfg/pgpassdir",                                    "host=h passfile=/cfg/nope",                                       "host=h,h2 port=1,6000 dbname=db2 user=u2",
    "host=h dbname= user=",                                              "host=h password=",
};

fn hexFile(gpa: std.mem.Allocator, items: []const []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    for (items) |c| try aw.writer.print("{x}\n", .{c});
    return aw.toOwnedSlice();
}

/// What `pg.config.resolve` reads: the environment libpq saw, and /cfg mapped
/// to the scenario's host directory.
const ScenarioEnv = struct {
    vars: []const [2][]const u8,
    root: []const u8,
    io: std.Io,

    fn getenv(ctx: ?*anyopaque, name: []const u8) ?[]const u8 {
        const e: *const ScenarioEnv = @ptrCast(@alignCast(ctx.?));
        for (e.vars) |kv| if (std.mem.eql(u8, kv[0], name)) return kv[1];
        return null;
    }
    fn stat(ctx: ?*anyopaque, path: []const u8) ?pg.config.FileInfo {
        const e: *const ScenarioEnv = @ptrCast(@alignCast(ctx.?));
        if (!std.mem.startsWith(u8, path, "/cfg/")) return null;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const host_path = std.fmt.bufPrint(&buf, "{s}/{s}", .{ e.root, path["/cfg/".len..] }) catch return null;
        const st = std.Io.Dir.cwd().statFile(e.io, host_path, .{}) catch return null;
        return .{ .regular = st.kind == .file, .mode = @intCast(@backingInt(st.permissions) & 0o7777) };
    }

    fn readFile(ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) pg.config.ReadFileError!?[]u8 {
        const e: *const ScenarioEnv = @ptrCast(@alignCast(ctx.?));
        if (!std.mem.startsWith(u8, path, "/cfg/")) return null; // nothing else of interest exists in the image
        const host_path = std.fs.path.join(gpa, &.{ e.root, path["/cfg/".len..] }) catch return error.OutOfMemory;
        defer gpa.free(host_path);
        return std.Io.Dir.cwd().readFileAlloc(e.io, host_path, gpa, .limited(1 << 20)) catch |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => error.OutOfMemory,
            else => error.ReadFailed,
        };
    }
};

fn runScenario(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    oracle_mount: []const u8,
    sc: Scenario,
    recorded: *std.Io.Writer,
    inputs: *usize,
    mismatches: *usize,
) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const inputs_before = inputs.*;
    const mismatches_before = mismatches.*;
    defer std.debug.print("interop-pg: effective [{s}]: {d} inputs, {d} differ\n", .{ sc.name, inputs.* - inputs_before, mismatches.* - mismatches_before });
    const a = arena.allocator();
    const dir = try std.fmt.allocPrint(a, work_dir ++ "/cfg-{s}", .{sc.name});
    try std.Io.Dir.cwd().createDirPath(io, dir);
    var servers: [8]*FakeLdap = undefined;
    std.debug.assert(sc.ldap.len <= servers.len);
    for (sc.ldap, 0..) |reply, i| servers[i] = try FakeLdap.start(io, reply);
    defer for (servers[0..sc.ldap.len]) |f| f.stop(io);
    const inputs_list = sc.inputs orelse &effective_inputs;
    // An LDAP scenario is not recorded: the offline replay has no server.
    var discard_buf: [256]u8 = undefined;
    var discard: std.Io.Writer.Discarding = .init(&discard_buf);
    const rec: *std.Io.Writer = if (sc.ldap.len == 0) recorded else &discard.writer;
    for (sc.files) |f| {
        const path = try std.fs.path.join(a, &.{ dir, f[0] });
        if (std.fs.path.dirname(path)) |d| try std.Io.Dir.cwd().createDirPath(io, d);
        var content: []const u8 = f[1];
        for (servers[0..sc.ldap.len], 0..) |srv, i| {
            const mark = try std.fmt.allocPrint(a, "@P{d}@", .{i});
            content = try std.mem.replaceOwned(u8, a, content, mark, try std.fmt.allocPrint(a, "{d}", .{srv.port()}));
        }
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = content });
        var private = false;
        for (sc.private) |p| private = private or std.mem.eql(u8, p, f[0]);
        try std.Io.Dir.cwd().setFilePermissions(io, path, @fromBackingInt(if (private) 0o600 else 0o644), .{});
    }
    for (sc.dirs) |d| try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ dir, d }));
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/in.hex", .{dir}), .data = try hexFile(a, inputs_list) });
    {
        var specs: std.Io.Writer.Allocating = .init(a);
        for (effective_params_inputs) |in| try specs.writer.print("{s}\n", .{try paramsSpec(a, in)});
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/params.txt", .{dir}), .data = specs.written() });
    }
    const dir_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, dir, a);
    const cfg_mount = try std.fmt.allocPrint(a, "{s}:/cfg:ro", .{dir_abs});

    var argv: std.ArrayList([]const u8) = .empty;
    const entry: []const u8 = if (sc.locales.len == 0) "/pgoracle" else "sh";
    // The scripted LDAP servers listen on the host's loopback.
    const network: []const u8 = if (sc.ldap.len == 0) "none" else "host";
    try argv.appendSlice(a, &.{ "podman", "run", "--rm", "--network", network, "--security-opt", "label=disable", "--entrypoint", entry, "-v", oracle_mount, "-v", cfg_mount });
    for (sc.vars) |kv| try argv.appendSlice(a, &.{ "-e", try std.fmt.allocPrint(a, "{s}={s}", .{ kv[0], kv[1] }) });
    try argv.append(a, image);
    if (sc.locales.len != 0) {
        // Compile the locales, then run the oracle with the arguments that follow.
        var cmd: std.Io.Writer.Allocating = .init(a);
        for (sc.locales) |l| try cmd.writer.print("localedef -i {s} -f {s} {s} >/dev/null 2>&1; ", .{ l[0], l[1], l[2] });
        try cmd.writer.writeAll("exec /pgoracle \"$@\"");
        try argv.appendSlice(a, &.{ "-c", cmd.written(), "sh" });
    }
    const base = argv.items.len;

    // The environment exactly as libpq sees it (the image's own variables included).
    try argv.append(a, "env");
    const env_out = try run(a, io, env, argv.items);
    var vars: std.ArrayList([2][]const u8) = .empty;
    try rec.print("S {s}\n", .{sc.name});
    // Sorted: the container's environment comes in no fixed order.
    var env_list: std.ArrayList([]const u8) = .empty;
    var env_split = std.mem.splitScalar(u8, env_out, '\n');
    while (env_split.next()) |l| if (l.len > 0) try env_list.append(a, l);
    std.mem.sort([]const u8, env_list.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    for (env_list.items) |l| {
        const eq = std.mem.indexOfScalar(u8, l, '=') orelse continue;
        // The container's id changes every run and is nothing libpq reads.
        if (std.mem.eql(u8, l[0..eq], "HOSTNAME")) continue;
        const v = try a.alloc(u8, (l.len - eq - 1) / 2);
        try vars.append(a, .{ l[0..eq], try std.fmt.hexToBytes(v, l[eq + 1 ..]) });
        try rec.print("V {s}\n", .{l});
    }
    for (sc.files) |f| {
        var private = false;
        for (sc.private) |p| private = private or std.mem.eql(u8, p, f[0]);
        try rec.print("F /cfg/{s}\t{o}\t{x}\n", .{ f[0], @as(u32, if (private) 0o600 else 0o644), f[1] });
    }
    for (sc.dirs) |d| try rec.print("D /cfg/{s}\n", .{d});

    argv.items.len = base;
    try argv.appendSlice(a, &.{ "effective", "/cfg/in.hex" });
    const out = try run(a, io, env, argv.items);

    const scenario_env: ScenarioEnv = .{ .vars = vars.items, .root = dir_abs, .io = io };
    var cfg: pg.config.Environment = .{
        .ctx = @constCast(&scenario_env),
        .getenvFn = ScenarioEnv.getenv,
        .readFileFn = ScenarioEnv.readFile,
        .statFn = ScenarioEnv.stat,
        .os_user = "root",
        .os_home = "/root",
        .sysconfdir = "/etc/postgresql-common",
    };
    var searcher: pg.ldapservice.Searcher = .{ .io = io };
    if (sc.ldap.len != 0) cfg.ldap = searcher.lookup();
    var lines = std.mem.splitScalar(u8, out, '\n');
    for (inputs_list) |input| {
        const libpq = lines.next() orelse return error.OracleShort;
        try rec.print("I {x}\t{s}\n", .{ input, libpq });
        const ours = try pg.config.effectiveLine(gpa, input, cfg);
        defer gpa.free(ours);
        inputs.* += 1;
        if (!std.mem.eql(u8, ours, libpq)) {
            if (mismatches.* < 12) std.debug.print("FAIL: effective [{s}] {f}\n  libpq {s}\n  ours  {s}\n", .{ sc.name, std.zig.fmtString(input), libpq, ours });
            mismatches.* += 1;
        }
    }

    if (sc.ldap.len != 0) return;
    argv.items.len = base;
    try argv.appendSlice(a, &.{ "effective-params", "/cfg/params.txt" });
    const pout = try run(a, io, env, argv.items);
    var plines = std.mem.splitScalar(u8, pout, '\n');
    for (effective_params_inputs) |in| {
        const libpq = plines.next() orelse return error.OracleShort;
        const spec = try paramsSpec(a, in);
        try rec.print("P {x}\t{s}\n", .{ spec, libpq });
        const ours = try pg.config.effectiveParamsLine(gpa, spec, cfg);
        defer gpa.free(ours);
        inputs.* += 1;
        if (!std.mem.eql(u8, ours, libpq)) {
            if (mismatches.* < 12) std.debug.print("FAIL: effective arrays [{s}] {f}\n  libpq {s}\n  ours  {s}\n", .{ sc.name, std.zig.fmtString(spec), libpq, ours });
            mismatches.* += 1;
        }
    }
}

// ── verify-full host names: libpq against a TLS server ──────────────────────

const name_fixtures = [_][]const u8{ "san_dns", "san_ip", "cn_only", "cn_wild", "dns_san_ip_cn", "ip_san_name_cn", "cn_two" };
const name_hosts = [_][]const u8{
    "db.example.com",      "DB.EXAMPLE.COM",       "x.wild.example.com", "wild.example.com",   "a.b.wild.example.com",
    "ignored.example.com", "db.example.com.",      "127.0.0.1",          "127.1",              "0x7f.0.0.1",
    "::1",                 "0:0:0:0:0:0:0:1",      "127.0.0.2",          "cn-ip",              "cn.example.com",
    "CN.example.com",      "a.cnwild.example.com", "cnwild.example.com", "only.example.com",   "name.example.com",
    "10.0.0.1",            "localhost",            "first.example.com",  "second.example.com",
};

/// One simple query as the `postgres` superuser over plain TCP (trust).
fn adminQuery(gpa: std.mem.Allocator, io: std.Io, port: u16, sql: []const u8) ![]u8 {
    var c = try Conn.open(io, port);
    defer c.close(io);
    c.wire(io);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try c.startup(&.{ .{ .name = "user", .value = "postgres" }, .{ .name = "database", .value = "postgres" } });
    if (try c.readUntilReady(gpa, &out, .startup) != 'Z') return error.StartupRefused;
    out.clearRetainingCapacity();
    try pg.wire.writeQuery(&c.writer.interface, sql);
    try c.writer.interface.flush();
    _ = try c.readUntilReady(gpa, &out, .query);
    try pg.wire.writeTerminate(&c.writer.interface);
    try c.writer.interface.flush();
    // Refuse an ErrorResponse; return the first DataRow's first value, if any.
    var rest: []const u8 = out.items;
    var first: ?[]const u8 = null;
    while (rest.len > 0) switch (try pg.frame.next(rest, pg.frame.max_payload_len)) {
        .need => break,
        .message => |m| {
            rest = rest[m.consumed..];
            switch (try pg.wire.decode(m.msg)) {
                .error_response => |f| {
                    std.debug.print("interop-pg: `{s}` failed: {s}\n", .{ sql, f.get('M') orelse "?" });
                    return error.AdminQueryFailed;
                },
                .data_row => |d| if (first == null) {
                    var it = d.iterator();
                    if (it.next()) |v| first = v;
                },
                else => {},
            }
        },
    };
    const value = try gpa.dupe(u8, first orelse "");
    out.deinit(gpa);
    return value;
}

/// A TLS PostgreSQL of the pinned image presenting `server.pem` (as
/// `/tmp/certs/current.*`, which a test may overwrite and reload), trust
/// authentication on 127.0.0.1. The key must belong to the server's user, so
/// the certificates are copied in before the image's entrypoint runs.
/// Returns the port and the container id (allocated in `a`).
/// With `krb_abs` (the Kerberos step's directory: `krb5.conf`, `postgres.keytab`) the server
/// also has `krb_server_keyfile`, so `gss` lines in pg_hba work.
fn startTlsServer(a: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, certs_abs: []const u8, krb_abs: ?[]const u8) !struct { u16, []const u8 } {
    const port = try Server.freePort(io);
    // The certificate files are fixed paths: a -c setting outranks ALTER SYSTEM,
    // so a leaf is swapped by copying it over current.* and reloading.
    const krb_prep = if (krb_abs != null) "mkdir -p /tmp/krb && cp /krb/postgres.keytab /krb/krb5.conf /tmp/krb/ && chown -R postgres:postgres /tmp/krb && " else "";
    const krb_opt = if (krb_abs != null) " -c krb_server_keyfile=/tmp/krb/postgres.keytab" else "";
    const start = try std.fmt.allocPrint(a, "mkdir -p /tmp/certs && cp -r /certs/* /tmp/certs/ && cp /tmp/certs/server.pem /tmp/certs/current.pem && " ++
        "cp /tmp/certs/server.key /tmp/certs/current.key && chown -R postgres:postgres /tmp/certs && chmod 600 /tmp/certs/*.key && {s}" ++
        "exec docker-entrypoint.sh postgres -c ssl_cert_file=/tmp/certs/current.pem -c ssl_key_file=/tmp/certs/current.key " ++
        "-c listen_addresses=127.0.0.1 -c port={d}{s}", .{ krb_prep, port, krb_opt });
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(a, &.{ "podman", "run", "-d", "--rm", "--network", "host", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_PASSWORD=unused" });
    if (krb_abs) |k| try argv.appendSlice(a, &.{ "-e", "KRB5_CONFIG=/tmp/krb/krb5.conf", "-v", try std.fmt.allocPrint(a, "{s}:/krb:ro", .{k}) });
    try argv.appendSlice(a, &.{ "-v", try std.fmt.allocPrint(a, "{s}:/certs:ro", .{certs_abs}), "--entrypoint", "sh", image, "-c", start });
    const raw_id = try run(a, io, env, argv.items);
    const id = std.mem.trim(u8, raw_id, " \n");
    errdefer Server.kill(a, io, env, id);
    for (0..300) |_| {
        if (Server.ready(a, io, port)) break;
        try io.sleep(.fromMilliseconds(200), .awake);
    } else return error.ServerNotReady;
    // `ssl` through ALTER SYSTEM, not -c, so a test can turn it off.
    a.free(try adminQuery(a, io, port, "ALTER SYSTEM SET ssl = on"));
    try reloadAndWait(a, io, port, "%m [%p] tls-up ");
    return .{ port, id };
}

/// Reloads the server's configuration and waits until a new session sees it:
/// `marker` goes into log_line_prefix in the same reload.
fn reloadAndWait(gpa: std.mem.Allocator, io: std.Io, port: u16, marker: []const u8) !void {
    var buf: [256]u8 = undefined;
    gpa.free(try adminQuery(gpa, io, port, try std.fmt.bufPrint(&buf, "ALTER SYSTEM SET log_line_prefix = '{s}'", .{marker})));
    gpa.free(try adminQuery(gpa, io, port, "SELECT pg_reload_conf()"));
    for (0..100) |_| {
        const v = try adminQuery(gpa, io, port, "SHOW log_line_prefix");
        defer gpa.free(v);
        if (std.mem.eql(u8, v, marker)) return;
        try io.sleep(.fromMilliseconds(100), .awake);
    }
    return error.ConfigurationNotReloaded;
}

// ── the TLS connection matrix ──────────────────────────────────────────────

/// Server configurations of the matrix: pg_hba lines for the test database
/// (the admin connection, plaintext, keeps its own first line) and `ssl`.
const TlsVariant = struct { name: []const u8, hba: []const u8, ssl: bool = true, ca_file: bool = false, client_cases: bool = false, scram_cases: bool = false, cert: []const u8 = "server" };
const tls_variants = [_]TlsVariant{
    // SCRAM over TLS: SCRAM-SHA-256-PLUS (channel binding) is offered.
    .{ .name = "scram", .hba = "host all all 127.0.0.1/32 scram-sha-256", .scram_cases = true },
    // The same with a certificate signed with RSASSA-PSS (SHA-384): channel
    // binding hashes with the hash in the signature's parameters.
    .{ .name = "scram-pss", .hba = "host all all 127.0.0.1/32 scram-sha-256", .scram_cases = true, .cert = "server_pss" },
    // ssl_ca_file set: the server asks for a client certificate. `cert`
    // authenticates by it (CN = user); `trust` lets in with or without one.
    .{ .name = "certauth", .hba = "hostssl all all 127.0.0.1/32 cert", .ca_file = true, .client_cases = true },
    .{ .name = "reqcert", .hba = "host all all 127.0.0.1/32 trust", .ca_file = true, .client_cases = true },
    .{ .name = "any", .hba = "host all all 127.0.0.1/32 trust", .client_cases = true },
    .{ .name = "sslonly", .hba = "hostssl all all 127.0.0.1/32 trust\nhostnossl all all 127.0.0.1/32 reject" },
    .{ .name = "nosslonly", .hba = "hostnossl all all 127.0.0.1/32 trust\nhostssl all all 127.0.0.1/32 reject" },
    .{ .name = "ssloff", .hba = "host all all 127.0.0.1/32 trust", .ssl = false },
};
const tls_modes = [_][]const u8{ "disable", "allow", "prefer", "require", "verify-ca", "verify-full" };
/// `{R}` is the fixture directory (/certs in the container).
const tls_roots = [_][]const u8{ "sslrootcert={R}/ca.pem", "sslrootcert={R}/otherca.pem", "sslrootcert={R}/missing.pem", "", "sslrootcert=system" };
const tls_hosts = [_][]const u8{ "host=localhost", "host=127.0.0.1", "host=db.example.com hostaddr=127.0.0.1" };
const tls_negotiations = [_][]const u8{ "", "sslnegotiation=direct" };
/// Client certificates (`{K}`: copies of the keys with the modes libpq
/// checks) × `sslcertmode`, on the servers with `client_cases`.
const tls_client_certs = [_][]const u8{
    "",
    "sslcert={R}/client.pem sslkey={K}/client.key",
    "sslcert={R}/client.pem sslkey={K}/client.enc.key sslpassword=pw-zig-libs-key",
    "sslcert={R}/client.pem sslkey={K}/client.enc.key sslpassword=wrong",
    "sslcert={R}/client.pem sslkey={K}/client.enc.key",
    // OpenSSL's legacy PEM encryption (Proc-Type: 4,ENCRYPTED).
    "sslcert={R}/client.pem sslkey={K}/client.legacy-aes.key sslpassword=pw-zig-libs-key",
    "sslcert={R}/client.pem sslkey={K}/client.legacy-des3.key sslpassword=pw-zig-libs-key",
    "sslcert={R}/client.pem sslkey={K}/client.legacy-des3.key sslpassword=wrong",
    "sslcert={R}/client.pem sslkey={K}/client.legacy-aes.key",
    "sslcert={R}/client.pem sslkey={K}/server.key",
    "sslcert={R}/client.pem sslkey={K}/client-0644.key",
    "sslcert={R}/client.pem sslkey={K}/missing.key",
    "sslcert={R}/san_dns.pem sslkey={K}/san_dns.key",
    "sslcert={R}/missing.pem sslkey={K}/client.key",
};
const tls_cert_modes = [_][]const u8{ "sslcertmode=disable", "sslcertmode=allow", "sslcertmode=require" };
const tls_cert_sslmodes = [_][]const u8{ "sslmode=require sslrootcert={R}/ca.pem", "sslmode=prefer", "sslmode=disable" };
/// CRLs, on the `any` server: verify-ca with the right CA.
const tls_crl = [_][]const u8{
    "sslcrl={R}/ca.crl",
    "sslcrl={R}/revoked.crl",
    "sslcrl={R}/expired.crl",
    "sslcrl={R}/otherca.crl",
    "sslcrl={R}/missing.crl",
    "sslcrl={R}/ca.pem",
    "sslcrldir={R}/crldir",
    "sslcrldir={K}/emptydir",
    "sslcrl={R}/missing.crl sslcrldir={R}/crldir",
};
const tls_crl_modes = [_][]const u8{ "sslmode=verify-ca", "sslmode=prefer", "sslmode=require" };
/// SCRAM and channel binding: the container's password for postgres is
/// `unused` (POSTGRES_PASSWORD), stored as SCRAM.
const tls_scram_modes = [_][]const u8{ "sslmode=disable", "sslmode=prefer", "sslmode=require", "sslmode=verify-full sslrootcert={R}/ca.pem" };
const tls_channel_binding = [_][]const u8{ "channel_binding=disable", "channel_binding=prefer", "channel_binding=require" };
const tls_scram_passwords = [_][]const u8{ "password=unused", "password=wrong", "" };

/// Single cases on the `any` server: version bounds, SNI off.
const tls_extra = [_][]const u8{
    "host=localhost sslmode=verify-full sslrootcert={R}/ca.pem ssl_max_protocol_version=TLSv1.2",
    "host=localhost sslmode=verify-full sslrootcert={R}/ca.pem ssl_min_protocol_version=TLSv1.3",
    "host=localhost sslmode=verify-full sslrootcert={R}/ca.pem ssl_min_protocol_version=TLSv1.3 sslnegotiation=direct",
    "host=localhost sslmode=require ssl_max_protocol_version=TLSv1.1",
    "host=localhost sslmode=prefer ssl_max_protocol_version=TLSv1.1",
    "host=localhost sslmode=verify-full sslrootcert={R}/ca.pem sslsni=0",
    "host=localhost sslmode=require sslrootcert={R}/otherca.pem",
    "host=localhost sslmode=prefer sslrootcert={R}/otherca.pem",
    // TCP keepalives: read when the socket is made; a value that is not an
    // integer fails the address, unless keepalives=0 stops the reading.
    "host=localhost sslmode=disable keepalives=junk",
    "host=localhost sslmode=disable keepalives=",
    "host=localhost sslmode=disable keepalives=99999999999",
    "host=localhost sslmode=disable keepalives=' 7 ' keepalives_idle=-3 keepalives_interval=5 keepalives_count=3 tcp_user_timeout=2000",
    "host=localhost sslmode=disable keepalives=0 keepalives_idle=junk keepalives_interval=x keepalives_count=y tcp_user_timeout=z",
    "host=localhost sslmode=disable keepalives_idle=1x",
    "host=localhost sslmode=disable keepalives_interval=+",
    "host=localhost sslmode=disable keepalives_count=0x10",
    "host=localhost sslmode=disable tcp_user_timeout=soon",
    "host=localhost sslmode=require keepalives=1 keepalives_idle=+30",
    "host=localhost sslmode=disable keepalives=' 7 ' keepalives_idle=30 keepalives_interval=5 keepalives_count=3 tcp_user_timeout=2000",
};

/// The environment our side connects in: HOME without `.postgresql`, real files.
const HostEnv = struct {
    home: []const u8,
    io: std.Io,
    /// Read for `/etc/passwd` instead (the `requirepeer` step names the peer's user with it).
    passwd_path: ?[]const u8 = null,

    fn environment(h: *const HostEnv) pg.config.Environment {
        return .{ .ctx = @constCast(h), .getenvFn = getenv, .readFileFn = readFile, .statFn = stat, .listDirFn = listDir, .appendFileFn = appendFile, .os_user = "postgres", .os_home = h.home };
    }
    fn appendFile(ctx: ?*anyopaque, path: []const u8, bytes: []const u8) void {
        const h: *const HostEnv = @ptrCast(@alignCast(ctx.?));
        const f = std.Io.Dir.cwd().createFile(h.io, path, .{ .truncate = false, .permissions = .fromMode(0o600) }) catch return;
        defer f.close(h.io);
        const at = f.length(h.io) catch return;
        f.writePositionalAll(h.io, bytes, at) catch {};
    }
    fn stat(ctx: ?*anyopaque, path: []const u8) ?pg.config.FileInfo {
        const h: *const HostEnv = @ptrCast(@alignCast(ctx.?));
        const st = std.Io.Dir.cwd().statFile(h.io, path, .{}) catch return null;
        return .{ .regular = st.kind == .file, .mode = @intCast(@backingInt(st.permissions) & 0o7777) };
    }
    fn listDir(ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) pg.config.ReadFileError!?[][]u8 {
        const h: *const HostEnv = @ptrCast(@alignCast(ctx.?));
        var d = std.Io.Dir.openDirAbsolute(h.io, path, .{ .iterate = true }) catch return null;
        defer d.close(h.io);
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| gpa.free(n);
            names.deinit(gpa);
        }
        var it = d.iterate();
        while (it.next(h.io) catch return error.ReadFailed) |e| try names.append(gpa, try gpa.dupe(u8, e.name));
        return try names.toOwnedSlice(gpa);
    }
    fn getenv(ctx: ?*anyopaque, name: []const u8) ?[]const u8 {
        const h: *const HostEnv = @ptrCast(@alignCast(ctx.?));
        return if (std.mem.eql(u8, name, "HOME")) h.home else null;
    }
    fn readFile(ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) pg.config.ReadFileError!?[]u8 {
        const h: *const HostEnv = @ptrCast(@alignCast(ctx.?));
        const real = if (h.passwd_path != null and std.mem.eql(u8, path, "/etc/passwd")) h.passwd_path.? else path;
        return std.Io.Dir.cwd().readFileAlloc(h.io, real, gpa, .limited(1 << 20)) catch |e| switch (e) {
            error.FileNotFound => null,
            error.OutOfMemory => error.OutOfMemory,
            else => error.ReadFailed,
        };
    }
};

fn expandRoot(a: std.mem.Allocator, template: []const u8, root: []const u8, keys: []const u8) ![]u8 {
    return std.mem.replaceOwned(u8, a, try std.mem.replaceOwned(u8, a, template, "{R}", root), "{K}", keys);
}

/// The private keys as libpq requires them (mode 0600), one with group and
/// world read on purpose, and an empty CRL directory.
fn prepareKeys(a: std.mem.Allocator, io: std.Io, certs_rel: []const u8, keys_rel: []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, keys_rel);
    try std.Io.Dir.cwd().createDirPath(io, try std.fmt.allocPrint(a, "{s}/emptydir", .{keys_rel}));
    for ([_][3][]const u8{
        .{ "client.key", "client.key", "600" },
        .{ "client.enc.key", "client.enc.key", "600" },
        .{ "client.legacy-aes.key", "client.legacy-aes.key", "600" },
        .{ "client.legacy-des3.key", "client.legacy-des3.key", "600" },
        .{ "server.key", "server.key", "600" },
        .{ "san_dns.key", "san_dns.key", "600" },
        .{ "client.key", "client-0644.key", "644" },
    }) |k| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, try std.fmt.allocPrint(a, "{s}/{s}", .{ certs_rel, k[0] }), a, .limited(1 << 16));
        const mode = try std.fmt.parseInt(u32, k[2], 8);
        const dst = try std.fmt.allocPrint(a, "{s}/{s}", .{ keys_rel, k[1] });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dst, .data = data });
        try std.Io.Dir.cwd().setFilePermissions(io, dst, .fromMode(mode), .{});
    }
}

/// Our verdict for one connection string, in the oracle's form.
/// The system store for `sslrootcert=system`: the module does not scan it
/// itself, the caller hands it over.
var system_roots: std.crypto.Certificate.Bundle = .empty;

fn oursConnect(gpa: std.mem.Allocator, io: std.Io, env: pg.config.Environment, info: []const u8) ![]const u8 {
    var p = pg.conninfo.parse(gpa, info) catch |e| return @errorName(e);
    defer p.deinit();
    var r = pg.config.resolve(gpa, &p, env, null) catch |e| return @errorName(e);
    defer r.deinit();
    var cfg = pg.Config.fromResolved(gpa, &r, env) catch |e| return @errorName(e);
    defer cfg.deinit();
    cfg.tls.system_roots = &system_roots;
    const c = pg.conn.connect(gpa, io, &cfg, null) catch |e| return @errorName(e);
    defer c.close();
    return if (c.sslInUse()) "OK\t1" else "OK\t0";
}

fn tlsMatrix(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const certs_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, tls_fixtures, a);
    const work = work_dir ++ "/tlsmatrix";
    try std.Io.Dir.cwd().createDirPath(io, work ++ "/home");
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);
    const host_env: HostEnv = .{ .home = try std.fmt.allocPrint(a, "{s}/home", .{work_abs}), .io = io };
    try system_roots.rescan(gpa, io, std.Io.Clock.real.now(io));
    defer system_roots.deinit(gpa);

    const keys_rel = work ++ "/keys";
    try prepareKeys(a, io, tls_fixtures, keys_rel);
    const keys_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, keys_rel, a);

    const port, const id = try startTlsServer(a, io, env, certs_abs, null);
    defer Server.kill(gpa, io, env, id);
    const hba_file = try adminQuery(a, io, port, "SHOW hba_file");

    var n: usize = 0;
    var mismatches: usize = 0;
    for (tls_variants) |v| {
        const hba = try std.fmt.allocPrint(a, "local all all trust\nhost postgres postgres 127.0.0.1/32 trust\n{s}\n", .{v.hba});
        gpa.free(try run(gpa, io, env, &.{ "podman", "exec", id, "sh", "-c", try std.fmt.allocPrint(a, "printf '%s' '{s}' > {s}", .{ hba, hba_file }) }));
        gpa.free(try adminQuery(gpa, io, port, if (v.ssl) "ALTER SYSTEM SET ssl = on" else "ALTER SYSTEM SET ssl = off"));
        gpa.free(try adminQuery(gpa, io, port, if (v.ca_file) "ALTER SYSTEM SET ssl_ca_file = '/tmp/certs/ca.pem'" else "ALTER SYSTEM SET ssl_ca_file = ''"));
        // The certificate this variant presents, taken with the reload below.
        gpa.free(try run(gpa, io, env, &.{
            "podman",                                                                                                                                                                                                                           "exec", id, "sh", "-c",
            try std.fmt.allocPrint(a, "cp /tmp/certs/{s}.pem /tmp/certs/current.pem && cp /tmp/certs/{s}.key /tmp/certs/current.key && chown postgres:postgres /tmp/certs/current.* && chmod 600 /tmp/certs/current.key", .{ v.cert, v.cert }),
        }));
        try reloadAndWait(gpa, io, port, try std.fmt.allocPrint(a, "%m [%p] tls-{s} ", .{v.name}));

        var cases: std.ArrayList([]const u8) = .empty;
        // The sslmode × root × host × negotiation grid on the servers without
        // a CA file (the client-certificate servers get their own grid).
        if (!v.ca_file and !v.scram_cases) for (tls_modes) |mode| for (tls_roots) |root| for (tls_hosts) |host| for (tls_negotiations) |neg| {
            try cases.append(a, try std.fmt.allocPrint(a, "{s} sslmode={s} {s} {s}", .{ host, mode, root, neg }));
        };
        if (std.mem.eql(u8, v.name, "any")) {
            try cases.appendSlice(a, &tls_extra);
            for (tls_crl_modes) |mode| for (tls_crl) |crl| {
                try cases.append(a, try std.fmt.allocPrint(a, "host=localhost {s} sslrootcert={{R}}/ca.pem {s}", .{ mode, crl }));
            };
        }
        if (v.scram_cases) for (tls_scram_modes) |mode| for (tls_channel_binding) |cb| for (tls_scram_passwords) |pw| {
            try cases.append(a, try std.fmt.allocPrint(a, "host=localhost {s} {s} {s}", .{ mode, cb, pw }));
        };
        if (v.client_cases) for (tls_cert_sslmodes) |mode| for (tls_cert_modes) |cm| for (tls_client_certs) |cc| {
            try cases.append(a, try std.fmt.allocPrint(a, "host=localhost {s} {s} {s}", .{ mode, cm, cc }));
        };

        var inputs: std.Io.Writer.Allocating = .init(a);
        for (cases.items) |cs| {
            const ci = try std.fmt.allocPrint(a, "{s} port={d} user=postgres dbname=template1 connect_timeout=10", .{ try expandRoot(a, cs, "/certs", "/keys"), port });
            try inputs.writer.print("{x}\n", .{ci});
        }
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/in.hex", .data = inputs.written() });
        const out = try run(a, io, env, &.{
            "podman",  "run",          "--rm", "--network",                                              "host", "--security-opt",                                       "label=disable", "--entrypoint",                                         "/pgoracle",
            "-v",      oracle_mount,   "-v",   try std.fmt.allocPrint(a, "{s}:/certs:ro", .{certs_abs}), "-v",   try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), "-v",            try std.fmt.allocPrint(a, "{s}:/keys:ro", .{keys_abs}), image,
            "connect", "/work/in.hex",
        });
        var lines = std.mem.splitScalar(u8, out, '\n');
        for (cases.items) |cs| {
            const line = lines.next() orelse return error.OracleShort;
            const libpq_verdict = if (std.mem.indexOfScalar(u8, line, '\t')) |t| (if (std.mem.startsWith(u8, line, "OK")) line else line[0..t]) else line;
            const ci = try std.fmt.allocPrint(a, "{s} port={d} user=postgres dbname=template1 connect_timeout=10", .{ try expandRoot(a, cs, certs_abs, keys_abs), port });
            const ours = try oursConnect(gpa, io, host_env.environment(), ci);
            const ours_verdict = if (std.mem.startsWith(u8, ours, "OK")) ours else "ERR";
            try recorded.print("{s}\t{x}\t{s}\n", .{ v.name, cs, libpq_verdict });
            n += 1;
            if (!std.mem.eql(u8, libpq_verdict, ours_verdict)) {
                mismatches += 1;
                const msg_hex = if (std.mem.startsWith(u8, line, "ERR\t")) line[4..] else "";
                const msg = try a.alloc(u8, msg_hex.len / 2);
                _ = std.fmt.hexToBytes(msg, msg_hex) catch {};
                std.debug.print("FAIL: tls [{s}] {s}: libpq {s} ({s}), ours {s}\n", .{ v.name, cs, libpq_verdict, std.mem.trim(u8, msg, "\n"), ours });
            }
        }
    }

    // sslkeylogfile: one TLS 1.3 connection each; both files must hold the
    // same NSS key-log labels, a line per secret. On the first variant's
    // server again (the last one has ssl off).
    {
        gpa.free(try run(gpa, io, env, &.{ "podman", "exec", id, "sh", "-c", try std.fmt.allocPrint(a, "printf '%s' 'local all all trust\nhost postgres postgres 127.0.0.1/32 trust\nhost all all 127.0.0.1/32 trust\n' > {s}", .{hba_file}) }));
        gpa.free(try adminQuery(gpa, io, port, "ALTER SYSTEM SET ssl = on"));
        gpa.free(try adminQuery(gpa, io, port, "ALTER SYSTEM SET ssl_ca_file = ''"));
        try reloadAndWait(gpa, io, port, "%m [%p] tls-keylog ");
        const log_rel = work ++ "/keylog";
        try std.Io.Dir.cwd().createDirPath(io, log_rel);
        const log_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, log_rel, a);
        for ([_][]const u8{ "libpq.keys", "ours.keys" }) |f| std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/{s}", .{ log_rel, f })) catch {};
        const tmpl = "host=localhost sslmode=verify-full sslrootcert={s}/ca.pem port={d} user=postgres dbname=template1 sslkeylogfile={s}";
        const theirs = try std.fmt.allocPrint(a, tmpl, .{ "/certs", port, "/log/libpq.keys" });
        const in_hex = try std.fmt.allocPrint(a, "{x}\n", .{theirs});
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/in.hex", .data = in_hex });
        const out = try run(a, io, env, &.{
            "podman",  "run",          "--rm", "--network",                                              "host", "--security-opt",                                       "label=disable", "--entrypoint",                                    "/pgoracle",
            "-v",      oracle_mount,   "-v",   try std.fmt.allocPrint(a, "{s}:/certs:ro", .{certs_abs}), "-v",   try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), "-v",            try std.fmt.allocPrint(a, "{s}:/log", .{log_abs}), image,
            "connect", "/work/in.hex",
        });
        const ours_ci = try std.fmt.allocPrint(a, tmpl, .{ certs_abs, port, try std.fmt.allocPrint(a, "{s}/ours.keys", .{log_abs}) });
        const ours = try oursConnect(gpa, io, host_env.environment(), ours_ci);
        n += 1;
        // The labels, sorted. OpenSSL also logs EXPORTER_SECRET, which
        // tlsclient, like Go's crypto/tls, does not: it decrypts nothing.
        const labels = struct {
            fn of(al: std.mem.Allocator, text: []const u8) ![]const u8 {
                var names: std.ArrayList([]const u8) = .empty;
                var it = std.mem.splitScalar(u8, text, '\n');
                while (it.next()) |line| if (std.mem.indexOfScalar(u8, line, ' ')) |sp| {
                    if (!std.mem.eql(u8, line[0..sp], "EXPORTER_SECRET")) try names.append(al, line[0..sp]);
                };
                std.mem.sort([]const u8, names.items, {}, struct {
                    fn lt(_: void, x: []const u8, y: []const u8) bool {
                        return std.mem.lessThan(u8, x, y);
                    }
                }.lt);
                var list: std.ArrayList(u8) = .empty;
                for (names.items) |nm| {
                    try list.appendSlice(al, nm);
                    try list.append(al, ',');
                }
                return list.items;
            }
        };
        const theirs_log = std.Io.Dir.cwd().readFileAlloc(io, log_rel ++ "/libpq.keys", a, .limited(1 << 16)) catch "";
        const ours_log = std.Io.Dir.cwd().readFileAlloc(io, log_rel ++ "/ours.keys", a, .limited(1 << 16)) catch "";
        const tl = try labels.of(a, theirs_log);
        const ol = try labels.of(a, ours_log);
        try recorded.print("keylog\t{x}\t{s}\n", .{ "sslkeylogfile", tl });
        // Cancel over TLS (verify-full, protocol 3.2).
        n += 1;
        const tls_info = try std.fmt.allocPrint(a, "host=localhost port={d} user=postgres dbname=template1 sslmode=verify-full sslrootcert={s}/ca.pem max_protocol_version=3.2", .{ port, certs_abs });
        if (!try cancelCheck(gpa, io, host_env.environment(), tls_info, "tls")) mismatches += 1;
        n += 1;
        if (!try waitCheck(gpa, io, host_env.environment(), tls_info, "tls")) mismatches += 1;
        if (!std.mem.startsWith(u8, out, "OK") or !std.mem.startsWith(u8, ours, "OK") or tl.len == 0 or !std.mem.eql(u8, tl, ol)) {
            mismatches += 1;
            std.debug.print("FAIL: sslkeylogfile: libpq {s} [{s}], ours {s} [{s}]\n", .{ std.mem.trim(u8, out, "\n"), tl, ours, ol });
        }
    }
    return .{ n, mismatches };
}

fn hostNameDifferential(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const certs_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, tls_fixtures, a);
    const work = work_dir ++ "/tls";
    try std.Io.Dir.cwd().createDirPath(io, work);
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);

    const port, const id = try startTlsServer(a, io, env, certs_abs, null);
    defer Server.kill(gpa, io, env, id);

    var n: usize = 0;
    var mismatches: usize = 0;
    for (name_fixtures) |fx| {
        // Present this leaf: copy it over current.*, reload, and wait until a new
        // session sees the log_line_prefix changed in the same reload.
        gpa.free(try run(gpa, io, env, &.{
            "podman",                                                                                                                                                                                                                   "exec", id, "sh", "-c",
            try std.fmt.allocPrint(a, "cp /tmp/certs/{s}.pem /tmp/certs/current.pem && cp /tmp/certs/{s}.key /tmp/certs/current.key && chown postgres:postgres /tmp/certs/current.* && chmod 600 /tmp/certs/current.key", .{ fx, fx }),
        }));
        const marker = try std.fmt.allocPrint(a, "%m [%p] {s} ", .{fx});
        gpa.free(try adminQuery(gpa, io, port, try std.fmt.allocPrint(a, "ALTER SYSTEM SET log_line_prefix = '{s}'", .{marker})));
        gpa.free(try adminQuery(gpa, io, port, "SELECT pg_reload_conf()"));
        var seen = false;
        for (0..100) |_| {
            const v = try adminQuery(gpa, io, port, "SHOW log_line_prefix");
            defer gpa.free(v);
            if (std.mem.eql(u8, v, marker)) {
                seen = true;
                break;
            }
            try io.sleep(.fromMilliseconds(100), .awake);
        }
        if (!seen) return error.CertificateNotReloaded;

        var inputs: std.Io.Writer.Allocating = .init(a);
        for (name_hosts) |h| {
            const ci = try std.fmt.allocPrint(a, "host='{s}' hostaddr=127.0.0.1 port={d} sslmode=verify-full sslrootcert=/certs/ca.pem user=postgres dbname=postgres connect_timeout=10", .{ h, port });
            try inputs.writer.print("{x}\n", .{ci});
        }
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/in.hex", .data = inputs.written() });
        const out = try run(a, io, env, &.{
            "podman", "run",        "--rm", "--network",                                              "host", "--security-opt",                                       "label=disable", "--entrypoint", "/pgoracle",
            "-v",     oracle_mount, "-v",   try std.fmt.allocPrint(a, "{s}:/certs:ro", .{certs_abs}), "-v",   try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image,           "connect",      "/work/in.hex",
        });
        const der = try std.Io.Dir.cwd().readFileAlloc(io, try std.fmt.allocPrint(a, "{s}/{s}.der", .{ tls_fixtures, fx }), a, .limited(1 << 16));
        var lines = std.mem.splitScalar(u8, out, '\n');
        for (name_hosts) |h| {
            const line = lines.next() orelse return error.OracleShort;
            const libpq_ok = std.mem.startsWith(u8, line, "OK");
            const ours_ok = if (pg.tlsname.verify(der, h)) |_| true else |_| false;
            try recorded.print("{s}\t{x}\t{s}\n", .{ fx, h, if (libpq_ok) "OK" else "ERR" });
            n += 1;
            if (libpq_ok != ours_ok) {
                mismatches += 1;
                const msg_hex = if (std.mem.indexOfScalar(u8, line, '\t')) |t| line[t + 1 ..] else "";
                const msg = try a.alloc(u8, msg_hex.len / 2);
                _ = std.fmt.hexToBytes(msg, msg_hex) catch {};
                std.debug.print("FAIL: verify-full {s} host {s}: libpq {s}, ours {s} ({s})\n", .{ fx, h, if (libpq_ok) "OK" else "ERR", if (ours_ok) "OK" else "ERR", std.mem.trim(u8, msg, "\n") });
            }
        }
    }
    return .{ n, mismatches };
}

// ── the query differential ──────────────────────────────────────────────────

/// The script, one operation per line (`query_script.zig`). `{C}` is the
/// connection string.
fn queryScript(a: std.mem.Allocator, ci: []const u8) ![]u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    const S = struct {
        w: *std.Io.Writer,
        fn c(self: @This(), info: []const u8) !void {
            try self.w.print("C\t{x}\n", .{info});
        }
        fn q(self: @This(), sql: []const u8) !void {
            try self.w.print("Q\t{x}\n", .{sql});
        }
        fn x(self: @This(), sql: []const u8, types: []const u8, values: []const ?[]const u8, formats: []const u8, rf: u8) !void {
            try self.sendX("", sql, types, values, formats, rf);
        }
        /// PQsendQueryParams.
        fn sx(self: @This(), sql: []const u8, types: []const u8, values: []const ?[]const u8, formats: []const u8, rf: u8) !void {
            try self.sendX("S", sql, types, values, formats, rf);
        }
        fn sendX(self: @This(), prefix: []const u8, sql: []const u8, types: []const u8, values: []const ?[]const u8, formats: []const u8, rf: u8) !void {
            try self.w.print("{s}X\t{x}\t{s}\t", .{ prefix, sql, types });
            try vals(self.w, values);
            try self.w.print("\t{s}\t{d}\n", .{ formats, rf });
        }
        fn p(self: @This(), name: []const u8, sql: []const u8, types: []const u8) !void {
            try self.w.print("P\t{x}\t{x}\t{s}\n", .{ name, sql, types });
        }
        fn e(self: @This(), name: []const u8, values: []const ?[]const u8, formats: []const u8, rf: u8) !void {
            try self.sendE("", name, values, formats, rf);
        }
        /// PQsendQueryPrepared.
        fn se(self: @This(), name: []const u8, values: []const ?[]const u8, formats: []const u8, rf: u8) !void {
            try self.sendE("S", name, values, formats, rf);
        }
        fn sendE(self: @This(), prefix: []const u8, name: []const u8, values: []const ?[]const u8, formats: []const u8, rf: u8) !void {
            try self.w.print("{s}E\t{x}\t", .{ prefix, name });
            try vals(self.w, values);
            try self.w.print("\t{s}\t{d}\n", .{ formats, rf });
        }
        fn op(self: @This(), kind: []const u8, name: []const u8) !void {
            try self.w.print("{s}\t{x}\n", .{ kind, name });
        }
        /// PQsendQuery.
        fn sq(self: @This(), sql: []const u8) !void {
            try self.w.print("SQ\t{x}\n", .{sql});
        }
        /// PQsendPrepare.
        fn sp(self: @This(), name: []const u8, sql: []const u8, types: []const u8) !void {
            try self.w.print("SP\t{x}\t{x}\t{s}\n", .{ name, sql, types });
        }
        /// An operation without arguments (G, PE, PX, PS, PSS, PF, FL),
        /// `n` times.
        fn k(self: @This(), kind: []const u8, n: usize) !void {
            for (0..n) |_| try self.w.print("{s}\n", .{kind});
        }
        fn vals(w2: *std.Io.Writer, values: []const ?[]const u8) !void {
            if (values.len == 0) return w2.writeAll("-");
            for (values, 0..) |v, i| {
                if (i != 0) try w2.writeByte(',');
                if (v) |b| try w2.print("{x}", .{b}) else try w2.writeByte('~');
            }
        }
    };
    const s: S = .{ .w = &w.writer };
    try s.c(ci);
    // The simple protocol.
    try s.q("SELECT 1 AS one, 'x'::text AS t, NULL::int AS n");
    try s.q("");
    try s.q("  ;  ");
    try s.q("SELECT 1; SELECT 2 AS two");
    try s.q("SELECT 1/0");
    try s.q("SELECT 1; SELECT 1/0; SELECT 3");
    try s.q("SELECT 'x'::int");
    try s.q("SELECT * FROM no_such_table");
    try s.q("SELEC 1");
    try s.q("DROP TABLE IF EXISTS pgq_t, pgq_u");
    try s.q("CREATE TABLE pgq_t (a int, b text, c bytea)");
    try s.q("CREATE TABLE pgq_u (a int PRIMARY KEY)");
    try s.q("INSERT INTO pgq_t VALUES (1, 'a', '\\x00ff'), (2, NULL, NULL)");
    try s.q("INSERT INTO pgq_u VALUES (1), (1)");
    try s.q("INSERT INTO pgq_t (a) VALUES ('q')");
    try s.q("UPDATE pgq_t SET b = 'z' WHERE a = 2");
    try s.q("SELECT * FROM pgq_t ORDER BY a");
    try s.q("SELECT a FROM pgq_t WHERE false");
    try s.q("DELETE FROM pgq_t WHERE a = 1");
    try s.q("VALUES (1), (2)");
    try s.q("SELECT 'a' AS \"Mixed\", 2 AS \"x\"\"y\", 3");
    try s.q("SELECT E'\\\\x00'::bytea, 'ünï'::text, 1.5::numeric(4,2), '2026-11-30'::date, true, NULL");
    try s.q("SELECT generate_series(1, 500)");
    try s.q("SELECT repeat('x', 300000)");
    try s.q("SELECT pg_sleep(0)");
    try s.q("BEGIN");
    try s.q("SELECT 1/0");
    try s.q("SELECT 1");
    try s.q("ROLLBACK");
    try s.q("DO $$BEGIN RAISE NOTICE 'hello'; RAISE WARNING 'careful' USING HINT = 'h', DETAIL = 'd'; END$$");
    try s.q("LISTEN pgq_ch; NOTIFY pgq_ch, 'payload'; NOTIFY pgq_ch");
    try s.q("UNLISTEN *");
    try s.q("SET application_name = 'pgq-x'");
    try s.q("SET DateStyle = 'German, DMY'");
    try s.q("SELECT '2026-11-30'::date");
    try s.q("RESET DateStyle");
    // The extended protocol.
    try s.x("SELECT $1::int + $2", "23,23", &.{ "1", "2" }, "-", 0);
    try s.x("SELECT $1::bytea", "-", &.{"\x00\xff\x01"}, "1", 1);
    try s.x("SELECT $1", "-", &.{"x"}, "-", 0);
    try s.x("SELECT $1::int", "-", &.{null}, "-", 0);
    try s.x("SELECT 1; SELECT 2", "-", &.{}, "-", 0);
    try s.x("SELECT * FROM pgq_t WHERE a = $1", "23", &.{"2"}, "-", 0);
    try s.x("SELECT $1, $2", "-", &.{"1"}, "-", 0);
    try s.x("SELECT 1::int8, 'abc'::text, 1.5::float8", "-", &.{}, "-", 1);
    try s.x("", "-", &.{}, "-", 0);
    try s.x("INSERT INTO pgq_t VALUES ($1, $2, $3)", "23,25,17", &.{ "7", null, "\\x01" }, "-", 0);
    try s.x("SELECT $1::int", "-", &.{"\x00\x00\x00\x2a"}, "1", 0);
    try s.x("SELECT $1::int", "-", &.{"\x00\x2a"}, "1", 0);
    try s.p("s1", "SELECT $1::int * 2 AS doubled", "23");
    try s.e("s1", &.{"21"}, "-", 0);
    try s.e("s1", &.{"21"}, "-", 1);
    try s.op("DS", "s1");
    try s.p("s1", "SELECT 1", "-");
    try s.op("CS", "s1");
    try s.e("s1", &.{"21"}, "-", 0);
    try s.op("DS", "nope");
    try s.p("s2", "INSERT INTO pgq_t (a, b) VALUES ($1, $2)", "-");
    try s.op("DS", "s2");
    try s.e("s2", &.{ "9", "nine" }, "-", 0);
    try s.p("", "SELECT $1::text || 'y'", "-");
    try s.e("", &.{"x"}, "-", 0);
    try s.q("BEGIN");
    try s.q("DECLARE pgq_c CURSOR FOR SELECT 1 AS a, 'b'::text AS b");
    try s.op("DP", "pgq_c");
    try s.op("CP", "pgq_c");
    try s.op("DP", "pgq_c");
    try s.q("COMMIT");
    try s.q("DROP TABLE pgq_t, pgq_u");
    try asyncScript(s);
    try rowModeScript(s);
    try errorTextScript(s);
    // A FATAL error ends the connection behind its result.
    try s.c(ci);
    try s.q("SELECT pg_terminate_backend(pg_backend_pid())");
    // COPY pauses the connection (the COPY calls come in phase 2): last.
    try s.c(ci);
    try s.q("COPY (SELECT 1, 2) TO STDOUT");
    return w.written();
}

/// Single-row and chunked mode (PQsetSingleRowMode, PQsetChunkedRowsMode):
/// the partial results, the empty result at each command's end, when the
/// mode may be set and when not, an error among the rows, a pipeline.
fn rowModeScript(s: anytype) !void {
    // Single rows, then the empty TUPLES_OK, then the end.
    try s.sq("SELECT n, 'r' || n AS t FROM generate_series(1, 3) n");
    try s.w.writeAll("W\t200\n");
    try s.k("RS", 1);
    try s.k("G", 5);
    // Chunks of two over the extended protocol: 2, 2, 1, then TUPLES_OK.
    try s.sx("SELECT n FROM generate_series(1, 5) n", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("RC\t2", 1);
    try s.k("G", 5);
    // A chunk size that divides the rows: no short chunk at the end.
    try s.sx("SELECT n FROM generate_series(1, 4) n", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("RC\t2", 1);
    try s.k("G", 4);
    // Refused: no size, a negative size, nothing sent, a result already
    // taken, a prepare.
    try s.sq("SELECT 1");
    try s.w.writeAll("W\t200\n");
    try s.k("RC\t0", 1);
    try s.k("RC\t-1", 1);
    try s.k("G", 2);
    try s.k("RS", 1);
    try s.sq("SELECT 1; SELECT 2");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 1);
    try s.k("RS", 1);
    try s.k("G", 2);
    try s.sp("rm1", "SELECT $1::int", "-");
    try s.w.writeAll("W\t200\n");
    try s.k("RS", 1);
    try s.k("G", 2);
    try s.se("rm1", &.{"7"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("RS", 1);
    try s.k("G", 3);
    // Several statements in one query: the mode holds for all of them.
    try s.sq("SELECT 1 AS a; SELECT 2, 3; SELECT 'x' WHERE false; SET search_path = public");
    try s.w.writeAll("W\t200\n");
    try s.k("RS", 1);
    try s.k("G", 7);
    // An error among the rows: the chunks before it, then the error.
    try s.sq("SELECT 10 / (3 - n) FROM generate_series(1, 5) n");
    try s.w.writeAll("W\t200\n");
    try s.k("RC\t2", 1);
    try s.k("G", 4);
    try s.sq("SELECT 10 / (4 - n) FROM generate_series(1, 5) n");
    try s.w.writeAll("W\t200\n");
    try s.k("RC\t2", 1);
    try s.k("G", 4);
    // The mode is per query: the next one is whole again.
    try s.sq("SELECT generate_series(1, 2)");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    // In a pipeline, set for the command whose results come next.
    try s.k("PE", 1);
    try s.sx("SELECT n FROM generate_series(1, 3) n", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("RS", 1);
    try s.sx("SELECT n FROM generate_series(1, 3) n", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 5);
    try s.k("RC\t2", 1);
    try s.k("G", 5);
    try s.k("PX", 1);
}

/// Error and notice texts (PQresultErrorMessage, PQresultVerboseErrorMessage,
/// PQerrorMessage) under each verbosity and context setting.
/// Per multibyte client encoding: a few characters the server converts (by
/// the encodings' published code charts): kanji, kana (Shift JIS one byte,
/// EUC-JP after SS2), JIS X 0212 after SS3, CNS plane 2 after SS2 (EUC-TW),
/// a GB18030 four-byte character (U+00A5), Hangul (EUC-KR/UHC/JOHAB), and
/// a GBK/UHC extension character.
const cursor_samples = [_][2][]const u8{
    .{ "EUC_JP", "\xc6\xfc\xcb\xdc\x8e\xb1\x8f\xb0\xa1" },
    .{ "EUC_JIS_2004", "\xc6\xfc\xcb\xdc\x8e\xb1" },
    .{ "SJIS", "\x93\xfa\x96\x7b\xb1" },
    .{ "SHIFT_JIS_2004", "\x93\xfa\x96\x7b\xb1" },
    .{ "EUC_CN", "\xd6\xd0\xce\xc4" },
    .{ "EUC_KR", "\xc7\xd1\xb1\xdb" },
    .{ "EUC_TW", "\xc4\xe3\x8e\xa2\xa1\xa1" },
    .{ "BIG5", "\xa4\xa4\xa4\xe5" },
    .{ "GBK", "\xd6\xd0\xce\xc4\x81\x40" },
    .{ "UHC", "\xc7\xd1\xb1\xdb\x81\x41" },
    .{ "GB18030", "\xd6\xd0\x81\x30\x84\x36" },
    .{ "JOHAB", "\x88\x61\x88\x62" },
};

fn comptimeRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    return comptime blk: {
        var out: [s.len * n]u8 = undefined;
        for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
        const final = out;
        break :blk &final;
    };
}

fn errorTextScript(s: anytype) !void {
    const wide_line = "SELECT '" ++ "\u{4e2d}\u{6587}" ++ "' FRM t";
    const long_tail: [80]u8 = @splat('a');
    try s.q("DROP TABLE IF EXISTS pgq_e");
    try s.q("CREATE TABLE pgq_e (a int CONSTRAINT pgq_e_a UNIQUE, b int CHECK (b > 0))");
    for ([_][2]u8{ .{ 1, 1 }, .{ 0, 1 }, .{ 2, 2 }, .{ 3, 1 }, .{ 1, 0 }, .{ 2, 0 }, .{ 0, 2 } }) |v| {
        try s.w.print("V\t{d}\t{d}\n", .{ v[0], v[1] });
        try s.q("SELECT 1 FRM t");
        try s.q("SELECT 1,\r\n  2,\n\t3 FRM t");
        try s.q("SELECT 'é', 'ü', x FROM (SELECT 1) AS q");
        try s.q(wide_line);
        try s.q("SELECT 1/0");
        try s.q("INSERT INTO pgq_e VALUES (1, 1), (1, 1)");
        try s.q("INSERT INTO pgq_e VALUES (2, -1)");
        try s.q("DO $$BEGIN PERFORM 1 FROM nope; END$$");
        try s.q("DO $$BEGIN RAISE NOTICE 'n' USING HINT = 'h'; RAISE EXCEPTION 'boom' USING DETAIL = 'd', HINT = 'hh'; END$$");
        try s.x("SELECT $1::int FRM t", "-", &.{"1"}, "-", 0);
        try s.p("pgq_bad", "SELECT 1 FRM t", "-");
    }
    try s.w.writeAll("V\t1\t1\n");
    // Long lines cut on the right, and on both sides.
    try s.q("SELECT nope1, " ++ long_tail);
    try s.q("SELECT " ++ long_tail ++ ", nope2 FROM (SELECT 1) AS q, " ++ long_tail ++ " AS b");
    try s.q("SELECT " ++ long_tail ++ " " ++ long_tail ++ " FRM t");
    // A position past a line break that ends the query, and on line 1 of many.
    try s.q("SELECT\n1 FRM\n");
    try s.q("SELECT x\nFROM (SELECT 1) AS q\n-- c\n");
    // A single-byte client encoding counts bytes.
    try s.q("SET client_encoding = 'LATIN1'");
    try s.q("SELECT '\xe9\xe9', y FROM (SELECT 1) AS q");
    // The multibyte client encodings count characters by their first bytes
    // and give East Asian ones two columns (half-width kana one): a short
    // line, and one cut around the cursor.
    inline for (cursor_samples) |cs| {
        try s.q("SET client_encoding = '" ++ cs[0] ++ "'");
        try s.q("SELECT '" ++ cs[1] ++ "', y FROM (SELECT 1) AS q");
        try s.q("SELECT '" ++ comptimeRepeat(cs[1], 6) ++ "', y, '" ++ comptimeRepeat(cs[1], 6) ++ "' FROM (SELECT 1) AS q");
    }
    try s.q("RESET client_encoding");
    // Asynchronous and pipelined errors carry their texts too.
    try s.sq("SELECT 1; SELECT 1 FRM t");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 3);
    try s.k("PE", 1);
    try s.sx("SELECT 1 FRM t", "-", &.{}, "-", 0);
    try s.sx("SELECT 2", "-", &.{}, "-", 0);
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 5);
    try s.k("PX", 1);
    // An error outside pipeline mode, then a sync alone: its result carries
    // that error's text (a sync does not start a command cycle).
    try s.q("SELECT 1/0");
    try s.k("PE", 1);
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.k("PX", 1);
    try s.q("DROP TABLE pgq_e");
}

/// PQsend… with PQgetResult, and pipeline mode.
fn asyncScript(s: anytype) !void {
    // Results one at a time, then nulls.
    try s.k("G", 1);
    try s.sq("SELECT 1 AS a; SELECT 2 AS b; SET application_name = 'pgq-a'");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 5);
    // One command at a time outside pipeline mode.
    try s.sq("SELECT 1");
    try s.w.writeAll("W\t200\n");
    try s.sq("SELECT 2");
    try s.w.writeAll("W\t200\n");
    try s.sx("SELECT 3", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PE", 1);
    try s.k("PX", 1);
    try s.k("G", 3);
    try s.sq("SELECT 1; SELECT 1/0; SELECT 3");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 4);
    // PQexec drops the results not taken.
    try s.sq("SELECT 'dropped'; SELECT 'dropped too'");
    try s.w.writeAll("W\t200\n");
    try s.q("SELECT 'exec'");
    try s.k("G", 1);
    try s.sq("SELECT 'half taken'; SELECT 'not taken'");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 1);
    try s.q("SELECT 'exec again'");
    try s.sq("DO $$BEGIN RAISE NOTICE 'async notice'; END$$; LISTEN pgq_a; NOTIFY pgq_a, 'async'");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 4);
    try s.q("UNLISTEN *");
    // The extended calls, sent.
    try s.sx("SELECT $1::int * 3 AS t", "-", &.{"5"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.sp("as1", "SELECT $1::text || '!' AS bang", "25");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.se("as1", &.{"x"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.op("SDS", "as1");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.op("SCS", "as1");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.op("SDS", "as1");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.q("BEGIN");
    try s.q("DECLARE pgq_ac CURSOR FOR SELECT 1 AS one");
    try s.op("SDP", "pgq_ac");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.op("SCP", "pgq_ac");
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.q("COMMIT");
    try s.sx("SELECT 1; SELECT 2", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.sx("", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    // A pipeline: one result and a null per command, no null after a sync.
    try s.q("DROP TABLE IF EXISTS pgq_p");
    try s.k("PE", 2);
    try s.sq("SELECT 'simple is refused'");
    try s.w.writeAll("W\t200\n");
    try s.q("SELECT 'exec is refused'");
    try s.sx("CREATE TABLE pgq_p (a int UNIQUE DEFERRABLE INITIALLY DEFERRED)", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("INSERT INTO pgq_p VALUES ($1)", "-", &.{"1"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sp("ps1", "SELECT a FROM pgq_p WHERE a = $1", "23");
    try s.w.writeAll("W\t200\n");
    try s.se("ps1", &.{"1"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.op("SDS", "ps1");
    try s.w.writeAll("W\t200\n");
    try s.k("PX", 1);
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 12);
    try s.k("PX", 1);
    // An error aborts the commands up to the sync point; the next pipeline
    // recovers.
    try s.k("PE", 1);
    try s.sx("SELECT 1", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("SELECT 1/0", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("SELECT 2", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sp("ps2", "SELECT 3", "-");
    try s.w.writeAll("W\t200\n");
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.sx("SELECT 4", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PSS", 1);
    try s.k("FL", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 14);
    try s.k("PX", 1);
    // A deferred constraint fails at the sync point (the implicit commit).
    try s.k("PE", 1);
    try s.sx("INSERT INTO pgq_p VALUES ($1)", "-", &.{"2"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("INSERT INTO pgq_p VALUES ($1)", "-", &.{"2"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 6);
    // A command sent into an aborted pipeline whose results are all taken.
    try s.sx("SELECT 'before'", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("SELECT 1/0", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PF", 1);
    try s.k("FL", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 4);
    try s.sx("SELECT 'after the error'", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 2);
    // An explicit transaction across a pipeline, failed and rolled back.
    try s.q("SELECT 'still in pipeline mode'");
    try s.sx("BEGIN", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("INSERT INTO pgq_p VALUES ($1)", "-", &.{"9"}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("SELECT 1/0", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.sx("COMMIT", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 9);
    try s.sx("ROLLBACK", "-", &.{}, "-", 0);
    try s.w.writeAll("W\t200\n");
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("G", 4);
    try s.k("PX", 2);
    try s.q("SELECT count(*) FROM pgq_p");
    // Outside pipeline mode a sync point is refused, a flush request is not.
    try s.k("PS", 1);
    try s.w.writeAll("W\t200\n");
    try s.k("PSS", 1);
    try s.k("PF", 1);
    try s.k("G", 1);
    try s.sq("SELECT 'busy'");
    try s.w.writeAll("W\t200\n");
    try s.k("PX", 1);
    try s.k("PF", 1);
    try s.k("G", 2);
    try s.q("DROP TABLE pgq_p");
    try copyScript(s);
    try loScript(s);
    try traceScript(s);
    try passwordScript(s);
}

/// COPY through libpq's calls: IN (data, the end, CopyFail with a message,
/// a bad row, through the extended protocol, ended by the next PQexec), OUT
/// (text and binary, read synchronously and asynchronously, left to the
/// next PQexec), and the calls outside a COPY.
/// PQencryptPasswordConn and PQchangePassword: MD5 exactly, SCRAM by its
/// shape (the salt is random), the algorithm from the server, the
/// iteration count it reports, the errors; what the server then stores.
fn passwordScript(s: anytype) !void {
    const w = s.w;
    const ep = struct {
        fn f(ww: anytype, pw: []const u8, user: []const u8, alg: ?[]const u8) !void {
            try ww.print("EP\t{x}\t{x}\t", .{ pw, user });
            if (alg) |x| try ww.print("{x}\n", .{x}) else try ww.writeAll("-\n");
        }
    }.f;
    try ep(w, "s3cret", "alice", "md5");
    try ep(w, "s3cret", "alice", "on");
    try ep(w, "s3cret", "alice", "off");
    try ep(w, "", "", "md5");
    try ep(w, "pässwörd", "Bob \"B\"", "md5");
    try ep(w, "s3cret", "alice", "scram-sha-256");
    try ep(w, "s3cret", "alice", "SCRAM-SHA-256"); // case matters
    try ep(w, "s3cret", "alice", "plain");
    try ep(w, "s3cret", "alice", null); // the server's: scram-sha-256
    try s.q("SET password_encryption = 'md5'");
    try ep(w, "s3cret", "alice", null);
    try s.q("SET password_encryption = 'scram-sha-256'");
    try s.q("SET scram_iterations = 1000");
    try ep(w, "s3cret", "alice", null);
    try s.q("RESET scram_iterations");
    try s.q("BEGIN");
    try s.q("SELECT 1/0");
    try ep(w, "s3cret", "alice", null); // the SHOW fails in an aborted transaction
    try s.q("ROLLBACK");
    try s.q("DROP ROLE IF EXISTS \"pgq pw\"");
    try s.q("CREATE ROLE \"pgq pw\" LOGIN");
    try w.print("CPW\t{x}\t{x}\n", .{ "pgq pw", "n3w'pw" });
    try s.q("SELECT left(rolpassword, 19), length(rolpassword) FROM pg_authid WHERE rolname = 'pgq pw'");
    try s.q("SET password_encryption = 'md5'");
    try w.print("CPW\t{x}\t{x}\n", .{ "pgq pw", "n3w'pw" });
    try s.q("SELECT rolpassword FROM pg_authid WHERE rolname = 'pgq pw'");
    try s.q("RESET password_encryption");
    try w.print("CPW\t{x}\t{x}\n", .{ "no such role", "x" });
    try s.q("DROP ROLE \"pgq pw\"");
}

/// PQtrace around a few of every kind of exchange (regress mode and no
/// timestamps, so the text is the same run to run; a run without regress
/// mode where nothing varies).
fn traceScript(s: anytype) !void {
    const w = s.w;
    try w.writeAll("TR\t1\n");
    try s.q("SELECT 1 AS one, 'x\x01y'::text AS t, NULL AS n");
    try w.writeAll("TU\n");
    try w.writeAll("TR\t3\n");
    try s.q("CREATE TEMP TABLE pgq_tr (a int, b bytea)");
    try s.x("INSERT INTO pgq_tr VALUES ($1, $2)", "23,17", &.{ "7", "\x00\x01\xff" }, "0,1", 0);
    try s.x("SELECT a, b FROM pgq_tr WHERE a = $1", "-", &.{"7"}, "-", 1);
    try s.q("SELECT 1/0");
    try s.q("DO $$BEGIN RAISE NOTICE 'hello %', 1; END$$");
    try s.p("pgq_tr_s", "SELECT $1::int + 1", "-");
    try s.op("DS", "pgq_tr_s");
    try s.e("pgq_tr_s", &.{"41"}, "-", 0);
    try s.op("CS", "pgq_tr_s");
    try s.q("");
    try s.q("LISTEN pgq_tr_ch; NOTIFY pgq_tr_ch, 'payload'");
    try s.q("COPY (SELECT 1 UNION ALL SELECT 2) TO STDOUT");
    try w.writeAll("W\t200\n");
    try s.k("GD\t0", 3);
    try s.k("G", 2);
    try s.q("COPY pgq_tr (a) FROM STDIN");
    try w.print("PD\t{x}\n", .{"9\n"});
    try w.writeAll("PN\t-\nW\t200\n");
    try s.k("G", 2);
    // No large-object call here: libpq's go over the fast path
    // (FunctionCall), this module's over SQL, so their traces differ by
    // design.
    try s.q("DROP TABLE pgq_tr");
    try w.writeAll("TU\n");
}

/// Large objects through lo_* (libpq: the fast-path interface; here: the
/// SQL functions), with the errors each one leaves in PQerrorMessage.
fn loScript(s: anytype) !void {
    const w = s.w;
    const rw = 0x40000 | 0x20000;
    const big = blk: {
        var b: [20000]u8 = undefined;
        for (&b, 0..) |*x, i| x.* = @truncate(i *% 7 +% i / 251);
        break :blk b;
    };
    try s.q("BEGIN");
    try w.print("LO\tcreate\t424242\t0\t0\t-\n", .{});
    try w.print("LO\topen\t$\t{d}\t0\t-\n", .{rw});
    try w.print("LO\twrite\t@\t0\t0\t{x}\n", .{"hello, large object"});
    try w.writeAll("LO\ttell\t@\t0\t0\nLO\ttell64\t@\t0\t0\n");
    try w.writeAll("LO\tlseek\t@\t7\t0\nLO\tread\t@\t5\t0\n");
    try w.writeAll("LO\tlseek\t@\t-6\t1\nLO\tread\t@\t100\t0\n");
    try w.writeAll("LO\tlseek64\t@\t-3\t2\nLO\tread\t@\t100\t0\nLO\tread\t@\t100\t0\n");
    try w.writeAll("LO\ttruncate\t@\t5\t0\nLO\tlseek\t@\t0\t0\nLO\tread\t@\t100\t0\n");
    try w.writeAll("LO\ttruncate64\t@\t9\t0\nLO\tlseek64\t@\t0\t0\nLO\tread\t@\t0\t0\nLO\tread\t@\t100\t0\n");
    try w.writeAll("LO\tlseek\t@\t-1\t0\n"); // a negative offset: an error
    try s.q("ROLLBACK");
    try s.q("BEGIN");
    try w.print("LO\tcreate\t424242\t0\t0\t-\n", .{});
    try w.print("LO\topen\t$\t{d}\t0\t-\n", .{0x40000});
    try w.writeAll("LO\tclose\t@\t0\t0\n");
    try w.writeAll("LO\tclose\t@\t0\t0\n"); // closed already
    try s.q("ROLLBACK");
    try s.q("BEGIN");
    try w.print("LO\tcreate\t424242\t0\t0\t-\n", .{});
    try w.print("LO\topen\t$\t{d}\t0\t-\n", .{0x40000});
    try w.print("LO\twrite\t@\t0\t0\t{x}\n", .{"read-only"}); // not opened for writing
    try w.writeAll("LO\tread\t@\t5\t0\n"); // the transaction is aborted
    try s.q("ROLLBACK");
    // Outside a transaction a descriptor ends with its statement.
    try w.print("LO\tcreate\t424242\t0\t0\t-\n", .{});
    try w.print("LO\topen\t424242\t{d}\t0\t-\n", .{0x40000});
    try w.writeAll("LO\tread\t@\t5\t0\n");
    try w.writeAll("LO\tunlink\t424242\t0\t0\nLO\tunlink\t424242\t0\t0\n");
    try w.print("LO\topen\t424242\t{d}\t0\t-\n", .{0x40000}); // gone
    try s.q("BEGIN");
    try w.writeAll("LO\tcreat\t0\t0\t0\nLO\tunlink\t$\t0\t0\n");
    try w.print("LO\timport\t0\t0\t0\t{x}\n", .{&big});
    try w.writeAll("LO\texport\t$\t0\t0\n");
    try w.print("LO\timport_oid\t424243\t0\t0\t{x}\n", .{"small"});
    try w.writeAll("LO\texport\t424243\t0\t0\n");
    try w.print("LO\timport\t0\t0\t0\t-\n", .{}); // empty
    try w.writeAll("LO\texport\t$\t0\t0\n");
    try w.writeAll("LO\texport\t1\t0\t0\n"); // no such object
    try s.q("ROLLBACK");
    try s.q("BEGIN");
    try w.print("LO\timport_oid\t424243\t0\t0\t{x}\n", .{"x"});
    try w.print("LO\timport_oid\t424243\t0\t0\t{x}\n", .{"y"}); // exists already
    try s.q("ROLLBACK");
}

fn copyScript(s: anytype) !void {
    const w = s.w;
    try s.q("CREATE TEMP TABLE pgq_copy (a int, b text)");
    try w.print("PD\t{x}\n", .{"x"});
    try w.writeAll("PN\t-\nW\t200\n");
    try w.writeAll("GD\t0\n");
    try s.q("COPY pgq_copy FROM STDIN");
    try w.print("PD\t{x}\n", .{"1\tone\n"});
    try w.print("PD\t{x}\n", .{"2\t\\N\n3\tthree\n"});
    try w.writeAll("GD\t0\n");
    try w.writeAll("PN\t-\nW\t200\n");
    try s.k("G", 2);
    try s.q("COPY pgq_copy FROM STDIN");
    try w.print("PD\t{x}\n", .{"4\tfour\n"});
    try w.print("PN\t{x}\nW\t200\n", .{"stopped by the client"});
    try s.k("G", 2);
    try s.q("COPY pgq_copy FROM STDIN");
    try w.print("PD\t{x}\nFL\nW\t200\n", .{"not a number\tx\n"});
    try w.writeAll("PN\t-\nW\t200\n");
    try s.k("G", 2);
    try s.x("COPY pgq_copy FROM STDIN", "-", &.{}, "-", 0);
    try w.print("PD\t{x}\n", .{"5\tfive\n"});
    try w.writeAll("PN\t-\nW\t200\n");
    try s.k("G", 2);
    try s.q("COPY pgq_copy FROM STDIN");
    try w.print("PD\t{x}\n", .{"6\tsix\n"});
    // A new PQexec ends the COPY IN (libpq's CopyFail message).
    try s.q("SELECT count(*) FROM pgq_copy");
    try s.q("COPY pgq_copy TO STDOUT");
    try w.writeAll("W\t200\n");
    try s.k("GD\t0", 5);
    try s.k("G", 2);
    try s.q("COPY (SELECT a FROM pgq_copy ORDER BY a) TO STDOUT WITH (FORMAT binary)");
    try w.writeAll("W\t200\n");
    try s.k("GD\t1", 6);
    try s.k("G", 2);
    try s.q("COPY pgq_copy TO STDOUT");
    // Left unread: the next PQexec drops the rest.
    try s.q("SELECT 'after the COPY'");
    try s.q("COPY (SELECT 1/0) TO STDOUT");
    try w.writeAll("W\t200\n");
    try s.k("GD\t0", 1);
    try s.k("G", 2);
    try s.q("DROP TABLE pgq_copy");
}

/// The summary's view of a `pg.query.Result`.
const OursResult = struct {
    r: ?*const pg.query.Result,

    pub fn status(x: OursResult) []const u8 {
        const r = x.r orelse return "NULL";
        return r.status.name();
    }
    pub fn nfields(x: OursResult) usize {
        return if (x.r) |r| r.fields.len else 0;
    }
    pub fn ntuples(x: OursResult) usize {
        return if (x.r) |r| r.ntuples else 0;
    }
    pub fn fieldName(x: OursResult, i: usize) []const u8 {
        return x.r.?.fields[i].name;
    }
    pub fn fieldType(x: OursResult, i: usize) u32 {
        return x.r.?.fields[i].type_oid;
    }
    pub fn fieldSize(x: OursResult, i: usize) i32 {
        return x.r.?.fields[i].type_size;
    }
    pub fn fieldMod(x: OursResult, i: usize) i32 {
        return x.r.?.fields[i].type_modifier;
    }
    pub fn fieldFormat(x: OursResult, i: usize) u32 {
        return @backingInt(x.r.?.fields[i].format);
    }
    pub fn fieldTable(x: OursResult, i: usize) u32 {
        return x.r.?.fields[i].table_oid;
    }
    pub fn fieldColumn(x: OursResult, i: usize) i32 {
        return x.r.?.fields[i].column;
    }
    pub fn nparams(x: OursResult) usize {
        return if (x.r) |r| r.param_types.len else 0;
    }
    pub fn paramType(x: OursResult, i: usize) u32 {
        return x.r.?.param_types[i];
    }
    pub fn value(x: OursResult, row: usize, col: usize) ?[]const u8 {
        return x.r.?.value(row, col);
    }
    pub fn cmdStatus(x: OursResult) []const u8 {
        return if (x.r) |r| r.command_status else "";
    }
    pub fn cmdTuples(x: OursResult) []const u8 {
        return if (x.r) |r| r.commandTuples() else "";
    }
    pub fn oid(x: OursResult) u32 {
        return if (x.r) |r| r.oidValue() else 0;
    }
    pub fn errorField(x: OursResult, code: u8) ?[]const u8 {
        return if (x.r) |r| r.errorField(code) else null;
    }
    pub fn errorMessage(x: OursResult) []const u8 {
        return if (x.r) |r| r.error_message else "";
    }
    pub fn verboseMessage(x: OursResult, a: std.mem.Allocator) ![]const u8 {
        return x.r.?.verboseErrorMessage(a, .verbose, .always);
    }
};

const OurNotices = struct {
    a: std.mem.Allocator,
    list: std.ArrayList([]const u8) = .empty,
    /// The text settings in force (libpq formats a notice with the
    /// connection's settings when it arrives; the script changes them).
    verbosity: pg.message.Verbosity = .default,
    show_context: pg.message.ContextVisibility = .errors,

    fn handle(ctx: ?*anyopaque, n: *const pg.ServerError) void {
        const self: *OurNotices = @ptrCast(@alignCast(ctx.?));
        var text: std.Io.Writer.Allocating = .init(self.a);
        n.write(self.a, &text.writer, .{ .verbosity = self.verbosity, .show_context = self.show_context, .wide_char = wideChar }) catch return;
        const line = std.fmt.allocPrint(self.a, "{s}:{s}:{x}:{x}", .{ n.field('V') orelse "", n.field('C') orelse "", n.field('M') orelse "", text.written() }) catch return;
        self.list.append(self.a, line) catch {};
    }
};

/// The script through this module, in the oracle's output form.
fn oursScript(gpa: std.mem.Allocator, io: std.Io, text: []const u8, out: *std.Io.Writer) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const ops = try script.parse(a, text);
    var notices: OurNotices = .{ .a = a };
    var conn: ?*pg.conn.Conn = null;
    defer if (conn) |c| c.close();
    var lo_state: script.LoState = .{};
    var trace_text: std.Io.Writer.Allocating = .init(gpa);
    defer trace_text.deinit();
    for (ops) |op| {
        notices.list.clearRetainingCapacity();
        if (op == .large_object) {
            try oursLo(a, conn.?, op.large_object, &lo_state, out);
            try oursTrailer(a, gpa, conn.?, &notices, false, out);
            continue;
        }
        switch (op) {
            .trace_on => |flags| {
                trace_text.clearRetainingCapacity();
                try pg.libpq.trace(conn.?, &trace_text.writer);
                pg.libpq.setTraceFlags(conn.?, @intCast(flags));
                try out.writeAll("OK");
                try oursTrailer(a, gpa, conn.?, &notices, false, out);
                continue;
            },
            .encrypt_password => |x| {
                const r = try pg.libpq.encryptPasswordConn(conn.?, a, x.password, x.user, x.algorithm);
                try out.writeAll("EP ");
                if (r) |sec| try script.secretShape(out, sec) else try out.writeAll("-");
                try out.print(" em={x}", .{pg.libpq.errorMessage(conn.?)});
                try oursTrailer(a, gpa, conn.?, &notices, false, out);
                continue;
            },
            .change_password => |x| {
                var res = try pg.libpq.changePassword(conn.?, x.user, x.password);
                defer if (res) |*r| r.deinit();
                const view: OursResult = .{ .r = if (res) |*r| r else null };
                try script.summary(out, a, view);
                try oursTrailer(a, gpa, conn.?, &notices, res != null and script.showsConnError(view), out);
                continue;
            },
            .trace_off => {
                pg.libpq.untrace(conn.?);
                try out.print("TRACE {x}", .{trace_text.written()});
                try oursTrailer(a, gpa, conn.?, &notices, false, out);
                continue;
            },
            else => {},
        }
        // The calls libpq answers with 1 or 0 print OK or FAIL.
        const done: ?anyerror!void = switch (op) {
            .send => |req| sendRequest(a, conn.?, req.*),
            .pipeline_enter => pg.libpq.enterPipelineMode(conn.?),
            .pipeline_exit => pg.libpq.exitPipelineMode(conn.?),
            .pipeline_sync => pg.libpq.pipelineSync(conn.?),
            .send_pipeline_sync => pg.libpq.sendPipelineSync(conn.?),
            .flush_request => pg.libpq.sendFlushRequest(conn.?),
            .flush => conn.?.flush(),
            .single_row_mode => if (pg.libpq.setSingleRowMode(conn.?)) {} else error.Refused,
            .chunked_rows_mode => |n| if (pg.libpq.setChunkedRowsMode(conn.?, n)) {} else error.Refused,
            .wait => |ms| io.sleep(.fromMilliseconds(ms), .awake),
            .put_copy_data => |d| pg.libpq.putCopyData(conn.?, d),
            .put_copy_end => |m| pg.libpq.putCopyEnd(conn.?, m),
            .get_copy_data => |async_read| {
                if (pg.libpq.getCopyData(conn.?, async_read)) |got| switch (got) {
                    .data => |d| {
                        try out.print("COPYDATA {x}", .{d});
                        gpa.free(d);
                    },
                    .none => try out.writeAll("COPYNONE"),
                    .done => try out.writeAll("COPYEND"),
                } else |_| try out.writeAll("COPYERR");
                try oursTrailer(a, gpa, conn.?, &notices, false, out);
                continue;
            },
            .error_settings => |x| blk: {
                notices.verbosity = switch (x.verbosity) {
                    0 => .terse,
                    1 => .default,
                    2 => .verbose,
                    3 => .sqlstate,
                };
                notices.show_context = switch (x.context) {
                    0 => .never,
                    1 => .errors,
                    else => .always,
                };
                _ = pg.libpq.setErrorVerbosity(conn.?, notices.verbosity);
                _ = pg.libpq.setErrorContextVisibility(conn.?, notices.show_context);
                break :blk {};
            },
            else => null,
        };
        if (done) |d| {
            try out.writeAll(if (d) |_| "OK" else |_| "FAIL");
            try oursTrailer(a, gpa, conn.?, &notices, false, out);
            continue;
        }
        if (op == .get_result) {
            var res = pg.libpq.getResult(conn.?) catch |e| {
                try out.print("ERROR-{s} nf=0 nt=0 f= p= v= cmd= tup= oid=0 e=", .{@errorName(e)});
                try oursTrailer(a, gpa, conn.?, &notices, false, out);
                continue;
            };
            defer if (res) |*r| r.deinit();
            const view: OursResult = .{ .r = if (res) |*r| r else null };
            try script.summary(out, a, view);
            try oursTrailer(a, gpa, conn.?, &notices, res != null and script.showsConnError(view), out);
            continue;
        }
        var res: anyerror!pg.query.Result = switch (op) {
            .connect => |ci| {
                if (conn) |c| c.close();
                conn = null;
                var p = try pg.conninfo.parse(gpa, ci);
                defer p.deinit();
                var r = try pg.config.resolve(gpa, &p, .none, null);
                defer r.deinit();
                var cfg = try pg.Config.fromResolved(gpa, &r, .none);
                defer cfg.deinit();
                cfg.notice_handler = .{ .ctx = &notices, .handle = OurNotices.handle };
                cfg.wide_char = wideChar;
                conn = pg.conn.connect(gpa, io, &cfg, null) catch |e| {
                    try out.print("CONNECT-FAILED {s}\n", .{@errorName(e)});
                    return;
                };
                try out.writeAll("CONNECTED\n");
                continue;
            },
            .query => |sql| pg.libpq.exec(conn.?, sql),
            .exec_params => |x| pg.libpq.execParams(conn.?, x.sql, .{ .types = x.types, .values = @ptrCast(x.values), .formats = try wireFormats(a, x.formats), .result_format = @fromBackingInt(x.result_format) }),
            .prepare => |x| pg.libpq.prepare(conn.?, x.name, x.sql, x.types),
            .exec_prepared => |x| pg.libpq.execPrepared(conn.?, x.name, .{ .values = @ptrCast(x.values), .formats = try wireFormats(a, x.formats), .result_format = @fromBackingInt(x.result_format) }),
            .describe_prepared => |n| pg.libpq.describePrepared(conn.?, n),
            .describe_portal => |n| pg.libpq.describePortal(conn.?, n),
            .close_prepared => |n| pg.libpq.closePrepared(conn.?, n),
            .close_portal => |n| pg.libpq.closePortal(conn.?, n),
            else => unreachable,
        };
        defer if (res) |*r| r.deinit() else |_| {};
        var conn_error = false;
        if (res) |*r| {
            try script.summary(out, a, OursResult{ .r = r });
            conn_error = script.showsConnError(OursResult{ .r = r });
        } else |e| if (e == error.NotAllowedInPipelineMode) {
            // libpq's PQexec answers NULL.
            try script.summary(out, a, OursResult{ .r = null });
        } else {
            // libpq answers a dead connection with a NULL-less error result;
            // print what we got so a difference shows.
            try out.print("ERROR-{s} nf=0 nt=0 f= p= v= cmd= tup= oid=0 e=", .{@errorName(e)});
        }
        try oursTrailer(a, gpa, conn.?, &notices, conn_error, out);
    }
}

fn sendRequest(a: std.mem.Allocator, c: *pg.conn.Conn, op: script.Op) !void {
    return switch (op) {
        .query => |sql| pg.libpq.sendQuery(c, sql),
        .exec_params => |x| pg.libpq.sendQueryParams(c, x.sql, .{ .types = x.types, .values = @ptrCast(x.values), .formats = try wireFormats(a, x.formats), .result_format = @fromBackingInt(x.result_format) }),
        .prepare => |x| pg.libpq.sendPrepare(c, x.name, x.sql, x.types),
        .exec_prepared => |x| pg.libpq.sendQueryPrepared(c, x.name, .{ .values = @ptrCast(x.values), .formats = try wireFormats(a, x.formats), .result_format = @fromBackingInt(x.result_format) }),
        .describe_prepared => |n| pg.libpq.sendDescribePrepared(c, n),
        .describe_portal => |n| pg.libpq.sendDescribePortal(c, n),
        .close_prepared => |n| pg.libpq.sendClosePrepared(c, n),
        .close_portal => |n| pg.libpq.sendClosePortal(c, n),
        else => unreachable,
    };
}

/// libpq's wide characters (from Unicode data, which this tool may use: it
/// is not shipped).
fn wideChar(cp: u21) bool {
    return switch (unitext.eastAsianWidth(cp)) {
        .w, .f => true,
        else => false,
    };
}

fn oursTrailer(a: std.mem.Allocator, gpa: std.mem.Allocator, c: *pg.conn.Conn, notices: *const OurNotices, conn_error: bool, out: *std.Io.Writer) !void {
    var notifies: std.ArrayList([]const u8) = .empty;
    while (try c.nextNotification()) |n0| {
        var n = n0;
        defer n.deinit(gpa);
        try notifies.append(a, try std.fmt.allocPrint(a, "{x}:{x}", .{ n.channel, n.payload }));
    }
    const tx: u8 = switch (c.transactionStatus()) {
        .idle => 'I',
        .active => 'A',
        .in_transaction => 'T',
        .in_error => 'E',
        .unknown => 'U',
    };
    var params: [script.watched_parameters.len]?[]const u8 = undefined;
    for (script.watched_parameters, &params) |name, *pp| pp.* = c.parameter(name);
    try script.trailer(out, notices.list.items, notifies.items, tx, @backingInt(pg.libpq.pipelineStatus(c)), &params, if (conn_error) pg.libpq.errorMessage(c) else null);
}

fn wireFormats(a: std.mem.Allocator, f: []const u16) ![]pg.wire.Format {
    const out = try a.alloc(pg.wire.Format, f.len);
    for (f, out) |x, *y| y.* = @fromBackingInt(x);
    return out;
}

fn queryDifferential(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var server = try Server.start(gpa, io, env, .trust);
    defer server.stop(gpa, io, env);
    const ci = try std.fmt.allocPrint(a, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=pgq", .{server.port});
    const text = try queryScript(a, ci);
    const work = work_dir ++ "/query";
    try std.Io.Dir.cwd().createDirPath(io, work);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/script.txt", .data = text });
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);
    const theirs = try run(a, io, env, &.{
        "podman", "run",        "--rm", "--network",                                            "host", "--security-opt", "label=disable",    "--entrypoint", "/pgoracle",
        "-v",     oracle_mount, "-v",   try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image,  "exec",           "/work/script.txt",
    });
    var ours: std.Io.Writer.Allocating = .init(a);
    try oursScript(gpa, io, text, &ours.writer);
    try recorded.writeAll(theirs);
    var tl = std.mem.splitScalar(u8, theirs, '\n');
    var ol = std.mem.splitScalar(u8, ours.written(), '\n');
    var ops = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    var mismatches: usize = 0;
    while (tl.next()) |t| {
        const o = ol.next() orelse "";
        const op = ops.next() orelse "";
        if (t.len == 0 and o.len == 0) continue;
        n += 1;
        if (!std.mem.eql(u8, t, o)) {
            mismatches += 1;
            if (mismatches <= 12) {
                // Around the first difference (the lines can be long).
                const d = std.mem.indexOfDiff(u8, t, o) orelse 0;
                const from = d -| 200;
                std.debug.print("FAIL: query op {s} (first difference at byte {d})\n  libpq …{s}\n  ours  …{s}\n", .{ op[0..@min(op.len, 160)], d, t[from..@min(t.len, d + 400)], o[from..@min(o.len, d + 400)] });
            }
        }
    }
    if (ol.next()) |extra| if (extra.len != 0) {
        mismatches += 1;
        std.debug.print("FAIL: ours printed more lines than libpq\n", .{});
    };
    // Cancel, protocol 3.0 (a 4-byte key) and 3.2 (32 bytes).
    for ([_][2][]const u8{ .{ "", "3.0" }, .{ " max_protocol_version=3.2", "3.2" } }) |v| {
        n += 1;
        if (!try cancelCheck(gpa, io, .none, try std.fmt.allocPrint(a, "{s}{s}", .{ ci, v[0] }), v[1])) mismatches += 1;
    }
    n += 1;
    if (!try waitCheck(gpa, io, .none, ci, "tcp")) mismatches += 1;
    const api_n, const api_bad = try apiCheck(gpa, io, ci);
    std.debug.print("interop-pg: query API vs libpq's shape: {d} checks, {d} differences\n", .{ api_n, api_bad });
    n += api_n;
    mismatches += api_bad;
    const int_n, const int_bad = try interruptCheck(gpa, io, ci);
    n += int_n;
    mismatches += int_bad;
    const rep_n, const rep_bad = try replicationCheck(gpa, io, ci);
    n += rep_n;
    mismatches += rep_bad;
    const pw_n, const pw_bad = try passwordLoginCheck(gpa, io, env, oracle_mount);
    n += pw_n;
    mismatches += pw_bad;
    const oa_n, const oa_bad = try oauthDifferential(gpa, io, env, oracle_mount, recorded);
    n += oa_n;
    mismatches += oa_bad;
    return .{ n, mismatches };
}

/// COPY BOTH on a physical replication connection: IDENTIFY_SYSTEM, then
/// START_REPLICATION from the start of the current WAL segment; the first
/// message is XLogData ('w') from exactly there; a standby status update
/// goes back; `finish` ends the stream and the connection goes on. The WAL
/// itself differs from run to run, so this is checked against the
/// protocol's layout, not against libpq.
fn replicationCheck(gpa: std.mem.Allocator, io: std.Io, info: []const u8) !struct { usize, usize } {
    var buf: [512]u8 = undefined;
    const rinfo = try std.fmt.bufPrint(&buf, "{s} replication=true", .{info});
    var cfg = try pg.Config.fromConninfo(gpa, rinfo, .none, null);
    defer cfg.deinit();
    const c = try pg.conn.connect(gpa, io, &cfg, null);
    defer c.close();
    var start: u64 = 0;
    {
        var rows = try c.query("IDENTIFY_SYSTEM", .{ .mode = .simple });
        defer rows.deinit();
        const row = (try rows.next()).?;
        const pos = row.get(2).?;
        const slash = std.mem.indexOfScalar(u8, pos, '/').?;
        const lsn = (try std.fmt.parseInt(u64, pos[0..slash], 16)) << 32 | try std.fmt.parseInt(u64, pos[slash + 1 ..], 16);
        start = lsn & ~@as(u64, (16 << 20) - 1);
        while (try rows.next()) |_| {}
    }
    var sql_buf: [64]u8 = undefined;
    const sql = try std.fmt.bufPrint(&sql_buf, "START_REPLICATION PHYSICAL {X}/{X}", .{ start >> 32, start & 0xffff_ffff });
    var cb = try c.copyBoth(sql, .{ .timeout = .fromSeconds(20) });
    defer cb.deinit();
    const first = (try cb.next()) orelse return error.ReplicationEndedAtOnce;
    var bad: usize = 0;
    if (first.len < 25 or first[0] != 'w' or std.mem.readInt(u64, first[1..9], .big) != start) {
        bad += 1;
        std.debug.print("FAIL: replication: first message is not XLogData from {X}: {x}\n", .{ start, first[0..@min(first.len, 25)] });
    }
    // A standby status update: written, flushed, applied up to the start.
    var status: [34]u8 = undefined;
    status[0] = 'r';
    std.mem.writeInt(u64, status[1..9], start, .big);
    std.mem.writeInt(u64, status[9..17], start, .big);
    std.mem.writeInt(u64, status[17..25], start, .big);
    std.mem.writeInt(u64, status[25..33], 0, .big);
    status[33] = 0;
    try cb.writer().writeAll(&status);
    try cb.writer().flush();
    _ = try cb.finish();
    const done = try c.query("IDENTIFY_SYSTEM", .{ .mode = .simple });
    var after = done;
    after.deinit();
    std.debug.print("interop-pg: replication: START_REPLICATION from {X}/{X}: XLogData, a status update back, ended; connection usable\n", .{ start >> 32, start & 0xffff_ffff });
    return .{ 1, bad };
}

// ── target_session_attrs: a primary, its hot standby, a read-only primary ────

/// A hot standby of the primary on `primary_port`: a base backup with
/// standby.signal (`pg_basebackup -R`), run as the image's postgres user.
fn startStandby(a: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, primary_port: u16) !struct { u16, []const u8 } {
    const port = try Server.freePort(io);
    const start = try std.fmt.allocPrint(a, "mkdir -p /tmp/sb && chown postgres /tmp/sb && chmod 700 /tmp/sb && " ++
        "gosu postgres pg_basebackup -h 127.0.0.1 -p {d} -U postgres -D /tmp/sb -R -X stream && " ++
        "exec gosu postgres postgres -D /tmp/sb -c port={d} -c listen_addresses=127.0.0.1", .{ primary_port, port });
    const raw_id = try run(a, io, env, &.{ "podman", "run", "-d", "--rm", "--network", "host", "--entrypoint", "sh", image, "-c", start });
    const id = std.mem.trim(u8, raw_id, " \n");
    errdefer Server.kill(a, io, env, id);
    for (0..300) |_| {
        if (Server.ready(a, io, port)) return .{ port, id };
        try io.sleep(.fromMilliseconds(200), .awake);
    }
    return error.StandbyNotReady;
}

const target_attrs = [_][]const u8{ "any", "read-write", "read-only", "primary", "standby", "prefer-standby" };
/// P: primary, S: its standby, R: a primary whose sessions are read-only.
const target_hosts = [_][]const u8{ "P", "S", "R", "PS", "SP", "RP", "PR", "SR", "RS", "RSP", "PP" };

fn targetDifferential(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var primary = try Server.start(gpa, io, env, .trust);
    defer primary.stop(gpa, io, env);
    var ro = try Server.start(gpa, io, env, .trust);
    defer ro.stop(gpa, io, env);
    a.free(try adminQuery(a, io, ro.port, "ALTER SYSTEM SET default_transaction_read_only = on"));
    a.free(try adminQuery(a, io, ro.port, "SELECT pg_reload_conf()"));
    for (0..100) |_| {
        const v = try adminQuery(a, io, ro.port, "SHOW default_transaction_read_only");
        if (std.mem.eql(u8, v, "on")) break;
        try io.sleep(.fromMilliseconds(100), .awake);
    } else return error.ConfigurationNotReloaded;
    const standby_port, const standby_id = try startStandby(a, io, env, primary.port);
    defer Server.kill(gpa, io, env, standby_id);

    var cases: std.ArrayList([]const u8) = .empty;
    for (target_hosts) |hosts| for (target_attrs) |attrs| {
        var hl: std.ArrayList(u8) = .empty;
        var pl: std.ArrayList(u8) = .empty;
        for (hosts, 0..) |h, i| {
            if (i != 0) {
                try hl.append(a, ',');
                try pl.append(a, ',');
            }
            try hl.appendSlice(a, "127.0.0.1");
            try pl.print(a, "{d}", .{switch (h) {
                'P' => primary.port,
                'S' => standby_port,
                else => ro.port,
            }});
        }
        try cases.append(a, try std.fmt.allocPrint(a, "host={s} port={s} user=postgres dbname=postgres sslmode=disable connect_timeout=10 target_session_attrs={s}", .{ hl.items, pl.items, attrs }));
    };
    var inputs: std.Io.Writer.Allocating = .init(a);
    for (cases.items) |ci| try inputs.writer.print("{x}\n", .{ci});
    const work = work_dir ++ "/target";
    try std.Io.Dir.cwd().createDirPath(io, work);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/in.hex", .data = inputs.written() });
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);
    const out = try run(a, io, env, &.{
        "podman", "run",        "--rm", "--network",                                            "host", "--security-opt", "label=disable", "--entrypoint", "/pgoracle",
        "-v",     oracle_mount, "-v",   try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image,  "target",         "/work/in.hex",
    });
    var lines = std.mem.splitScalar(u8, out, '\n');
    var n: usize = 0;
    var mismatches: usize = 0;
    var case_i: usize = 0;
    for (target_hosts) |hosts| for (target_attrs) |attrs| {
        const ci = cases.items[case_i];
        case_i += 1;
        const line = lines.next() orelse return error.OracleShort;
        // The port as the role it plays, so the record does not depend on
        // which free ports this run got.
        const role = struct {
            fn of(p: []const u8, pp: u16, sp: u16, rp: u16) []const u8 {
                const v = std.fmt.parseInt(u16, p, 10) catch return "?";
                return if (v == pp) "P" else if (v == sp) "S" else if (v == rp) "R" else "?";
            }
        };
        const libpq = if (std.mem.startsWith(u8, line, "OK\t")) role.of(line[3..], primary.port, standby_port, ro.port) else "ERR";
        const ours: []const u8 = blk: {
            var p = try pg.conninfo.parse(gpa, ci);
            defer p.deinit();
            var r = try pg.config.resolve(gpa, &p, .none, null);
            defer r.deinit();
            var cfg = try pg.Config.fromResolved(gpa, &r, .none);
            defer cfg.deinit();
            const c = pg.conn.connect(gpa, io, &cfg, null) catch break :blk "ERR";
            defer c.close();
            break :blk role.of(r.hosts[c.host_index].port.?, primary.port, standby_port, ro.port);
        };
        try recorded.print("{s}\t{s}\t{s}\n", .{ hosts, attrs, libpq });
        n += 1;
        if (!std.mem.eql(u8, libpq, ours)) {
            mismatches += 1;
            std.debug.print("FAIL: target_session_attrs={s} hosts={s}: libpq {s}, ours {s}\n", .{ attrs, hosts, libpq, ours });
        }
    };
    return .{ n, mismatches };
}

// ── cancel, live ────────────────────────────────────────────────────────────

/// A long query on one thread, our cancel from this one: PostgreSQL must end
/// the query with SQLSTATE 57014 (query_canceled) well before it would end.
/// Returns whether it did; prints why not.
/// What libpq leaves to the caller's select loop, live: a NOTIFY from another
/// session waited for (`waitNotification`), the wait bounded when none comes,
/// and a slow query polled with `isBusy` + `consumeInput`.
fn waitCheck(gpa: std.mem.Allocator, io: std.Io, env: pg.config.Environment, info: []const u8, label: []const u8) !bool {
    var p = try pg.conninfo.parse(gpa, info);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, env, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, env);
    defer cfg.deinit();
    cfg.tls.system_roots = &system_roots;
    const listener = try pg.conn.connect(gpa, io, &cfg, null);
    defer listener.close();
    const sender = try pg.conn.connect(gpa, io, &cfg, null);
    defer sender.close();
    var res = try pg.libpq.exec(listener, "LISTEN pgq_wait");
    res.deinit();
    const Later = struct {
        fn send(c: *pg.conn.Conn, io2: std.Io) void {
            io2.sleep(.fromMilliseconds(300), .awake) catch return;
            var x = pg.libpq.exec(c, "NOTIFY pgq_wait, 'later'") catch return;
            x.deinit();
        }
    };
    const t = try std.Thread.spawn(.{}, Later.send, .{ sender, io });
    const started = std.Io.Clock.awake.now(io);
    var got = listener.waitNotification(.fromSeconds(10)) catch |e| {
        t.join();
        std.debug.print("FAIL: wait [{s}]: {s}\n", .{ label, @errorName(e) });
        return false;
    };
    t.join();
    const waited = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    defer if (got) |*n| n.deinit(gpa);
    const notified = if (got) |n| std.mem.eql(u8, n.payload, "later") and n.pid != 0 else false;
    // Nothing more comes: the bound holds.
    const quiet_start = std.Io.Clock.awake.now(io);
    const none = (try listener.waitNotification(.fromMilliseconds(200))) == null;
    const quiet = quiet_start.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    // A slow query: busy until its reply, then taken without waiting.
    try pg.libpq.sendQuery(listener, "SELECT pg_sleep(0.3), 'slept'");
    var polls: usize = 0;
    while (try pg.libpq.isBusy(listener)) : (polls += 1) try pg.libpq.consumeInput(listener, .fromMilliseconds(50));
    var slow = (try pg.libpq.getResult(listener)) orelse return false;
    defer slow.deinit();
    const slept = slow.status == .tuples_ok and std.mem.eql(u8, slow.value(0, 1) orelse "", "slept");
    const end = (try pg.libpq.getResult(listener)) == null;
    const ok = notified and waited >= 250 and none and quiet >= 150 and quiet < 2000 and slept and end and polls >= 2;
    if (!ok) std.debug.print("FAIL: wait [{s}]: notified {} after {d} ms, none {} in {d} ms, slow query {} after {d} polls, end {}\n", .{ label, notified, waited, none, quiet, slept, polls, end });
    std.debug.print("interop-pg: wait [{s}]: NOTIFY after {d} ms, quiet {d} ms, {d} polls\n", .{ label, waited, quiet, polls });
    return ok;
}

fn cancelCheck(gpa: std.mem.Allocator, io: std.Io, env: pg.config.Environment, info: []const u8, label: []const u8) !bool {
    var p = try pg.conninfo.parse(gpa, info);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, env, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, env);
    defer cfg.deinit();
    cfg.tls.system_roots = &system_roots;
    const c = try pg.conn.connect(gpa, io, &cfg, null);
    defer c.close();
    const token = c.cancelToken() orelse {
        std.debug.print("FAIL: cancel [{s}]: no cancel key\n", .{label});
        return false;
    };
    const Run = struct {
        c: *pg.conn.Conn,
        code: [5]u8 = @splat('?'),
        status: ?pg.query.Status = null,
        fn go(self: *@This()) void {
            var res = pg.libpq.exec(self.c, "SELECT pg_sleep(30)") catch return;
            defer res.deinit();
            self.status = res.status;
            if (res.errorField('C')) |code| if (code.len == 5) @memcpy(&self.code, code);
        }
    };
    var job: Run = .{ .c = c };
    const started = std.Io.Clock.awake.now(io);
    const t = try std.Thread.spawn(.{}, Run.go, .{&job});
    try io.sleep(.fromMilliseconds(500), .awake);
    pg.conn.cancel(gpa, io, &cfg, &token, null) catch |e| {
        std.debug.print("FAIL: cancel [{s}]: {s}\n", .{ label, @errorName(e) });
        t.join();
        return false;
    };
    t.join();
    const took = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    const ok = job.status == .fatal_error and std.mem.eql(u8, &job.code, "57014") and took < 10_000;
    if (!ok) std.debug.print("FAIL: cancel [{s}]: status {?} code {s} after {d} ms\n", .{ label, job.status, &job.code, took });
    std.debug.print("interop-pg: cancel [{s}] key {d} bytes: {s} in {d} ms\n", .{ label, token.key_len, if (ok) "57014" else "NOT canceled", took });
    return ok;
}

// ── the query API against libpq's shape (P2.0) ───────────────────────────────

/// One result in a canonical text: its kind, columns, rows, tag, and for an
/// error every field and the text libpq's layout gives it. Both sides are
/// printed through this, so a difference in any part shows.
fn canonResult(a: std.mem.Allocator, w: *std.Io.Writer, r: *const pg.query.Result) !void {
    switch (r.status) {
        .fatal_error => {
            try w.writeAll("ERR");
            for (r.error_fields) |f| try w.print(" {c}={x}", .{ f.code, f.value });
            try w.print(" text={x}", .{r.error_message});
            _ = a;
        },
        .tuples_ok, .command_ok, .empty_query => {
            try w.print("OK cols={d}", .{r.fields.len});
            for (r.fields) |f| try w.print(" {x}:{d}:{d}:{d}", .{ f.name, f.type_oid, @backingInt(f.format), f.type_size });
            try w.print(" rows={d}", .{r.ntuples});
            for (0..r.ntuples) |i| for (0..r.fields.len) |j| {
                if (r.value(i, j)) |v| try w.print(" {x}", .{v}) else try w.writeAll(" NULL");
            };
            try w.print(" tag={s}", .{r.command_status});
        },
        .pipeline_aborted => try w.writeAll("ABORTED"),
        .pipeline_sync => try w.writeAll("SYNC"),
        else => try w.print("STATUS {t}", .{r.status}),
    }
    try w.writeByte('\n');
}

/// The modern API's server error in the same form as an error result.
fn canonServerError(a: std.mem.Allocator, w: *std.Io.Writer, se: *const pg.ServerError) !void {
    try w.writeAll("ERR");
    for (se.fields) |f| try w.print(" {c}={x}", .{ f.code, f.value });
    var text: std.Io.Writer.Allocating = .init(a);
    try se.write(a, &text.writer, .{});
    try w.print(" text={x}\n", .{text.written()});
}

/// `rows` collected (or the error) into the canonical form.
fn canonRows(a: std.mem.Allocator, w: *std.Io.Writer, c: *pg.conn.Conn, rows: *pg.conn.Rows) !void {
    var r = rows.collect(a) catch |e| switch (e) {
        error.ServerError => return canonServerError(a, w, c.serverError().?),
        else => return e,
    };
    defer r.deinit();
    // collect gives a result set; a command without one is command_ok on
    // libpq's side (its columns are empty either way).
    try canonResult(a, w, &r);
}

const ApiCase = struct {
    sql: []const u8,
    values: []const ?[]const u8 = &.{},
    /// One format per result column, as the query API takes it; libpq's
    /// side runs once per distinct format and takes each column from the
    /// run with its format.
    result_formats: []const pg.wire.Format = &.{},
};

const api_cases = [_]ApiCase{
    .{ .sql = "SELECT n, n::text AS t, NULL::int AS z FROM generate_series(1, 5) AS n" },
    .{ .sql = "SELECT $1::int + 1 AS a, $2::text AS b, $3::text AS c", .values = &.{ "41", "x", null } },
    .{ .sql = "SELECT 1 WHERE false" },
    .{ .sql = "SELECT 1/0" },
    .{ .sql = "SELECT 1 FRM nowhere" },
    .{ .sql = "SELECT * FROM no_such_table" },
    .{ .sql = "SET application_name = 'pgq-api'" },
    .{ .sql = "" },
    .{ .sql = "SELECT 7::int4 AS b, 'x'::text AS t, 2.5::float8 AS f", .result_formats = &.{ .binary, .text, .binary } },
    // Values that a literal must carry intact: quotes, backslashes, comment
    // and placeholder look-alikes, multibyte text; placeholders in strings,
    // a dollar quote and a comment stay as they are in the simple mode.
    .{ .sql = "SELECT $1::text AS a, '$1' AS b, $$ $2 $$ AS c, $2::text AS d -- $1", .values = &.{ "it's \\ -- /* $2 */ '", "Zürich €" } },
    .{ .sql = "SELECT 1-$1::int AS n, $2::text IS NULL AS z", .values = &.{ "-1", null } },
};

/// One case through `libpq.execParams` (the shape the query differential
/// proves against libpq) in the canonical form.
fn apiCaseLibpq(a: std.mem.Allocator, c: *pg.conn.Conn, case: ApiCase, w: *std.Io.Writer) !void {
    if (case.result_formats.len == 0) {
        var r = try pg.libpq.execParams(c, case.sql, .{ .values = case.values });
        defer r.deinit();
        return canonResult(a, w, &r);
    }
    // Per column: each column from the run with its format.
    var text = try pg.libpq.execParams(c, case.sql, .{ .values = case.values, .result_format = .text });
    defer text.deinit();
    var bin = try pg.libpq.execParams(c, case.sql, .{ .values = case.values, .result_format = .binary });
    defer bin.deinit();
    for (text.fields, bin.fields, case.result_formats) |*t, b, f| if (f == .binary) {
        t.* = b;
    };
    for (0..text.ntuples) |i| for (case.result_formats, 0..) |f, j| if (f == .binary) {
        text.cells[i * text.fields.len + j] = bin.value(i, j);
    };
    try canonResult(a, w, &text);
}

fn apiCaseOurs(a: std.mem.Allocator, c: *pg.conn.Conn, case: ApiCase, w: *std.Io.Writer) !void {
    var rows = c.query(case.sql, .{ .values = case.values, .result_formats = case.result_formats }) catch |e| switch (e) {
        error.ServerError => return canonServerError(a, w, c.serverError().?),
        else => return e,
    };
    defer rows.deinit();
    try canonRows(a, w, c, &rows);
}

/// The query API (`query`, `simpleQuery`, `batch`) against libpq's shape on
/// the same server, case by case; libpq's shape is the one the query
/// differential holds to libpq, so equal here is equal to libpq.
fn apiCheck(gpa: std.mem.Allocator, io: std.Io, info: []const u8) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try pg.conninfo.parse(gpa, info);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, .none, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, .none);
    defer cfg.deinit();
    const c = try pg.conn.connect(gpa, io, &cfg, null);
    defer c.close();
    var n: usize = 0;
    var bad: usize = 0;
    const Pair = struct {
        fn check(label: []const u8, theirs: []const u8, ours: []const u8, count: *usize, mism: *usize) void {
            count.* += 1;
            if (!std.mem.eql(u8, theirs, ours)) {
                mism.* += 1;
                std.debug.print("FAIL: api {s}\n  libpq shape {s}\n  query API   {s}\n", .{ label, theirs[0..@min(theirs.len, 600)], ours[0..@min(ours.len, 600)] });
            }
        }
    };
    for (api_cases) |case| {
        var t: std.Io.Writer.Allocating = .init(a);
        var o: std.Io.Writer.Allocating = .init(a);
        try apiCaseLibpq(a, c, case, &t.writer);
        try apiCaseOurs(a, c, case, &o.writer);
        Pair.check(case.sql, t.written(), o.written(), &n, &bad);
    }
    // A script of several statements, stopped by an error: every result.
    const multi = "SELECT 1 AS one; SELECT 'a' AS x, NULL AS y; SET application_name = 'pgq-multi'; SELECT 1/0; SELECT 2";
    {
        var t: std.Io.Writer.Allocating = .init(a);
        try pg.libpq.sendQuery(c, multi);
        while (try pg.libpq.getResult(c)) |res0| {
            var res = res0;
            defer res.deinit();
            try canonResult(a, &t.writer, &res);
        }
        var o: std.Io.Writer.Allocating = .init(a);
        var res = try c.simpleQuery(multi, .{});
        defer res.deinit();
        while (true) {
            const rows = res.next() catch |e| switch (e) {
                error.ServerError => {
                    try canonServerError(a, &o.writer, c.serverError().?);
                    break;
                },
                else => return e,
            } orelse break;
            try canonRows(a, &o.writer, c, rows);
        }
        Pair.check("simpleQuery", t.written(), o.written(), &n, &bad);
    }
    // A batch: rows, an error, the aborted rest, a sync, a second segment.
    const queued = [_][]const u8{ "SELECT 1 AS a", "SELECT 1/0", "SELECT 2", "SELECT 'after' AS s" };
    {
        var t: std.Io.Writer.Allocating = .init(a);
        try pg.libpq.enterPipelineMode(c);
        for (queued[0..3]) |q| try pg.libpq.sendQueryParams(c, q, .{});
        try pg.libpq.pipelineSync(c);
        try pg.libpq.sendQueryParams(c, queued[3], .{});
        try pg.libpq.pipelineSync(c);
        var syncs: usize = 0;
        while (syncs < 2) {
            var res = (try pg.libpq.getResult(c)) orelse continue;
            defer res.deinit();
            if (res.status == .pipeline_sync) syncs += 1;
            try canonResult(a, &t.writer, &res);
        }
        try pg.libpq.exitPipelineMode(c);

        var o: std.Io.Writer.Allocating = .init(a);
        var b = try c.batch(.{});
        defer b.deinit();
        for (queued[0..3]) |q| try b.query(q, .{});
        try b.sync();
        try b.query(queued[3], .{});
        try b.sync();
        while (try b.next()) |item| switch (item) {
            .rows => |rows| try canonRows(a, &o.writer, c, rows),
            .complete => |cpl| try o.writer.print("OK cols=0 rows=0 tag={s}\n", .{cpl.tag()}),
            .server_error => |se| try canonServerError(a, &o.writer, se),
            .aborted => try o.writer.writeAll("ABORTED\n"),
            .sync => try o.writer.writeAll("SYNC\n"),
        };
        Pair.check("batch", t.written(), o.written(), &n, &bad);
    }
    // Every case again in the other exec modes (a cached one twice: the
    // miss that prepares, the hit that binds only), against the same
    // libpq-shaped result.
    for (api_cases) |case| {
        var t: std.Io.Writer.Allocating = .init(a);
        try apiCaseLibpq(a, c, case, &t.writer);
        const modes = [_]struct { pg.Config.ExecMode, usize }{ .{ .describe_exec, 1 }, .{ .cache_describe, 2 }, .{ .cache_statement, 2 }, .{ .simple, 1 } };
        for (modes) |m| {
            // The simple protocol takes arguments as literals in the text
            // (P2.3b), but no binary results.
            if (m[0] == .simple and case.result_formats.len != 0) continue;
            for (0..m[1]) |_| {
                var o: std.Io.Writer.Allocating = .init(a);
                try apiCaseMode(a, c, case, m[0], &o.writer);
                const label = try std.fmt.allocPrint(a, "{t}: {s}", .{ m[0], case.sql });
                Pair.check(label, t.written(), o.written(), &n, &bad);
            }
        }
    }
    // A prepared statement: its description and a run, against PQprepare /
    // PQdescribePrepared / PQexecPrepared.
    {
        const sql = "SELECT $1::int + 1 AS a, $2::text AS b";
        const values: []const ?[]const u8 = &.{ "41", "x" };
        var t: std.Io.Writer.Allocating = .init(a);
        var pr = try pg.libpq.prepare(c, "pgq_api_prepared", sql, &.{});
        pr.deinit();
        var d = try pg.libpq.describePrepared(c, "pgq_api_prepared");
        try canonDescription(&t.writer, d.param_types, d.fields);
        d.deinit();
        var e = try pg.libpq.execPrepared(c, "pgq_api_prepared", .{ .values = values });
        try canonResult(a, &t.writer, &e);
        e.deinit();
        var o: std.Io.Writer.Allocating = .init(a);
        var st = try c.prepare(sql, .{});
        defer st.deinit();
        try canonDescription(&o.writer, st.paramTypes(), st.columns());
        {
            var rows = try st.query(.{ .values = values });
            defer rows.deinit();
            try canonRows(a, &o.writer, c, &rows);
        }
        try st.close(.{});
        Pair.check("prepare", t.written(), o.written(), &n, &bad);
    }
    // A changed plan: libpq's prepared statement and the cached one both
    // get 0A000; the cache prepares again on the next call.
    {
        _ = try c.exec("CREATE TEMP TABLE pgq_plan_a (a int)", .{});
        _ = try c.exec("CREATE TEMP TABLE pgq_plan_b (a int)", .{});
        var t: std.Io.Writer.Allocating = .init(a);
        var pr = try pg.libpq.prepare(c, "pgq_plan", "SELECT * FROM pgq_plan_a", &.{});
        pr.deinit();
        _ = try c.exec("ALTER TABLE pgq_plan_a ADD b int", .{});
        var e = try pg.libpq.execPrepared(c, "pgq_plan", .{});
        try canonResult(a, &t.writer, &e);
        e.deinit();
        var o: std.Io.Writer.Allocating = .init(a);
        _ = try c.exec("SELECT * FROM pgq_plan_b", .{ .mode = .cache_statement });
        _ = try c.exec("ALTER TABLE pgq_plan_b ADD b int", .{});
        if (c.exec("SELECT * FROM pgq_plan_b", .{ .mode = .cache_statement })) |_| {
            try o.writer.writeAll("no error\n");
        } else |err| switch (err) {
            error.ServerError => try canonServerError(a, &o.writer, c.serverError().?),
            else => return err,
        }
        const plan_a = try std.mem.replaceOwned(u8, a, t.written(), "pgq_plan_a", "pgq_plan_b");
        Pair.check("changed plan (0A000)", plan_a, o.written(), &n, &bad);
        var rows = try c.query("SELECT * FROM pgq_plan_b", .{ .mode = .cache_statement });
        const cols = rows.columns().len;
        rows.deinit();
        n += 1;
        if (cols != 2) {
            bad += 1;
            std.debug.print("FAIL: api changed plan: prepared again with {d} columns, want 2\n", .{cols});
        }
    }
    try copyApiCheck(a, c, &n, &bad, Pair);
    try loApiCheck(a, c, &n, &bad, Pair);
    return .{ n, bad };
}

/// COPY through `copyIn` / `copyOut` against libpq's calls on the same
/// server: the rows copied in and their tag, the bytes copied out (text and
/// binary) and their tag, CopyFail's error, a statement that is no COPY.
fn copyApiCheck(a: std.mem.Allocator, c: *pg.conn.Conn, n: *usize, bad: *usize, comptime Pair: type) !void {
    const rows_in = "1\tone\n2\t\\N\n3\tthree\n";
    _ = try c.exec("CREATE TEMP TABLE pgq_api_copy_l (a int, b text)", .{});
    _ = try c.exec("CREATE TEMP TABLE pgq_api_copy_o (a int, b text)", .{});
    {
        var t: std.Io.Writer.Allocating = .init(a);
        var r = try pg.libpq.exec(c, "COPY pgq_api_copy_l FROM STDIN");
        r.deinit();
        try pg.libpq.putCopyData(c, rows_in);
        try pg.libpq.putCopyEnd(c, null);
        while (try pg.libpq.getResult(c)) |res0| {
            var res = res0;
            defer res.deinit();
            try t.writer.print("{s}\n", .{res.command_status});
        }
        var o: std.Io.Writer.Allocating = .init(a);
        var cp = try c.copyIn("COPY pgq_api_copy_o FROM STDIN", .{});
        defer cp.deinit();
        // In pieces that do not follow the rows: the server joins them.
        try cp.writer().writeAll(rows_in[0..5]);
        try cp.writer().flush();
        try cp.writer().writeAll(rows_in[5..]);
        try o.writer.print("{s}\n", .{(try cp.finish()).tag()});
        Pair.check("copyIn", t.written(), o.written(), n, bad);
    }
    inline for (.{ "COPY pgq_api_copy_o TO STDOUT", "COPY (SELECT a FROM pgq_api_copy_o ORDER BY a) TO STDOUT WITH (FORMAT binary)" }) |sql| {
        var t: std.Io.Writer.Allocating = .init(a);
        var r = try pg.libpq.exec(c, sql);
        r.deinit();
        while (true) switch (try pg.libpq.getCopyData(c, false)) {
            .data => |d| {
                try t.writer.writeAll(d);
                c.gpa.free(d);
            },
            .none => unreachable,
            .done => break,
        };
        while (try pg.libpq.getResult(c)) |res0| {
            var res = res0;
            defer res.deinit();
            try t.writer.print("|{s}", .{res.command_status});
        }
        var o: std.Io.Writer.Allocating = .init(a);
        var cp = try c.copyOut(sql, .{});
        defer cp.deinit();
        const all = try cp.reader().allocRemaining(a, .unlimited);
        try o.writer.writeAll(all);
        try o.writer.print("|{s}", .{(try cp.finish()).tag()});
        Pair.check("copyOut: " ++ sql, t.written(), o.written(), n, bad);
    }
    {
        var t: std.Io.Writer.Allocating = .init(a);
        var r = try pg.libpq.exec(c, "COPY pgq_api_copy_l FROM STDIN");
        r.deinit();
        try pg.libpq.putCopyEnd(c, "given up");
        while (try pg.libpq.getResult(c)) |res0| {
            var res = res0;
            defer res.deinit();
            try t.writer.print("{s}\n", .{res.error_message});
        }
        var o: std.Io.Writer.Allocating = .init(a);
        var cp = try c.copyIn("COPY pgq_api_copy_o FROM STDIN", .{});
        defer cp.deinit();
        try cp.abort("given up");
        var text: std.Io.Writer.Allocating = .init(a);
        try c.serverError().?.write(a, &text.writer, .{});
        try o.writer.print("{s}\n", .{text.written()});
        Pair.check("copyIn abort", t.written(), try std.mem.replaceOwned(u8, a, o.written(), "pgq_api_copy_o", "pgq_api_copy_l"), n, bad);
    }
    {
        n.* += 1;
        if (c.copyOut("SELECT 1", .{})) |cp0| {
            var cp = cp0;
            cp.deinit();
            bad.* += 1;
            std.debug.print("FAIL: api copyOut of a SELECT started a COPY\n", .{});
        } else |e| if (e != error.NotACopy) {
            bad.* += 1;
            std.debug.print("FAIL: api copyOut of a SELECT: {t}\n", .{e});
        }
    }
}

fn canonDescription(w: *std.Io.Writer, params: []const u32, fields: []const pg.query.Field) !void {
    try w.writeAll("PARAMS");
    for (params) |oid| try w.print(" {d}", .{oid});
    try w.writeAll("\nFIELDS");
    for (fields) |f| try w.print(" {s}:{d}:{d}:{d}:{d}:{t}", .{ f.name, f.type_oid, f.type_size, f.type_modifier, f.table_oid, f.format });
    try w.writeAll("\n");
}

fn apiCaseMode(a: std.mem.Allocator, c: *pg.conn.Conn, case: ApiCase, mode: pg.Config.ExecMode, w: *std.Io.Writer) !void {
    var rows = c.query(case.sql, .{ .values = case.values, .result_formats = case.result_formats, .mode = mode }) catch |e| switch (e) {
        error.ServerError => return canonServerError(a, w, c.serverError().?),
        else => return e,
    };
    defer rows.deinit();
    try canonRows(a, w, c, &rows);
}

/// A call's timeout and a canceled task against the real server: the
/// statement is canceled there (57014), the answer read, the connection
/// usable after.
fn interruptCheck(gpa: std.mem.Allocator, io: std.Io, info: []const u8) !struct { usize, usize } {
    var cfg = try pg.Config.fromConninfo(gpa, info, .none, null);
    defer cfg.deinit();
    const c = try pg.conn.connect(gpa, io, &cfg, null);
    defer c.close();
    var n: usize = 0;
    var bad: usize = 0;
    const Check = struct {
        fn usable(conn: *pg.conn.Conn) bool {
            const se = conn.serverError() orelse return false;
            if (!se.sqlstate.eql("57014")) return false;
            const done = conn.exec("SELECT 1", .{}) catch return false;
            return std.mem.eql(u8, done.tag(), "SELECT 1");
        }
        fn sleep(conn: *pg.conn.Conn) pg.conn.CallError!pg.Complete {
            return conn.exec("SELECT pg_sleep(30)", .{});
        }
    };
    {
        n += 1;
        const t0 = std.Io.Clock.awake.now(io);
        const got = c.exec("SELECT pg_sleep(30)", .{ .timeout = .fromMilliseconds(300) });
        const ms = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
        if (got) |_| {
            bad += 1;
            std.debug.print("FAIL: timeout: pg_sleep(30) finished\n", .{});
        } else |e| if (e != error.Timeout or !Check.usable(c) or ms > 5000) {
            bad += 1;
            std.debug.print("FAIL: timeout: {t} after {d} ms\n", .{ e, ms });
        } else std.debug.print("interop-pg: timeout 300 ms: canceled at the server (57014) in {d} ms, connection usable\n", .{ms});
    }
    {
        n += 1;
        var fut = try io.concurrent(Check.sleep, .{c});
        try io.sleep(.fromMilliseconds(300), .awake);
        const got = fut.cancel(io);
        if (got) |_| {
            bad += 1;
            std.debug.print("FAIL: canceled task: pg_sleep(30) finished\n", .{});
        } else |e| if (e != error.Canceled or !Check.usable(c)) {
            bad += 1;
            std.debug.print("FAIL: canceled task: {t}\n", .{e});
        } else std.debug.print("interop-pg: canceled task: canceled at the server (57014), connection usable\n", .{});
    }
    return .{ n, bad };
}

// ── encodings and escaping ───────────────────────────────────────────────────

/// Our side of `pgoracle encinfo`, line for line, through `pg.libpq`.
fn oursEncinfo(a: std.mem.Allocator, w: *std.Io.Writer) !void {
    const L = pg.libpq;
    var id: i32 = -1;
    while (id <= enc.max_encoding_id) : (id += 1) {
        try w.print("id {d} {x} {d}\n", .{ id, L.encodingToChar(id), L.validServerEncodingId(id) });
    }
    for (try enc.nameCandidates(a)) |n| {
        try w.print("name {x} {d} {d}\n", .{ n, L.charToEncoding(n), L.validServerEncoding(n) });
    }
    id = 0;
    while (id <= enc.max_encoding_id) : (id += 1) {
        if (L.encodingToChar(id).len == 0) continue;
        for ([_][]const u8{ "mblen", "mblenb", "mblens" }) |kind| {
            for (0..256) |b0| {
                var vals: [256]i32 = undefined;
                for (0..256) |b1| {
                    var s: [6]u8 = .{ @intCast(b0), @intCast(b1), 0, 0, 0, 0 };
                    if (!std.mem.eql(u8, kind, "mblens")) s[2..5].* = enc.mblen_tail;
                    // libpq reads a NUL-terminated string: give it up to the NUL
                    // and the NUL itself, which a C string always has.
                    const z = std.mem.indexOfScalar(u8, &s, 0).?;
                    vals[b1] = if (std.mem.eql(u8, kind, "mblen")) L.mblen(s[0 .. z + 1], id) else L.mblenBounded(s[0 .. z + 1], id);
                }
                try w.print("{s} {d} {d} ", .{ kind, id, b0 });
                if (std.mem.allEqual(i32, &vals, vals[0])) {
                    try w.print("*{d}\n", .{vals[0]});
                } else {
                    for (vals) |v| try w.print("{d},", .{v});
                    try w.writeByte('\n');
                }
            }
        }
        if (id == enc.utf8_id) continue;
        try w.print("dsplen {d} ", .{id});
        const e = pg.Encoding.fromId(id).?;
        for (0..256) |b0| try w.print("{d}", .{e.columns(@intCast(b0))});
        try w.writeByte('\n');
    }
}

/// The escape calls of `enc_enc.zig` through `pg.libpq` on a live
/// connection, as pgoracle makes them through libpq.
const OurEscaper = struct {
    gpa: std.mem.Allocator,
    c: *pg.conn.Conn,
    std_on: bool = true,
    buf: std.ArrayList(u8) = .empty,
    msg: std.ArrayList(u8) = .empty,
    held: ?[]u8 = null,
    enc_id: i32 = 0,

    pub fn mblen(e: *OurEscaper, s: []const u8) usize {
        return @intCast(pg.libpq.mblen(s, e.enc_id));
    }

    fn setStd(e: *OurEscaper, on: bool) !void {
        var r = try pg.libpq.exec(e.c, if (on) "SET standard_conforming_strings = on" else "SET standard_conforming_strings = off");
        r.deinit();
        e.std_on = on;
    }

    fn keepMessage(e: *OurEscaper) ![]const u8 {
        e.msg.clearRetainingCapacity();
        try e.msg.appendSlice(e.gpa, pg.libpq.errorMessage(e.c));
        return e.msg.items;
    }

    pub fn escape(e: *OurEscaper, func: enc.Func, input: []const u8) !enc.Outcome {
        const L = pg.libpq;
        switch (func) {
            .string_std, .string_nonstd, .bytea_std, .bytea_nonstd => {
                const want = func == .string_std or func == .bytea_std;
                if (e.std_on != want) try e.setStd(want);
            },
            else => {},
        }
        if (e.held) |h| e.gpa.free(h);
        e.held = null;
        e.buf.clearRetainingCapacity();
        switch (func) {
            .string_std, .string_nonstd => {
                try e.buf.resize(e.gpa, 2 * input.len + 1);
                var failed = false;
                const n = try L.escapeStringConn(e.c, e.buf.items, input, &failed);
                return .{ .out = e.buf.items[0..n], .failed = failed, .message = try e.keepMessage() };
            },
            .literal, .identifier => {
                const r = if (func == .literal) try L.escapeLiteral(e.c, e.gpa, input) else try L.escapeIdentifier(e.c, e.gpa, input);
                e.held = r;
                return .{ .out = r, .failed = r == null, .message = try e.keepMessage() };
            },
            .bytea_std, .bytea_nonstd => {
                const r = try L.escapeByteaConn(e.c, e.gpa, input);
                e.held = r;
                return .{ .out = r, .failed = false, .message = try e.keepMessage() };
            },
            .unescape_bytea => {
                const r = try L.unescapeBytea(e.gpa, input);
                e.held = r;
                return .{ .out = r, .failed = false, .message = "" };
            },
        }
    }

    fn deinit(e: *OurEscaper) void {
        if (e.held) |h| e.gpa.free(h);
        e.buf.deinit(e.gpa);
        e.msg.deinit(e.gpa);
    }
};

fn oursEscapeDigests(gpa: std.mem.Allocator, io: std.Io, dump: ?[4][]const u8, w: *std.Io.Writer) !void {
    var server: enc.FakeServer = undefined;
    try server.start(io);
    defer server.finish();
    var ci_buf: [256]u8 = undefined;
    const info = try server.conninfo(&ci_buf);
    var p = try pg.conninfo.parse(gpa, info);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, .none, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, .none);
    defer cfg.deinit();
    const c = try pg.conn.connect(gpa, io, &cfg, null);
    defer c.close();
    var e: OurEscaper = .{ .gpa = gpa, .c = c };
    defer e.deinit();
    try e.setStd(true);
    if (dump) |d| if (std.mem.eql(u8, d[0], "-")) {
        return enc.dumpBucket(w, std.meta.stringToEnum(enc.Func, d[1]).?, std.meta.stringToEnum(enc.Part, d[2]).?, try std.fmt.parseInt(u8, d[3], 10), &e);
    };
    var id: i32 = 0;
    while (id <= enc.max_encoding_id + 1) : (id += 1) {
        const name = if (id > enc.max_encoding_id) enc.unknown_encoding else pg.libpq.encodingToChar(id);
        if (name.len == 0) continue;
        if (dump) |d| if (!std.mem.eql(u8, d[0], name)) continue;
        if (try pg.libpq.setClientEncoding(c, name) != 0) {
            try w.print("setenc {s} ERR {x}\n", .{ name, pg.libpq.errorMessage(c) });
            continue;
        }
        try w.print("setenc {s} {d}\n", .{ name, pg.libpq.clientEncoding(c) });
        var multibyte = false;
        for (0..256) |b| {
            if (pg.libpq.mblen(&.{ @intCast(b), 0xa1, 0 }, id) > 1) multibyte = true;
        }
        if (dump) |d| {
            return enc.dumpBucket(w, std.meta.stringToEnum(enc.Func, d[1]).?, std.meta.stringToEnum(enc.Part, d[2]).?, try std.fmt.parseInt(u8, d[3], 10), &e);
        }
        try enc.digestAll(w, name, &enc.Func.text, multibyte, &e);
        if (multibyte and id <= enc.max_encoding_id) {
            e.enc_id = id;
            try enc.validityAll(w, name, &e);
        }
    }
    if (dump == null) try enc.digestAll(w, "-", &enc.Func.bytea, false, &e);
}

/// Line-by-line comparison; prints the first few differences. Returns the
/// lines compared and the differing ones (the differing lines are kept in
/// `diffs` when given).
fn compareLines(a: std.mem.Allocator, label: []const u8, theirs: []const u8, ours: []const u8, diffs: ?*std.ArrayList([]const u8)) !struct { usize, usize } {
    var tl = std.mem.splitScalar(u8, theirs, '\n');
    var ol = std.mem.splitScalar(u8, ours, '\n');
    var n: usize = 0;
    var bad: usize = 0;
    while (true) {
        const t = tl.next();
        const o = ol.next();
        if (t == null and o == null) break;
        const tt = t orelse "";
        const oo = o orelse "";
        if (tt.len == 0 and oo.len == 0) continue;
        n += 1;
        if (!std.mem.eql(u8, tt, oo)) {
            bad += 1;
            if (diffs) |d| try d.append(a, tt);
            if (bad <= 12) std.debug.print("FAIL: {s}\n  libpq {s}\n  ours  {s}\n", .{ label, tt[0..@min(tt.len, 300)], oo[0..@min(oo.len, 300)] });
        }
    }
    return .{ n, bad };
}

fn encodingStep(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, mount: []const u8, capture: bool) !bool {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var ok = true;

    const theirs_info = try oracle(a, io, env, mount, "encinfo");
    var ours_info: std.Io.Writer.Allocating = .init(a);
    try oursEncinfo(a, &ours_info.writer);
    const n1, const bad1 = try compareLines(a, "encoding facts", theirs_info, ours_info.written(), null);
    std.debug.print("interop-pg: encoding names, numbers, PQmblen: {d} lines, {d} differ\n", .{ n1, bad1 });
    if (bad1 != 0) ok = false;

    // Both sides against their own stand-in server (enc_corpus.FakeServer):
    // PostgreSQL 19 cannot report standard_conforming_strings off or a
    // client_encoding the client does not know.
    const theirs_esc = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "none", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", mount, image, "escape" });
    var ours_esc: std.Io.Writer.Allocating = .init(a);
    try oursEscapeDigests(gpa, io, null, &ours_esc.writer);
    var diffs: std.ArrayList([]const u8) = .empty;
    const n2, const bad2 = try compareLines(a, "escape digest", theirs_esc, ours_esc.written(), &diffs);
    std.debug.print("interop-pg: escaping: {d} buckets, {d} differ\n", .{ n2, bad2 });
    if (bad2 != 0) ok = false;
    // The first few differing buckets, input by input.
    for (diffs.items[0..@min(diffs.items.len, 4)]) |line| {
        var f = std.mem.tokenizeScalar(u8, line, ' ');
        const d: [4][]const u8 = .{ f.next() orelse continue, f.next() orelse continue, f.next() orelse continue, f.next() orelse continue };
        if (std.mem.eql(u8, d[0], "setenc")) continue;
        const t = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "none", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", mount, image, "escape", d[0], d[1], d[2], d[3] });
        var o: std.Io.Writer.Allocating = .init(a);
        try oursEscapeDigests(gpa, io, d, &o.writer);
        const label = try std.fmt.allocPrint(a, "escape {s} {s} {s} {s} (input out failed message)", .{ d[0], d[1], d[2], d[3] });
        _ = try compareLines(a, label, t, o.written(), null);
    }

    // libpq's character lengths and validity maps, for the hermetic test
    // in encoding.zig.
    {
        var rules: std.Io.Writer.Allocating = .init(a);
        var it = std.mem.splitScalar(u8, theirs_esc, '\n');
        while (it.next()) |line| if (std.mem.startsWith(u8, line, "m ") or std.mem.startsWith(u8, line, "v")) {
            try rules.writer.print("{s}\n", .{line});
        };
        if (capture) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = encoding_rules, .data = rules.written() });
            std.debug.print("interop-pg: wrote {s}\n", .{encoding_rules});
        } else if (std.Io.Dir.cwd().readFileAlloc(io, encoding_rules, a, .limited(4 << 20))) |committed| {
            if (!std.mem.eql(u8, committed, rules.written())) {
                std.debug.print("FAIL: {s} differs from libpq's live maps — run with --capture and review\n", .{encoding_rules});
                ok = false;
            }
        } else |e| {
            std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ encoding_rules, @errorName(e) });
            ok = false;
        }
    }
    var rec: std.Io.Writer.Allocating = .init(a);
    for ([_][]const u8{ theirs_info, theirs_esc }, [_][]const u8{ "encinfo", "escape" }) |text, name| {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(text, &h, .{});
        try rec.writer.print("{s} {x} {d}\n", .{ name, h, countLines(text) });
    }
    if (capture) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = encoding_verdicts, .data = rec.written() });
        std.debug.print("interop-pg: wrote {s}\n", .{encoding_verdicts});
    } else if (std.Io.Dir.cwd().readFileAlloc(io, encoding_verdicts, a, .limited(1 << 16))) |committed| {
        if (!std.mem.eql(u8, committed, rec.written())) {
            std.debug.print("FAIL: {s} differs from libpq's live outputs — run with --capture and review\n", .{encoding_verdicts});
            ok = false;
        }
    } else |e| {
        std.debug.print("FAIL: {s}: {s} (run with --capture)\n", .{ encoding_verdicts, @errorName(e) });
        ok = false;
    }
    return ok;
}

/// One LO operation through `pg.libpq.lo…`.
fn oursLo(a: std.mem.Allocator, c: *pg.conn.Conn, op: anytype, st: *script.LoState, out: *std.Io.Writer) !void {
    const L = pg.libpq;
    const x = op.args;
    const fd: i32 = @intCast(st.arg(x[0]));
    var data: ?[]const u8 = null;
    const result: i64 = switch (op.func) {
        .open => blk: {
            const r = try L.loOpen(c, @intCast(st.arg(x[0])), @intCast(x[1]));
            if (r >= 0) st.fd = r;
            break :blk r;
        },
        .close => try L.loClose(c, fd),
        .read => blk: {
            const buf = try a.alloc(u8, @intCast(x[1]));
            const r = try L.loRead(c, fd, buf);
            if (r >= 0) data = buf[0..@intCast(r)];
            break :blk r;
        },
        .write => try L.loWrite(c, fd, op.data),
        .lseek => try L.loLseek(c, fd, @intCast(x[1]), @intCast(x[2])),
        .lseek64 => try L.loLseek64(c, fd, x[1], @intCast(x[2])),
        .creat => blk: {
            const r = try L.loCreat(c, @intCast(x[0]));
            if (r != 0) st.oid = r;
            break :blk r;
        },
        .create => blk: {
            const r = try L.loCreate(c, @intCast(st.arg(x[0])));
            if (r != 0) st.oid = r;
            break :blk r;
        },
        .tell => try L.loTell(c, fd),
        .tell64 => try L.loTell64(c, fd),
        .truncate => try L.loTruncate(c, fd, @intCast(x[1])),
        .truncate64 => try L.loTruncate64(c, fd, x[1]),
        .unlink => try L.loUnlink(c, @intCast(st.arg(x[0]))),
        .import, .import_oid => blk: {
            var r: std.Io.Reader = .fixed(op.data);
            const got = try L.loImport(c, &r, if (op.func == .import) 0 else @intCast(st.arg(x[0])));
            if (got != 0) st.oid = got;
            break :blk got;
        },
        .@"export" => blk: {
            var aw: std.Io.Writer.Allocating = .init(a);
            const r = try L.loExport(c, @intCast(st.arg(x[0])), &aw.writer);
            if (r == 1) data = aw.written();
            break :blk r;
        },
    };
    try script.loSummary(out, op.func, result, data, L.errorMessage(c));
}

/// Large objects through the query API (`pg.largeobject`) against the same
/// objects read through libpq's shape (`libpq.loExport`, proven against
/// libpq by the query differential).
fn loApiCheck(a: std.mem.Allocator, c: *pg.conn.Conn, n: *usize, bad: *usize, comptime Pair: type) !void {
    const lo = pg.largeobject;
    const data = try a.alloc(u8, 3 * lo.max_chunk / 2 + 17);
    for (data, 0..) |*x, i| x.* = @truncate(i *% 131 +% i / 509);
    // Outside a transaction: refused before anything is sent.
    Pair.check("lo open outside a transaction", "NotInTransaction", if (lo.open(c, 1, .{})) |_| "opened" else |e| @errorName(e), n, bad);
    _ = try c.exec("BEGIN", .{});
    const oid = try lo.create(c, 0);
    {
        var obj = try lo.open(c, oid, .{ .write = true });
        var wbuf: [4096]u8 = undefined;
        var wr = obj.writer(&wbuf);
        try wr.interface.writeAll(data);
        try wr.interface.flush();
        const end = try obj.tell();
        Pair.check("lo tell after the writes", try std.fmt.allocPrint(a, "{d}", .{data.len}), try std.fmt.allocPrint(a, "{d}", .{end}), n, bad);
        _ = try obj.seek(10, .start);
        var rbuf: [1000]u8 = undefined;
        var rd = obj.reader(&rbuf);
        const back = try rd.interface.allocRemaining(a, .unlimited);
        Pair.check("lo read back from 10", try std.fmt.allocPrint(a, "{x}", .{data[10..]}), try std.fmt.allocPrint(a, "{x}", .{back}), n, bad);
        try obj.truncate(100);
        _ = try obj.seek(-4, .end);
        var tail: [10]u8 = undefined;
        const got = try obj.read(&tail);
        Pair.check("lo truncated, read near the end", try std.fmt.allocPrint(a, "{x}", .{data[96..100]}), try std.fmt.allocPrint(a, "{x}", .{tail[0..got]}), n, bad);
        try obj.close();
    }
    // The same object through libpq's shape.
    var aw: std.Io.Writer.Allocating = .init(a);
    _ = try pg.libpq.loExport(c, oid, &aw.writer);
    Pair.check("lo libpq export of the API's object", try std.fmt.allocPrint(a, "{x}", .{data[0..100]}), try std.fmt.allocPrint(a, "{x}", .{aw.written()}), n, bad);
    // import / exportTo round trip, then unlink.
    var r: std.Io.Reader = .fixed(data);
    const oid2 = try lo.import(c, &r, 0);
    var aw2: std.Io.Writer.Allocating = .init(a);
    try lo.exportTo(c, oid2, &aw2.writer);
    Pair.check("lo import / exportTo", try std.fmt.allocPrint(a, "{d}", .{data.len}), try std.fmt.allocPrint(a, "{d}", .{if (std.mem.eql(u8, data, aw2.written())) aw2.written().len else 0}), n, bad);
    try lo.unlink(c, oid2);
    // A missing object: the server's error, the connection goes on.
    const missing = if (lo.open(c, oid2, .{})) |_| "opened" else |e| @errorName(e);
    Pair.check("lo open of an unlinked object", "ServerError 42704", try std.fmt.allocPrint(a, "{s} {s}", .{ missing, if (c.serverError()) |se| se.field('C') orelse "" else "" }), n, bad);
    _ = try c.exec("ROLLBACK", .{});
}

/// Passwords set by one side log in through the other, on a SCRAM server:
/// `Conn.changePassword` (this module's SCRAM secret) checked by libpq's
/// login, PQchangePassword's checked by this module's; a wrong password is
/// refused either way.
fn passwordLoginCheck(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var server = try Server.start(gpa, io, env, .scram);
    defer server.stop(gpa, io, env);
    const base = try std.fmt.allocPrint(a, "host=127.0.0.1 port={d} dbname=postgres sslmode=disable", .{server.port});
    const admin = try std.fmt.allocPrint(a, "{s} user=postgres password=" ++ test_password, .{base});
    // Ours sets pgq_ours's password; the role for libpq's is made too.
    {
        var cfg = try pg.Config.fromConninfo(gpa, admin, .none, null);
        defer cfg.deinit();
        const c = try pg.conn.connect(gpa, io, &cfg, null);
        defer c.close();
        _ = try c.exec("DROP ROLE IF EXISTS pgq_ours", .{});
        _ = try c.exec("DROP ROLE IF EXISTS pgq_libpq", .{});
        _ = try c.exec("CREATE ROLE pgq_ours LOGIN", .{});
        _ = try c.exec("CREATE ROLE pgq_libpq LOGIN", .{});
        try c.changePassword("pgq_ours", "Ours-pw1");
    }
    // libpq sets pgq_libpq's (a query script: connect, PQchangePassword).
    const work = work_dir ++ "/passwords";
    try std.Io.Dir.cwd().createDirPath(io, work);
    var sc: std.Io.Writer.Allocating = .init(a);
    try sc.writer.print("C\t{x}\nCPW\t{x}\t{x}\n", .{ admin, "pgq_libpq", "Libpq-pw2" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/script.txt", .data = sc.written() });
    var logins: std.Io.Writer.Allocating = .init(a);
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "pgq_ours", "Ours-pw1", true },
        .{ "pgq_ours", "wrong", false },
        .{ "pgq_libpq", "Libpq-pw2", true },
        .{ "pgq_libpq", "wrong", false },
    };
    for (cases) |cs| try logins.writer.print("{x}\n", .{try std.fmt.allocPrint(a, "{s} user={s} password={s}", .{ base, cs[0], cs[1] })});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/logins.hex", .data = logins.written() });
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);
    const set = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "host", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", oracle_mount, "-v", try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image, "exec", "/work/script.txt" });
    var n: usize = 1;
    var bad: usize = 0;
    if (std.mem.indexOf(u8, set, "PGRES_COMMAND_OK") == null) {
        bad += 1;
        std.debug.print("FAIL: PQchangePassword did not run: {s}\n", .{set[0..@min(set.len, 300)]});
    }
    const theirs = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "host", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", oracle_mount, "-v", try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image, "connect", "/work/logins.hex" });
    var lines = std.mem.splitScalar(u8, theirs, '\n');
    for (cases) |cs| {
        const info = try std.fmt.allocPrint(a, "{s} user={s} password={s}", .{ base, cs[0], cs[1] });
        const libpq_ok = std.mem.startsWith(u8, lines.next() orelse "", "OK");
        var cfg = try pg.Config.fromConninfo(gpa, info, .none, null);
        defer cfg.deinit();
        const ours_ok = if (pg.conn.connect(gpa, io, &cfg, null)) |c| blk: {
            c.close();
            break :blk true;
        } else |_| false;
        n += 2;
        if (libpq_ok != cs[2] or ours_ok != cs[2]) {
            bad += 1;
            std.debug.print("FAIL: login {s}/{s}: libpq {}, ours {}, expected {}\n", .{ cs[0], cs[1], libpq_ok, ours_ok, cs[2] });
        }
    }
    const sp_n, const sp_bad = try saslprepLogins(a, gpa, io, env, oracle_mount, base, admin, work, work_abs);
    n += sp_n;
    bad += sp_bad;
    std.debug.print("interop-pg: passwords set by one side, logins by both: {d} checks, {d} differ\n", .{ n, bad });
    return .{ n, bad };
}

/// SASLprep: passwords it maps, normalizes or refuses (then the raw bytes
/// count), each set three ways — by the server itself from SQL, by this
/// module's `changePassword`, by libpq's PQchangePassword — and logged into
/// by both sides with the password, with what it prepares to, and wrongly.
const SaslprepCase = struct { pw: []const u8, logins: []const struct { []const u8, bool } };
const saslprep_cases = [_]SaslprepCase{
    // SOFT HYPHEN is mapped to nothing: "IX" is the same password.
    .{ .pw = "I\u{00AD}X", .logins = &.{ .{ "I\u{00AD}X", true }, .{ "IX", true }, .{ "I-X", false } } },
    // ROMAN NUMERAL NINE, NFKC to "IX".
    .{ .pw = "\u{2168}", .logins = &.{ .{ "\u{2168}", true }, .{ "IX", true }, .{ "ix", false } } },
    // FEMININE ORDINAL INDICATOR, NFKC to "a"; a ligature, NFKC to "fi".
    .{ .pw = "\u{00AA}bc\u{FB01}", .logins = &.{ .{ "abcfi", true }, .{ "\u{00AA}bc\u{FB01}", true } } },
    // NO-BREAK SPACE to SPACE; ZERO WIDTH SPACE to SPACE too (C.1.2 first).
    .{ .pw = "a\u{00A0}b\u{200B}c", .logins = &.{ .{ "a b c", true }, .{ "abc", false } } },
    // A control character: prohibited, so the raw bytes are the password.
    .{ .pw = "\x07bell", .logins = &.{ .{ "\x07bell", true }, .{ "bell", false } } },
    // ALEF then a digit: the bidi rule fails, the raw bytes count.
    .{ .pw = "\u{0627}1", .logins = &.{ .{ "\u{0627}1", true }, .{ "1", false } } },
    // Hebrew at both ends: allowed, unchanged.
    .{ .pw = "\u{05D0}1\u{05D1}", .logins = &.{.{ "\u{05D0}1\u{05D1}", true }} },
    // Only a character mapped to nothing: empty after the mapping, raw bytes count.
    .{ .pw = "\u{00AD}", .logins = &.{ .{ "\u{00AD}", true }, .{ "\u{034F}", false } } },
    // A code point unassigned in Unicode 3.2 (U+0221): refused, raw bytes count.
    .{ .pw = "x\u{0221}", .logins = &.{.{ "x\u{0221}", true }} },
};

/// `password='…'` with libpq's quoting.
fn quotedPassword(a: std.mem.Allocator, pw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, "password='");
    for (pw) |ch| {
        if (ch == '\'' or ch == '\\') try out.append(a, '\\');
        try out.append(a, ch);
    }
    try out.append(a, '\'');
    return out.items;
}

fn saslprepLogins(a: std.mem.Allocator, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, base: []const u8, admin: []const u8, work: []const u8, work_abs: []const u8) !struct { usize, usize } {
    const setters = [_][]const u8{ "srv", "ours", "libpq" };
    var sp_script: std.Io.Writer.Allocating = .init(a);
    try sp_script.writer.print("C\t{x}\n", .{admin});
    {
        var cfg = try pg.Config.fromConninfo(gpa, admin, .none, null);
        defer cfg.deinit();
        const c = try pg.conn.connect(gpa, io, &cfg, null);
        defer c.close();
        for (saslprep_cases, 0..) |cs, i| for (setters) |who| {
            const role = try std.fmt.allocPrint(a, "pgq_sp_{s}_{d}", .{ who, i });
            _ = try c.exec(try std.fmt.allocPrint(a, "DROP ROLE IF EXISTS {s}", .{role}), .{});
            _ = try c.exec(try std.fmt.allocPrint(a, "CREATE ROLE {s} LOGIN", .{role}), .{});
            if (std.mem.eql(u8, who, "srv")) {
                // The server prepares the password itself (password_encryption is scram-sha-256).
                _ = try c.exec(try std.fmt.allocPrint(a, "ALTER ROLE {s} PASSWORD $pw${s}$pw$", .{ role, cs.pw }), .{});
            } else if (std.mem.eql(u8, who, "ours")) {
                try c.changePassword(role, cs.pw);
            } else try sp_script.writer.print("CPW\t{x}\t{x}\n", .{ role, cs.pw });
        };
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/sp_script.txt", .{work}), .data = sp_script.written() });
    const set = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "host", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", oracle_mount, "-v", try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image, "exec", "/work/sp_script.txt" });
    var n: usize = 0;
    var bad: usize = 0;
    if (std.mem.count(u8, set, "PGRES_COMMAND_OK") < saslprep_cases.len) {
        bad += 1;
        std.debug.print("FAIL: PQchangePassword (SASLprep cases) did not run: {s}\n", .{set[0..@min(set.len, 300)]});
    }
    var infos: std.ArrayList([]const u8) = .empty;
    var wants: std.ArrayList(bool) = .empty;
    var logins: std.Io.Writer.Allocating = .init(a);
    for (saslprep_cases, 0..) |cs, i| for (setters) |who| {
        const role = try std.fmt.allocPrint(a, "pgq_sp_{s}_{d}", .{ who, i });
        for (cs.logins) |l| {
            const info = try std.fmt.allocPrint(a, "{s} user={s} {s}", .{ base, role, try quotedPassword(a, l[0]) });
            try infos.append(a, info);
            try wants.append(a, l[1]);
            try logins.writer.print("{x}\n", .{info});
        }
    };
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/sp_logins.hex", .{work}), .data = logins.written() });
    const theirs = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "host", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", oracle_mount, "-v", try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), image, "connect", "/work/sp_logins.hex" });
    var lines = std.mem.splitScalar(u8, theirs, '\n');
    for (infos.items, wants.items) |info, want| {
        const libpq_ok = std.mem.startsWith(u8, lines.next() orelse "", "OK");
        var cfg = try pg.Config.fromConninfo(gpa, info, .none, null);
        defer cfg.deinit();
        const ours_ok = if (pg.conn.connect(gpa, io, &cfg, null)) |c| blk: {
            c.close();
            break :blk true;
        } else |_| false;
        n += 2;
        if (libpq_ok != want or ours_ok != want) {
            bad += 1;
            std.debug.print("FAIL: SASLprep login {f}: libpq {}, ours {}, expected {}\n", .{ std.zig.fmtString(info), libpq_ok, ours_ok, want });
        }
    }
    return .{ n, bad };
}

// ── OAuth ────────────────────────────────────────────────────────────────────

const OurOAuthHook = struct {
    log: std.ArrayList(u8) = .empty,
    a: std.mem.Allocator,

    fn give(ctx: ?*anyopaque, gpa: std.mem.Allocator, req: pg.oauth.TokenRequest) std.mem.Allocator.Error!?[]u8 {
        const h: *OurOAuthHook = @ptrCast(@alignCast(ctx.?));
        try h.log.print(h.a, "hook {s} {s}\n", .{ req.discovery_uri, req.scope orelse "-" });
        return try gpa.dupe(u8, "tok-123");
    }
};

/// The OAUTHBEARER exchange against the corpus's stand-in server: what
/// libpq sends on each connection (its discovery request, its bearer token
/// on a second connection, its answer to a refused token), what its hook is
/// asked, and whether it connects — against the same from this module.
fn oauthDifferential(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { oauth_fake.Scenario, []const u8 }{
        .{ .discover, "oauth_issuer=https://issuer.example oauth_client_id=cid" },
        .{ .discover, "oauth_issuer=https://issuer.example oauth_client_id=cid oauth_scope=mine" },
        .{ .discover, "oauth_issuer=https://issuer.example/.well-known/openid-configuration oauth_client_id=cid" },
        .{ .refuse, "oauth_issuer=https://issuer.example/.well-known/openid-configuration oauth_client_id=cid" },
        .{ .mixup, "oauth_issuer=https://issuer.example oauth_client_id=cid" },
        .{ .discover, "oauth_issuer=https://issuer.example" },
        .{ .discover, "oauth_issuer=https://issuer.example oauth_client_id=cid require_auth=scram-sha-256" },
    };
    var n: usize = 0;
    var bad: usize = 0;
    for (cases) |cs| {
        const theirs = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "none", "--security-opt", "label=disable", "--entrypoint", "/pgoracle", "-v", oracle_mount, image, "oauth", @tagName(cs[0]), cs[1] });
        var server: oauth_fake.Server = undefined;
        try server.start(io, gpa, cs[0]);
        defer server.deinit();
        var hook: OurOAuthHook = .{ .a = a };
        const info = try std.fmt.allocPrint(a, "host=127.0.0.1 port={d} user=u dbname=d sslmode=disable gssencmode=disable {s}", .{ server.port(), cs[1] });
        var cfg = try pg.Config.fromConninfo(gpa, info, .none, null);
        defer cfg.deinit();
        cfg.oauth_token = .{ .ctx = &hook, .token = OurOAuthHook.give };
        const ok = if (pg.conn.connect(gpa, io, &cfg, null)) |c| blk: {
            c.close();
            break :blk true;
        } else |_| false;
        server.finish();
        var ours: std.Io.Writer.Allocating = .init(a);
        try ours.writer.print("connect {s}\n", .{if (ok) "OK" else "ERR"});
        try ours.writer.writeAll(hook.log.items);
        try ours.writer.writeAll(server.record());
        try recorded.print("oauth {t} {s}\n{s}", .{ cs[0], cs[1], theirs });
        n += 1;
        if (!std.mem.eql(u8, theirs, ours.written())) {
            bad += 1;
            std.debug.print("FAIL: oauth {t} {s}\n  libpq:\n{s}  ours:\n{s}", .{ cs[0], cs[1], theirs, ours.written() });
        }
    }
    std.debug.print("interop-pg: OAuth exchanges against libpq: {d} cases, {d} differ\n", .{ n, bad });
    return .{ n, bad };
}

// ── Kerberos / GSS, live ───────────────────────────────────────────────────
//
// A KDC (MIT krb5, Debian's package, in its own container: realm PG.TEST), the
// image's PostgreSQL with a keytab for `postgres/db.example.com`, libpq of the image
// with a ticket cache, and this module with the same cache through
// `tools/gssprov.zig`, a `pg.gss.Provider` over the host's real
// `libgssapi_krb5` (the tool only; the module has no Kerberos). The credentials
// are tickets `kinit` obtained in the KDC container for two users, `alice` and
// `bob`, and a third scenario with none.

const kdc_image = "localhost/zig-libs-pg-krb5-kdc:20261027";
const kdc_containerfile = "modules/pg/tools/krb5-kdc.Containerfile";
const kdc_containerdir = "modules/pg/tools";
/// The KDC image's `krb5-kdc` package: an image from another snapshot is refused.
const kdc_package = "1.21.3-5";
const gssprov_src = "modules/pg/tools/gssprov.zig";
const gssprov_bin = work_dir ++ "/gssprov";
const gss_verdicts = "modules/pg/src/testdata/gss_libpq.txt";

const krb5_conf_tmpl =
    \\[libdefaults]
    \\ default_realm = PG.TEST
    \\ dns_lookup_kdc = false
    \\ dns_lookup_realm = false
    \\ dns_canonicalize_hostname = false
    \\ rdns = false
    \\ udp_preference_limit = 1
    \\ ticket_lifetime = 1d
    \\[domain_realm]
    \\ .example.com = PG.TEST
    \\ db.example.com = PG.TEST
    \\[realms]
    \\ PG.TEST = {{
    \\  kdc = 127.0.0.1:{d}
    \\ }}
    \\
;
const kdc_conf_tmpl =
    \\[kdcdefaults]
    \\ kdc_listen = 127.0.0.1:{d}
    \\ kdc_tcp_listen = 127.0.0.1:{d}
    \\[realms]
    \\ PG.TEST = {{
    \\  database_name = /tmp/kdb/principal
    \\  key_stash_file = /tmp/kdb/.k5
    \\  acl_file = /tmp/kdb/kadm5.acl
    \\  max_life = 1d
    \\ }}
    \\
;
/// Runs in the KDC container: the database, the service principal (its
/// keytab goes to PostgreSQL), two users with tickets, then the KDC.
const kdc_setup_sh =
    \\set -e
    \\mkdir -p /tmp/kdb
    \\export KRB5_CONFIG=/out/krb5.conf KRB5_KDC_PROFILE=/out/kdc.conf
    \\kdb5_util create -r PG.TEST -s -P masterpw >/dev/null
    \\kadmin.local -q "addprinc -randkey postgres/db.example.com" >/dev/null
    \\kadmin.local -q "ktadd -k /out/postgres.keytab postgres/db.example.com" >/dev/null
    \\for u in alice bob; do kadmin.local -q "addprinc -pw ${u}pw $u" >/dev/null; done
    \\krb5kdc -n &
    \\sleep 1
    \\for u in alice bob; do echo ${u}pw | KRB5CCNAME=FILE:/out/cc_$u kinit $u >/dev/null; done
    \\touch /out/ready
    \\exec sleep 3600
    \\
;

/// The tools the step needs, built once: `gssprov` for glibc, like `pgoracle`.
fn buildGssprov(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !void {
    try std.Io.Dir.cwd().createDirPath(io, work_dir);
    const zig = env.get("ZIG") orelse "zig";
    gpa.free(try run(gpa, io, env, &.{
        zig,                          "build-exe",   gssprov_src,  "-lc", "-target", "native-linux-gnu.2.36", "-OReleaseSafe",
        "-femit-bin=" ++ gssprov_bin, "--cache-dir", ".zig-cache",
    }));
}

fn ensureKdcImage(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !void {
    if (run(gpa, io, env, &.{ "podman", "image", "exists", kdc_image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pg: building {s}\n", .{kdc_image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "build", "-q", "-t", kdc_image, "-f", kdc_containerfile, kdc_containerdir }));
    }
    const v = try run(gpa, io, env, &.{ "podman", "run", "--rm", "--network", "none", kdc_image, "dpkg-query", "-W", "-f", "${Package} ${Version}\n", "krb5-kdc" });
    defer gpa.free(v);
    if (std.mem.find(u8, v, "krb5-kdc " ++ kdc_package) == null) {
        std.debug.print("interop-pg: the KDC image is not krb5-kdc {s}: {s}\n", .{ kdc_package, v });
        return error.WrongKdcImage;
    }
}

/// The KDC container: returns its id (allocated in `a`) and the absolute
/// directory with `krb5.conf`, `postgres.keytab` and the ticket caches.
fn startKdc(a: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !struct { []const u8, []const u8 } {
    const dir = work_dir ++ "/gss/krb";
    try std.Io.Dir.cwd().createDirPath(io, dir);
    for ([_][]const u8{ "ready", "postgres.keytab", "cc_alice", "cc_bob" }) |f| std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/{s}", .{ dir, f })) catch {};
    const port = try Server.freePort(io);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dir ++ "/krb5.conf", .data = try std.fmt.allocPrint(a, krb5_conf_tmpl, .{port}) });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dir ++ "/kdc.conf", .data = try std.fmt.allocPrint(a, kdc_conf_tmpl, .{ port, port }) });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dir ++ "/setup.sh", .data = kdc_setup_sh });
    const abs = try std.Io.Dir.cwd().realPathFileAlloc(io, dir, a);
    const raw = try run(a, io, env, &.{
        "podman", "run",                                         "-d",           "--rm", "--network", "host",          "--security-opt", "label=disable",
        "-v",     try std.fmt.allocPrint(a, "{s}:/out", .{abs}), "--entrypoint", "sh",   kdc_image,   "/out/setup.sh",
    });
    const id = std.mem.trim(u8, raw, " \n");
    errdefer Server.kill(a, io, env, id);
    for (0..300) |_| {
        if (std.Io.Dir.cwd().access(io, dir ++ "/ready", .{})) |_| return .{ id, abs } else |_| {}
        try io.sleep(.fromMilliseconds(200), .awake);
    }
    return error.KdcNotReady;
}

/// The real GSS-API of this host, behind a `gssprov` process whose
/// environment names one ticket cache.
const GssHelper = struct {
    child: std.process.Child,
    gpa: std.mem.Allocator,
    io: std.Io,
    wbuf: [1 << 16]u8 = undefined,
    rbuf: [1 << 20]u8 = undefined,
    w: std.Io.File.Writer = undefined,
    r: std.Io.File.Reader = undefined,
    /// The mechanism's text of the last failure (for a failed case's report).
    err_buf: [512]u8 = undefined,
    err_len: usize = 0,

    fn noteError(h: *GssHelper, ans: []const u8) void {
        h.err_len = 0;
        if (!std.mem.startsWith(u8, ans, "ERR ")) return h.noteText(ans);
        const hex = ans[4..];
        const n = @min(hex.len / 2, h.err_buf.len);
        _ = std.fmt.hexToBytes(h.err_buf[0..n], hex[0 .. n * 2]) catch return;
        h.err_len = n;
    }

    fn noteText(h: *GssHelper, text: []const u8) void {
        h.err_len = @min(text.len, h.err_buf.len);
        @memcpy(h.err_buf[0..h.err_len], text[0..h.err_len]);
    }

    fn spawn(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, krb5_conf: []const u8, ccname: []const u8) !*GssHelper {
        var m = try env.clone(gpa);
        defer m.deinit();
        try m.put("KRB5_CONFIG", krb5_conf);
        try m.put("KRB5CCNAME", ccname);
        const h = try gpa.create(GssHelper);
        errdefer gpa.destroy(h);
        h.* = .{
            .child = try std.process.spawn(io, .{ .argv = &.{gssprov_bin}, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit, .environ_map = &m }),
            .gpa = gpa,
            .io = io,
        };
        h.w = h.child.stdin.?.writer(io, &h.wbuf);
        h.r = h.child.stdout.?.reader(io, &h.rbuf);
        return h;
    }

    fn stop(h: *GssHelper) void {
        h.w.interface.writeAll("quit\n") catch {};
        h.w.interface.flush() catch {};
        _ = h.child.wait(h.io) catch {};
        h.gpa.destroy(h);
    }

    /// One request line, one answer line (valid until the next call).
    fn call(h: *GssHelper, comptime fmt: []const u8, args: anytype) ![]const u8 {
        h.w.interface.print(fmt ++ "\n", args) catch |e| {
            h.noteText(@errorName(e));
            return e;
        };
        h.w.interface.flush() catch |e| {
            h.noteText(@errorName(e));
            return e;
        };
        return (h.r.interface.takeDelimiter('\n') catch |e| {
            h.noteText(@errorName(e));
            return e;
        }) orelse {
            h.noteText("helper closed");
            return error.HelperClosed;
        };
    }

    fn fail(h: *GssHelper, ans: []const u8) error{GssFailed} {
        h.noteError(ans);
        return error.GssFailed;
    }

    fn provider(h: *GssHelper) pg.gss.Provider {
        return .{ .ctx = h, .has_credentials = hasCredentials, .start = start };
    }

    fn hasCredentials(ctx: ?*anyopaque) bool {
        const h: *GssHelper = @ptrCast(@alignCast(ctx.?));
        const ans = h.call("cred", .{}) catch return false;
        return std.mem.eql(u8, ans, "OK 1");
    }

    fn start(ctx: ?*anyopaque, gpa: std.mem.Allocator, target: pg.gss.Target) pg.gss.Error!pg.gss.Context {
        const h: *GssHelper = @ptrCast(@alignCast(ctx.?));
        const ans = h.call("start {d} {d} {x}", .{ @intFromBool(target.delegate), @intFromBool(target.encryption), target.service_host }) catch return error.GssFailed;
        if (!std.mem.startsWith(u8, ans, "OK ")) return h.fail(ans);
        const id = std.fmt.parseInt(usize, ans[3..], 10) catch return error.GssFailed;
        const c = try gpa.create(HelperContext);
        c.* = .{ .h = h, .id = id, .gpa = gpa };
        return .{ .ptr = c, .vtable = &helper_vtable };
    }
};

const HelperContext = struct { h: *GssHelper, id: usize, gpa: std.mem.Allocator };

const helper_vtable: pg.gss.Context.VTable = .{ .step = hcStep, .wrap = hcWrap, .unwrap = hcUnwrap, .max_plain = hcMax, .deinit = hcDeinit };

fn hcOf(p: *anyopaque) *HelperContext {
    return @ptrCast(@alignCast(p));
}

/// `-` is the empty token on the wire.
fn hexOrDash(gpa: std.mem.Allocator, hex: []const u8) pg.gss.Error![]u8 {
    if (std.mem.eql(u8, hex, "-")) return gpa.alloc(u8, 0);
    const b = try gpa.alloc(u8, hex.len / 2);
    errdefer gpa.free(b);
    _ = std.fmt.hexToBytes(b, hex) catch return error.GssFailed;
    return b;
}

fn hcStep(p: *anyopaque, gpa: std.mem.Allocator, server_token: ?[]const u8) pg.gss.Error!pg.gss.Step {
    const c = hcOf(p);
    const tok = server_token orelse "";
    const ans = (if (tok.len == 0) c.h.call("step {d} -", .{c.id}) else c.h.call("step {d} {x}", .{ c.id, tok })) catch return error.GssFailed;
    if (!std.mem.startsWith(u8, ans, "OK ")) return c.h.fail(ans);
    var f = std.mem.splitScalar(u8, ans[3..], ' ');
    const complete = std.mem.eql(u8, f.next() orelse return error.GssFailed, "1");
    return .{ .token = try hexOrDash(gpa, f.next() orelse return error.GssFailed), .complete = complete };
}

fn hcWrap(p: *anyopaque, gpa: std.mem.Allocator, plain: []const u8) pg.gss.Error![]u8 {
    const c = hcOf(p);
    const ans = (if (plain.len == 0) c.h.call("wrap {d} -", .{c.id}) else c.h.call("wrap {d} {x}", .{ c.id, plain })) catch return error.GssFailed;
    if (!std.mem.startsWith(u8, ans, "OK ")) return c.h.fail(ans);
    return hexOrDash(gpa, ans[3..]);
}

fn hcUnwrap(p: *anyopaque, gpa: std.mem.Allocator, token: []const u8) pg.gss.Error![]u8 {
    const c = hcOf(p);
    const ans = (if (token.len == 0) c.h.call("unwrap {d} -", .{c.id}) else c.h.call("unwrap {d} {x}", .{ c.id, token })) catch return error.GssFailed;
    if (!std.mem.startsWith(u8, ans, "OK ")) return c.h.fail(ans);
    return hexOrDash(gpa, ans[3..]);
}

fn hcMax(p: *anyopaque, max_token: usize) usize {
    const c = hcOf(p);
    const ans = c.h.call("max {d} {d}", .{ c.id, max_token }) catch return 0;
    if (!std.mem.startsWith(u8, ans, "OK ")) return 0;
    return std.fmt.parseInt(usize, ans[3..], 10) catch 0;
}

fn hcDeinit(p: *anyopaque) void {
    const c = hcOf(p);
    _ = c.h.call("free {d}", .{c.id}) catch {};
    c.gpa.destroy(c);
}

const GssVariant = struct { name: []const u8, hba: []const u8 };
const gss_auth = "gss include_realm=0 krb_realm=PG.TEST";
/// pg_hba lines for the test users: GSS authentication and encryption alone and
/// together, each with the lines that refuse the other transport.
const gss_variants = [_]GssVariant{
    .{ .name = "gss", .hba = "host all all 127.0.0.1/32 " ++ gss_auth },
    .{ .name = "gssenc-gss", .hba = "hostgssenc all all 127.0.0.1/32 " ++ gss_auth },
    .{ .name = "nogssenc-gss", .hba = "hostnogssenc all all 127.0.0.1/32 " ++ gss_auth ++ "\nhostgssenc all all 127.0.0.1/32 reject" },
    .{ .name = "sslgss", .hba = "hostssl all all 127.0.0.1/32 " ++ gss_auth },
    .{ .name = "gssenc-trust", .hba = "hostgssenc all all 127.0.0.1/32 trust\nhostnogssenc all all 127.0.0.1/32 reject" },
    .{ .name = "nogssenc-trust", .hba = "hostnogssenc all all 127.0.0.1/32 trust\nhostgssenc all all 127.0.0.1/32 reject" },
    .{ .name = "trust", .hba = "host all all 127.0.0.1/32 trust" },
};
const gss_creds = [_][]const u8{ "alice", "bob", "none" };
/// `require_auth` against a server that authenticated by GSS (inside the
/// encryption or by an exchange of its own), or did not authenticate at all.
const gss_requires = [_][]const u8{ "gss", "none", "password", "scram-sha-256", "!gss", "!none", "gss,none", "!password", "password,gss" };
const gss_encmodes = [_][]const u8{ "gssencmode=disable", "gssencmode=prefer", "gssencmode=require" };
const gss_sslmodes = [_][]const u8{ "sslmode=disable", "sslmode=prefer", "sslmode=require", "sslmode=verify-full sslrootcert={R}/ca.pem" };
const gss_users = [_][]const u8{ "user=alice", "user=bob" };
/// On the `gss` and `trust` servers with alice's tickets: a service name the
/// KDC does not know, delegation, a host the keytab has no principal for.
const gss_extra = [_][]const u8{
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=prefer krbsrvname=nosuch user=alice",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=require krbsrvname=nosuch user=alice",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=disable sslmode=disable krbsrvname=nosuch user=alice",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=prefer gssdelegation=1 user=alice",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=disable sslmode=disable gssdelegation=1 user=alice",
    "host=127.0.0.1 gssencmode=prefer user=alice",
    "host=127.0.0.1 gssencmode=require user=alice",
    "host=127.0.0.1 gssencmode=disable sslmode=disable user=alice",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=prefer user=alice target_session_attrs=read-write",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=prefer user=alice require_auth=gss",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=prefer user=alice require_auth=none",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=disable sslmode=disable user=alice require_auth=gss",
    "host=db.example.com hostaddr=127.0.0.1 gssencmode=disable sslmode=disable user=alice require_auth=password",
};

/// libpq's outcome of one connection: `OK ssl gss`, or the message of the
/// last attempt (`failed: ` to the end of its line, the severity cut).
fn libpqGssVerdict(a: std.mem.Allocator, line: []const u8) ![]const u8 {
    if (std.mem.startsWith(u8, line, "OK\t")) return try a.dupe(u8, line);
    const hex = if (std.mem.startsWith(u8, line, "ERR\t")) line[4..] else return try a.dupe(u8, line);
    const raw = try a.alloc(u8, hex.len / 2);
    _ = std.fmt.hexToBytes(raw, hex) catch {};
    var text: []const u8 = std.mem.trim(u8, raw, "\n ");
    if (std.mem.lastIndexOf(u8, text, "failed: ")) |i| text = text[i + "failed: ".len ..];
    if (std.mem.indexOfScalar(u8, text, '\n')) |nl| text = text[0..nl];
    if (std.mem.startsWith(u8, text, "FATAL:  ")) text = text["FATAL:  ".len..];
    return try std.fmt.allocPrint(a, "ERR\t{s}", .{text});
}

/// Ours, in the same form: the server's message when it refused, else the
/// message this side composed, else the error's name.
fn oursGssVerdict(a: std.mem.Allocator, gpa: std.mem.Allocator, io: std.Io, env: pg.config.Environment, provider: ?pg.gss.Provider, info: []const u8) ![]const u8 {
    var p = pg.conninfo.parse(gpa, info) catch |e| return std.fmt.allocPrint(a, "ERR\tconninfo {s}", .{@errorName(e)});
    defer p.deinit();
    var r = pg.config.resolve(gpa, &p, env, null) catch |e| return std.fmt.allocPrint(a, "ERR\tresolve {s}", .{@errorName(e)});
    defer r.deinit();
    var cfg = pg.Config.fromResolved(gpa, &r, env) catch |e| return std.fmt.allocPrint(a, "ERR\tconfig {s}", .{@errorName(e)});
    defer cfg.deinit();
    cfg.gss = provider;
    var diag: pg.conn.Diagnostic = .{};
    const c = pg.conn.connect(gpa, io, &cfg, &diag) catch |e| {
        const msg = diag.message();
        return std.fmt.allocPrint(a, "ERR\t{s}\t{s}", .{ @errorName(e), msg });
    };
    defer c.close();
    return std.fmt.allocPrint(a, "OK\t{d}\t{d}", .{ @intFromBool(c.sslInUse()), @intFromBool(c.gssEncInUse()) });
}

/// The libpq verdict and ours agree: the same success (TLS, GSS) or both
/// refused with the same text (the server's, or the one libpq composes: the
/// prefix this side's own message has).
fn gssSame(theirs: []const u8, ours: []const u8) bool {
    if (std.mem.startsWith(u8, theirs, "OK")) return std.mem.eql(u8, theirs, ours);
    if (!std.mem.startsWith(u8, ours, "ERR\t") or !std.mem.startsWith(u8, theirs, "ERR\t")) return false;
    const t = theirs[4..];
    var it = std.mem.splitScalar(u8, ours[4..], '\t');
    const name = it.next().?;
    const msg = it.rest();
    // This side's own error, by name: the texts libpq prints for it.
    const Known = struct { []const u8, []const u8 };
    const known = [_]Known{
        .{ "GssEncryptionRequired", "GSSAPI encryption required" },
        .{ "GssFailed", "could not initiate GSSAPI security context" },
        .{ "GssFailed", "GSSAPI continuation error" },
        .{ "AuthMethodNotAllowed", "server requested" },
        .{ "AuthMethodNotAllowed", "server did not complete authentication" },
        .{ "ServerNameMismatch", "server certificate for" },
    };
    for (known) |k| if (std.mem.eql(u8, name, k[0]) and std.mem.startsWith(u8, t, k[1])) return true;
    // The server's refusal, or a refusal of this side's own with libpq's
    // words (`requirepeer`): the diagnostic's message is the one both report.
    return msg.len > 0 and (std.mem.eql(u8, t, msg) or std.mem.startsWith(u8, t, msg));
}

fn gssMatrix(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    try buildGssprov(gpa, io, env);
    try ensureKdcImage(gpa, io, env);
    const kdc_id, const krb_abs = try startKdc(a, io, env);
    defer Server.kill(gpa, io, env, kdc_id);

    const certs_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, tls_fixtures, a);
    const work = work_dir ++ "/gss/matrix";
    try std.Io.Dir.cwd().createDirPath(io, work ++ "/home");
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);
    const host_env: HostEnv = .{ .home = try std.fmt.allocPrint(a, "{s}/home", .{work_abs}), .io = io };

    // Our side's own copies of the ticket caches (the library stores service
    // tickets into the cache it uses), one helper process per cache.
    const krb5_conf = try std.fmt.allocPrint(a, "{s}/krb5.conf", .{krb_abs});
    var helpers: [gss_creds.len]*GssHelper = undefined;
    var started: usize = 0;
    defer for (helpers[0..started]) |h| h.stop();
    for (gss_creds, 0..) |cred, i| {
        const mine = try std.fmt.allocPrint(a, "{s}/cc_{s}", .{ work_abs, cred });
        std.Io.Dir.cwd().deleteFile(io, mine) catch {};
        if (!std.mem.eql(u8, cred, "none")) {
            const bytes = try std.Io.Dir.cwd().readFileAlloc(io, try std.fmt.allocPrint(a, "{s}/cc_{s}", .{ krb_abs, cred }), a, .limited(1 << 20));
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = mine, .data = bytes });
        }
        helpers[i] = try GssHelper.spawn(gpa, io, env, krb5_conf, try std.fmt.allocPrint(a, "FILE:{s}", .{mine}));
        started += 1;
    }

    const port, const id = try startTlsServer(a, io, env, certs_abs, krb_abs);
    defer Server.kill(gpa, io, env, id);
    gpa.free(try adminQuery(gpa, io, port, "CREATE ROLE alice LOGIN"));
    gpa.free(try adminQuery(gpa, io, port, "CREATE ROLE bob LOGIN"));
    const hba_file = try adminQuery(a, io, port, "SHOW hba_file");

    var n: usize = 0;
    var mismatches: usize = 0;
    var oks: usize = 0;
    var gss_enc_oks: usize = 0;
    for (gss_variants) |v| {
        const hba = try std.fmt.allocPrint(a, "local all all trust\nhost postgres postgres 127.0.0.1/32 trust\n{s}\n", .{v.hba});
        gpa.free(try run(gpa, io, env, &.{ "podman", "exec", id, "sh", "-c", try std.fmt.allocPrint(a, "printf '%s' '{s}' > {s}", .{ hba, hba_file }) }));
        try reloadAndWait(gpa, io, port, try std.fmt.allocPrint(a, "%m [%p] gss-{s} ", .{v.name}));

        for (gss_creds, 0..) |cred, ci| {
            var cases: std.ArrayList([]const u8) = .empty;
            for (gss_encmodes) |gm| for (gss_sslmodes) |sm| for (gss_users) |u| {
                try cases.append(a, try std.fmt.allocPrint(a, "host=db.example.com hostaddr=127.0.0.1 {s} {s} {s}", .{ gm, sm, u }));
            };
            if (std.mem.eql(u8, cred, "alice") and (std.mem.eql(u8, v.name, "gss") or std.mem.eql(u8, v.name, "trust"))) try cases.appendSlice(a, &gss_extra);
            if (!std.mem.eql(u8, cred, "none") and (std.mem.eql(u8, v.name, "gss") or std.mem.eql(u8, v.name, "trust") or std.mem.eql(u8, v.name, "gssenc-trust") or std.mem.eql(u8, v.name, "nogssenc-gss"))) {
                for (gss_requires) |rq| for ([_][]const u8{ "prefer", "disable" }) |gm| {
                    try cases.append(a, try std.fmt.allocPrint(a, "host=db.example.com hostaddr=127.0.0.1 gssencmode={s} sslmode=disable user=alice require_auth={s}", .{ gm, rq }));
                };
            }

            var inputs: std.Io.Writer.Allocating = .init(a);
            for (cases.items) |cs| {
                const ci_text = try std.fmt.allocPrint(a, "{s} port={d} dbname=template1 connect_timeout=10", .{ try expandRoot(a, cs, "/certs", "/keys"), port });
                try inputs.writer.print("{x}\n", .{ci_text});
            }
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/in.hex", .data = inputs.written() });
            const out = try run(a, io, env, &.{
                "podman",                     "run",        "--rm",                                                            "--network",                                              "host",       "--security-opt",                                       "label=disable", "--entrypoint",                                       "/pgoracle",
                "-v",                         oracle_mount, "-v",                                                              try std.fmt.allocPrint(a, "{s}:/certs:ro", .{certs_abs}), "-v",         try std.fmt.allocPrint(a, "{s}:/work:ro", .{work_abs}), "-v",            try std.fmt.allocPrint(a, "{s}:/krb:ro", .{krb_abs}), "-e",
                "KRB5_CONFIG=/krb/krb5.conf", "-e",         try std.fmt.allocPrint(a, "KRB5CCNAME=FILE:/krb/cc_{s}", .{cred}), image,                                                    "gssconnect", "/work/in.hex",
            });
            var lines = std.mem.splitScalar(u8, out, '\n');
            for (cases.items) |cs| {
                const line = lines.next() orelse return error.OracleShort;
                const theirs = try libpqGssVerdict(a, line);
                const ci_text = try std.fmt.allocPrint(a, "{s} port={d} dbname=template1 connect_timeout=10", .{ try expandRoot(a, cs, certs_abs, ""), port });
                helpers[ci].err_len = 0;
                const ours = try oursGssVerdict(a, gpa, io, host_env.environment(), helpers[ci].provider(), ci_text);
                try recorded.print("{s}\t{s}\t{x}\t{s}\n", .{ v.name, cred, cs, theirs });
                n += 1;
                if (std.mem.startsWith(u8, theirs, "OK")) oks += 1;
                if (std.mem.startsWith(u8, theirs, "OK") and std.mem.endsWith(u8, theirs, "\t1")) gss_enc_oks += 1;
                if (!gssSame(theirs, ours)) {
                    mismatches += 1;
                    std.debug.print("FAIL: gss [{s}] cred={s} {s}\n  libpq {s}\n  ours  {s}\n  gss   {s}\n", .{ v.name, cred, cs, theirs, ours, helpers[ci].err_buf[0..helpers[ci].err_len] });
                }
            }
        }
    }
    std.debug.print("interop-pg: Kerberos / GSS: {d} cases ({d} connected, {d} of them with GSS encryption)\n", .{ n, oks, gss_enc_oks });
    return .{ n, mismatches };
}

// ── requirepeer, live ──────────────────────────────────────────────────────
//
// The server runs in a container started with `--userns=keep-id`, so its process
// has the HOST user's ID, and listens on a Unix socket in a directory shared
// with the host and with a second container that runs libpq (the same user
// namespace again): all three see the same peer ID. What the ID is NAMED is
// each side's own passwd file: libpq reads the container's `/etc/passwd`, which
// is mounted from a file this step writes; this module reads the same file
// through `Config.env`.

const peer_verdicts = "modules/pg/src/testdata/peer_libpq.txt";
const peer_port = 5432;

/// The passwd files the two sides read: the image's own, with entries for the
/// host user's ID added (or not), in the shapes `getpwuid_r` meets.
const PeerPasswd = struct { name: []const u8, extra: []const u8, server: bool = false };
const peer_passwds = [_]PeerPasswd{
    // The ID has one name; the server container needs this one to start.
    .{ .name = "named", .extra = "hostpg:x:{d}:{d}::/var/lib/postgresql:/bin/sh\n", .server = true },
    // The ID has no name at all.
    .{ .name = "unnamed", .extra = "" },
    // Two names for one ID: the first line wins.
    .{ .name = "first-wins", .extra = "alias:x:{d}:{d}::/:/bin/sh\nhostpg:x:{d}:{d}::/var/lib/postgresql:/bin/sh\n" },
    // Comments, blank and short lines, a bad ID and a name with the ID of
    // somebody else before the real entry.
    .{ .name = "noise", .extra = "# hostpg:x:{d}:{d}::/:/bin/sh\n\nhostpg:x:{d}\nbroken:x:notanumber:5::/:/bin/sh\nother:x:424242:{d}::/:/bin/sh\nhostpg:x:{d}:{d}::/var/lib/postgresql:/bin/sh\n" },
    // An empty database.
    .{ .name = "empty", .extra = "", .server = false },
};
const peer_requires = [_][]const u8{
    "",
    "requirepeer=hostpg",
    "requirepeer=alias",
    "requirepeer=postgres",
    "requirepeer=root",
    "requirepeer=HOSTPG",
    "requirepeer='hostpg '",
    "requirepeer=",
    "requirepeer=other",
    "requirepeer=ho",
    "requirepeer=hostpgx",
};

fn writePasswd(a: std.mem.Allocator, io: std.Io, stock: []const u8, p: PeerPasswd, uid: u32, path: []const u8) !void {
    var w: std.Io.Writer.Allocating = .init(a);
    if (!std.mem.eql(u8, p.name, "empty")) {
        try w.writer.writeAll(stock);
        if (stock.len > 0 and stock[stock.len - 1] != '\n') try w.writer.writeByte('\n');
        // The extra lines name the ID as many times as their templates say.
        var it = std.mem.splitSequence(u8, p.extra, "{d}");
        var first = true;
        while (it.next()) |piece| {
            if (!first) try w.writer.print("{d}", .{uid});
            first = false;
            try w.writer.writeAll(piece);
        }
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = w.written() });
}

/// libpq names the host user's ID in "local user with ID 1000 does not exist",
/// and that ID is whoever runs the step (1000 on a desktop, 1001 on a CI
/// runner): the recorded verdicts say `ID N` so the file is the same anywhere.
fn maskUid(a: std.mem.Allocator, text: []const u8, uid: u32) ![]const u8 {
    const needle = try std.fmt.allocPrint(a, "user with ID {d} ", .{uid});
    const at = std.mem.find(u8, text, needle) orelse return text;
    return std.mem.concat(a, u8, &.{ text[0..at], "user with ID N ", text[at + needle.len ..] });
}

fn peerMatrix(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const uid: u32 = @intCast(std.os.linux.getuid());

    const work = work_dir ++ "/peer";
    try std.Io.Dir.cwd().createDirPath(io, work ++ "/sock");
    try std.Io.Dir.cwd().createDirPath(io, work ++ "/home");
    for ([_][]const u8{ ".s.PGSQL.5432", ".s.PGSQL.5432.lock" }) |f| std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/sock/{s}", .{ work, f })) catch {};
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, a);
    const sock_abs = try std.fmt.allocPrint(a, "{s}/sock", .{work_abs});
    const stock = try run(a, io, env, &.{ "podman", "run", "--rm", "--network", "none", "--entrypoint", "cat", image, "/etc/passwd" });
    for (peer_passwds) |p| try writePasswd(a, io, stock, p, uid, try std.fmt.allocPrint(a, "{s}/passwd.{s}", .{ work, p.name }));

    // The server: initdb and postgres as the host's user ID, a socket only.
    const server_script = try std.fmt.allocPrint(a, "initdb -D /tmp/pgd -U postgres -A trust >/dev/null && " ++
        "exec postgres -D /tmp/pgd -c listen_addresses= -c unix_socket_directories=/sock -c port={d} -c unix_socket_permissions=0777", .{peer_port});
    const raw_id = try run(a, io, env, &.{
        "podman", "run",                                               "-d", "--rm",                                                                    "--network",    "none", "--security-opt", "label=disable", "--userns=keep-id",
        "-v",     try std.fmt.allocPrint(a, "{s}:/sock", .{sock_abs}), "-v", try std.fmt.allocPrint(a, "{s}/passwd.named:/etc/passwd:ro", .{work_abs}), "--entrypoint", "sh",   image,            "-c",            server_script,
    });
    const id = std.mem.trim(u8, raw_id, " \n");
    defer Server.kill(gpa, io, env, id);

    var n: usize = 0;
    var mismatches: usize = 0;
    var connected: usize = 0;
    // Ready when a plain connection (no requirepeer) is served.
    const probe_env: HostEnv = .{ .home = try std.fmt.allocPrint(a, "{s}/home", .{work_abs}), .io = io };
    const probe_info = try std.fmt.allocPrint(a, "host={s} port={d} user=postgres dbname=postgres connect_timeout=3", .{ sock_abs, peer_port });
    for (0..300) |_| {
        const v = try oursGssVerdict(a, gpa, io, probe_env.environment(), null, probe_info);
        if (std.mem.startsWith(u8, v, "OK")) break;
        try io.sleep(.fromMilliseconds(200), .awake);
    } else return error.PeerServerNotReady;

    for (peer_passwds) |p| {
        const passwd_abs = try std.fmt.allocPrint(a, "{s}/passwd.{s}", .{ work_abs, p.name });
        var cases: std.ArrayList([]const u8) = .empty;
        for (peer_requires) |rq| try cases.append(a, try std.fmt.allocPrint(a, "user=postgres dbname=postgres connect_timeout=5 {s}", .{rq}));

        var inputs: std.Io.Writer.Allocating = .init(a);
        for (cases.items) |cs| try inputs.writer.print("{x}\n", .{try std.fmt.allocPrint(a, "host=/sock port={d} {s}", .{ peer_port, cs })});
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work ++ "/in.hex", .data = inputs.written() });
        const out = try run(a, io, env, &.{
            "podman",  "run",        "--rm", "--network",                                         "none", "--security-opt",                                               "label=disable", "--userns=keep-id",                                              "--entrypoint", "/pgoracle",
            "-v",      oracle_mount, "-v",   try std.fmt.allocPrint(a, "{s}:/sock", .{sock_abs}), "-v",   try std.fmt.allocPrint(a, "{s}:/etc/passwd:ro", .{passwd_abs}), "-v",            try std.fmt.allocPrint(a, "{s}/in.hex:/in.hex:ro", .{work_abs}), image,          "gssconnect",
            "/in.hex",
        });
        var lines = std.mem.splitScalar(u8, out, '\n');
        const penv: HostEnv = .{ .home = try std.fmt.allocPrint(a, "{s}/home", .{work_abs}), .io = io, .passwd_path = passwd_abs };
        for (cases.items) |cs| {
            const line = lines.next() orelse return error.OracleShort;
            const theirs = try libpqGssVerdict(a, line);
            const ours = try oursGssVerdict(a, gpa, io, penv.environment(), null, try std.fmt.allocPrint(a, "host={s} port={d} {s}", .{ sock_abs, peer_port, cs }));
            try recorded.print("{s}\t{x}\t{s}\n", .{ p.name, cs, try maskUid(a, theirs, uid) });
            n += 1;
            if (std.mem.startsWith(u8, theirs, "OK")) connected += 1;
            if (!gssSame(theirs, ours)) {
                mismatches += 1;
                std.debug.print("FAIL: requirepeer [{s}] {s}\n  libpq {s}\n  ours  {s}\n", .{ p.name, cs, theirs, ours });
            }
        }
    }
    std.debug.print("interop-pg: requirepeer: {d} cases ({d} connected)\n", .{ n, connected });
    return .{ n, mismatches };
}

// ── framing, live ──────────────────────────────────────────────────────────
//
// The same stand-in server (`framing_fake.zig`) answers libpq (in the image, through
// `pgoracle framing`) and this module with the same bytes: whole, one byte at a time,
// cut mid-header and mid-body, with a length field of 3, a length of 2 GiB, an
// unknown message type. What is compared is the outcome class: connected or not, the
// status of the query's result, and the query's error text word for word (the
// connect phase's texts are recorded beside it).

const framing_verdicts = "modules/pg/src/testdata/framing_libpq.txt";

/// The stand-in server's port changes per run: `port 41335` → `port N`.
fn maskPort(a: std.mem.Allocator, text: []const u8) ![]const u8 {
    const key = "port ";
    const at = std.mem.find(u8, text, key) orelse return text;
    var end = at + key.len;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    return std.mem.concat(a, u8, &.{ text[0 .. at + key.len], "N", text[end..] });
}

fn framingMatrix(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, oracle_mount: []const u8, recorded: *std.Io.Writer) !struct { usize, usize } {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var n: usize = 0;
    var mismatches: usize = 0;
    inline for (comptime std.meta.fieldNames(framing_fake.Scenario)) |name| {
        const out = try run(a, io, env, &.{
            "podman", "run",        "--rm", "--network", "none", "--security-opt", "label=disable", "--entrypoint", "/pgoracle",
            "-v",     oracle_mount, image,  "framing",   name,
        });
        // libpq: `connect OK` | `connect ERR\t<hex>`, then `query <status>\t<hex>`.
        var theirs_class: std.Io.Writer.Allocating = .init(a);
        var theirs_text: []const u8 = "";
        var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, out, "\n"), '\n');
        while (lines.next()) |line| {
            var f = std.mem.splitScalar(u8, line, '\t');
            const head = f.next().?;
            try theirs_class.writer.print("{s} ", .{head});
            const hex = f.next() orelse "";
            const msg = try a.alloc(u8, hex.len / 2);
            _ = std.fmt.hexToBytes(msg, hex) catch {};
            if (msg.len > 0) theirs_text = std.mem.trim(u8, std.mem.sliceTo(msg, '\n'), " ");
        }

        // Ours.
        var server: framing_fake.Server = undefined;
        try server.start(io, gpa, @field(framing_fake.Scenario, name));
        const info = try std.fmt.allocPrint(a, "host=127.0.0.1 port={d} user=u dbname=d sslmode=disable gssencmode=disable max_protocol_version=3.0 connect_timeout=10", .{server.port()});
        var ours_class: std.Io.Writer.Allocating = .init(a);
        var ours_text: []const u8 = "";
        // Error texts of the query phase are libpq's own words here and compared;
        // the connect phase answers with error names.
        var query_texts = false;
        framing_ours: {
            var cfg = try pg.Config.fromConninfo(gpa, info, .none, null);
            defer cfg.deinit();
            const c = pg.conn.connect(gpa, io, &cfg, null) catch |e| {
                try ours_class.writer.writeAll("connect ERR ");
                ours_text = @errorName(e);
                break :framing_ours;
            };
            defer c.close();
            try ours_class.writer.writeAll("connect OK ");
            var res = pg.libpq.exec(c, "SELECT 1") catch |e| {
                // libpq gives a result for every violation it has words for; an error
                // return here is a difference.
                try ours_class.writer.writeAll("query ERR ");
                ours_text = @errorName(e);
                break :framing_ours;
            };
            defer res.deinit();
            try ours_class.writer.print("query {s} ", .{res.status.name()});
            ours_text = try a.dupe(u8, std.mem.trim(u8, std.mem.sliceTo(res.error_message, '\n'), " "));
            query_texts = true;
        }
        server.finish();

        n += 1;
        try recorded.print("{s}\t{s}\t{s}\n", .{ name, theirs_class.written(), try maskPort(a, theirs_text) });
        std.debug.print("interop-pg: framing [{s}]: libpq {s}({s}); ours {s}({s})\n", .{ name, theirs_class.written(), theirs_text, ours_class.written(), ours_text });
        if (!std.mem.eql(u8, theirs_class.written(), ours_class.written()) or
            (query_texts and !std.mem.eql(u8, theirs_text, ours_text)))
        {
            mismatches += 1;
            std.debug.print("FAIL: framing [{s}]\n", .{name});
        }
    }
    return .{ n, mismatches };
}
