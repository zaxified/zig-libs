// SPDX-License-Identifier: MIT

//! pg — PostgreSQL client with libpq parity, in Zig and with no external
//! dependency. libpq is the behaviour reference; the wire format follows the
//! PostgreSQL frontend/backend protocol documentation. No libpq source is
//! translated or copied (see NOTICE).
//!
//! In development: only the message framing exists so far. See SPEC.md for
//! what is planned and what is deliberately not done.
//!
//! No secret is drawn yet. When SCRAM lands, its client nonce becomes a
//! secret and is drawn with `entropy` (CONVENTIONS.md §2.2).

const std = @import("std");

pub const meta = .{
    .doc = "PostgreSQL client with libpq parity (in development): libpq's connection strings and files, TLS, SCRAM, OAuth and GSS, queries, pipelines, COPY, large objects, tracing; checked live against libpq",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .client,
    // One connection owns its parser, buffers and protocol state; nothing is
    // shared or global.
    .concurrency = .single_owner,
    .model_after = "libpq (PostgreSQL 19.0) as the behaviour reference; the PostgreSQL frontend/backend protocol documentation for the wire format",
    .deps = .{ "x509", "tlsclient", "keycodec", "sasl", "ldap", "deadline", "netaddr" }, // x509: certificate parsing for the verify-full host check; tlsclient: TLS; keycodec: PEM root certificates; sasl: SCRAM-SHA-256(-PLUS), SASLprep and OAUTHBEARER messages; ldap: LDAP service entries (ldapservice); deadline: connect_timeout and the per-call timeouts; netaddr: the address connected to as text (PQhostaddr)
};

/// The libpq release this module mirrors. Every behaviour-level comparison
/// (the live oracle, the coverage and sync ledgers) is against this release.
pub const libpq_version = "19.0";
/// The upstream git tag of `libpq_version`.
pub const libpq_tag = "REL_19_0";
/// The upstream commit that tag points to.
pub const libpq_commit = "5c839a2a08b9b87a349be97371fac6c5a2873b10";

/// Message boundaries of the frontend/backend protocol.
pub const frame = @import("frame.zig");

/// The protocol's messages: frontend encoders and the validating backend decoder.
pub const wire = @import("wire.zig");

/// The connection startup state machine (StartupMessage to the first
/// ReadyForQuery), sans I/O.
pub const startup = @import("startup.zig");

/// SCRAM-SHA-256 client (RFC 5802/7677), no allocation, no I/O.
pub const scram = @import("scram.zig");

/// Connection strings (`keyword=value` and URI), as PQconninfoParse reads them.
pub const conninfo = @import("conninfo.zig");

/// The effective connection options: service file, environment, defaults,
/// derivation and checks, as libpq completes a connection string.
pub const config = @import("config.zig");

/// The verify-full server identity check, with libpq's rules (CN fallback,
/// its wildcard, inet_aton addresses).
pub const tlsname = @import("tlsname.zig");
pub const conn = @import("conn.zig");
/// Everything a connection is made with, typed (`Config.fromConninfo` for
/// libpq's connection strings, environment and files).
pub const Config = @import("Config.zig");
/// libpq's API shape (PQexec, PQsend… + PQgetResult, PQisBusy, pipeline mode
/// as calls, PQerrorMessage) over a `conn.Conn`: what the live differential
/// drives against libpq, and a path for ported code. New code uses
/// `Conn.query` / `exec` / `simpleQuery` / `batch`.
pub const libpq = conn.libpq;
pub const query = @import("query.zig");
/// A server's error or notice, typed, with libpq's text on demand.
pub const server_error = @import("server_error.zig");
pub const ServerError = server_error.ServerError;
/// How a command ended: its tag, the rows it reports, an INSERT's OID.
pub const Complete = query.Complete;
/// Error and notice texts (PQresultErrorMessage's layout).
pub const message = @import("message.zig");
/// The client encodings: names, libpq's numbers, character lengths and
/// validity.
pub const encoding = @import("encoding.zig");
pub const Encoding = encoding.Encoding;
/// Literals, identifiers and bytea as SQL text (PQescape…), checked against
/// the client encoding.
pub const escape = @import("escape.zig");
/// OAuth bearer authentication (SASL OAUTHBEARER): discovery checks and
/// the token hook's types.
pub const oauth = @import("oauth.zig");
/// Kerberos / GSS-API through the caller's provider (`Config.gss`).
pub const gss = @import("gss.zig");
/// GSSAPI session encryption (`gssencmode`): the token exchange and the wrapped stream.
pub const gssenc = @import("gssenc.zig");
/// Tracing a connection's messages (`Config.tracer`), and libpq's PQtrace
/// text format as one tracer.
pub const trace = @import("trace.zig");
/// Large objects over the server's SQL functions, as `std.Io` readers and
/// writers.
pub const largeobject = @import("largeobject.zig");

/// What the pinned libpq reports about itself, observed from the running
/// library by `tools/interop.zig` (never taken from PostgreSQL's source):
/// its connection options with their environment variables and compiled-in
/// defaults, and its exported symbols. The connection-string parser and the
/// coverage ledger are held to these tables. Regenerated by
/// `zig build interop-pg -- --capture` when the pin moves.
pub const libpq_reference = struct {
    pub const conndefaults = @import("gen/conndefaults.zig");
    pub const exports = @import("gen/exports.zig");
};

/// The parity ledger: every libpq export and connection option of the pinned
/// release, with what this module does about it (done, planned, or refused
/// with a reason). Its tests hold it to `libpq_reference`.
pub const coverage = @import("coverage.zig");

/// Every upstream libpq commit between pins, with what this module did about
/// it. Filled by `tools/libpq-bump.sh`; a commit left open is a red test.
pub const libpq_sync = @import("libpq_sync.zig");
/// libpq's LDAP service lookup over the `ldap` module, for
/// `config.Environment.ldap` (`ldapservice.Searcher`).
pub const ldapservice = @import("ldapservice.zig");

test {
    _ = @import("frame.zig");
    _ = @import("ldapservice.zig");
    _ = @import("wire.zig");
    _ = @import("startup.zig");
    _ = @import("scram.zig");
    _ = @import("conninfo.zig");
    _ = @import("config.zig");
    _ = @import("tlsname.zig");
    _ = @import("conn.zig");
    _ = @import("query.zig");
    _ = @import("encoding.zig");
    _ = @import("escape.zig");
    _ = @import("largeobject.zig");
    _ = @import("trace.zig");
    _ = @import("oauth.zig");
    _ = @import("gss.zig");
    _ = @import("gssenc.zig");
    _ = @import("message.zig");
    _ = @import("server_error.zig");
    _ = @import("fuzz_test.zig");
    // Scripted servers run on a thread of their own.
    if (!@import("builtin").single_threaded) {
        _ = @import("conn_test.zig");
        _ = @import("conn_tls_test.zig");
    }
    _ = @import("pipe_test.zig");
    _ = @import("Config.zig");
    _ = @import("typed_config_test.zig");
    _ = @import("values_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("session_replay.zig");
    _ = @import("coverage.zig");
    _ = @import("libpq_sync.zig");
}

/// `libpq_version` ("19.0") as libpq's PQlibVersion number (190000).
const pinned_lib_version: u32 = blk: {
    var it = std.mem.splitScalar(u8, libpq_version, '.');
    const major = std.fmt.parseInt(u32, it.next().?, 10) catch unreachable;
    const minor = std.fmt.parseInt(u32, it.next().?, 10) catch unreachable;
    break :blk major * 10000 + minor;
};

test "the reference tables were generated from the pinned libpq" {
    // A pin bumped without `interop-pg -- --capture` (or the reverse) is caught here,
    // with no container needed.
    // Derived a second way, from the tag's REL_<major>_<minor>.
    var it = std.mem.splitScalar(u8, libpq_tag["REL_".len..], '_');
    const major = try std.fmt.parseInt(u32, it.next().?, 10);
    const minor = try std.fmt.parseInt(u32, it.next().?, 10);
    try std.testing.expectEqual(major * 10000 + minor, pinned_lib_version);
    try std.testing.expect(major >= 19);
    try std.testing.expectEqual(pinned_lib_version, libpq_reference.conndefaults.lib_version);
    try std.testing.expectEqual(pinned_lib_version, libpq_reference.exports.lib_version);
}

test "the reference tables are well formed" {
    const opts = libpq_reference.conndefaults.options;
    try std.testing.expect(opts.len > 0);
    for (opts, 0..) |o, i| {
        try std.testing.expect(o.keyword.len > 0);
        for (opts[0..i]) |p| try std.testing.expect(!std.mem.eql(u8, p.keyword, o.keyword));
    }
    // Spot checks of documented facts, so an empty or mangled capture cannot pass.
    var saw_port = false;
    for (opts) |o| if (std.mem.eql(u8, o.keyword, "port")) {
        saw_port = true;
        try std.testing.expectEqualStrings("PGPORT", o.envvar.?);
        try std.testing.expectEqualStrings("5432", o.compiled.?);
    };
    try std.testing.expect(saw_port);

    const names = libpq_reference.exports.names;
    try std.testing.expect(names.len > 0);
    for (names[1..], 1..) |n, i| try std.testing.expect(std.mem.order(u8, names[i - 1], n) == .lt);
    var saw_connectdb = false;
    for (names) |n| saw_connectdb = saw_connectdb or std.mem.eql(u8, n, "PQconnectdb");
    try std.testing.expect(saw_connectdb);
}

test "the pinned tag names the pinned version" {
    // REL_<major>_<minor>: a bump that changes one and not the other is caught here.
    var buf: [32]u8 = undefined;
    const want = try std.fmt.bufPrint(&buf, "REL_{s}", .{libpq_version});
    std.mem.replaceScalar(u8, want, '.', '_');
    try std.testing.expectEqualStrings(want, libpq_tag);
    try std.testing.expectEqual(@as(usize, 40), libpq_commit.len);
    for (libpq_commit) |c| try std.testing.expect(std.ascii.isHex(c) and !std.ascii.isUpper(c));
}
