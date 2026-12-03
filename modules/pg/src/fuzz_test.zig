// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for pg (P1.9, 2026-11-30).
//!
//! Five harnesses, each generic over its source of choices (`S`):
//! - `pg-startup`: the startup machine over the recorded PostgreSQL 19.0
//!   sessions (cleartext password, MD5, SCRAM-SHA-256), damaged. Oracle: the
//!   genuine session gets in; a damaged one gets in only if every
//!   authentication message is untouched (a forged SCRAM nonce, salt,
//!   iteration count or server signature never lets a connection through).
//! - `pg-replies`: `query.Machine` over a generated reply stream for random
//!   commands (one at a time, or pipelined with sync points and errors),
//!   damaged. Oracle: the genuine stream answers every command with the
//!   results it should, and leaves the machine idle.
//! - `pg-conninfo`: connection strings (both forms), then the effective
//!   options with a damaged password file and service file.
//! - `pg-message`: error texts with random fields, positions, queries and
//!   settings. Oracle: a cursor line is followed by a caret line of spaces.
//! - `pg-escape` (P2.3): escaping and the simple mode's interpolation.
//!   Oracles: a literal or identifier decodes back to its text and lexes as
//!   one token; PQescapeStringConn's output, with invalid characters too,
//!   never ends the quoted string early (CVE-2025-1094's property); bytea
//!   round-trips; `interpolate` over SQL generated from tokens of known
//!   kind gives exactly the text the generator expects (it knows which
//!   `$n` are live).
//! - `pg-oauth-trace` (P2.4): the OAuth error result against std.json's
//!   reading (the same three strings when ours accepts), issuer identifiers
//!   (the URI without its well-known part), the startup machine over damaged
//!   OAUTHBEARER exchanges (never in without a token sent), and the PQtrace
//!   formatter over random messages (whole lines, no panic).
//! - `pg-api` (P2.0): the query API (`query`, `exec`, `simpleQuery`,
//!   `batch`; rows read whole, in part, or collected) over a generated reply
//!   stream through an in-memory transport, damaged. Oracle: the genuine
//!   stream gives every operation its planned outcome; once broken, every
//!   later call says `ConnectionBroken`.
//!
//! Driver: `PG_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY`
//! selects a harness by name, `_MS`, `_SEEDFILE`, `_INPUT` as documented
//! there).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const frame = @import("frame.zig");
const wire = @import("wire.zig");
const startup = @import("startup.zig");
const query = @import("query.zig");
const message = @import("message.zig");
const conninfo = @import("conninfo.zig");
const config = @import("config.zig");
const escape = @import("escape.zig");
const oauth = @import("oauth.zig");
const trace = @import("trace.zig");
const Encoding = @import("encoding.zig").Encoding;

const Writer = std.Io.Writer;

/// `template` into `buf` with 0-3 octets damaged (half of them within
/// `hot`, where the structure that matters is) and maybe truncated.
fn damage(src: anytype, buf: []u8, template: []const u8, hot: []const [2]usize) usize {
    var n = @min(template.len, buf.len);
    @memcpy(buf[0..n], template[0..n]);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        if (n == 0) break;
        var at = src.index(n);
        if (hot.len != 0 and src.value(bool)) {
            const h = hot[src.index(hot.len)];
            if (h[1] > h[0] and h[0] < n) at = h[0] + src.index(@min(h[1], n) - h[0]);
        }
        buf[at] = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => buf[at] +% 1,
            1 => buf[at] -% 1,
            else => src.value(u8),
        };
    }
    if (src.valueRangeAtMost(u8, 0, 4) == 0) n = src.index(n + 1);
    return n;
}

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

// ── pg-startup ───────────────────────────────────────────────────────────────

const sessions = [_][]const u8{
    @embedFile("testdata/session_password.bin"),
    @embedFile("testdata/session_md5.bin"),
    @embedFile("testdata/session_scram.bin"),
};
const user_params = [_]wire.StartupParam{ .{ .name = "user", .value = "postgres" }, .{ .name = "database", .value = "postgres" } };

const StartupLabel = enum { genuine_ready, refused, truncated, damaged_ready, scram };
const StartupMark = Marker(StartupLabel);

/// The byte ranges of the authentication messages of a transcript.
fn authRanges(t: []const u8, out: *[8][2]usize) []const [2]usize {
    var n: usize = 0;
    var at: usize = 0;
    while (at < t.len and n < out.len) {
        const m = switch (frame.next(t[at..], frame.max_payload_len) catch break) {
            .need => break,
            .message => |m| m,
        };
        if (m.msg.tag == 'R') {
            out[n] = .{ at, at + m.consumed };
            n += 1;
        }
        at += m.consumed;
    }
    return out[0..n];
}

fn fuzzStartup(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const which = src.index(sessions.len);
    const t = sessions[which];
    var ranges_buf: [8][2]usize = undefined;
    const ranges = authRanges(t, &ranges_buf);
    var buf: [4096]u8 = undefined;
    const n = damage(src, &buf, t, ranges);
    const stream = buf[0..n];
    // The SCRAM recording's client nonce: the first 24 characters of r=.
    const nonce: ?[]const u8 = if (which == 2) blk: {
        const i = std.mem.indexOf(u8, t, "r=") orelse return error.TemplateBroken;
        break :blk t[i + 2 ..][0..24];
    } else null;
    var s = startup.Startup.init(gpa, .{ .params = &user_params, .password = "pw-zig-libs", .test_nonce = nonce });
    defer s.deinit();
    var out: [1024]u8 = undefined;
    var w: Writer = .fixed(&out);
    try s.begin(&w);
    var rest = stream;
    const ready = while (rest.len > 0) {
        w = .fixed(&out);
        const m = switch (frame.next(rest, 1 << 16) catch break false) {
            .need => break false,
            .message => |m| m,
        };
        rest = rest[m.consumed..];
        const msg = wire.decode(m.msg) catch break false;
        const ev = s.handle(msg, &w) catch break false;
        if (ev == .ready) break true;
    } else false;
    if (which == 2) StartupMark.mark(.scram);
    const genuine = std.mem.eql(u8, stream, t);
    if (genuine) {
        if (!ready) return error.GenuineSessionRefused;
        StartupMark.mark(.genuine_ready);
        return;
    }
    if (!ready) {
        if (n < t.len) StartupMark.mark(.truncated) else StartupMark.mark(.refused);
        return;
    }
    // Cleartext and MD5 do not authenticate the server: a replayed
    // AuthenticationOk lets any answer in. SCRAM does: there, getting in
    // means no authentication message differs.
    if (which != 2) {
        StartupMark.mark(.damaged_ready);
        return;
    }
    for (ranges) |r| if (r[1] > n or !std.mem.eql(u8, stream[r[0]..r[1]], t[r[0]..r[1]])) {
        std.debug.print("pg-startup: session {d} got in with a damaged authentication message\n", .{which});
        return error.DamagedAuthenticationAccepted;
    };
    StartupMark.mark(.damaged_ready);
}

// ── pg-replies ───────────────────────────────────────────────────────────────

const ReplyLabel = enum { genuine_done, pipeline, aborted, protocol_violation, lost, copy, nonfatal, sync_error };
const ReplyMark = Marker(ReplyLabel);

inline fn msgBytes(comptime tag: u8, comptime payload: []const u8) []const u8 {
    comptime {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        return &[_]u8{tag} ++ len ++ payload[0..payload.len].*;
    }
}

const rd = msgBytes('T', "\x00\x02" ++ "n\x00" ++ "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x00" ++
    "t\x00" ++ "\x00\x00\x40\x00\x00\x02" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00");
const row = msgBytes('D', "\x00\x02\x00\x00\x00\x0242\xff\xff\xff\xff");
/// A well-formed DataRow of one column, where a description of two stands:
/// the width check must refuse it.
const row_one = msgBytes('D', "\x00\x01\x00\x00\x00\x0242");
const select_tag = msgBytes('C', "SELECT 1\x00");
const insert_tag = msgBytes('C', "INSERT 0 3\x00");
const error_reply = msgBytes('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00P8\x00\x00");
const asides = [_][]const u8{
    msgBytes('N', "SNOTICE\x00C00000\x00Mhi\x00\x00"),
    msgBytes('A', "\x00\x00\x30\x39ch\x00pay\x00"),
    msgBytes('S', "client_encoding\x00LATIN1\x00"),
};

/// The tag and length of every message appended: where damage changes the
/// structure rather than a value.
var heads: [128][2]usize = undefined;
var nheads: usize = 0;

fn put(list: *std.ArrayList(u8), gpa: std.mem.Allocator, bytes: []const u8) !void {
    // `bytes` may hold several messages: mark each head.
    var at: usize = 0;
    while (at + 5 <= bytes.len and nheads < heads.len) {
        heads[nheads] = .{ list.items.len + at, list.items.len + at + 5 };
        nheads += 1;
        at += 1 + std.mem.readInt(u32, bytes[at + 1 ..][0..4], .big);
    }
    try list.appendSlice(gpa, bytes);
}

fn fuzzReplies(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const pipeline = src.value(bool);
    var cmds: [12]query.Command = undefined;
    var ncmd: usize = 0;
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(gpa);
    var expected: usize = 0; // results a genuine stream gives
    var aborted = false;
    var copy_at_end = false;
    nheads = 0;
    const count = @as(usize, src.valueRangeAtMost(u16, 1, @intCast(8)));
    for (0..count) |i| {
        const last = i + 1 == count;
        const kinds = [_]query.Command{ .simple, .extended, .prepare, .describe, .close, .sync };
        var cmd = kinds[src.index(kinds.len)];
        if (!pipeline and cmd == .sync) cmd = .extended;
        if (pipeline and cmd == .simple) cmd = .extended;
        if (pipeline and last) cmd = .sync;
        cmds[ncmd] = cmd;
        ncmd += 1;
        if (src.valueRangeAtMost(u8, 0, 4) == 0) try put(&stream, gpa, asides[src.index(asides.len)]);
        const fails = src.valueRangeAtMost(u8, 0, 4) == 0;
        if (cmd == .sync) {
            // Sometimes the implicit commit fails at the sync point (a
            // deferred constraint): an error result, then the sync's.
            if (!aborted and src.valueRangeAtMost(u8, 0, 4) == 0) {
                try put(&stream, gpa, error_reply);
                expected += 1;
            }
            try put(&stream, gpa, msgBytes('Z', "I"));
            expected += 1;
            aborted = false;
            continue;
        }
        if (aborted) {
            // The server skips it; the machine answers it at once.
            expected += 1;
            continue;
        }
        switch (cmd) {
            .simple => if (!fails and src.valueRangeAtMost(u8, 0, 7) == 0) {
                // COPY TO STDOUT: the replies pause there.
                try put(&stream, gpa, msgBytes('H', "\x00\x00\x01\x00\x00"));
                expected += 1;
                copy_at_end = true;
                break;
            } else {
                const statements = @as(usize, src.valueRangeAtMost(u16, 1, @intCast(3)));
                for (0..statements) |_| {
                    if (fails) break;
                    try put(&stream, gpa, rd);
                    for (0..@as(usize, src.valueRangeAtMost(u16, 0, @intCast(3)))) |_| try put(&stream, gpa, row);
                    try put(&stream, gpa, select_tag);
                    expected += 1;
                }
            },
            .extended => if (!fails) {
                try put(&stream, gpa, msgBytes('1', "") ++ msgBytes('2', ""));
                if (src.value(bool)) {
                    try put(&stream, gpa, rd);
                    for (0..@as(usize, src.valueRangeAtMost(u16, 0, @intCast(3)))) |_| try put(&stream, gpa, row);
                    try put(&stream, gpa, select_tag);
                } else try put(&stream, gpa, msgBytes('n', "") ++ insert_tag);
                expected += 1;
            },
            .prepare => if (!fails) {
                try put(&stream, gpa, msgBytes('1', ""));
                expected += 1;
            },
            .describe => if (!fails) {
                try put(&stream, gpa, msgBytes('t', "\x00\x01\x00\x00\x00\x17"));
                try put(&stream, gpa, if (src.value(bool)) rd else msgBytes('n', ""));
                expected += 1;
            },
            .close => if (!fails) {
                try put(&stream, gpa, msgBytes('3', ""));
                expected += 1;
            },
            .sync => unreachable,
        }
        if (fails) {
            try put(&stream, gpa, error_reply);
            expected += 1;
            if (pipeline) aborted = true;
        }
        if (!pipeline) try put(&stream, gpa, if (fails) msgBytes('Z', "E") else msgBytes('Z', "I"));
    }

    // Sometimes a whole message is missing (a DataRow without its
    // description, a result without its completion).
    var genuine_len = stream.items.len;
    // Sometimes a DataRow of the wrong width, well formed otherwise.
    if (src.valueRangeAtMost(u8, 0, 5) == 0) {
        if (std.mem.indexOf(u8, stream.items, row)) |at| {
            try stream.replaceRange(gpa, at, row.len, row_one);
            nheads = 0; // the heads moved
            genuine_len = 0;
        }
    }
    var template = stream.items;
    var cut_buf: [4096]u8 = undefined;
    if (nheads > 1 and src.valueRangeAtMost(u8, 0, 3) == 0) {
        const k = src.index(nheads);
        const from = heads[k][0];
        const to = if (k + 1 < nheads) heads[k + 1][0] else stream.items.len;
        @memcpy(cut_buf[0..from], stream.items[0..from]);
        @memcpy(cut_buf[from..][0 .. stream.items.len - to], stream.items[to..]);
        genuine_len = 0; // not the genuine stream any more
        template = cut_buf[0 .. from + stream.items.len - to];
    }
    var buf: [4096]u8 = undefined;
    const n = damage(src, &buf, template, heads[0..nheads]);
    const bytes = buf[0..n];
    const genuine = genuine_len != 0 and std.mem.eql(u8, bytes, stream.items);

    var m: query.Machine = .{};
    defer m.deinit(gpa);
    if (pipeline) {
        if (!m.enterPipeline()) return error.CannotEnterPipeline;
        ReplyMark.mark(.pipeline);
    }
    var sent: usize = 0;
    var got: usize = 0;
    var rest: []const u8 = bytes;
    var failure: ?anyerror = null;
    run: while (true) {
        while (sent < ncmd) {
            m.checkSend() catch break;
            try m.reserve(gpa);
            const text: ?[]u8 = if (cmds[sent] == .simple or cmds[sent] == .extended) try gpa.dupe(u8, "SELECT 1/0") else null;
            m.sentQuery(gpa, cmds[sent], text);
            sent += 1;
            if (!pipeline) break;
        }
        switch (m.status) {
            .copy_in, .copy_out, .copy_both => {
                // The COPY's own result, then the replies pause.
                var r = m.take(gpa).result;
                r.deinit();
                got += 1;
                ReplyMark.mark(.copy);
                break :run;
            },
            else => {},
        }
        switch (m.take(gpa)) {
            .result => |r0| {
                var r = r0;
                defer r.deinit();
                got += 1;
                if (r.status == .pipeline_aborted) ReplyMark.mark(.aborted);
                if (r.status == .fatal_error and m.current() == .sync) ReplyMark.mark(.sync_error);
                // A result's shape: one cell per row and column.
                if (r.cells.len != r.ntuples * r.fields.len) return error.ResultShapeBroken;
                // Every error result carries its text.
                if (r.status == .fatal_error and r.error_fields.len != 0 and r.error_message.len == 0) return error.ErrorWithoutText;
            },
            // A command's tag alone (with stream_rows).
            .complete => got += 1,
            .done => if (sent == ncmd and m.status == .idle) break :run,
            .need_input => {
                const next = frame.next(rest, 1 << 16) catch |e| {
                    failure = e;
                    break :run;
                };
                const fm = switch (next) {
                    .need => {
                        m.lost(gpa);
                        ReplyMark.mark(.lost);
                        failure = error.ConnectionLost;
                        break :run;
                    },
                    .message => |fm| fm,
                };
                rest = rest[fm.consumed..];
                const msg = wire.decode(fm.msg) catch |e| {
                    failure = e;
                    break :run;
                };
                switch (msg) {
                    .notice_response => |f| {
                        var r = try query.noticeFields(gpa, f);
                        defer r.deinit();
                        try m.describe(gpa, &r);
                        ReplyMark.mark(.nonfatal);
                    },
                    .notification_response, .parameter_status => {},
                    else => m.feed(gpa, msg) catch |e| {
                        if (e == error.ProtocolViolation) ReplyMark.mark(.protocol_violation);
                        failure = e;
                        break :run;
                    },
                }
            },
        }
    }
    if (genuine) {
        if (failure) |e| {
            std.debug.print("pg-replies: the genuine stream failed: {t}\n", .{e});
            return error.GenuineStreamFailed;
        }
        if (copy_at_end) {
            if (got != expected) return error.GenuineStreamMiscounted;
            ReplyMark.mark(.genuine_done);
            return;
        }
        if (got != expected or m.queued() != 0 or rest.len != 0) {
            std.debug.print("pg-replies: genuine stream: {d} results of {d}, {d} queued, {d} bytes left\n", .{ got, expected, m.queued(), rest.len });
            return error.GenuineStreamMiscounted;
        }
        ReplyMark.mark(.genuine_done);
    }
}

// ── pg-conninfo ──────────────────────────────────────────────────────────────

const conn_strings = [_][]const u8{
    "host=localhost,db2 port=5432,5433 dbname=x user=u password='p w\\'' sslmode=require application_name=a target_session_attrs=read-write",
    "postgresql://us%40er:p%3Aw@h1:5432,[::1]:5433/db?sslmode=verify-full&connect_timeout=10&options=-c%20a%3Db",
    "postgres:///db?host=/tmp&service=svc",
    "service=svc host=",
    "dbname=postgresql://u@h/d",
};
const pgpass = "h1:5432:db:us@er:secret\n*:*:*:u:other\\:pw\n# comment\nlocalhost:*:x:u:p\\\\w\n";
const service_file = "[svc]\nhost=sh\nport=6543\n# c\n[other]\ndbname=od\n";

const ConninfoLabel = enum { parsed, resolved };
const ConninfoMark = Marker(ConninfoLabel);

fn fuzzConninfo(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var a: [512]u8 = undefined;
    var b: [512]u8 = undefined;
    var c: [512]u8 = undefined;
    const t = conn_strings[src.index(conn_strings.len)];
    const s = a[0..damage(src, &a, t, &.{})];
    const pw = b[0..damage(src, &b, pgpass, &.{})];
    const sv = c[0..damage(src, &c, service_file, &.{})];
    var p = conninfo.parse(gpa, s) catch return;
    defer p.deinit();
    ConninfoMark.mark(.parsed);
    const sc: config.Scripted = .{
        .vars = &.{ .{ "PGPASSFILE", "/p" }, .{ "PGSERVICEFILE", "/s" }, .{ "PGUSER", "u" } },
        .files = &.{ .{ "/p", pw }, .{ "/s", sv } },
    };
    var r = config.resolve(gpa, &p, sc.environment("os"), null) catch return;
    defer r.deinit();
    ConninfoMark.mark(.resolved);
}

// ── pg-escape ────────────────────────────────────────────────────────────────

const EscapeLabel = enum { literal_ok, literal_e, literal_refused, identifier_ok, string_problem, bytea, interp_ok, interp_refused };
const EscapeMark = Marker(EscapeLabel);

const escape_encodings = [_]Encoding{ .utf8, .sjis, .gbk, .big5, .euc_jp, .euc_tw, .gb18030, .latin1, .sql_ascii, .johab };

/// Text biased towards what escaping cares about: quotes, backslashes,
/// lead bytes whose trail is a quote or a backslash, valid and broken
/// multibyte characters.
fn escapeText(src: anytype, buf: []u8) []u8 {
    const pieces = [_][]const u8{ "'", "\"", "\\", "a", " ", "$1", "--", "/*", "é", "€", "\xc3", "\xff", "\x81'", "\x81\\", "\x95\\", "\x8e\xa1", "\x8f\xa1\xa1", "\x81\x30\x81\x30", "\x8d ", "\xa1\xa1", "E'", "$$" };
    var n: usize = 0;
    for (0..src.valueRangeAtMost(u8, 0, 12)) |_| {
        const p = if (src.valueRangeAtMost(u8, 0, 7) == 0) blk: {
            const b = src.value(u8);
            break :blk &[_]u8{if (b == 0) 1 else b};
        } else pieces[src.index(pieces.len)];
        if (n + p.len > buf.len) break;
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

/// The content of a quoted token `q…q` written by the escapes (doubled
/// quotes, and with `backslash` doubled backslashes), or null when `t` is
/// not exactly one such token.
fn unquote(enc: Encoding, t: []const u8, q: u8, backslash: bool, out: []u8) ?[]u8 {
    if (t.len < 2 or t[0] != q or t[t.len - 1] != q) return null;
    var n: usize = 0;
    var i: usize = 1;
    while (i < t.len - 1) {
        const c = t[i];
        if (c >= 0x80) {
            const k = enc.charLength(t[i..]);
            if (i + k > t.len - 1) return null;
            @memcpy(out[n..][0..k], t[i..][0..k]);
            n += k;
            i += k;
        } else if (c == q or (backslash and c == '\\')) {
            if (t[i + 1] != c) return null;
            out[n] = c;
            n += 1;
            i += 2;
        } else {
            out[n] = c;
            n += 1;
            i += 1;
        }
    }
    return out[0..n];
}

/// A token of generated SQL and whether a `$n` in it is live.
const SqlPiece = struct { text: []const u8, live: ?u8 = null };

fn fuzzEscape(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const enc = escape_encodings[src.index(escape_encodings.len)];
    var tbuf: [96]u8 = undefined;
    const text = escapeText(src, &tbuf);
    var obuf: [512]u8 = undefined;
    var dbuf: [512]u8 = undefined;

    // Literal and identifier: refused exactly when the text is not valid
    // from its first multibyte character on; else they decode back.
    {
        var w: Writer = .fixed(&obuf);
        if (escape.literal(&w, enc, text)) |_| {
            const out = w.buffered();
            const e = std.mem.startsWith(u8, out, " E");
            const tok = if (e) out[2..] else out;
            const back = unquote(enc, tok, '\'', e, &dbuf) orelse return error.LiteralNotOneToken;
            if (!std.mem.eql(u8, back, text)) return error.LiteralDecodesWrong;
            // ` E` exactly when a backslash is a character of its own (a
            // trail byte 0x5c is not), as libpq decides.
            const own_backslash = blk: {
                var i: usize = 0;
                while (i < text.len) {
                    if (text[i] == '\\') break :blk true;
                    i += if (text[i] < 0x80) 1 else enc.charLength(text[i..]);
                }
                break :blk false;
            };
            if (e != own_backslash) return error.LiteralPrefixWrong;
            if (e) EscapeMark.mark(.literal_e) else EscapeMark.mark(.literal_ok);
            var w2: Writer = .fixed(&obuf);
            try escape.identifier(&w2, enc, text);
            const id = unquote(enc, w2.buffered(), '"', false, &dbuf) orelse return error.IdentifierNotOneToken;
            if (!std.mem.eql(u8, id, text)) return error.IdentifierDecodesWrong;
            EscapeMark.mark(.identifier_ok);
        } else |err| switch (err) {
            error.IncompleteMultibyteCharacter, error.InvalidMultibyteCharacter => {
                const first = for (text, 0..) |c, i| {
                    if (c >= 0x80) break i;
                } else return error.RefusedPlainText;
                if (enc.validPrefix(text[first..]) == text.len - first) return error.RefusedValidText;
                EscapeMark.mark(.literal_refused);
            },
            else => return err,
        }
    }

    // PQescapeStringConn's body: in quotes, the lexer ends the string
    // exactly at the closing quote whatever the text held.
    {
        const std_strings = src.value(bool);
        var w: Writer = .fixed(obuf[1..]);
        const problem = try escape.string(&w, enc, std_strings, text);
        const body = w.buffered();
        obuf[0] = '\'';
        obuf[1 + body.len] = '\'';
        const sql = obuf[0 .. body.len + 2];
        var vbuf: [700]u8 = undefined;
        var iw: Writer = .fixed(&vbuf);
        // A placeholder after the string: live only if the string closed.
        var sbuf: [600]u8 = undefined;
        @memcpy(sbuf[0..sql.len], sql);
        @memcpy(sbuf[sql.len..][0..3], " $1");
        try escape.interpolate(&iw, enc, std_strings, sbuf[0 .. sql.len + 3], &.{"v"});
        if (problem != null) {
            // The server must refuse it: the invalid pair stays invalid.
            if (enc.validPrefix(body) == body.len) return error.InvalidTextPassesAsValid;
            EscapeMark.mark(.string_problem);
        } else {
            const back = unquote(enc, sql, '\'', !std_strings, &dbuf) orelse return error.StringNotOneToken;
            if (!std.mem.eql(u8, back, text)) return error.StringDecodesWrong;
        }
    }

    // bytea both ways.
    {
        var w: Writer = .fixed(&obuf);
        try escape.bytea(&w, true, text);
        const back = try escape.unescapeBytea(gpa, w.buffered());
        defer gpa.free(back);
        if (!std.mem.eql(u8, back, text)) return error.ByteaRoundTrip;
        const any = try escape.unescapeBytea(gpa, text);
        defer gpa.free(any);
        if (any.len > text.len) return error.UnescapeGrew;
        EscapeMark.mark(.bytea);
    }

    // interpolate over generated SQL.
    {
        var values: [3]?[]const u8 = undefined;
        var vbufs: [3][32]u8 = undefined;
        const nvals: usize = src.valueRangeAtMost(u8, 0, 3);
        for (values[0..nvals], 0..) |*v, i| {
            v.* = if (src.valueRangeAtMost(u8, 0, 5) == 0) null else escapeText(src, &vbufs[i]);
        }
        const std_strings = src.value(bool);
        const dead = [_][]const u8{ "SELECT ", ", ", "1-", "x", "a$1", "'$1'", "'it''s $2'", "\"$1\"", "E'\\'$1'", "$$ $1 $$", "$t$ $2 $t$", "-- $1\n", "/* $1 /* $2 */ $3 */", "U&'$1'", "B'1'", "$abc", " ", "\x81$1" };
        var pieces: [12]SqlPiece = undefined;
        var np: usize = 0;
        for (0..src.valueRangeAtMost(u8, 1, 12)) |_| {
            pieces[np] = if (nvals > 0 and src.valueRangeAtMost(u8, 0, 2) == 0)
                .{ .text = "", .live = @intCast(src.index(nvals)) }
            else
                .{ .text = dead[src.index(dead.len)] };
            np += 1;
        }
        // A live placeholder is written `$k` followed by a space; what comes
        // before it must not glue it to an identifier or open a string.
        var sql_buf: [512]u8 = undefined;
        var sql: std.ArrayList(u8) = .initBuffer(&sql_buf);
        var expect: Writer.Allocating = .init(gpa);
        defer expect.deinit();
        var used: [3]bool = @splat(false);
        var bad_value = false;
        var expect_err: ?anyerror = null;
        for (pieces[0..np]) |p| {
            if (p.live) |k| {
                sql.appendSliceAssumeCapacity(" ");
                try expect.writer.writeAll(" ");
                var nb: [4]u8 = undefined;
                sql.appendSliceAssumeCapacity(try std.fmt.bufPrint(&nb, "${d} ", .{k + 1}));
                used[k] = true;
                try expect.writer.writeByte(' ');
                if (values[k]) |v| {
                    escape.literal(&expect.writer, enc, v) catch |e| switch (e) {
                        error.WriteFailed => return error.OutOfMemory,
                        else => {
                            bad_value = true;
                            if (expect_err == null) expect_err = e;
                        },
                    };
                } else try expect.writer.writeAll("null");
                try expect.writer.writeAll("  ");
            } else {
                // Keep the dead pieces apart from what follows: a line
                // comment ends with its newline, the rest get a space.
                sql.appendSliceAssumeCapacity(p.text);
                try expect.writer.writeAll(p.text);
                sql.appendSliceAssumeCapacity(" ");
                try expect.writer.writeAll(" ");
            }
        }
        // An unterminated quote or comment would swallow what follows:
        // the generator only makes closed ones, but "\x81$1" in SJIS/GBK
        // takes the `$` into its character: then `1` is plain.
        var out: Writer.Allocating = .init(gpa);
        defer out.deinit();
        const unused = for (used[0..nvals]) |u| {
            if (!u) break true;
        } else false;
        if (escape.interpolate(&out.writer, enc, std_strings, sql.items, values[0..nvals])) |_| {
            if (unused or bad_value) return error.InterpolateAccepted;
            if (!std.mem.eql(u8, out.written(), expect.written())) {
                std.debug.print("enc {t} std {} sql {f}\n  got  {f}\n  want {f}\n", .{ enc, std_strings, std.zig.fmtString(sql.items), std.zig.fmtString(out.written()), std.zig.fmtString(expect.written()) });
                return error.InterpolateWrong;
            }
            EscapeMark.mark(.interp_ok);
        } else |e| switch (e) {
            error.UnusedArgument => if (!unused) return e else EscapeMark.mark(.interp_refused),
            error.IncompleteMultibyteCharacter, error.InvalidMultibyteCharacter, error.ContainsNul => if (!bad_value) return e else EscapeMark.mark(.interp_refused),
            else => return e,
        }
    }
}

// ── pg-oauth-trace ───────────────────────────────────────────────────────────

const OAuthLabel = enum { json_ok, json_refused, uri_ok, uri_refused, startup_ready, startup_retry, startup_refused, trace_line };
const OAuthMark = Marker(OAuthLabel);

fn pick(src: anytype, pieces: []const []const u8, buf: []u8, max: u8) []u8 {
    var n: usize = 0;
    for (0..src.valueRangeAtMost(u8, 0, max)) |_| {
        const p = pieces[src.index(pieces.len)];
        if (n + p.len > buf.len) break;
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

const json_pieces = [_][]const u8{ "{", "}", "[", "]", ",", ":", "\"status\"", "\"scope\"", "\"openid-configuration\"", "\"invalid_token\"", "\"x\"", "1", "true", "null", "\"\\u0041\"", " ", "\"\xff\"", "\"https://issuer.example/.well-known/openid-configuration\"" };
const uri_pieces = [_][]const u8{ "https://", "HTTPS://", "http://", "issuer.example", "/", "/.well-known/", "openid-configuration", "oauth-authorization-server", "-bad", "a", "?", "#", "tenant" };

/// A JSON object's top-level string field, by std.json (null when absent or
/// not a string).
fn jsonField(v: std.json.Value, name: []const u8) ?[]const u8 {
    const f = v.object.get(name) orelse return null;
    return if (f == .string) f.string else null;
}

fn fuzzOAuthTrace(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    // The server's error result.
    {
        var buf: [256]u8 = undefined;
        const text = if (src.value(bool)) blk: {
            // A well-formed object with some of the fields.
            var aw: Writer = .fixed(&buf);
            try aw.writeAll("{");
            var first = true;
            for ([_][]const u8{ "status", "scope", "openid-configuration", "other" }) |k| if (src.value(bool)) {
                if (!first) try aw.writeAll(",");
                first = false;
                try aw.print("\"{s}\":", .{k});
                switch (src.valueRangeAtMost(u8, 0, 3)) {
                    0 => try aw.writeAll("1"),
                    1 => try aw.writeAll("{\"status\":\"x\"}"),
                    else => try aw.writeAll("\"v\""),
                }
            };
            try aw.writeAll("}");
            break :blk aw.buffered();
        } else pick(src, &json_pieces, &buf, 12);
        if (oauth.parseErrorResult(gpa, text)) |r0| {
            var r = r0;
            defer r.deinit(gpa);
            OAuthMark.mark(.json_ok);
            const ref = std.json.parseFromSlice(std.json.Value, gpa, text, .{}) catch return error.AcceptedWhatJsonRefuses;
            defer ref.deinit();
            if (ref.value != .object) return error.AcceptedANonObject;
            const fields = [_]struct { []const u8, ?[]u8 }{ .{ "status", r.status }, .{ "scope", r.scope }, .{ "openid-configuration", r.discovery_uri } };
            for (fields) |f| {
                const want = jsonField(ref.value, f[0]);
                if ((want == null) != (f[1] == null)) return error.FieldDiffers;
                if (want) |wv| if (!std.mem.eql(u8, wv, f[1].?)) return error.FieldDiffers;
            }
        } else |e| switch (e) {
            error.OutOfMemory => return e,
            else => OAuthMark.mark(.json_refused),
        }
    }
    // Issuer identifiers.
    {
        var buf: [160]u8 = undefined;
        const uri = if (src.value(bool)) blk: {
            // Well-formed: an issuer with the well-known part before or after its path.
            var w: Writer = .fixed(&buf);
            const suffix = if (src.value(bool)) "openid-configuration" else "oauth-authorization-server";
            const path = if (src.value(bool)) "/tenant" else "";
            if (src.value(bool)) {
                try w.print("https://issuer.example/.well-known/{s}{s}", .{ suffix, path });
            } else try w.print("https://issuer.example{s}/.well-known/{s}", .{ path, suffix });
            break :blk w.buffered();
        } else pick(src, &uri_pieces, &buf, 8);
        if (oauth.issuerFromWellKnown(gpa, uri)) |issuer| {
            defer gpa.free(issuer);
            OAuthMark.mark(.uri_ok);
            if (!std.ascii.startsWithIgnoreCase(issuer, "https://")) return error.IssuerNotHttps;
            if (std.mem.indexOfAny(u8, uri, "?#") != null) return error.IssuerWithQuery;
            const removed = uri.len - issuer.len;
            if (removed != "/.well-known/openid-configuration".len and removed != "/.well-known/oauth-authorization-server".len) return error.IssuerWrongPart;
        } else |e| switch (e) {
            error.OutOfMemory => return e,
            else => OAuthMark.mark(.uri_refused),
        }
    }
    // The startup machine over a damaged OAUTHBEARER exchange.
    {
        const sasl = "R\x00\x00\x00\x15\x00\x00\x00\x0aOAUTHBEARER\x00\x00";
        const ok = "R\x00\x00\x00\x08\x00\x00\x00\x00" ++ "Z\x00\x00\x00\x05I";
        const cont = "R\x00\x00\x00\x73\x00\x00\x00\x0b" ++ "{\"status\":\"invalid_token\",\"openid-configuration\":\"https://issuer.example/.well-known/openid-configuration\"}";
        const templates = [_][]const u8{ sasl ++ ok, sasl ++ cont, sasl ++ cont ++ ok };
        const t = templates[src.index(templates.len)];
        var buf: [512]u8 = undefined;
        const stream = buf[0..damage(src, &buf, t, &.{})];
        const Hook = struct {
            fn give(_: ?*anyopaque, g: std.mem.Allocator, _: oauth.TokenRequest) std.mem.Allocator.Error!?[]u8 {
                return try g.dupe(u8, "tok");
            }
        };
        var sess: oauth.Session = .{ .gpa = gpa, .issuer = if (src.value(bool)) "https://issuer.example" else "https://issuer.example/.well-known/openid-configuration", .client_id = "cid", .hook = .{ .token = Hook.give } };
        defer sess.deinit();
        var s = startup.Startup.init(gpa, .{ .params = &user_params, .oauth = &sess });
        defer s.deinit();
        var out: [1024]u8 = undefined;
        var w: Writer = .fixed(&out);
        try s.begin(&w);
        var rest = stream;
        var sent_bearer = false;
        const outcome: enum { ready, retry, refused } = while (rest.len > 0) {
            w = .fixed(&out);
            const m = switch (frame.next(rest, 1 << 16) catch break .refused) {
                .need => break .refused,
                .message => |m| m,
            };
            rest = rest[m.consumed..];
            const msg = wire.decode(m.msg) catch break .refused;
            const ev = s.handle(msg, &w) catch |e| break if (e == error.OAuthRetry) .retry else .refused;
            if (std.mem.indexOf(u8, w.buffered(), "auth=Bearer tok") != null) sent_bearer = true;
            if (ev == .ready) break .ready;
        } else .refused;
        switch (outcome) {
            .ready => {
                // In without a token only when the server asked for no
                // authentication at all (a damaged reply that reads as
                // AuthenticationOk first: trust, as libpq takes it).
                if (!sent_bearer and s.method != .none) {
                    std.debug.print("in by {?t} without a token; stream {x}\n", .{ s.method, stream });
                    return error.InWithoutAToken;
                }
                OAuthMark.mark(.startup_ready);
            },
            .retry => {
                if (sess.token == null) return error.RetryWithoutAToken;
                OAuthMark.mark(.startup_retry);
            },
            .refused => OAuthMark.mark(.startup_refused),
        }
    }
    // The PQtrace formatter.
    {
        var payload: [64]u8 = undefined;
        const n = src.valueRangeAtMost(u8, 0, payload.len);
        src.bytes(payload[0..n]);
        const tags = "123ABcCdDEfpFGHIKnNPQRsStTvVWXZ?";
        var tb: [2048]u8 = undefined;
        var w: Writer = .fixed(&tb);
        var t: trace.LibpqText = .{ .w = &w, .flags = .{ .suppress_timestamps = true, .regress_mode = src.value(bool) }, .last_auth = src.valueRangeAtMost(i32, -1, 12) };
        const ev: trace.Event = if (src.valueRangeAtMost(u8, 0, 5) == 0)
            .{ .message = .{ .direction = .frontend, .tag = null, .payload = payload[0..n] } }
        else
            .{ .message = .{ .direction = if (src.value(bool)) .frontend else .backend, .tag = tags[src.index(tags.len)], .payload = payload[0..n] } };
        t.write(ev) catch return; // a full buffer: not this harness's concern
        const text = w.buffered();
        if (text.len == 0 or text[text.len - 1] != '\n') return error.TraceNotAWholeLine;
        OAuthMark.mark(.trace_line);
    }
}

// ── pg-message ───────────────────────────────────────────────────────────────

const MessageLabel = enum { cursor, at_character, truncated_line, multiline };
const MessageMark = Marker(MessageLabel);

const Fields = struct {
    codes: [12]u8 = undefined,
    values: [12][]const u8 = undefined,
    n: usize = 0,
    fn get(ctx: *const anyopaque, code: u8) ?[]const u8 {
        const self: *const Fields = @ptrCast(@alignCast(ctx));
        for (self.codes[0..self.n], self.values[0..self.n]) |k, v| if (k == code) return v;
        return null;
    }
};

fn wide(cp: u21) bool {
    return cp >= 0x1100 and cp % 3 == 0;
}

fn fuzzMessage(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const pieces = [_][]const u8{ "SELECT", " ", "\t", "\n", "\r", "\r\n", "x", "é", "中", "\u{1f600}", "\xff", "\xc3", "\x8e\xb1", "\x8f\xb0\xa1", "\x81\x30\x81\x30", "\x8e", "\xa4\xa4", "\x00", "'", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" };
    var qbuf: [600]u8 = undefined;
    var qn: usize = 0;
    for (0..@as(usize, src.valueRangeAtMost(u16, 0, @intCast(24)))) |_| {
        const p = pieces[src.index(pieces.len)];
        if (qn + p.len > qbuf.len) break;
        @memcpy(qbuf[qn..][0..p.len], p);
        qn += p.len;
    }
    const q = qbuf[0..qn];
    var posbuf: [24]u8 = undefined;
    const pos: []const u8 = switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => "x",
        1 => "-3",
        2 => "99999999999999999999999",
        3 => "-99999999999999999999999",
        else => std.fmt.bufPrint(&posbuf, "{d}", .{@as(usize, src.valueRangeAtMost(u16, 0, @intCast(qn + 3)))}) catch unreachable,
    };
    var f: Fields = .{};
    const codes = "SVCMDHPpqWstcdnFLR";
    for (codes) |code| if (src.valueRangeAtMost(u8, 0, 2) != 0) {
        f.codes[f.n] = code;
        f.values[f.n] = switch (code) {
            'P', 'p' => pos,
            'q' => q,
            else => "v",
        };
        f.n += 1;
        if (f.n == f.codes.len) break;
    };
    const verbosity: message.Verbosity = @fromBackingInt(src.valueRangeAtMost(u2, 0, 3));
    const context: message.ContextVisibility = @fromBackingInt(src.valueRangeAtMost(u2, 0, 2));
    // Single-byte, UTF-8, and each family of multibyte rules.
    const encodings = [_]message.Encoding{ .sql_ascii, .latin1, .utf8, .euc_jp, .euc_cn, .euc_tw, .sjis, .big5, .gb18030, .johab };
    const display: message.Display = .{
        .encoding = encodings[src.index(encodings.len)],
        .wide = if (src.value(bool)) &wide else null,
    };
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    try message.write(gpa, &out.writer, .{ .is_error = src.value(bool), .fields = Fields.get, .ctx = &f, .query = if (src.value(bool)) q else null }, verbosity, context, display);
    const text = out.written();
    if (text.len != 0 and text[text.len - 1] != '\n') return error.TextNotEndedByNewline;
    if (std.mem.indexOf(u8, text, " at character ") != null) MessageMark.mark(.at_character);
    // A lone lead byte takes the bytes after it as its character, a line
    // break included, as libpq's PQmblenBounded does: the shown line then
    // holds that break, and the caret's shape is not checked. In UTF-8 the
    // pieces' only lone lead is 0xc3; in the other multibyte encodings any
    // byte from 0x80 leads.
    const lone_lead = switch (display.encoding) {
        .utf8 => std.mem.indexOfScalar(u8, q, 0xc3) != null,
        else => |e| e.isMultibyte() and for (q) |b| {
            if (b >= 0x80) break true;
        } else false,
    };
    if (std.mem.indexOf(u8, text, "\nLINE ")) |at| if (!lone_lead) {
        MessageMark.mark(.cursor);
        const line_end = std.mem.indexOfScalarPos(u8, text, at + 1, '\n') orelse return error.CursorWithoutCaret;
        const caret_end = std.mem.indexOfScalarPos(u8, text, line_end + 1, '\n') orelse return error.CursorWithoutCaret;
        const caret = text[line_end + 1 .. caret_end];
        if (caret.len == 0 or caret[caret.len - 1] != '^') return error.CursorWithoutCaret;
        for (caret[0 .. caret.len - 1]) |ch| if (ch != ' ') return error.CaretLineNotBlank;
        if (std.mem.indexOf(u8, text[at..line_end], "...") != null) MessageMark.mark(.truncated_line);
        if (!std.mem.startsWith(u8, text[at..], "\nLINE 1:")) MessageMark.mark(.multiline);
    };
}

// ── pg-api ───────────────────────────────────────────────────────────────────

const conn = @import("conn.zig");
const Config = @import("Config.zig");

const ApiLabel = enum { genuine, wide_row, rows_read, rows_left, collected, command, server_error, script, batch_aborted, batch_sync, batch_left, prepared, prepare_failed, cached, copied_in, copied_out, copy_left, lost, broken_after, refused };
const ApiMark = Marker(ApiLabel);

const api_trust_ok = msgBytes('R', "\x00\x00\x00\x00") ++ msgBytes('S', "client_encoding\x00UTF8\x00") ++
    msgBytes('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msgBytes('Z', "I");
const parsed_bound = msgBytes('1', "") ++ msgBytes('2', "");
const row_three = msgBytes('D', "\x00\x03\x00\x00\x00\x0242\x00\x00\x00\x0242\xff\xff\xff\xff");

/// The server's side fixed in advance; what the client writes is dropped.
const MemTransport = struct {
    r: std.Io.Reader,
    d: std.Io.Writer.Discarding = undefined,

    const vtable: conn.Transport.VTable = .{ .close = close };

    fn dial(ctx: ?*anyopaque, io: std.Io, target: conn.DialTarget, rbuf: []u8, wbuf: []u8) conn.DialError!conn.Transport {
        _ = io;
        _ = target;
        _ = rbuf;
        const t: *MemTransport = @ptrCast(@alignCast(ctx.?));
        t.d = .init(wbuf);
        return .{ .reader = &t.r, .writer = &t.d.writer, .ctx = t, .vtable = &vtable };
    }

    fn close(_: ?*anyopaque, _: std.Io) void {}
};

const ApiOp = union(enum) {
    rows: struct { n: usize, how: enum { all, some, collect } },
    command,
    failing,
    script: struct { statements: usize, fail_at: ?usize },
    batch: struct { n: usize, fail_at: ?usize, abandon: bool },
    /// `Conn.prepare`, then the statement run `runs` times.
    prepared: struct { fail: bool, runs: usize },
    /// `cache_statement` twice with SQL text `k` of its own: the miss
    /// that prepares, the hit that binds only.
    cached: struct { k: usize },
    /// `copyIn` of `n` rows, finished.
    copy_in: struct { n: usize },
    /// `copyOut` of `n` rows, read whole or left to `finish`.
    copy_out: struct { n: usize, all: bool },
};

const copy_in_resp = msgBytes('G', "\x00\x00\x02\x00\x00\x00\x00");
const copy_out_resp = msgBytes('H', "\x00\x00\x02\x00\x00\x00\x00");
const copy_row = msgBytes('d', "42\tx\n");

/// CommandComplete "COPY <n>".
fn copyTag(list: *std.ArrayList(u8), gpa: std.mem.Allocator, n: usize) !void {
    var b: [16]u8 = undefined;
    const tag = std.fmt.bufPrint(b[5..], "COPY {d}\x00", .{n}) catch unreachable;
    b[0] = 'C';
    std.mem.writeInt(u32, b[1..5], @intCast(tag.len + 4), .big);
    try put(list, gpa, b[0 .. 5 + tag.len]);
}

/// The query API (`Conn.query`, `exec`, `simpleQuery`, `batch`; rows read
/// whole, in part (the next call drains them, D3) or collected) over a
/// generated reply stream through an in-memory transport, damaged.
/// Oracle: the genuine stream gives every operation exactly its planned
/// outcome; any stream never panics, leaks or hangs, and once the
/// connection is broken every later call says `ConnectionBroken`.
fn fuzzApi(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var ops: [5]ApiOp = undefined;
    const nops: usize = src.valueRangeAtMost(u8, 1, 5);
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(gpa);
    try stream.appendSlice(gpa, api_trust_ok);
    nheads = 0;
    var cached_seq: usize = 0;
    for (ops[0..nops]) |*op| {
        if (src.valueRangeAtMost(u8, 0, 5) == 0) try put(&stream, gpa, asides[src.index(asides.len)]);
        op.* = switch (src.valueRangeAtMost(u8, 0, 8)) {
            0 => .{ .rows = .{ .n = src.valueRangeAtMost(u8, 0, 3), .how = switch (src.valueRangeAtMost(u8, 0, 2)) {
                0 => .all,
                1 => .some,
                else => .collect,
            } } },
            1 => .command,
            2 => .failing,
            3 => blk: {
                const k: usize = src.valueRangeAtMost(u8, 1, 3);
                break :blk .{ .script = .{ .statements = k, .fail_at = if (src.value(bool)) src.index(k) else null } };
            },
            4 => blk: {
                const k: usize = src.valueRangeAtMost(u8, 1, 4);
                break :blk .{ .batch = .{ .n = k, .fail_at = if (src.value(bool)) src.index(k) else null, .abandon = src.valueRangeAtMost(u8, 0, 2) == 0 } };
            },
            5 => .{ .prepared = .{ .fail = src.valueRangeAtMost(u8, 0, 3) == 0, .runs = src.valueRangeAtMost(u8, 0, 2) } },
            6 => .{ .cached = .{ .k = cached_seq } },
            7 => .{ .copy_in = .{ .n = src.valueRangeAtMost(u8, 0, 3) } },
            else => .{ .copy_out = .{ .n = src.valueRangeAtMost(u8, 0, 3), .all = src.value(bool) } },
        };
        if (op.* == .cached) cached_seq += 1;
        switch (op.*) {
            .rows => |x| {
                try put(&stream, gpa, parsed_bound ++ rd);
                for (0..x.n) |_| try put(&stream, gpa, row);
                try put(&stream, gpa, select_tag ++ msgBytes('Z', "I"));
            },
            .command => try put(&stream, gpa, parsed_bound ++ msgBytes('n', "") ++ insert_tag ++ msgBytes('Z', "I")),
            .failing => try put(&stream, gpa, error_reply ++ msgBytes('Z', "I")),
            .script => |x| {
                for (0..x.statements) |i| {
                    if (x.fail_at == i) {
                        try put(&stream, gpa, error_reply);
                        break;
                    }
                    if (i % 2 == 0) try put(&stream, gpa, rd ++ row ++ select_tag) else try put(&stream, gpa, insert_tag);
                }
                try put(&stream, gpa, msgBytes('Z', "I"));
            },
            .prepared => |x| {
                if (x.fail) {
                    try put(&stream, gpa, error_reply ++ msgBytes('Z', "I"));
                } else {
                    try put(&stream, gpa, msgBytes('1', "") ++ msgBytes('t', "\x00\x00") ++ rd ++ msgBytes('Z', "I"));
                    for (0..x.runs) |_| try put(&stream, gpa, msgBytes('2', "") ++ rd ++ row ++ select_tag ++ msgBytes('Z', "I"));
                }
            },
            .copy_in => |x| {
                try put(&stream, gpa, copy_in_resp);
                try copyTag(&stream, gpa, x.n);
                try put(&stream, gpa, msgBytes('Z', "I"));
            },
            .copy_out => |x| {
                try put(&stream, gpa, copy_out_resp);
                for (0..x.n) |_| try put(&stream, gpa, copy_row);
                try put(&stream, gpa, msgBytes('c', ""));
                try copyTag(&stream, gpa, x.n);
                try put(&stream, gpa, msgBytes('Z', "I"));
            },
            .cached => {
                try put(&stream, gpa, msgBytes('1', "") ++ msgBytes('t', "\x00\x00") ++ rd ++ msgBytes('Z', "I"));
                for (0..2) |_| try put(&stream, gpa, msgBytes('2', "") ++ rd ++ row ++ select_tag ++ msgBytes('Z', "I"));
            },
            .batch => |x| {
                var aborted = false;
                for (0..x.n) |i| {
                    if (aborted) continue;
                    if (x.fail_at == i) {
                        try put(&stream, gpa, error_reply);
                        aborted = true;
                    } else if (i % 2 == 0) {
                        try put(&stream, gpa, parsed_bound ++ rd ++ row ++ select_tag);
                    } else try put(&stream, gpa, parsed_bound ++ msgBytes('n', "") ++ insert_tag);
                }
                try put(&stream, gpa, msgBytes('Z', "I"));
            },
        }
    }
    const genuine_len = stream.items.len;
    // Sometimes a DataRow one column too wide, well formed otherwise (random
    // damage rarely makes one: the decoder checks counts against bytes).
    if (src.valueRangeAtMost(u8, 0, 5) == 0) {
        if (std.mem.indexOf(u8, stream.items, row)) |at| {
            try stream.replaceRange(gpa, at, row.len, row_three);
            nheads = 0; // the heads moved
            ApiMark.mark(.wide_row);
        }
    }
    var buf: [4096]u8 = undefined;
    const n = damage(src, &buf, stream.items, heads[0..nheads]);
    const bytes = buf[0..n];
    const genuine = stream.items.len == genuine_len and std.mem.eql(u8, bytes, stream.items);
    if (genuine) ApiMark.mark(.genuine);

    var t: MemTransport = .{ .r = .fixed(bytes) };
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const cfg: Config = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u", .tls = .{ .mode = .disable }, .dial = .{ .ctx = &t, .dial = MemTransport.dial } };
    const c = conn.connect(gpa, threaded.io(), &cfg, null) catch {
        if (genuine) return error.GenuineStartupRefused;
        ApiMark.mark(.refused);
        return;
    };
    defer c.close();

    for (ops[0..nops]) |op| {
        const was_broken = c.broken;
        runApiOp(gpa, c, op, genuine) catch |e| {
            if (genuine) {
                std.debug.print("pg-api: genuine stream, op {t}: {t}\n", .{ op, e });
                return error.GenuineOpFailed;
            }
            if (was_broken) {
                // Broken stays broken, and says so.
                if (e != error.ConnectionBroken) return error.BrokenConnectionAnswered;
                ApiMark.mark(.broken_after);
            } else if (e == error.ConnectionLost) ApiMark.mark(.lost);
            if (e == error.GenuineMismatch) return e;
        };
    }
}

fn runApiOp(gpa: std.mem.Allocator, c: *conn.Conn, op: ApiOp, genuine: bool) !void {
    switch (op) {
        .rows => |x| {
            var rows = try c.query("SELECT n, NULL", .{});
            defer rows.deinit();
            switch (x.how) {
                .all => {
                    var got: usize = 0;
                    while (try rows.next()) |r| {
                        if (genuine and !std.mem.eql(u8, r.get(0).?, "42")) return error.GenuineMismatch;
                        got += 1;
                    }
                    if (genuine and (got != x.n or rows.complete() == null)) return error.GenuineMismatch;
                    ApiMark.mark(.rows_read);
                },
                // The rest is left: the next call (or deinit) drains it.
                .some => {
                    if (x.n > 0) _ = try rows.next();
                    ApiMark.mark(.rows_left);
                },
                .collect => {
                    var r = try rows.collect(gpa);
                    defer r.deinit();
                    if (genuine and r.ntuples != x.n) return error.GenuineMismatch;
                    ApiMark.mark(.collected);
                },
            }
        },
        .command => {
            const done = try c.exec("INSERT INTO t SELECT 1", .{});
            if (genuine and done.rowsAffected() != 3) return error.GenuineMismatch;
            ApiMark.mark(.command);
        },
        .failing => {
            if (c.query("SELECT 1/0", .{})) |rows0| {
                var rows = rows0;
                rows.deinit();
                if (genuine) return error.GenuineMismatch;
            } else |e| {
                if (e != error.ServerError) return e;
                if (genuine and !c.serverError().?.sqlstate.eql("22012")) return error.GenuineMismatch;
                ApiMark.mark(.server_error);
            }
        },
        .script => |x| {
            var res = try c.simpleQuery("SELECT 1; INSERT INTO t VALUES (1); SELECT 1", .{});
            defer res.deinit();
            var i: usize = 0;
            while (true) : (i += 1) {
                const rows = res.next() catch |e| {
                    if (e == error.ServerError) {
                        if (genuine and x.fail_at != i) return error.GenuineMismatch;
                        break;
                    }
                    return e;
                } orelse {
                    if (genuine and (x.fail_at != null or i != x.statements)) return error.GenuineMismatch;
                    break;
                };
                while (try rows.next()) |_| {}
            }
            ApiMark.mark(.script);
        },
        .batch => |x| {
            var b = try c.batch(.{});
            defer b.deinit();
            for (0..x.n) |_| try b.query("SELECT 1", .{});
            try b.sync();
            var i: usize = 0;
            var aborted = false;
            while (try b.next()) |item| : (i += 1) {
                if (genuine) {
                    const want: std.meta.Tag(conn.Item) = if (i == x.n) .sync else if (aborted) .aborted else if (x.fail_at == i) .server_error else if (i % 2 == 0) .rows else .complete;
                    if (item != want) return error.GenuineMismatch;
                    if (want == .server_error) aborted = true;
                }
                switch (item) {
                    .rows => |rows| while (try rows.next()) |_| {},
                    .aborted => ApiMark.mark(.batch_aborted),
                    .sync => ApiMark.mark(.batch_sync),
                    else => {},
                }
                if (x.abandon) {
                    // The rest is left: deinit (or the next call) drains it,
                    // the sync point included.
                    ApiMark.mark(.batch_left);
                    return;
                }
            }
            if (genuine and i != x.n + 1) return error.GenuineMismatch;
        },
        .prepared => |x| {
            var st = c.prepare("SELECT n, NULL", .{}) catch |e| {
                if (e != error.ServerError) return e;
                if (genuine and !x.fail) return error.GenuineMismatch;
                ApiMark.mark(.prepare_failed);
                return;
            };
            defer st.deinit();
            if (genuine and (x.fail or st.columns().len != 2)) return error.GenuineMismatch;
            for (0..x.runs) |_| {
                var rows = try st.query(.{});
                defer rows.deinit();
                var got: usize = 0;
                while (try rows.next()) |_| got += 1;
                if (genuine and got != 1) return error.GenuineMismatch;
            }
            ApiMark.mark(.prepared);
        },
        .cached => |x| {
            var buf: [48]u8 = undefined;
            const sql = std.fmt.bufPrint(&buf, "SELECT n, NULL /* {d} */", .{x.k}) catch unreachable;
            for (0..2) |_| {
                var rows = try c.query(sql, .{ .mode = .cache_statement });
                defer rows.deinit();
                var got: usize = 0;
                while (try rows.next()) |_| got += 1;
                if (genuine and got != 1) return error.GenuineMismatch;
            }
            ApiMark.mark(.cached);
        },
        .copy_in => |x| {
            var cp = try c.copyIn("COPY t FROM STDIN", .{});
            defer cp.deinit();
            for (0..x.n) |_| try cp.writer().writeAll("42\tx\n");
            const done = try cp.finish();
            if (genuine and done.rowsAffected() != x.n) return error.GenuineMismatch;
            ApiMark.mark(.copied_in);
        },
        .copy_out => |x| {
            var cp = try c.copyOut("COPY t TO STDOUT", .{});
            defer cp.deinit();
            if (x.all) {
                const all = cp.reader().allocRemaining(gpa, .unlimited) catch |e| switch (e) {
                    error.ReadFailed => return cp.failure().?,
                    else => |y| return y,
                };
                defer gpa.free(all);
                if (genuine and all.len != 5 * x.n) return error.GenuineMismatch;
                ApiMark.mark(.copied_out);
            } else {
                if (x.n > 0) _ = try cp.next();
                ApiMark.mark(.copy_left);
            }
            const done = try cp.finish();
            if (genuine and done.rowsAffected() != x.n) return error.GenuineMismatch;
        },
    }
}

// ── the tests ────────────────────────────────────────────────────────────────

test "fuzz driver: PG_FUZZ (startup)" {
    try fuzz_driver.run(fuzzStartup, .{ .prefix = "PG_FUZZ", .name = "pg-startup", .scale = 10 });
}

test "fuzz driver: PG_FUZZ (replies)" {
    try fuzz_driver.run(fuzzReplies, .{ .prefix = "PG_FUZZ", .name = "pg-replies" });
}

test "fuzz driver: PG_FUZZ (conninfo)" {
    try fuzz_driver.run(fuzzConninfo, .{ .prefix = "PG_FUZZ", .name = "pg-conninfo" });
}

test "fuzz driver: PG_FUZZ (api)" {
    try fuzz_driver.run(fuzzApi, .{ .prefix = "PG_FUZZ", .name = "pg-api", .scale = 10 });
}

test "fuzz driver: PG_FUZZ (escape)" {
    try fuzz_driver.run(fuzzEscape, .{ .prefix = "PG_FUZZ", .name = "pg-escape" });
}

test "fuzz harness: escape, 400 seeds, reaches every outcome" {
    try EscapeMark.reach(fuzzEscape, "pg-escape", 400);
}

test "fuzz driver: PG_FUZZ (oauth-trace)" {
    try fuzz_driver.run(fuzzOAuthTrace, .{ .prefix = "PG_FUZZ", .name = "pg-oauth-trace" });
}

test "fuzz harness: oauth-trace, 400 seeds, reaches every outcome" {
    try OAuthMark.reach(fuzzOAuthTrace, "pg-oauth-trace", 400);
}

test "fuzz driver: PG_FUZZ (message)" {
    try fuzz_driver.run(fuzzMessage, .{ .prefix = "PG_FUZZ", .name = "pg-message" });
}

test "fuzz harness: startup, 300 seeds, reaches every outcome" {
    try StartupMark.reach(fuzzStartup, "pg-startup", 300);
}

test "fuzz harness: replies, 400 seeds, reaches every outcome" {
    try ReplyMark.reach(fuzzReplies, "pg-replies", 400);
}

test "fuzz harness: conninfo, 300 seeds, reaches every outcome" {
    try ConninfoMark.reach(fuzzConninfo, "pg-conninfo", 300);
}

test "fuzz harness: api, 400 seeds, reaches every outcome" {
    try ApiMark.reach(fuzzApi, "pg-api", 400);
}

test "fuzz harness: message, 400 seeds, reaches every outcome" {
    try MessageMark.reach(fuzzMessage, "pg-message", 400);
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: startup, replies, conninfo and message never panic" {
    try testing.fuzz({}, smith(fuzzStartup), .{});
    try testing.fuzz({}, smith(fuzzReplies), .{});
    try testing.fuzz({}, smith(fuzzConninfo), .{});
    try testing.fuzz({}, smith(fuzzMessage), .{});
    try testing.fuzz({}, smith(fuzzApi), .{});
    try testing.fuzz({}, smith(fuzzEscape), .{});
    try testing.fuzz({}, smith(fuzzOAuthTrace), .{});
}
