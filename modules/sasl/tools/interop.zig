// SPDX-License-Identifier: MIT

//! Differential driver against xdg-go/scram v1.4.0 and xdg-go/stringprep
//! v1.0.4, the module's survey reference for SCRAM, and emersion/go-sasl
//! (pinned, MIT) for the simple mechanisms (`tools/go_oracle` is the Go side,
//! driven through its public API only). A PROGRAM, not a test:
//! `zig build interop-sasl` runs it, `zig build check-interop` compiles it.
//! It needs the Go oracle binary and skips cleanly (exit 0, says so) without
//! it:
//!
//!   (cd modules/sasl/tools/go_oracle && \
//!    go build -o ../../../../.zig-cache/sasl-oracle/gooracle .)
//!   zig build interop-sasl -- [--cases N] [--seed S] [--oracle PATH]
//!
//! Each case draws a hash (SHA-1/256/512), a user name (with `,` and `=` to
//! escape, sometimes non-ASCII), a password (sometimes with characters
//! SASLprep maps: SOFT HYPHEN, NO-BREAK SPACE, ROMAN NUMERAL NINE), a salt,
//! an iteration count, nonces, and a channel-binding set-up on each side
//! (none; the client advertising `y`; a -PLUS exchange over tls-unique,
//! tls-server-end-point or tls-exporter data, the same or different on the
//! two sides; the server offering or requiring -PLUS), and sometimes a wrong
//! password. Then:
//!
//!   ours->go  this module's client against Go's server;
//!   go->ours  Go's client against this module's server, our stored
//!             credentials compared with Go's (StoredKey, ServerKey);
//!   bytes     this module's client run beside Go's client with the same
//!             nonce, against the same server-first: client-first and
//!             client-final must be byte for byte the same;
//!   prep      the password through `saslprep .stored` and Go's SASLprep;
//!   query     `saslprep .query` against stringprep's SASLprep profile
//!             without Table A.1 (the unassigned-code-point prohibition), on
//!             the same inputs and on code points from the whole range;
//!   simple    PLAIN, LOGIN (a client only in Go), EXTERNAL, ANONYMOUS and
//!             OAUTHBEARER against go-sasl: each client's bytes beside Go's,
//!             each server's reading (the fields, or a refusal) beside Go's,
//!             over credentials with NULs, `,` and `=`, invalid UTF-8, long
//!             traces, and OAUTHBEARER messages with one damage each. The
//!             cases of the last two draw from a second generator, so the
//!             SCRAM and stored-SASLprep cases of a seed are unchanged.
//!
//! The expected verdict (authenticated or not) is computed from the set-up;
//! each side's verdict must equal it. Every disagreement is printed and makes
//! the program exit 1; the documented differences (SPEC.md § Anchoring) are
//! counted under `x_*`.

const std = @import("std");
const sasl = @import("sasl");
const scram = sasl.scram;

const Alloc = std.mem.Allocator;

// ── the oracle process ───────────────────────────────────────────────────────

const Oracle = struct {
    child: std.process.Child,
    w: std.Io.File.Writer,
    r: std.Io.File.Reader,
    wbuf: [1 << 16]u8 = undefined,
    rbuf: [1 << 16]u8 = undefined,
    line: std.ArrayList(u8) = .empty,

    fn ask(o: *Oracle, gpa: Alloc, req: []const u8) ![]const u8 {
        try o.w.interface.writeAll(req);
        try o.w.interface.writeByte('\n');
        try o.w.interface.flush();
        const reply = (try o.r.interface.takeDelimiter('\n')) orelse return error.OracleClosed;
        o.line.clearRetainingCapacity();
        try o.line.appendSlice(gpa, reply);
        return o.line.items;
    }
};

fn hexAppend(gpa: Alloc, out: *std.ArrayList(u8), b: []const u8) !void {
    if (b.len == 0) return out.append(gpa, '-');
    for (b) |x| try out.print(gpa, "{x:0>2}", .{x});
}

fn hexDecode(gpa: Alloc, s: []const u8) ![]u8 {
    if (std.mem.eql(u8, s, "-")) return gpa.alloc(u8, 0);
    if (s.len % 2 != 0) return error.BadHex;
    const out = try gpa.alloc(u8, s.len / 2);
    for (out, 0..) |*o, i| {
        o.* = (try std.fmt.charToDigit(s[2 * i], 16)) << 4 | try std.fmt.charToDigit(s[2 * i + 1], 16);
    }
    return out;
}

/// A Go step answer: `R <done> <valid> <msg>` or `E <done> <valid> <text>`.
const Step = struct {
    ok: bool,
    done: bool,
    valid: bool,
    msg: []const u8, // the message (R) or the error text (E), decoded

    fn parse(gpa: Alloc, line: []const u8) !Step {
        var t = std.mem.tokenizeScalar(u8, line, ' ');
        const tag = t.next() orelse return error.BadAnswer;
        const done = t.next() orelse return error.BadAnswer;
        const valid = t.next() orelse return error.BadAnswer;
        const rest = t.next() orelse "-";
        return .{
            .ok = std.mem.eql(u8, tag, "R"),
            .done = done[0] == '1',
            .valid = valid[0] == '1',
            .msg = try hexDecode(gpa, rest),
        };
    }

    /// For an `E` from a server: the `e=` message it would send, after the
    /// error text and a NUL; empty when there is none.
    fn serverMessage(s: Step) []const u8 {
        const nul = std.mem.findScalar(u8, s.msg, 0) orelse return "";
        return s.msg[nul + 1 ..];
    }
};

// ── the drawn set-up ─────────────────────────────────────────────────────────

const ClientCb = enum { none, adv, bind };
const ServerCb = enum { none, opt, req };

const Setup = struct {
    hash: scram.Hash,
    user: []const u8,
    pw_client: []const u8,
    pw_server: []const u8,
    salt: []const u8,
    iter: u32,
    cnonce: []const u8,
    snonce: []const u8,
    client_cb: ClientCb,
    client_type: scram.CbType,
    client_data: []const u8,
    server_cb: ServerCb,
    server_type: scram.CbType,
    server_data: []const u8,

    /// Whether the exchange should authenticate, from RFC 5802 §6 and
    /// draft-ietf-kitten-scram-2fa's reading of -PLUS: the same password, and
    /// a channel-binding agreement — a client that binds needs a server that
    /// offers -PLUS over the same type and data; a client advertising `y` is
    /// a downgrade when the server offered -PLUS; a server requiring -PLUS
    /// takes nothing else.
    fn expect(s: Setup, prepped_equal: bool) bool {
        if (!prepped_equal) return false;
        return switch (s.client_cb) {
            .none => s.server_cb != .req,
            .adv => s.server_cb == .none,
            .bind => s.server_cb != .none and s.client_type == s.server_type and
                std.mem.eql(u8, s.client_data, s.server_data),
        };
    }
};

const name_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,=._-@+ ";
const nonce_chars = "!\"#$%&'()*+-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
/// Characters SASLprep keeps as they are, maps to nothing or to a space, or
/// changes under NFKC.
/// U+200B is left out: the two sides prepare it differently (`x_zwsp`).
const pw_extras = [_][]const u8{ "\u{00e9}", "\u{00AD}", "\u{00A0}", "\u{2168}", "\u{FB01}", "\u{00AA}", "\u{3000}" };

fn randString(gpa: Alloc, r: std.Random, set: []const u8, min: usize, max: usize) ![]u8 {
    const n = r.intRangeAtMost(usize, min, max);
    const s = try gpa.alloc(u8, n);
    for (s) |*c| c.* = set[r.uintLessThan(usize, set.len)];
    return s;
}

fn randPassword(gpa: Alloc, r: std.Random) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const n = r.intRangeAtMost(usize, 1, 24);
    for (0..n) |_| {
        if (r.uintLessThan(u8, 8) == 0) {
            try out.appendSlice(gpa, pw_extras[r.uintLessThan(usize, pw_extras.len)]);
        } else try out.append(gpa, nonce_chars[r.uintLessThan(usize, nonce_chars.len)]);
    }
    // At least one character that survives the mapping.
    try out.append(gpa, 'x');
    return out.items;
}

fn randBytes(gpa: Alloc, r: std.Random, min: usize, max: usize) ![]u8 {
    const b = try gpa.alloc(u8, r.intRangeAtMost(usize, min, max));
    r.bytes(b);
    return b;
}

fn draw(gpa: Alloc, r: std.Random) !Setup {
    const types = [_]scram.CbType{ .tls_unique, .tls_server_end_point, .tls_exporter };
    const pw = try randPassword(gpa, r);
    const wrong = r.uintLessThan(u8, 8) == 0;
    const ctype = types[r.uintLessThan(usize, 3)];
    const cdata = try randBytes(gpa, r, 1, 64);
    // Mostly the same binding on both sides; sometimes another type or data.
    const same = r.uintLessThan(u8, 4) != 0;
    return .{
        .hash = ([_]scram.Hash{ .sha1, .sha256, .sha512 })[r.uintLessThan(usize, 3)],
        .user = if (r.uintLessThan(u8, 6) == 0)
            try std.mem.concat(gpa, u8, &.{ try randString(gpa, r, name_chars, 1, 12), "\u{00e9}" })
        else
            try randString(gpa, r, name_chars, 1, 24),
        .pw_client = pw,
        .pw_server = if (wrong) try std.mem.concat(gpa, u8, &.{ pw, "!" }) else pw,
        .salt = try randBytes(gpa, r, 1, 64),
        .iter = if (r.uintLessThan(u8, 16) == 0) 4096 else r.intRangeAtMost(u32, 1, 64),
        .cnonce = try randString(gpa, r, nonce_chars, 1, 48),
        .snonce = try randString(gpa, r, nonce_chars, 1, 48),
        .client_cb = @fromBackingInt(@intCast(r.uintLessThan(u8, 3))),
        .client_type = ctype,
        .client_data = cdata,
        .server_cb = @fromBackingInt(@intCast(r.uintLessThan(u8, 3))),
        .server_type = if (same) ctype else types[r.uintLessThan(usize, 3)],
        .server_data = if (same) cdata else if (r.boolean()) try randBytes(gpa, r, 1, 64) else cdata,
    };
}

fn hashName(h: scram.Hash) []const u8 {
    return @tagName(h);
}

fn clientBinding(s: Setup) scram.Binding {
    return switch (s.client_cb) {
        .none => .none,
        .adv => .client_supports,
        .bind => .{ .bound = .{ .type = s.client_type, .data = s.client_data } },
    };
}

const limits: scram.Limits = .{ .min_iterations = 1 };

// ── results ──────────────────────────────────────────────────────────────────

const Class = enum {
    ours_go_auth,
    ours_go_refused,
    go_ours_auth,
    go_ours_refused,
    bytes_same,
    keys_same,
    prep_same,
    prep_both_refuse,
    mut_both_accept,
    mut_both_refuse,
    /// Go's SASLprep refused a password ours refuses too.
    x_go_prep_refused,
    /// A damaged server-first Go's client takes and ours refuses, each by
    /// RFC 5802 §7's grammar: an empty attribute (`attr-val` needs a name),
    x_empty_attribute,
    /// a nonce byte outside `printable` (0x21–0x7E but `,`),
    x_nonce_chars,
    /// an iteration count with a leading zero or a sign (`posit-number`),
    x_count_form,
    /// an empty salt (refused as libpq refuses it),
    x_empty_salt,
    /// a salt with a line break, which Go's base64 decoder skips and
    /// RFC 5802's `base64` has no place for,
    x_salt_line_break,
    /// and a salt whose last character carries non-zero padding bits, which
    /// RFC 4648 §3.5 lets a decoder refuse (ours does; Go drops the bits).
    x_salt_noncanonical,
    /// U+200B ZERO WIDTH SPACE is in both RFC 3454 B.1 (mapped to nothing)
    /// and C.1.2 (non-ASCII space, mapped to SPACE). Ours maps it to SPACE,
    /// as PostgreSQL does; Go removes it. The outputs agree with every
    /// U+200B removed from the input.
    x_zwsp,

    // The simple mechanisms against emersion/go-sasl, and SASLprep's query
    // profile against stringprep's.
    plain_client,
    plain_server,
    login_client,
    external_client,
    external_server,
    anonymous_client,
    anonymous_server,
    oauthbearer_client,
    oauthbearer_server,
    /// Both sides refuse (a client's credentials, a server's message).
    simple_both_refuse,
    query_same,
    query_both_refuse,
    /// Of the `query_same` inputs, those `.stored` refuses as unassigned:
    /// the difference between the two profiles, agreed with Go's.
    query_unassigned,

    /// Go's PLAIN, LOGIN, ANONYMOUS and OAUTHBEARER take a NUL (or, in
    /// OAUTHBEARER, a `\x01`) inside a credential and write it out, forging
    /// a field separator; ours refuses (RFC 4616 §2 `SAFE`, RFC 7628 §3.1).
    x_nul_field,
    /// Go's PLAIN server takes an empty authentication identity or password
    /// (RFC 4616 §2: `authcid = 1*SAFE`, `passwd = 1*SAFE`).
    x_empty_plain,
    /// Go's PLAIN, EXTERNAL and ANONYMOUS servers do not check UTF-8
    /// (RFC 4616 §2, RFC 4422 App. A, RFC 4505 §2 say UTF-8).
    x_utf8,
    /// Go's ANONYMOUS takes a trace over 255 characters (RFC 4505 §2).
    x_anon_len,
    /// Our LOGIN client answers the next prompt whatever the server called
    /// it (servers word them differently); Go's refuses all but "Password:".
    x_login_prompt,
    /// A third LOGIN answer: ours is a malformed exchange, Go's repeats the
    /// password.
    x_login_extra_prompt,
    /// Go's OAUTHBEARER client writes the authzid as given; GS2 (RFC 5801 §4)
    /// wants `,` as `=2C` and `=` as `=3D`, as ours does.
    x_oauth_escape,
    /// Go's OAUTHBEARER takes a token that is empty or holds a space
    /// (RFC 6750 §2.1: `1*SP b64token`).
    x_oauth_token_chars,
    /// Go's server takes a message without the opening `\x01` or with more
    /// or fewer closing ones than RFC 7628 §3.1's `kvsep kvsep`.
    x_oauth_framing,
    /// Go's server takes a `host=`, `port=` or `auth=` twice (the last wins);
    /// ours refuses the ambiguity.
    x_oauth_duplicate,
    /// Go's server keeps the spaces after `Bearer` in the token (RFC 6750
    /// §2.1: `1*SP` separates them).
    x_oauth_scheme_spaces,
    /// Ours takes the GS2 flag `y` (RFC 7628 §3.1 allows it), Go's server
    /// refuses it.
    x_oauth_flag_y,
    /// Ours ignores a key it does not know (RFC 7628 §3.1: "unknown
    /// key/value pairs MUST be ignored"), Go's server refuses it.
    x_oauth_unknown_key,
    /// Ours hands on `port=` as text (a protocol that wants a number checks
    /// it); Go's server refuses what is not a port.
    x_oauth_port_text,
    /// An empty `auth=` is the discovery request (RFC 7628 §3.2.2): ours
    /// reads it, Go's server answers it with its error result.
    x_oauth_empty_auth,
    /// Code points unassigned in Unicode 3.2 (Table A.1) that the query
    /// profile lets through: what NFKC does to one depends on the Unicode
    /// version of the normalization tables (ours: current; Go's x/text: 13).
    /// Attributed only when, with those code points removed, the two agree.
    x_unicode_version,
    /// U+1806 MONGOLIAN TODO SOFT HYPHEN: RFC 3454's published B.1 maps it to
    /// nothing, as ours does; Go's SASLprep keeps it. Attributed only when
    /// Go's answer on the input without U+1806 is ours.
    x_b1_u1806,
    /// A damaged server-first Go's client takes and ours refuses: an
    /// attribute with no `=` (RFC 5802 §7 `attr-val = ALPHA "=" value`).
    x_attr_no_equals,
    diff,
};

const Report = struct {
    counts: std.EnumArray(Class, usize) = .initFill(0),
    shown: usize = 0,

    fn add(rep: *Report, c: Class, comptime fmt: []const u8, args: anytype) void {
        rep.counts.getPtr(c).* += 1;
        if (c == .diff and rep.shown < 30) {
            rep.shown += 1;
            std.debug.print("DIFF " ++ fmt ++ "\n", args);
        }
    }
};

// ── one case ─────────────────────────────────────────────────────────────────

fn prepStored(gpa: Alloc, s: []const u8) ?[]u8 {
    return sasl.saslprep.prepare(gpa, s, .stored) catch null;
}

/// This module's client against Go's server.
fn oursToGo(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, s: Setup) !void {
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "SC a{d} {s} ", .{ id, hashName(s.hash) });
    try hexAppend(gpa, &req, s.user);
    try req.append(gpa, ' ');
    try hexAppend(gpa, &req, s.pw_server);
    try req.append(gpa, ' ');
    try hexAppend(gpa, &req, s.salt);
    try req.print(gpa, " {d} {t} {s} ", .{ s.iter, s.server_cb, if (s.server_cb == .none) "-" else s.server_type.name() });
    try hexAppend(gpa, &req, if (s.server_cb == .none) "" else s.server_data);
    try req.append(gpa, ' ');
    try hexAppend(gpa, &req, s.snonce);
    const sc = try o.ask(gpa, req.items);
    const pw_c = prepStored(gpa, s.pw_client);
    if (!std.mem.eql(u8, sc, "OK")) {
        // Go's SASLprep refused the server's password: ours must too.
        rep.add(if (prepStored(gpa, s.pw_server) == null) .x_go_prep_refused else .diff, "ours->go #{d}: Go refused the set-up: {s}", .{ id, sc });
        return;
    }
    const forget = try std.fmt.allocPrint(gpa, "X a{d}", .{id});
    defer _ = o.ask(gpa, forget) catch {};
    const pw = pw_c orelse {
        rep.add(.diff, "ours->go #{d}: our SASLprep refused a password Go's accepted", .{id});
        return;
    };
    const pw_s = prepStored(gpa, s.pw_server) orelse "";
    const want = s.expect(std.mem.eql(u8, pw, pw_s));

    const user = try sasl.saslprep.prepare(gpa, s.user, .query);
    var c = try scram.Client.init(.{ .hash = s.hash, .user = user, .nonce = s.cnonce, .binding = clientBinding(s) });
    defer c.deinit();
    var buf: [4096]u8 = undefined;
    const cf = try c.clientFirst(&buf);
    req.clearRetainingCapacity();
    try req.print(gpa, "ST a{d} ", .{id});
    try hexAppend(gpa, &req, cf);
    const sf = try Step.parse(gpa, try o.ask(gpa, req.items));
    if (sf.ok) try mutatedServerFirst(gpa, o, rep, id, s, pw, cf, sf.msg);
    var go_valid = false;
    var ours = false;
    if (sf.ok) {
        var out: [4096]u8 = undefined;
        if (c.clientFinal(sf.msg, pw, limits, &out)) |cfin| {
            req.clearRetainingCapacity();
            try req.print(gpa, "ST a{d} ", .{id});
            try hexAppend(gpa, &req, cfin);
            const fin = try Step.parse(gpa, try o.ask(gpa, req.items));
            go_valid = fin.ok and fin.valid;
            const server_final = if (fin.ok) fin.msg else fin.serverMessage();
            if (server_final.len != 0) {
                if (c.verifyServerFinal(server_final)) |_| {
                    ours = true;
                } else |_| {}
            }
        } else |e| {
            rep.add(.diff, "ours->go #{d}: our client refused Go's server-first ({t}): {s}", .{ id, e, sf.msg });
            return;
        }
    }
    if (go_valid == want and ours == want) {
        rep.add(if (want) .ours_go_auth else .ours_go_refused, "", .{});
    } else rep.add(.diff, "ours->go #{d}: expected {}, Go's server {}, our client {} (cb {t}/{t}, types {t}/{t})", .{ id, want, go_valid, ours, s.client_cb, s.server_cb, s.client_type, s.server_type });
}

/// A damaged copy of a genuine server-first, given to this module's client
/// and to Go's client in the same state: both must accept it or both refuse.
fn mutatedServerFirst(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, s: Setup, pw: []const u8, cf: []const u8, sf: []const u8) !void {
    const r = mut_rng.random();
    const m = try mutate(gpa, r, sf);
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "CC m{d} {s} ", .{ id, hashName(s.hash) });
    try hexAppend(gpa, &req, s.user);
    try req.append(gpa, ' ');
    try hexAppend(gpa, &req, s.pw_client);
    try req.appendSlice(gpa, " - ");
    try hexAppend(gpa, &req, s.cnonce);
    try req.print(gpa, " 1 {t} {s} ", .{ s.client_cb, if (s.client_cb == .bind) s.client_type.name() else "-" });
    try hexAppend(gpa, &req, if (s.client_cb == .bind) s.client_data else "");
    try req.appendSlice(gpa, " 1");
    const first = try Step.parse(gpa, try o.ask(gpa, req.items));
    const forget = try std.fmt.allocPrint(gpa, "X m{d}", .{id});
    defer _ = o.ask(gpa, forget) catch {};
    if (!first.ok or !std.mem.eql(u8, first.msg, cf)) return; // the bytes class reports it
    req.clearRetainingCapacity();
    try req.print(gpa, "ST m{d} ", .{id});
    try hexAppend(gpa, &req, m);
    const go = try Step.parse(gpa, try o.ask(gpa, req.items));

    const user = try sasl.saslprep.prepare(gpa, s.user, .query);
    var c = try scram.Client.init(.{ .hash = s.hash, .user = user, .nonce = s.cnonce, .binding = clientBinding(s) });
    defer c.deinit();
    var buf: [4096]u8 = undefined;
    _ = try c.clientFirst(&buf);
    var out: [4096]u8 = undefined;
    const ours = c.clientFinal(m, pw, limits, &out);
    const ours_ok = if (ours) |_| true else |_| false;
    if (ours_ok and go.ok) {
        // Both answered: the same client-final.
        rep.add(if (std.mem.eql(u8, ours catch unreachable, go.msg)) .mut_both_accept else .diff, "mut #{d}: both accepted {s}, different client-final", .{ id, m });
    } else if (!ours_ok and !go.ok) {
        rep.add(.mut_both_refuse, "", .{});
    } else {
        rep.add(mutClass(m, ours_ok), "mut #{d}: ours {s}, Go {s}: {s}\n  Go says {s}", .{ id, if (ours_ok) "accepts" else "refuses", if (go.ok) "accepts" else "refuses", m, go.msg });
    }
}

/// The documented differences on a damaged server-first (SPEC.md §
/// Anchoring); `diff` for anything else.
fn mutClass(m: []const u8, ours_ok: bool) Class {
    if (ours_ok) return .diff; // Go stricter than us: never expected
    var it = std.mem.splitScalar(u8, m, ',');
    while (it.next()) |a| {
        // RFC 5802 §7 `attr-val = ALPHA "=" value`: an empty attribute
        // (a trailing or doubled comma) is not one.
        if (a.len == 0) return .x_empty_attribute;
        if (std.mem.findScalar(u8, a, '=') == null) return .x_attr_no_equals;
        if (std.mem.startsWith(u8, a, "r=")) {
            for (a[2..]) |c| if (c < 0x21 or c > 0x7e) return .x_nonce_chars;
        }
        if (std.mem.startsWith(u8, a, "i=") and a.len > 2 and (a[2] == '0' or a[2] == '+')) return .x_count_form;
        if (std.mem.eql(u8, a, "s=")) return .x_empty_salt;
        if (std.mem.startsWith(u8, a, "s=") and std.mem.findAny(u8, a, "\r\n") != null) return .x_salt_line_break;
        if (std.mem.startsWith(u8, a, "s=") and nonCanonicalB64(a[2..])) return .x_salt_noncanonical;
    }
    return .diff;
}

var mut_rng = std.Random.DefaultPrng.init(0x5a51);

/// Base64 that decodes once its padding bits are cleared, but not as given.
fn nonCanonicalB64(t: []const u8) bool {
    const d = std.base64.standard.Decoder;
    var buf: [512]u8 = undefined;
    const n = d.calcSizeForSlice(t) catch return false;
    if (n > buf.len) return false;
    d.decode(buf[0..n], t) catch |e| return e == error.InvalidPadding or e == error.InvalidCharacter and lastCharOnly(t);
    return false;
}

fn lastCharOnly(t: []const u8) bool {
    // The character before the padding, with its low bits cleared, is valid.
    const pad = std.mem.countScalar(u8, t, '=');
    if (pad == 0 or t.len < pad + 1) return false;
    const alphabet = std.base64.standard_alphabet_chars;
    const i = std.mem.findScalar(u8, &alphabet, t[t.len - pad - 1]) orelse return false;
    const mask: usize = if (pad == 1) 0b11 else 0b1111;
    return i & mask != 0;
}

/// One damage to a server-first: an attribute dropped, duplicated or
/// reordered, a character flipped, the message cut, an extension or `m=`
/// added, the count or salt or nonce rewritten.
fn mutate(gpa: Alloc, r: std.Random, sf: []const u8) ![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, sf, ',');
    while (it.next()) |p| try parts.append(gpa, p);
    // No large valid count: Go's client has no ceiling and would run it.
    const counts = [_][]const u8{ "0", "01", "7 ", "+7", "-1", "99999999999999999999", "", "1e3", "0x10", "\u{0661}", "7", "64" };
    const salts = [_][]const u8{ "", "!!!!", "QQ", "QQ=", "QQ==", "QQ===", "Q Q=", "AAAA\n", "QUFB" };
    switch (r.uintLessThan(u8, 12)) {
        0 => _ = parts.orderedRemove(r.uintLessThan(usize, parts.items.len)),
        1 => try parts.insert(gpa, r.uintLessThan(usize, parts.items.len + 1), parts.items[r.uintLessThan(usize, parts.items.len)]),
        2 => std.mem.swap([]const u8, &parts.items[0], &parts.items[parts.items.len - 1]),
        3 => {
            const cut = r.uintLessThan(usize, sf.len);
            return sf[0..cut];
        },
        4 => {
            const b = try gpa.dupe(u8, sf);
            b[r.uintLessThan(usize, b.len)] = "=,\x00\xff a~"[r.uintLessThan(usize, 8)];
            return b;
        },
        5 => try parts.append(gpa, "x=ext"),
        6 => try parts.insert(gpa, 0, "m=ext"),
        7 => parts.items[parts.items.len - 1] = try std.mem.concat(gpa, u8, &.{ "i=", counts[r.uintLessThan(usize, counts.len)] }),
        8 => parts.items[1] = try std.mem.concat(gpa, u8, &.{ "s=", salts[r.uintLessThan(usize, salts.len)] }),
        9 => parts.items[0] = parts.items[0][0 .. parts.items[0].len - 1], // the server's nonce part shortened
        10 => parts.items[0] = try std.mem.concat(gpa, u8, &.{ "r=X", parts.items[0][2..] }), // a nonce that does not extend ours
        else => try parts.append(gpa, ""),
    }
    return std.mem.join(gpa, ",", parts.items);
}

/// Go's client against this module's server, and this module's client beside
/// Go's, message for message.
fn goToOurs(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, s: Setup) !void {
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "CC b{d} {s} ", .{ id, hashName(s.hash) });
    try hexAppend(gpa, &req, s.user);
    try req.append(gpa, ' ');
    try hexAppend(gpa, &req, s.pw_client);
    try req.appendSlice(gpa, " - ");
    try hexAppend(gpa, &req, s.cnonce);
    try req.print(gpa, " 1 {t} {s} ", .{ s.client_cb, if (s.client_cb == .bind) s.client_type.name() else "-" });
    try hexAppend(gpa, &req, if (s.client_cb == .bind) s.client_data else "");
    try req.appendSlice(gpa, " 1");
    const first = try Step.parse(gpa, try o.ask(gpa, req.items));
    const forget = try std.fmt.allocPrint(gpa, "X b{d}", .{id});
    defer _ = o.ask(gpa, forget) catch {};
    const pw_c = prepStored(gpa, s.pw_client);
    if (!first.ok) {
        rep.add(if (pw_c == null) .x_go_prep_refused else .diff, "go->ours #{d}: Go's client refused: {s}", .{ id, first.msg });
        return;
    }
    const pw = pw_c orelse {
        rep.add(.diff, "go->ours #{d}: our SASLprep refused a password Go's accepted", .{id});
        return;
    };
    const pw_s = prepStored(gpa, s.pw_server) orelse {
        rep.add(.diff, "go->ours #{d}: our SASLprep refused the server's password", .{id});
        return;
    };
    const want = s.expect(std.mem.eql(u8, pw, pw_s));

    // Our client beside Go's: the same client-first.
    const user = try sasl.saslprep.prepare(gpa, s.user, .query);
    var mine = try scram.Client.init(.{ .hash = s.hash, .user = user, .nonce = s.cnonce, .binding = clientBinding(s) });
    defer mine.deinit();
    var mbuf: [4096]u8 = undefined;
    const my_first = try mine.clientFirst(&mbuf);
    var bytes_ok = std.mem.eql(u8, my_first, first.msg);
    if (!bytes_ok) rep.add(.diff, "bytes #{d}: client-first\n  ours {s}\n  Go   {s}", .{ id, my_first, first.msg });

    // Our server, offering -PLUS when the set-up says so ("req" is a
    // protocol's policy, not this module's: it is run as "opt" here and the
    // refusal of a non-binding client is the expectation's).
    const offered = s.server_cb != .none;
    var srv = try scram.Server.init(.{
        .hash = s.hash,
        .plus = std.mem.startsWith(u8, first.msg, "p=") and offered,
        .nonce = s.snonce,
        .channel_binding = if (offered) .{ .type = s.server_type, .data = s.server_data } else null,
        .offered_plus = offered,
    });
    defer srv.deinit();
    var ours_auth = false;
    var go_valid = false;
    // A server that requires -PLUS refuses a client that does not bind,
    // right after the client-first: the protocol's policy, not this module's.
    const refused_by_policy = s.server_cb == .req and !std.mem.startsWith(u8, first.msg, "p=");
    const ident = if (refused_by_policy) null else srv.readClientFirst(first.msg) catch null;
    if (ident) |who| blk: {
        var creds = if (std.mem.eql(u8, who.user, user))
            try scram.StoredCredentials.derive(s.hash, pw_s, s.salt, s.iter)
        else
            scram.StoredCredentials.fake(s.hash, "interop server secret", who.user, s.iter);
        defer creds.wipe();
        // Our stored keys against Go's.
        req.clearRetainingCapacity();
        try req.print(gpa, "SK {s} ", .{hashName(s.hash)});
        try hexAppend(gpa, &req, s.pw_server);
        try req.append(gpa, ' ');
        try hexAppend(gpa, &req, s.salt);
        try req.print(gpa, " {d}", .{s.iter});
        const sk = try o.ask(gpa, req.items);
        var hx: std.ArrayList(u8) = .empty;
        try hx.appendSlice(gpa, "R ");
        for (creds.storedKey()) |x| try hx.print(gpa, "{x:0>2}", .{x});
        try hx.append(gpa, ' ');
        for (creds.serverKey()) |x| try hx.print(gpa, "{x:0>2}", .{x});
        rep.add(if (std.mem.eql(u8, sk, hx.items)) .keys_same else .diff, "keys #{d}: ours {s} Go {s}", .{ id, hx.items, sk });

        var sfbuf: [4096]u8 = undefined;
        const sf = try srv.serverFirst(&creds, &sfbuf);
        req.clearRetainingCapacity();
        try req.print(gpa, "ST b{d} ", .{id});
        try hexAppend(gpa, &req, sf);
        const cfin = try Step.parse(gpa, try o.ask(gpa, req.items));
        if (!cfin.ok) break :blk;
        // Our client's client-final for the same server-first.
        var mout: [4096]u8 = undefined;
        if (mine.clientFinal(sf, pw, limits, &mout)) |my_final| {
            if (!std.mem.eql(u8, my_final, cfin.msg)) {
                bytes_ok = false;
                rep.add(.diff, "bytes #{d}: client-final\n  ours {s}\n  Go   {s}", .{ id, my_final, cfin.msg });
            }
        } else |e| {
            bytes_ok = false;
            rep.add(.diff, "bytes #{d}: our client refused our server's server-first ({t})", .{ id, e });
        }
        var fbuf: [4096]u8 = undefined;
        const outcome = srv.serverFinal(cfin.msg, &fbuf) catch break :blk;
        ours_auth = outcome.authenticated;
        req.clearRetainingCapacity();
        try req.print(gpa, "ST b{d} ", .{id});
        try hexAppend(gpa, &req, outcome.message);
        const last = try Step.parse(gpa, try o.ask(gpa, req.items));
        go_valid = last.ok and last.valid;
    }
    if (bytes_ok and !refused_by_policy) rep.add(.bytes_same, "", .{});
    if (ours_auth == want and go_valid == want) {
        rep.add(if (want) .go_ours_auth else .go_ours_refused, "", .{});
    } else rep.add(.diff, "go->ours #{d}: expected {}, our server {}, Go's client {} (cb {t}/{t}, types {t}/{t})", .{ id, want, ours_auth, go_valid, s.client_cb, s.server_cb, s.client_type, s.server_type });
}

fn prepCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, s: []const u8) !void {
    var req: std.ArrayList(u8) = .empty;
    try req.appendSlice(gpa, "SP ");
    try hexAppend(gpa, &req, s);
    const line = try o.ask(gpa, req.items);
    const ours = prepStored(gpa, s);
    if (std.mem.startsWith(u8, line, "R ")) {
        const go = try hexDecode(gpa, line[2..]);
        if (ours != null and std.mem.eql(u8, ours.?, go)) {
            rep.add(.prep_same, "", .{});
        } else if (zwspOnly(gpa, s, go, .stored)) {
            rep.add(.x_zwsp, "", .{});
        } else rep.add(.diff, "prep #{d}: input {x}: ours {?x}, Go {x}", .{ id, s, ours, go });
    } else {
        if (ours == null) {
            rep.add(.prep_both_refuse, "", .{});
        } else rep.add(.diff, "prep #{d}: input {x}: ours {x}, Go refused ({s})", .{ id, s, ours.?, line });
    }
}

/// Whether our SASLprep of `s` with every U+200B removed is Go's answer.
fn zwspOnly(gpa: Alloc, s: []const u8, go: []const u8, profile: sasl.saslprep.Profile) bool {
    if (std.mem.find(u8, s, "\u{200B}") == null) return false;
    const stripped = std.mem.replaceOwned(u8, gpa, s, "\u{200B}", "") catch return false;
    const ours = sasl.saslprep.prepare(gpa, stripped, profile) catch return false;
    return std.mem.eql(u8, ours, go);
}

/// SASLprep inputs: code points from the tables' edges and the ranges the
/// field trips on, mixed with ASCII.
fn randPrepInput(gpa: Alloc, r: std.Random) ![]u8 {
    const pool = [_]u21{
        0x41,   0x7e,   0x7f,    0x1f,    0x00A0,  0x00AD,   0x00AA, 0x00e9, 0x0221, 0x0340,
        0x05D0, 0x05D1, 0x0627,  0x0661,  0x1680,  0x180E,   0x200B, 0x200D, 0x200E, 0x2028,
        0x202A, 0x2060, 0x2168,  0x3000,  0xFB01,  0xFB1D,   0xFE00, 0xFEFF, 0xFFF9, 0xFFFD,
        0xE000, 0xF8FF, 0x1D400, 0x1F600, 0xE0001, 0x10FFFD, 0x0301, 0x00C5, 0x212B, 0x1E9B,
        0x0130, 0x0131, 0x03A3,  0x1100,  0xAC00,  0x0E33,   0x2126, 0xFF21, 0x00B5, 0x01C4,
    };
    var out: std.ArrayList(u8) = .empty;
    const n = r.intRangeAtMost(usize, 1, 8);
    for (0..n) |_| {
        var cp: u21 = pool[r.uintLessThan(usize, pool.len)];
        if (r.uintLessThan(u8, 3) == 0) cp = @intCast(r.intRangeAtMost(u32, 0x20, 0x7e));
        var b: [4]u8 = undefined;
        const k = std.unicode.utf8Encode(cp, &b) catch continue;
        try out.appendSlice(gpa, b[0..k]);
    }
    return out.items;
}

// ── SASLprep's query profile ─────────────────────────────────────────────────

fn prepQuery(gpa: Alloc, s: []const u8) ?[]u8 {
    return sasl.saslprep.prepare(gpa, s, .query) catch null;
}

/// `.query` against stringprep's SASLprep minus Table A.1 (`SQ`).
fn queryCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, s: []const u8) !void {
    var req: std.ArrayList(u8) = .empty;
    try req.appendSlice(gpa, "SQ ");
    try hexAppend(gpa, &req, s);
    const line = try o.ask(gpa, req.items);
    const ours = prepQuery(gpa, s);
    if (std.mem.startsWith(u8, line, "R ")) {
        const go = try hexDecode(gpa, line[2..]);
        if (ours != null and std.mem.eql(u8, ours.?, go)) {
            rep.add(.query_same, "", .{});
            // The profiles differ in Table A.1 alone: a string `.stored`
            // refuses and `.query` takes holds an unassigned code point.
            if (prepStored(gpa, s) == null) rep.add(.query_unassigned, "", .{});
        } else if (zwspOnly(gpa, s, go, .query)) {
            rep.add(.x_zwsp, "", .{});
        } else if (try u1806Only(gpa, o, s)) {
            rep.add(.x_b1_u1806, "", .{});
        } else if (try unicodeVersionOnly(gpa, o, s)) {
            rep.add(.x_unicode_version, "", .{});
        } else rep.add(.diff, "query #{d}: input {x}: ours {?x}, Go {x}", .{ id, s, ours, go });
    } else {
        if (ours == null) {
            rep.add(.query_both_refuse, "", .{});
        } else rep.add(.diff, "query #{d}: input {x}: ours {x}, Go refused ({s})", .{ id, s, ours.?, line });
    }
}

/// Go's SASLprep answer (`SP` stored, `SQ` query) on `s`; null when it refuses.
fn goPrep(gpa: Alloc, o: *Oracle, cmd: []const u8, s: []const u8) !?[]const u8 {
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "{s} ", .{cmd});
    try hexAppend(gpa, &req, s);
    const line = try o.ask(gpa, req.items);
    if (!std.mem.startsWith(u8, line, "R ")) return null;
    return try hexDecode(gpa, line[2..]);
}

/// Whether ours is Go's answer on `s` with every U+1806 removed.
fn u1806Only(gpa: Alloc, o: *Oracle, s: []const u8) !bool {
    if (std.mem.find(u8, s, "\u{1806}") == null) return false;
    const stripped = try std.mem.replaceOwned(u8, gpa, s, "\u{1806}", "");
    const go = try goPrep(gpa, o, "SQ", stripped) orelse return false;
    const ours = prepQuery(gpa, s) orelse return false;
    return std.mem.eql(u8, ours, go);
}

/// Whether the difference on `s` comes from code points unassigned in
/// Unicode 3.2 alone. A code point is one when Go's query profile takes it,
/// Go's stored profile refuses it (the two differ in Table A.1 only), and ours
/// and Go's query answers on it differ; with every such code point removed,
/// ours and Go's answers on the rest must be the same.
fn unicodeVersionOnly(gpa: Alloc, o: *Oracle, s: []const u8) !bool {
    var rest: std.ArrayList(u8) = .empty;
    var offenders: usize = 0;
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepointSlice()) |cp| {
        const go_q = try goPrep(gpa, o, "SQ", cp);
        const go_s = try goPrep(gpa, o, "SP", cp);
        const ours_q = prepQuery(gpa, cp);
        const differs = if (go_q) |g| (ours_q == null or !std.mem.eql(u8, ours_q.?, g)) else false;
        if (go_q != null and go_s == null and differs) {
            offenders += 1;
        } else try rest.appendSlice(gpa, cp);
    }
    if (offenders == 0) return false;
    const go = try goPrep(gpa, o, "SQ", rest.items);
    const ours = prepQuery(gpa, rest.items);
    if (go == null or ours == null) return go == null and ours == null;
    return std.mem.eql(u8, ours.?, go.?);
}

/// Code points from the whole range, unassigned ones included: the point of
/// the query profile.
fn randPrepWide(gpa: Alloc, r: std.Random) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const n = r.intRangeAtMost(usize, 1, 6);
    for (0..n) |_| {
        const cp: u21 = @intCast(switch (r.uintLessThan(u8, 6)) {
            0 => r.intRangeAtMost(u32, 0x20, 0x7e),
            1 => r.intRangeAtMost(u32, 0x80, 0x2ff),
            2 => r.intRangeAtMost(u32, 0x300, 0x2fff),
            3 => r.intRangeAtMost(u32, 0x3000, 0xffff),
            4 => r.intRangeAtMost(u32, 0x10000, 0x2ffff),
            else => r.intRangeAtMost(u32, 0xe0000, 0x10ffff),
        });
        var b: [4]u8 = undefined;
        const k = std.unicode.utf8Encode(cp, &b) catch continue; // a surrogate
        try out.appendSlice(gpa, b[0..k]);
    }
    if (out.items.len == 0) try out.append(gpa, 'a');
    return out.items;
}

// ── the simple mechanisms against emersion/go-sasl ───────────────────────────
//
// Go has PLAIN, EXTERNAL, ANONYMOUS and OAUTHBEARER on both sides and a LOGIN
// client; no XOAUTH2. A client is compared byte for byte, a server by the
// fields it reads (or by refusing). Go's mechanisms take a good deal that the
// RFCs' grammars refuse: every such difference is attributed to a documented
// cause (`x_*`), by the cause the case was built with, never by "they differ".

const GoStart = union(enum) { ir: []const u8, none, err: []const u8 };

/// `GC`: a Go client for `mech` with these arguments, and its Start().
fn goStart(gpa: Alloc, o: *Oracle, id: []const u8, mech: []const u8, args: []const []const u8) !GoStart {
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "GC {s} {s}", .{ id, mech });
    for (args) |a| {
        try req.append(gpa, ' ');
        try hexAppend(gpa, &req, a);
    }
    const line = try o.ask(gpa, req.items);
    if (std.mem.eql(u8, line, "N")) return .none;
    if (line.len < 3 or line[1] != ' ') return error.BadAnswer;
    const body = try hexDecode(gpa, line[2..]);
    return switch (line[0]) {
        'R' => .{ .ir = body },
        'E' => .{ .err = body },
        else => error.BadAnswer,
    };
}

/// `GN`: the Go client's answer to a challenge; null when it refuses.
fn goNext(gpa: Alloc, o: *Oracle, id: []const u8, challenge: []const u8) !?[]const u8 {
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "GN {s} ", .{id});
    try hexAppend(gpa, &req, challenge);
    const line = try o.ask(gpa, req.items);
    if (line.len < 3 or line[1] != ' ') return error.BadAnswer;
    return switch (line[0]) {
        'R' => try hexDecode(gpa, line[2..]),
        'E' => null,
        else => error.BadAnswer,
    };
}

fn goForget(gpa: Alloc, o: *Oracle, id: []const u8) void {
    const req = std.fmt.allocPrint(gpa, "X {s}", .{id}) catch return;
    _ = o.ask(gpa, req) catch {};
}

const GoServer = struct {
    accepted: bool,
    n: usize = 0,
    f: [4][]const u8 = .{ "", "", "", "" },
};

/// `GS`: a fresh Go server for `mech` fed `msg`; `accepted` when its
/// authenticator ran, with the fields it was given.
fn goServer(gpa: Alloc, o: *Oracle, mech: []const u8, nfields: usize, msg: []const u8) !GoServer {
    var req: std.ArrayList(u8) = .empty;
    try req.print(gpa, "GS {s} ", .{mech});
    try hexAppend(gpa, &req, msg);
    const line = try o.ask(gpa, req.items);
    var t = std.mem.tokenizeScalar(u8, line, ' ');
    const tag = t.next() orelse return error.BadAnswer;
    if (!std.mem.eql(u8, tag, "R")) return .{ .accepted = false };
    _ = t.next() orelse return error.BadAnswer; // done
    const called = t.next() orelse return error.BadAnswer;
    if (called[0] != '1') return .{ .accepted = false };
    var g: GoServer = .{ .accepted = true, .n = nfields };
    for (0..nfields) |i| g.f[i] = try hexDecode(gpa, t.next() orelse return error.BadAnswer);
    return g;
}

fn sameFields(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    return true;
}

/// A client's bytes: this module's (null when it refuses the credentials)
/// against Go's. `refuse_by` names the documented reason ours may refuse
/// what Go writes, `differs_by` the one for different bytes.
fn cmpClient(rep: *Report, what: []const u8, id: usize, ours: ?[]const u8, go: GoStart, same: Class, refuse_by: ?Class, differs_by: ?Class) void {
    switch (go) {
        .none => rep.add(.diff, "{s} #{d}: Go sent no initial response", .{ what, id }),
        .err => |e| if (ours == null) {
            rep.add(.simple_both_refuse, "", .{});
        } else rep.add(.diff, "{s} #{d}: Go's client refused ({s}), ours wrote {x}", .{ what, id, e, ours.? }),
        .ir => |g| if (ours) |m| {
            if (std.mem.eql(u8, m, g)) {
                rep.add(same, "", .{});
            } else rep.add(differs_by orelse .diff, "{s} #{d}: bytes\n  ours {x}\n  Go   {x}", .{ what, id, m, g });
        } else rep.add(refuse_by orelse .diff, "{s} #{d}: ours refused what Go wrote: {x}", .{ what, id, g }),
    }
}

/// A server's reading of one message: this module's fields (null when it
/// refuses) against Go's. Each `Class` names the documented reason for one
/// kind of disagreement, null where there is none.
fn cmpServer(rep: *Report, what: []const u8, id: usize, msg: []const u8, ours: ?[]const []const u8, go: GoServer, same: Class, go_lenient: ?Class, ours_lenient: ?Class, fields_differ: ?Class) void {
    if (ours) |of| {
        if (go.accepted) {
            if (sameFields(of, go.f[0..go.n])) {
                rep.add(same, "", .{});
            } else rep.add(fields_differ orelse .diff, "{s} #{d}: {x}\n  ours {any}\n  Go   {any}", .{ what, id, msg, of, go.f[0..go.n] });
        } else rep.add(ours_lenient orelse .diff, "{s} #{d}: ours takes, Go refuses: {x}", .{ what, id, msg });
    } else if (go.accepted) {
        rep.add(go_lenient orelse .diff, "{s} #{d}: Go takes, ours refuses: {x}", .{ what, id, msg });
    } else rep.add(.simple_both_refuse, "", .{});
}

const field_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@+ ,=:/";
const token_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/=";
const host_chars = "abcdefghijklmnopqrstuvwxyz0123456789.-";

/// A short field: ASCII, sometimes an accent, and sometimes one of the
/// hostile byte strings the caller lists.
fn randField(gpa: Alloc, r: std.Random, hostile: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const n = r.intRangeAtMost(usize, 0, 12);
    for (0..n) |_| try out.append(gpa, field_chars[r.uintLessThan(usize, field_chars.len)]);
    if (r.uintLessThan(u8, 8) == 0) try out.insertSlice(gpa, r.uintLessThan(usize, out.items.len + 1), "\u{00e9}");
    if (hostile.len != 0 and r.uintLessThan(u8, 8) == 0) {
        try out.insertSlice(gpa, r.uintLessThan(usize, out.items.len + 1), hostile[r.uintLessThan(usize, hostile.len)]);
    }
    return out.items;
}

fn hasByte(s: []const u8, b: u8) bool {
    return std.mem.findScalar(u8, s, b) != null;
}

fn charCount(s: []const u8) usize {
    return std.unicode.utf8CountCodepoints(s) catch s.len;
}

const Writer = std.Io.Writer;

fn written(w: *Writer, res: anytype) ?[]const u8 {
    return if (res) |_| w.buffered() else |_| null;
}

const nul_hostile: []const []const u8 = &.{"\x00"};
const nul_utf8_hostile: []const []const u8 = &.{ "\x00", "\xff" };

fn plainCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, r: std.Random) !void {
    // The client.
    const az = try randField(gpa, r, nul_hostile);
    const ac = try randField(gpa, r, nul_hostile);
    const pw = try randField(gpa, r, nul_hostile);
    var buf: [2048]u8 = undefined;
    var w: Writer = .fixed(&buf);
    const ours = written(&w, sasl.plain.response(&w, az, ac, pw));
    const cid = try std.fmt.allocPrint(gpa, "p{d}", .{id});
    defer goForget(gpa, o, cid);
    const go = try goStart(gpa, o, cid, "PLAIN", &[_][]const u8{ az, ac, pw });
    const refuse: ?Class = if (hasByte(az, 0) or hasByte(ac, 0) or hasByte(pw, 0))
        .x_nul_field
    else if (ac.len == 0 or pw.len == 0) .x_empty_plain else null;
    cmpClient(rep, "plain client", id, ours, go, .plain_client, refuse, null);

    // The server: two NULs mostly, sometimes fewer or more.
    const k = if (r.uintLessThan(u8, 4) != 0) 2 else r.uintLessThan(usize, 5);
    var msg: std.ArrayList(u8) = .empty;
    for (0..k + 1) |i| {
        if (i != 0) try msg.append(gpa, 0);
        try msg.appendSlice(gpa, try randField(gpa, r, nul_utf8_hostile));
    }
    const parsed: ?sasl.plain.Message = sasl.plain.parse(msg.items) catch null;
    const fields: [3][]const u8 = if (parsed) |m| .{ m.authzid, m.authcid, m.passwd } else undefined;
    const g = try goServer(gpa, o, "PLAIN", 3, msg.items);
    // Ours refuses what has exactly two NULs but an empty identity or
    // password, or is not UTF-8; Go takes both.
    const nuls = std.mem.countScalar(u8, msg.items, 0);
    const go_lenient: ?Class = if (nuls != 2) null else blk: {
        var it = std.mem.splitScalar(u8, msg.items, 0);
        _ = it.next();
        const c = it.next().?;
        const p = it.next().?;
        if (c.len == 0 or p.len == 0) break :blk .x_empty_plain;
        if (!std.unicode.utf8ValidateSlice(msg.items)) break :blk .x_utf8;
        break :blk null;
    };
    cmpServer(rep, "plain server", id, msg.items, if (parsed != null) &fields else null, g, .plain_server, go_lenient, null, null);
}

fn loginCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, r: std.Random) !void {
    const user = try randField(gpa, r, nul_hostile);
    const pw = try randField(gpa, r, nul_hostile);
    const cid = try std.fmt.allocPrint(gpa, "l{d}", .{id});
    defer goForget(gpa, o, cid);
    // Go's client sends the user name as its initial response, then answers
    // the password prompt; ours answers the prompts in turn.
    const go = try goStart(gpa, o, cid, "LOGIN", &[_][]const u8{ user, pw });
    var c = sasl.login.Client.init(user, pw) catch {
        const nul = hasByte(user, 0) or hasByte(pw, 0);
        switch (go) {
            .ir => rep.add(if (nul) .x_nul_field else .diff, "login #{d}: ours refused, Go took", .{id}),
            else => rep.add(.simple_both_refuse, "", .{}),
        }
        return;
    };
    cmpClient(rep, "login user", id, c.next() catch null, go, .login_client, null, null);
    // The prompt: mostly the one Go knows.
    const prompts = [_][]const u8{ "password:", "Password", "Pass:", " Password:", "Password: " };
    const exact = r.uintLessThan(u8, 4) != 0;
    const prompt: []const u8 = if (exact) "Password:" else prompts[r.uintLessThan(usize, prompts.len)];
    const gp = try goNext(gpa, o, cid, prompt);
    const mine = c.next() catch null;
    if (gp) |p| {
        if (mine != null and std.mem.eql(u8, p, mine.?)) {
            rep.add(.login_client, "", .{});
        } else rep.add(.diff, "login #{d}: password ours {?x} Go {x}", .{ id, mine, p });
    } else if (exact) {
        rep.add(.diff, "login #{d}: Go refused its own prompt", .{id});
    } else rep.add(if (mine != null) .x_login_prompt else .diff, "login #{d}: prompt {s}", .{ id, prompt });
    // A third message.
    const again = try goNext(gpa, o, cid, "Password:");
    if (c.next()) |_| {
        rep.add(.diff, "login #{d}: ours answered a third prompt", .{id});
    } else |_| rep.add(if (again != null) .x_login_extra_prompt else .simple_both_refuse, "", .{});
}

fn externalCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, r: std.Random) !void {
    const ident = try randField(gpa, r, nul_utf8_hostile);
    var buf: [2048]u8 = undefined;
    var w: Writer = .fixed(&buf);
    const ours = written(&w, sasl.external.response(&w, ident));
    const cid = try std.fmt.allocPrint(gpa, "e{d}", .{id});
    defer goForget(gpa, o, cid);
    const go = try goStart(gpa, o, cid, "EXTERNAL", &[_][]const u8{ident});
    // Ours writes only what its own reader takes back: NUL is refused when
    // written, invalid UTF-8 when read.
    cmpClient(rep, "external client", id, ours, go, .external_client, if (hasByte(ident, 0)) .x_nul_field else null, null);

    const parsed: ?[]const u8 = sasl.external.parse(ident) catch null;
    const fields = [1][]const u8{parsed orelse ""};
    const g = try goServer(gpa, o, "EXTERNAL", 1, ident);
    const lenient: ?Class = if (!std.unicode.utf8ValidateSlice(ident)) .x_utf8 else null;
    cmpServer(rep, "external server", id, ident, if (parsed != null) &fields else null, g, .external_server, lenient, null, null);
}

fn anonymousCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, r: std.Random) !void {
    // Sometimes a trace around the 255-character limit.
    const trace: []const u8 = if (r.uintLessThan(u8, 8) == 0) blk: {
        var t: std.ArrayList(u8) = .empty;
        for (0..r.intRangeAtMost(usize, 250, 262)) |_| try t.appendSlice(gpa, if (r.boolean()) "x" else "\u{00e9}");
        break :blk t.items;
    } else try randField(gpa, r, nul_utf8_hostile);
    const cause: ?Class = if (hasByte(trace, 0))
        .x_nul_field
    else if (!std.unicode.utf8ValidateSlice(trace)) .x_utf8 else if (charCount(trace) > 255) .x_anon_len else null;

    var buf: [2048]u8 = undefined;
    var w: Writer = .fixed(&buf);
    const ours = written(&w, sasl.anonymous.response(&w, trace));
    const cid = try std.fmt.allocPrint(gpa, "a{d}", .{id});
    defer goForget(gpa, o, cid);
    const go = try goStart(gpa, o, cid, "ANONYMOUS", &[_][]const u8{trace});
    cmpClient(rep, "anonymous client", id, ours, go, .anonymous_client, cause, null);

    const parsed: ?[]const u8 = sasl.anonymous.parse(trace) catch null;
    const fields = [1][]const u8{parsed orelse ""};
    const g = try goServer(gpa, o, "ANONYMOUS", 1, trace);
    cmpServer(rep, "anonymous server", id, trace, if (parsed != null) &fields else null, g, .anonymous_server, cause, null, null);
}

const OaTag = enum {
    none,
    flag_y,
    bad_flag,
    no_open_sep,
    missing_close,
    extra_close,
    garbage_kv,
    unknown_key,
    dup_auth,
    dup_host,
    dup_port,
    token_space,
    token_empty,
    scheme_spaces,
    scheme_lower,
    scheme_basic,
    port_junk,
    empty_auth,
    bad_authzid,
    empty_msg,
};

/// Which side is lenient for a message built with this damage, and the
/// documented class of the difference.
const OaCause = struct { go: ?Class = null, ours: ?Class = null, fields: ?Class = null };

fn oaCause(tag: OaTag) OaCause {
    return switch (tag) {
        .flag_y => .{ .ours = .x_oauth_flag_y },
        .no_open_sep, .missing_close, .extra_close => .{ .go = .x_oauth_framing },
        .unknown_key => .{ .ours = .x_oauth_unknown_key },
        .dup_auth, .dup_host, .dup_port => .{ .go = .x_oauth_duplicate },
        .token_space, .token_empty => .{ .go = .x_oauth_token_chars },
        .scheme_spaces => .{ .fields = .x_oauth_scheme_spaces },
        .port_junk => .{ .ours = .x_oauth_port_text },
        .empty_auth => .{ .ours = .x_oauth_empty_auth },
        else => .{},
    };
}

/// A genuine OAUTHBEARER initial response with at most one damage.
fn drawOauthMsg(gpa: Alloc, r: std.Random) !struct { msg: []const u8, tag: OaTag } {
    const tags = std.enums.values(OaTag);
    const tag: OaTag = if (r.uintLessThan(u8, 4) == 0) .none else tags[r.uintLessThan(usize, tags.len)];
    if (tag == .empty_msg) return .{ .msg = "", .tag = tag };

    const token = try randString(gpa, r, token_chars, 1, 20);
    const az: []const u8 = switch (r.uintLessThan(u8, 4)) {
        0, 1 => "",
        2 => try randString(gpa, r, "abcdefghijklmnopqrstuvwxyz@.", 1, 12),
        else => "x=2Cy=3Dz",
    };
    var kvs: std.ArrayList([]const u8) = .empty;
    if (r.boolean() or tag == .dup_host) try kvs.append(gpa, try std.fmt.allocPrint(gpa, "host={s}", .{try randString(gpa, r, host_chars, 1, 12)}));
    if (tag == .port_junk) {
        const junk = [_][]const u8{ "x", "99999", "12ab" };
        try kvs.append(gpa, try std.fmt.allocPrint(gpa, "port={s}", .{junk[r.uintLessThan(usize, junk.len)]}));
    } else if (r.boolean() or tag == .dup_port) {
        try kvs.append(gpa, try std.fmt.allocPrint(gpa, "port={d}", .{r.intRangeAtMost(u16, 1, 65535)}));
    }
    const auth: []const u8 = switch (tag) {
        .token_space => try std.fmt.allocPrint(gpa, "auth=Bearer {s} {s}", .{ token, token }),
        .token_empty => "auth=Bearer ",
        .scheme_spaces => try std.fmt.allocPrint(gpa, "auth=Bearer   {s}", .{token}),
        .scheme_lower => try std.fmt.allocPrint(gpa, "auth=bearer {s}", .{token}),
        .scheme_basic => try std.fmt.allocPrint(gpa, "auth=Basic {s}", .{token}),
        .empty_auth => "auth=",
        else => try std.fmt.allocPrint(gpa, "auth=Bearer {s}", .{token}),
    };
    try kvs.append(gpa, auth);
    switch (tag) {
        .dup_auth => try kvs.append(gpa, try std.fmt.allocPrint(gpa, "auth=Bearer {s}", .{try randString(gpa, r, token_chars, 1, 8)})),
        .dup_host => try kvs.append(gpa, "host=second.example"),
        .dup_port => try kvs.append(gpa, "port=7"),
        .unknown_key => try kvs.insert(gpa, r.uintLessThan(usize, kvs.items.len), "foo=bar"),
        .garbage_kv => try kvs.insert(gpa, r.uintLessThan(usize, kvs.items.len), "x"),
        else => {},
    }

    var msg: std.ArrayList(u8) = .empty;
    try msg.appendSlice(gpa, switch (tag) {
        .flag_y => "y,",
        .bad_flag => "p=tls-unique,",
        .bad_authzid => "n,x=u,",
        else => "n,",
    });
    if (tag != .bad_authzid) {
        if (az.len != 0) try msg.print(gpa, "a={s}", .{az});
        try msg.append(gpa, ',');
    }
    if (tag != .no_open_sep) try msg.append(gpa, 1);
    for (kvs.items) |kv| {
        try msg.appendSlice(gpa, kv);
        try msg.append(gpa, 1);
    }
    switch (tag) {
        .missing_close => {},
        .extra_close => try msg.appendSlice(gpa, "\x01\x01"),
        else => try msg.append(gpa, 1),
    }
    return .{ .msg = msg.items, .tag = tag };
}

fn oauthbearerCase(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, r: std.Random) !void {
    // The client: a user (the authzid), host, port and token, sometimes
    // holding what would forge a separator or a token with a space.
    const sep_hostile: []const []const u8 = &.{ "\x00", "\x01" };
    const user = try randField(gpa, r, sep_hostile);
    const host: ?[]const u8 = if (r.boolean()) try randString(gpa, r, host_chars, 1, 12) else null;
    const port: ?u16 = if (r.boolean()) r.intRangeAtMost(u16, 1, 65535) else null;
    const token: []const u8 = switch (r.uintLessThan(u8, 10)) {
        0 => "",
        1 => try std.mem.concat(gpa, u8, &.{ try randString(gpa, r, token_chars, 1, 8), " ", try randString(gpa, r, token_chars, 1, 8) }),
        2 => try std.mem.concat(gpa, u8, &.{ try randString(gpa, r, token_chars, 1, 8), "\x01" }),
        else => try randString(gpa, r, token_chars, 1, 20),
    };
    var buf: [2048]u8 = undefined;
    var w: Writer = .fixed(&buf);
    const ours = written(&w, sasl.oauthbearer.initialResponse(&w, .{ .authzid = user, .host = host, .port = port, .token = token }));
    const cid = try std.fmt.allocPrint(gpa, "o{d}", .{id});
    defer goForget(gpa, o, cid);
    const port_text: []const u8 = if (port) |p| try std.fmt.allocPrint(gpa, "{d}", .{p}) else "";
    const go = try goStart(gpa, o, cid, "OAUTHBEARER", &[_][]const u8{ user, token, host orelse "", port_text });
    const forged = hasByte(user, 0) or hasByte(user, 1) or hasByte(token, 0) or hasByte(token, 1) or
        (host != null and (hasByte(host.?, 0) or hasByte(host.?, 1)));
    const refuse: ?Class = if (forged) .x_nul_field else .x_oauth_token_chars;
    const differs: ?Class = if (hasByte(user, ',') or hasByte(user, '=')) .x_oauth_escape else null;
    cmpClient(rep, "oauthbearer client", id, ours, go, .oauthbearer_client, refuse, differs);

    // The server.
    const m = try drawOauthMsg(gpa, r);
    const parsed: ?sasl.oauthbearer.Initial = sasl.oauthbearer.parse(m.msg) catch null;
    const fields: [4][]const u8 = if (parsed) |p| .{ p.authzid, p.token orelse "", p.host orelse "", p.port orelse "" } else undefined;
    var g = try goServer(gpa, o, "OAUTHBEARER", 4, m.msg);
    if (g.accepted and std.mem.eql(u8, g.f[3], "0")) g.f[3] = ""; // Go's port 0 is none
    const c = oaCause(m.tag);
    cmpServer(rep, "oauthbearer server", id, m.msg, if (parsed != null) &fields else null, g, .oauthbearer_server, c.go, c.ours, c.fields);
}

fn simpleCases(gpa: Alloc, o: *Oracle, rep: *Report, id: usize, r: std.Random) !void {
    try plainCase(gpa, o, rep, id, r);
    try loginCase(gpa, o, rep, id, r);
    try externalCase(gpa, o, rep, id, r);
    try anonymousCase(gpa, o, rep, id, r);
    try oauthbearerCase(gpa, o, rep, id, r);
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var arena_state = std.heap.ArenaAllocator.init(init.gpa);
    defer arena_state.deinit();

    var n_cases: usize = 3000;
    var seed: u64 = 1;
    var oracle: []const u8 = ".zig-cache/sasl-oracle/gooracle";
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--cases") and i + 1 < args.len) {
            i += 1;
            n_cases = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--seed") and i + 1 < args.len) {
            i += 1;
            seed = try std.fmt.parseInt(u64, args[i], 0);
        } else if (std.mem.eql(u8, a, "--oracle") and i + 1 < args.len) {
            i += 1;
            oracle = args[i];
        } else {
            std.debug.print("usage: interop-sasl [--cases N] [--seed S] [--oracle PATH]\n", .{});
            return 2;
        }
    }
    std.Io.Dir.cwd().access(io, oracle, .{}) catch {
        std.debug.print("interop-sasl: SKIPPED -- no Go oracle at {s} (build it: see tools/interop.zig header)\n", .{oracle});
        return 0;
    };

    var o: Oracle = .{ .child = undefined, .w = undefined, .r = undefined };
    o.child = std.process.spawn(io, .{ .argv = &.{oracle}, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit }) catch |e| {
        std.debug.print("interop-sasl: could not spawn {s} ({t})\n", .{ oracle, e });
        return 1;
    };
    o.w = o.child.stdin.?.writer(io, &o.wbuf);
    o.r = o.child.stdout.?.reader(io, &o.rbuf);

    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    // The cases added with go-sasl and the query profile draw from a second
    // generator: the SCRAM and stored-SASLprep cases are the same for a seed
    // as before they existed.
    var sprng = std.Random.DefaultPrng.init(seed +% 0x9e3779b97f4a7c15);
    const sr = sprng.random();
    var rep: Report = .{};
    for (0..n_cases) |id| {
        _ = arena_state.reset(.retain_capacity);
        o.line = .empty; // it lived in the arena
        const gpa = arena_state.allocator();
        const s = try draw(gpa, r);
        try oursToGo(gpa, &o, &rep, id, s);
        try goToOurs(gpa, &o, &rep, id, s);
        try prepCase(gpa, &o, &rep, id, s.pw_client);
        const pin = try randPrepInput(gpa, r);
        try prepCase(gpa, &o, &rep, id, pin);
        try queryCase(gpa, &o, &rep, id, s.pw_client);
        try queryCase(gpa, &o, &rep, id, pin);
        try queryCase(gpa, &o, &rep, id, try randPrepWide(gpa, sr));
        try simpleCases(gpa, &o, &rep, id, sr);
    }

    o.child.stdin.?.close(io);
    o.child.stdin = null;
    _ = try o.child.wait(io);

    std.debug.print("interop-sasl: {d} cases, seed {d}\n", .{ n_cases, seed });
    var it = rep.counts.iterator();
    while (it.next()) |e| std.debug.print("  {t:<22} {d}\n", .{ e.key, e.value.* });
    if (rep.counts.get(.diff) != 0) {
        std.debug.print("interop-sasl: FAILED -- {d} differences\n", .{rep.counts.get(.diff)});
        return 1;
    }
    std.debug.print("interop-sasl: OK -- 0 differences\n", .{});
    return 0;
}
