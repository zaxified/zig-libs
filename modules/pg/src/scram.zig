// SPDX-License-Identifier: MIT

//! SCRAM-SHA-256(-PLUS) as PostgreSQL and libpq use it, over the `sasl`
//! module's client. This file holds only PostgreSQL's policy:
//!
//! - the user name in the SCRAM message is empty (the server takes it from
//!   the startup packet);
//! - any positive iteration count up to `Limits.max_iterations` is accepted
//!   (libpq accepts any; the cap is ours, because the server chooses it);
//! - nothing may follow the iteration count or the verifier (libpq refuses an
//!   extension: "garbage at end of server-first-message");
//! - the password is prepared by PostgreSQL's SASLprep, which falls back to
//!   the password as given where SASLprep fails (`preparePassword`);
//! - channel binding is tls-server-end-point only;
//! - the stored secret is `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`
//!   with a 16-byte salt (`buildSecret`, PQencryptPasswordConn's form).
//!
//!     var c = try Client.init("", nonce);
//!     send(c.clientFirst(&buf));                  // in SASLInitialResponse
//!     send(try c.clientFinal(server_first, password, limits, &buf)); // in SASLResponse
//!     try c.verifyServerFinal(server_final);      // BEFORE trusting AuthenticationOk

const std = @import("std");
const sasl = @import("sasl");
pub const core = sasl.scram;

pub const mechanism = "SCRAM-SHA-256";
pub const mechanism_plus = "SCRAM-SHA-256-PLUS";
pub const key_len = std.crypto.hash.sha2.Sha256.digest_length;

/// What the GS2 header says about channel binding.
pub const Binding = union(enum) {
    /// `n`: no TLS, or `channel_binding=disable`.
    none,
    /// `y`: the client could bind, but the server offered no -PLUS mechanism.
    client_supports,
    /// `p=tls-server-end-point`: bound to this hash of the server's
    /// certificate (`tlsServerEndPoint`); SCRAM-SHA-256-PLUS.
    tls_server_end_point: []const u8,
};

/// The longest `tls-server-end-point` hash (SHA-512).
pub const max_cbind_len = core.max_cb_data_len;

pub const Error = error{
    /// The server's message does not have the shape RFC 5802 requires.
    MalformedServerMessage,
    /// The server's nonce does not extend the client's.
    NonceMismatch,
    /// The server asked for more iterations than `Limits.max_iterations`, or none.
    IterationCountRefused,
    /// The server sent an error attribute (`e=`) instead of its signature.
    ServerRejected,
    /// The server's signature is not the one the password implies.
    ServerSignatureMismatch,
    /// A message out of order, or an argument out of range.
    InvalidState,
    /// `out` too small for the message.
    NoSpaceLeft,
};

fn mapError(e: core.Error) Error {
    return switch (e) {
        error.MalformedMessage, error.ExtensionsNotSupported => error.MalformedServerMessage,
        error.NonceMismatch => error.NonceMismatch,
        error.IterationCountRefused => error.IterationCountRefused,
        error.ServerRejected => error.ServerRejected,
        error.ServerSignatureMismatch => error.ServerSignatureMismatch,
        error.NoSpaceLeft => error.NoSpaceLeft,
        // Server-side errors cannot come from a client.
        error.InvalidState, error.InvalidArgument, error.ChannelBindingMismatch, error.UnsupportedChannelBindingType, error.ChannelBindingDowngrade => error.InvalidState,
    };
}

pub const Limits = struct {
    /// The largest PBKDF2 iteration count accepted. PostgreSQL's default is
    /// 4096; libpq accepts any count. Capped here because the server chooses it.
    max_iterations: u32 = 1_000_000,

    fn core_(l: Limits) core.Limits {
        return .{ .min_iterations = 1, .max_iterations = l.max_iterations, .extensions = .refuse };
    }
};

pub const Client = struct {
    inner: core.Client,

    /// `user` is escaped as RFC 5802 requires; `nonce` must be printable
    /// ASCII without `,` (`nonceFromRandom` makes one).
    pub fn init(user: []const u8, nonce: []const u8) Error!Client {
        return initBound(user, nonce, .none);
    }

    /// `init`, with the GS2 header `binding` says.
    pub fn initBound(user: []const u8, nonce: []const u8, binding: Binding) Error!Client {
        const b: core.Binding = switch (binding) {
            .none => .none,
            .client_supports => .client_supports,
            .tls_server_end_point => |h| .{ .bound = .{ .type = .tls_server_end_point, .data = h } },
        };
        return .{ .inner = core.Client.init(.{ .hash = .sha256, .user = user, .nonce = nonce, .binding = b }) catch |e| return mapError(e) };
    }

    /// Whether this exchange binds to the TLS channel (SCRAM-SHA-256-PLUS).
    pub fn channelBound(c: *const Client) bool {
        return c.inner.channelBound();
    }

    /// The client-first-message without its GS2 header ("n=…,r=…").
    pub fn clientFirstBare(c: *const Client) []const u8 {
        return c.inner.clientFirstBare();
    }

    /// The whole client-first-message, for SASLInitialResponse.
    pub fn clientFirst(c: *const Client, out: []u8) Error![]const u8 {
        return c.inner.clientFirst(out) catch |e| mapError(e);
    }

    /// Takes the server-first-message and writes the client-final-message.
    /// `password` is prepared (`preparePassword`).
    // secret-api-ok: delegates to `sasl` core `Client.clientFinal`, which runs the PBKDF2 under `burn.run(derive_burn)` (sasl/src/scram.zig); this wrapper only maps the error.
    pub fn clientFinal(c: *Client, server_first: []const u8, password: []const u8, limits: Limits, out: []u8) Error![]const u8 {
        return c.inner.clientFinal(server_first, password, limits.core_(), out) catch |e| mapError(e);
    }

    /// `clientFinal` with libpq's `scram_client_key` / `scram_server_key`
    /// (SCRAM pass-through) in place of the derivation they replace.
    pub fn clientFinalWith(c: *Client, server_first: []const u8, cred: core.Client.Credential, limits: Limits, out: []u8) Error![]const u8 {
        return c.inner.clientFinalWith(server_first, cred, limits.core_(), out) catch |e| mapError(e);
    }

    /// Checks the server-final-message. Until this returns, an
    /// AuthenticationOk proves nothing about the server.
    pub fn verifyServerFinal(c: *Client, server_final: []const u8) Error!void {
        return c.inner.verifyServerFinal(server_final) catch |e| mapError(e);
    }

    pub fn verified(c: *const Client) bool {
        return c.inner.verified();
    }

    pub fn deinit(c: *Client) void {
        c.inner.deinit();
    }
};

pub const EndPointError = core.EndPointError;

/// RFC 5929 §4.1's `tls-server-end-point` of the server's certificate, as
/// libpq computes it (`sasl.scram.tlsServerEndPoint`).
pub const tlsServerEndPoint = core.tlsServerEndPoint;

/// The salt length of a secret built here (libpq's SCRAM_DEFAULT_SALT_LEN).
pub const secret_salt_len = 16;
/// The secret's longest text: the prefix, a ten-digit count, the salt and
/// two keys in base64.
pub const max_secret_len = "SCRAM-SHA-256$".len + 10 + 1 + std.base64.standard.Encoder.calcSize(secret_salt_len) + 1 + 2 * std.base64.standard.Encoder.calcSize(key_len) + 1;

/// The password as PostgreSQL prepares it for SCRAM (pg_saslprep, used by the
/// server and by libpq): `sasl.saslprep`'s `.postgresql` profile. A new copy,
/// owned by the caller (a secret: wipe it before freeing).
pub fn preparePassword(gpa: std.mem.Allocator, password: []const u8) std.mem.Allocator.Error![]u8 {
    return sasl.saslprep.prepare(gpa, password, .postgresql) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        // The PostgreSQL profile falls back to the password instead.
        error.InvalidUtf8, error.Prohibited, error.Unassigned, error.TooLarge => unreachable,
    };
}

/// The SCRAM-SHA-256 secret the server stores for `password` (RFC 5803's
/// layout, as PostgreSQL keeps it). `password` is used as it is: prepare it
/// first (`preparePassword`), as libpq's PQencryptPasswordConn does.
pub fn buildSecret(out: *[max_secret_len]u8, password: []const u8, salt: *const [secret_salt_len]u8, iterations: u32) error{IterationCountRefused}![]const u8 {
    var creds = core.StoredCredentials.derive(.sha256, password, salt, iterations) catch return error.IterationCountRefused;
    defer creds.wipe();
    return creds.format(out) catch unreachable; // sized for SHA-256 and 16 bytes of salt
}

/// 18 random bytes as base64 (24 characters), the length libpq uses.
pub const nonce_raw_len = core.nonce_raw_len;
pub const nonce_len = core.nonce_len;
pub const nonceFromRandom = core.nonceFromRandom;

// ── tests: PostgreSQL's policy (SCRAM itself is tested in `sasl`) ───────────

const testing = std.testing;

// RFC 7677 §3: user "user", password "pencil".
const rfc_nonce = "rOprNGfwEbeRWgbNEkqO";
const rfc_server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const rfc_client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const rfc_server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

test "RFC 7677's SCRAM-SHA-256 example through PostgreSQL's policy" {
    var c = try Client.init("user", rfc_nonce);
    defer c.deinit();
    var first_buf: [600]u8 = undefined;
    try testing.expectEqualStrings("n,,n=user,r=rOprNGfwEbeRWgbNEkqO", try c.clientFirst(&first_buf));
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(rfc_client_final, try c.clientFinal(rfc_server_first, "pencil", .{}, &buf));
    try testing.expect(!c.verified());
    try c.verifyServerFinal(rfc_server_final);
    try testing.expect(c.verified());
    // PostgreSQL's empty user name stays empty.
    const pg_style = try Client.init("", "nonce");
    try testing.expectEqualStrings("n=,r=nonce", pg_style.clientFirstBare());
}

test "any positive count up to the cap, as libpq; the errors as pg reports them" {
    var buf: [256]u8 = undefined;
    const cases = [_]struct { []const u8, Error }{
        .{ "r=XrOprNGfwEbeRWgbNEkqO1,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", error.NonceMismatch },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4294967295", error.IterationCountRefused },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=-1", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=99999999999", error.IterationCountRefused },
        .{ "m=ext,r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", error.MalformedServerMessage },
        .{ "", error.MalformedServerMessage },
    };
    for (cases) |case| {
        var c = try Client.init("user", rfc_nonce);
        try testing.expectError(case[1], c.clientFinal(case[0], "pencil", .{}, &buf));
        try testing.expectError(error.InvalidState, c.verifyServerFinal(rfc_server_final));
    }
    // One iteration is accepted (libpq accepts any positive count); the cap is the caller's.
    var c = try Client.init("user", rfc_nonce);
    _ = try c.clientFinal("r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=1", "pencil", .{}, &buf);
    var d = try Client.init("user", rfc_nonce);
    try testing.expectError(error.IterationCountRefused, d.clientFinal(rfc_server_first, "pencil", .{ .max_iterations = 4095 }, &buf));
    try testing.expectError(error.InvalidState, Client.init("user", "has,comma"));
    try testing.expectError(error.InvalidState, Client.init("user", ""));
}

test "nothing may follow the iteration count or the verifier, as libpq refuses it" {
    var buf: [256]u8 = undefined;
    // libpq: "garbage at end of server-first-message" / "…server-final-message",
    // whatever the trailing attribute looks like (RFC 5802 would allow an
    // extension; PostgreSQL sends none).
    for ([_][]const u8{ ",x=1", ",x=", ",ab", ",1=x", "," }) |ext| {
        var c = try Client.init("user", rfc_nonce);
        var first: [128]u8 = undefined;
        try testing.expectError(error.MalformedServerMessage, c.clientFinal(try std.fmt.bufPrint(&first, "{s}{s}", .{ rfc_server_first, ext }), "pencil", .{}, &buf));
        var d = try Client.init("user", rfc_nonce);
        _ = try d.clientFinal(rfc_server_first, "pencil", .{}, &buf);
        var last: [128]u8 = undefined;
        try testing.expectError(error.MalformedServerMessage, d.verifyServerFinal(try std.fmt.bufPrint(&last, "{s}{s}", .{ rfc_server_final, ext })));
    }
}

test "channel binding is tls-server-end-point, and never empty" {
    const hash: [32]u8 = @splat(0xab);
    var c = try Client.initBound("", "nonce", .{ .tls_server_end_point = &hash });
    try testing.expect(c.channelBound());
    var first: [128]u8 = undefined;
    try testing.expectEqualStrings("p=tls-server-end-point,,n=,r=nonce", try c.clientFirst(&first));
    try testing.expectError(error.InvalidState, Client.initBound("", "nonce", .{ .tls_server_end_point = "" }));
    const y = try Client.initBound("", "nonce", .client_supports);
    try testing.expectEqualStrings("y,,n=,r=nonce", try y.clientFirst(&first));
}

test "a random nonce is 24 printable characters a server cannot confuse" {
    var raw: [nonce_raw_len]u8 = @splat(0xff);
    var out: [nonce_len]u8 = undefined;
    const n = nonceFromRandom(&raw, &out);
    try testing.expectEqual(@as(usize, 24), n.len);
    _ = try Client.init("", n);
}

test "a SCRAM secret: RFC 7677's test vector keys, PostgreSQL's layout" {
    // RFC 7677 §3: password "pencil", salt W22ZaJ0SNY7soEsUEjb6gQ== (16 bytes), 4096 rounds.
    var salt: [secret_salt_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(&salt, "W22ZaJ0SNY7soEsUEjb6gQ==");
    var out: [max_secret_len]u8 = undefined;
    const s = try buildSecret(&out, "pencil", &salt, 4096);
    try testing.expectEqualStrings("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=", s);
    try testing.expectError(error.IterationCountRefused, buildSecret(&out, "x", &salt, 0));
}

test "buildSecret: one iteration is a valid count and is written as such" {
    const salt: [secret_salt_len]u8 = @splat(7);
    var out: [max_secret_len]u8 = undefined;
    const s = try buildSecret(&out, "pencil", &salt, 1);
    try testing.expect(std.mem.startsWith(u8, s, "SCRAM-SHA-256$1:"));
    var out2: [max_secret_len]u8 = undefined;
    const s2 = try buildSecret(&out2, "pencil", &salt, 2);
    try testing.expect(std.mem.startsWith(u8, s2, "SCRAM-SHA-256$2:"));
    const keys1 = s[std.mem.indexOfScalar(u8, s, '$').? + 1 ..];
    const keys2 = s2[std.mem.indexOfScalar(u8, s2, '$').? + 1 ..];
    try testing.expect(!std.mem.eql(u8, keys1[std.mem.indexOfScalar(u8, keys1, '$').?..], keys2[std.mem.indexOfScalar(u8, keys2, '$').?..]));
    // The longest count still fits the buffer.
    _ = try buildSecret(&out, "p", &salt, 1);
    try testing.expect(max_secret_len >= "SCRAM-SHA-256$4294967295:".len + 24 + 1 + 44 + 1 + 44);
}

test "preparePassword: PostgreSQL's SASLprep, the password as given where it fails" {
    const a = testing.allocator;
    const cases = [_][2][]const u8{
        .{ "pencil", "pencil" },
        .{ "I\u{00AD}X", "IX" },
        .{ "\u{2168}", "IX" },
        .{ "\x07bell", "\x07bell" },
        .{ "\u{0627}1", "\u{0627}1" },
        .{ "a\xffb", "a\xffb" },
        .{ "\u{00AD}\x07\u{2168}", "\u{00AD}\x07\u{2168}" },
    };
    for (cases) |c| {
        const got = try preparePassword(a, c[0]);
        defer a.free(got);
        try testing.expectEqualStrings(c[1], got);
    }
    var fa: std.testing.FailingAllocator = .init(a, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, preparePassword(fa.allocator(), "\u{2168}"));
}

test "buildSecret over a prepared password: the secret of what SASLprep gives" {
    const salt: [secret_salt_len]u8 = @splat(7);
    var b1: [max_secret_len]u8 = undefined;
    var b2: [max_secret_len]u8 = undefined;
    const prepared = try preparePassword(testing.allocator, "\u{2168}");
    defer testing.allocator.free(prepared);
    try testing.expectEqualStrings(try buildSecret(&b1, "IX", &salt, 4096), try buildSecret(&b2, prepared, &salt, 4096));
}

test "mutation 2026-12-03: an e= server-final is ServerRejected, not a state error" {
    var buf: [256]u8 = undefined;
    var c = try Client.init("user", rfc_nonce);
    _ = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
    try testing.expectError(error.ServerRejected, c.verifyServerFinal("e=invalid-proof"));
}

test "mutation 2026-12-03: the iteration cap is inclusive (a count equal to max_iterations is accepted)" {
    var buf: [256]u8 = undefined;
    var c = try Client.init("user", rfc_nonce);
    // rfc_server_first asks for 4096; a cap of exactly 4096 allows it, 4095 does not.
    _ = try c.clientFinal(rfc_server_first, "pencil", .{ .max_iterations = 4096 }, &buf);
    var d = try Client.init("user", rfc_nonce);
    try testing.expectError(error.IterationCountRefused, d.clientFinal(rfc_server_first, "pencil", .{ .max_iterations = 4095 }, &buf));
}

test "mutation 2026-12-03: a bound exchange puts the whole certificate hash in c= (RFC 5802 section 7)" {
    const hash: [32]u8 = blk: {
        var h: [32]u8 = undefined;
        for (&h, 0..) |*b, i| b.* = @intCast(0x40 + i);
        break :blk h;
    };
    var c = try Client.initBound("user", rfc_nonce, .{ .tls_server_end_point = &hash });
    var buf: [512]u8 = undefined;
    const final = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
    // c= is the base64 of the GS2 header and then the channel-binding data.
    const header = "p=tls-server-end-point,,";
    var raw: [header.len + 32]u8 = undefined;
    @memcpy(raw[0..header.len], header);
    @memcpy(raw[header.len..], &hash);
    var b64: [std.base64.standard.Encoder.calcSize(raw.len)]u8 = undefined;
    var want_buf: [128]u8 = undefined;
    const want = try std.fmt.bufPrint(&want_buf, "c={s},r=", .{std.base64.standard.Encoder.encode(&b64, &raw)});
    try testing.expect(std.mem.startsWith(u8, final, want));
}

test "mutation 2026-12-03: clientFirst into a buffer that is too small is NoSpaceLeft" {
    var c = try Client.init("user", rfc_nonce);
    var small: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, c.clientFirst(&small));
}

test "mutation 2026-12-03: deinit wipes the server signature the exchange kept" {
    var buf: [256]u8 = undefined;
    var c = try Client.init("user", rfc_nonce);
    _ = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
    var before: [32]u8 = undefined;
    @memcpy(&before, c.inner.server_signature[0..32]);
    // Not all zero or the check below proves nothing.
    try testing.expect(!std.mem.allEqual(u8, &before, 0));
    c.deinit();
    // `deinit` leaves the struct undefined (0xaa in the safe modes), so the
    // memory is read through a volatile pointer, as it lies after the call.
    const p: [*]const volatile u8 = @ptrCast(&c.inner.server_signature);
    var after: [32]u8 = undefined;
    for (&after, 0..) |*b, i| b.* = p[i];
    try testing.expect(!std.mem.eql(u8, &before, &after));
}
