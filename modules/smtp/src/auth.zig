// SPDX-License-Identifier: MIT

//! RFC 4954 — the SMTP AUTH extension, PLAIN (RFC 4616), LOGIN, and the OAuth 2
//! bearer mechanisms XOAUTH2 (Google/Microsoft) and OAUTHBEARER (RFC 7628).
//!
//! Both mechanisms transmit the password in the clear after a base64 encode
//! that is not encryption. RFC 4954 §9 (Security Considerations), last
//! paragraph, verbatim: "If an implementation supports SASL mechanisms that
//! are vulnerable to passive eavesdropping attacks (such as [PLAIN]), then the
//! implementation MUST support at least one configuration where these SASL
//! mechanisms are not advertised or used without the presence of an external
//! security layer such as [TLS]." `session.zig` is that configuration, and it
//! is the default — AUTH is refused on a plaintext link unless the caller sets
//! `Options.allow_plaintext_auth`, and the refusal is a typed error, not a
//! warning.
//!
//! Earlier revisions of this file, `session.zig`, `README.md` and `SPEC.md`
//! cited "RFC 4954 §14" for that rule and quoted a sentence — "the AUTH
//! command ... MUST NOT be used over an unencrypted connection unless the
//! client has explicitly requested it" — which appears nowhere in RFC 4954.
//! §14 is "Additional Requirements When Using SASL PLAIN over TLS" and is
//! about certificate and hostname verification once TLS is already up. The
//! error is recorded here rather than silently overwritten (audit BD-26).
//!
//! LOGIN was never standardised (it has no RFC; the challenges are the literal
//! base64 of "Username:" and "Password:"). It is implemented because a large
//! minority of servers offer nothing else, and it is chosen only after PLAIN.
//!
//! SCRAM-SHA-256 (RFC 5802, RFC 7677) is client side only, without channel
//! binding (GS2 header `n,,`), see `ScramClient`.
//!
//! The mechanisms' messages are `sasl`'s; this file adds SMTP's framing
//! (base64), its CR/LF refusal and the LOGIN challenge reading.
//!
//! Credentials are validated before they are encoded: a NUL byte inside a
//! PLAIN credential would forge the field separators of RFC 4616, and a CR or
//! LF anywhere would forge a whole SMTP command line.

const std = @import("std");
const sasl = @import("sasl");
const testing = std.testing;
const Writer = std.Io.Writer;

pub const AuthError = error{
    /// A NUL in a credential (would forge the RFC 4616 field separator) or a
    /// CR/LF (would forge a command line); an empty PLAIN user name or
    /// password; a SCRAM credential SASLprep refuses (RFC 4013 §2.3–2.5:
    /// control characters, unassigned code points, a broken bidi rule) or
    /// that is not UTF-8.
    InvalidCredential,
    /// The encoded response does not fit the caller's buffer.
    NoSpaceLeft,
    /// The server sent a challenge that is not valid base64, or a SCRAM
    /// message that is not RFC 5802's shape.
    MalformedChallenge,
    /// The server sent a challenge we do not understand for this mechanism
    /// (SCRAM: a nonce that does not extend ours, a mandatory extension, a
    /// message out of order).
    UnexpectedChallenge,
    /// SCRAM: the server's iteration count is outside
    /// `scram_min_iterations..scram_max_iterations`.
    ScramIterationsOutOfRange,
    /// SCRAM: the server's `v=` signature is wrong or absent (or the server
    /// answered `e=`). The server does not know the password's verifier; the
    /// login must fail.
    ServerSignatureMismatch,
};

const b64 = std.base64.standard;
// Not std's encoder for the credential: it indexes its alphabet by the secret
// (with the old per-byte `checkCredential`: 312 memcheck contexts, ctgrind
// `smtp/auth`; 6 after, the single validity verdict per call).
const b64ct = @import("b64ct").standard;

/// The two challenges LOGIN uses, base64 as they appear on the wire.
pub const login_username_challenge = "VXNlcm5hbWU6"; // "Username:"
pub const login_password_challenge = "UGFzc3dvcmQ6"; // "Password:"

/// A credential must not hold NUL, CR or LF. Scanned without a branch per
/// byte (the password is secret; ctgrind `smtp/auth`): each
/// byte's match is a borrow-derived bit, ORed together and branched on once.
/// `sasl` refuses the NUL; the CR/LF refusal is SMTP's own.
fn checkCredential(s: []const u8) AuthError!void {
    var bad: u8 = 0;
    for (s) |c| bad |= isZero(c) | isZero(c ^ '\r') | isZero(c ^ '\n');
    if (bad != 0) return error.InvalidCredential;
}

/// 1 when `x == 0`, else 0, without a branch.
inline fn isZero(x: u8) u8 {
    return @import("b64ct").eqMask(x, 0) & 1;
}

/// Encoded length of `n` raw octets (base64 with padding).
pub fn encodedLen(n: usize) usize {
    return b64.Encoder.calcSize(n);
}

/// The raw message `build` writes into `raw`, base64-encoded into `buf`;
/// `raw` is wiped whatever happens (it holds the credential).
fn encodeRaw(buf: []u8, raw: []u8, raw_len: usize, build: anytype, args: anytype) AuthError![]const u8 {
    if (raw_len > raw.len or encodedLen(raw_len) > buf.len) return error.NoSpaceLeft;
    defer std.crypto.secureZero(u8, raw[0..raw_len]);
    var w: Writer = .fixed(raw[0..raw_len]);
    @call(.auto, build, .{&w} ++ args) catch |e| return switch (e) {
        error.InvalidCredential => error.InvalidCredential,
        error.WriteFailed => error.NoSpaceLeft, // raw_len is exact: unreachable in practice
        // The readers' errors, in the same error sets; writing never returns them.
        else => unreachable,
    };
    std.debug.assert(w.end == raw_len);
    return b64ct.encode(buf, raw[0..raw_len]);
}

/// RFC 4616 §2: `authzid NUL authcid NUL passwd`, base64-encoded. `authzid` is
/// almost always empty (an empty authorization identity means "the identity in
/// authcid"); `authcid` and `passwd` must not be.
pub fn plainResponse(buf: []u8, authzid: []const u8, authcid: []const u8, passwd: []const u8) AuthError![]const u8 {
    try checkCredential(authzid);
    try checkCredential(authcid);
    try checkCredential(passwd);
    // The raw form is built in a stack buffer that is wiped afterwards: it
    // holds the plaintext password.
    var raw: [1024]u8 = undefined;
    return encodeRaw(buf, &raw, sasl.plain.responseLen(authzid, authcid, passwd), sasl.plain.response, .{ authzid, authcid, passwd });
}

/// Raw (pre-base64) length of the XOAUTH2 initial response; the size of the
/// `scratch` buffer `xoauth2Response` needs.
pub fn xoauth2RawLen(user: []const u8, token: []const u8) usize {
    return sasl.xoauth2.initialResponseLen(user, token);
}

/// XOAUTH2 initial response (Google/Microsoft format), base64:
/// `user=<user>\x01auth=Bearer <token>\x01\x01`. `scratch` (at least
/// `xoauth2RawLen` bytes) holds the plaintext and is wiped before return.
/// The token must be VCHAR (0x21..0x7e), the user free of NUL, CR, LF and
/// `\x01`.
pub fn xoauth2Response(buf: []u8, scratch: []u8, user: []const u8, token: []const u8) AuthError![]const u8 {
    try checkCredential(user);
    return encodeRaw(buf, scratch, xoauth2RawLen(user, token), sasl.xoauth2.initialResponse, .{ user, token });
}

/// RFC 5801 §4 GS2 name escaping inside `a=`: ',' is `=2C`, '=' is `=3D`.
fn gs2EscapedLen(s: []const u8) usize {
    var n: usize = 0;
    for (s) |c| n += if (c == ',' or c == '=') @as(usize, 3) else 1;
    return n;
}

/// Raw length of the OAUTHBEARER initial response; the `scratch` size for
/// `oauthbearerResponse`.
pub fn oauthbearerRawLen(user: []const u8, token: []const u8) usize {
    const a = if (user.len == 0) 0 else "a=".len + gs2EscapedLen(user);
    return "n,".len + a + ",".len + "\x01auth=Bearer ".len + token.len + 2;
}

/// OAUTHBEARER initial response (RFC 7628 §3.1), base64: the GS2 header
/// `n,a=<user>,` (`n,,` for an empty user) then
/// `\x01auth=Bearer <token>\x01\x01`. `scratch` as for `xoauth2Response`.
pub fn oauthbearerResponse(buf: []u8, scratch: []u8, user: []const u8, token: []const u8) AuthError![]const u8 {
    try checkCredential(user);
    return encodeRaw(buf, scratch, oauthbearerRawLen(user, token), oauthbearerBuild, .{ user, token });
}

fn oauthbearerBuild(w: *Writer, user: []const u8, token: []const u8) (sasl.oauth.Error || Writer.Error)!void {
    return sasl.oauthbearer.initialResponse(w, .{ .authzid = user, .token = token });
}

/// The client's answer to an OAUTHBEARER error challenge (RFC 7628 §3.2.3):
/// a single \x01, base64.
pub const oauthbearer_error_ack = "AQ==";

/// One LOGIN step: base64 of the credential the server just asked for.
pub fn loginResponse(buf: []u8, credential: []const u8) AuthError![]const u8 {
    try checkCredential(credential);
    if (encodedLen(credential.len) > buf.len) return error.NoSpaceLeft;
    return b64ct.encode(buf, credential);
}

/// Decode a server challenge (the text of a `334` reply). An empty challenge is
/// legal and decodes to an empty slice.
pub fn decodeChallenge(buf: []u8, challenge: []const u8) AuthError![]const u8 {
    const trimmed = std.mem.trim(u8, challenge, " \t");
    if (trimmed.len == 0) return buf[0..0];
    const n = b64.Decoder.calcSizeForSlice(trimmed) catch return error.MalformedChallenge;
    if (n > buf.len) return error.NoSpaceLeft;
    b64.Decoder.decode(buf[0..n], trimmed) catch return error.MalformedChallenge;
    return buf[0..n];
}

/// Which LOGIN credential a `334` challenge is asking for. Servers differ in
/// what they put in the challenge (some send "Username:", some "User Name",
/// some nothing at all), so the *order* of the exchange is authoritative and
/// the challenge text is only used to catch an obviously reversed server.
pub const LoginStep = enum { username, password, unknown };

pub fn classifyLoginChallenge(challenge: []const u8) LoginStep {
    var buf: [128]u8 = undefined;
    const decoded = decodeChallenge(&buf, challenge) catch return .unknown;
    if (asciiContains(decoded, "user")) return .username;
    if (asciiContains(decoded, "pass")) return .password;
    return .unknown;
}

fn asciiContains(hay: []const u8, needle: []const u8) bool {
    if (needle.len > hay.len) return false;
    var i: usize = 0;
    while (i + needle.len <= hay.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(hay[i..][0..needle.len], needle)) return true;
    }
    return false;
}

// ── SCRAM-SHA-256 ──────────────────────────────────────────────────────────

/// RFC 7677 §4 / RFC 5802 §5.1 want a minimum of 4096; a server asking for less
/// is weakening the verifier and is refused.
pub const scram_min_iterations: u32 = 4096;
/// Ceiling on the server's PBKDF2 iteration count. The server picks the work
/// the client does; without a cap a hostile server is a CPU-exhaustion lever.
/// 600 000 is the OWASP 2023 figure for PBKDF2-HMAC-SHA256, well above the
/// 4096 that most SMTP servers use (Cyrus/Dovecot 4096..10000).
pub const scram_max_iterations: u32 = 600_000;
/// Longest decoded salt accepted.
pub const scram_max_salt_len: usize = sasl.scram.max_salt_len;

const scram_limits: sasl.scram.Limits = .{
    .min_iterations = scram_min_iterations,
    .max_iterations = scram_max_iterations,
};

fn scramError(e: sasl.scram.Error) AuthError {
    return switch (e) {
        error.MalformedMessage => error.MalformedChallenge,
        error.IterationCountRefused => error.ScramIterationsOutOfRange,
        error.ServerRejected, error.ServerSignatureMismatch => error.ServerSignatureMismatch,
        error.InvalidArgument => error.InvalidCredential,
        error.NoSpaceLeft => error.NoSpaceLeft,
        // A nonce that is not ours, `m=`, a call out of order; the rest are
        // the server side's and never come from the client.
        error.NonceMismatch,
        error.ExtensionsNotSupported,
        error.InvalidState,
        error.ChannelBindingMismatch,
        error.UnsupportedChannelBindingType,
        error.ChannelBindingDowngrade,
        => error.UnexpectedChallenge,
    };
}

fn saslprepError(e: sasl.saslprep.Error) (AuthError || std.mem.Allocator.Error) {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidUtf8, error.Prohibited, error.Unassigned, error.TooLarge => error.InvalidCredential,
    };
}

/// Client side of SCRAM-SHA-256 (RFC 5802, RFC 7677) over `sasl.scram`, no
/// channel binding, no authorization identity (GS2 header `n,,`; base64
/// `biws`).
///
///     var sc = try ScramClient.init(gpa, user, nonce);
///     defer sc.deinit();
///     const first = try sc.clientFirst(&buf);                // raw; AUTH base64s it
///     const final = try sc.clientFinal(&buf2, server_first, password);
///     try sc.verifyServerFinal(server_final);                // MUST be checked
///
/// The user name is SASLprep'd as a query string and the password as a
/// stored string (RFC 5802 §2.2 / §5.1, RFC 4013); a credential SASLprep
/// refuses is `error.InvalidCredential`. Printable ASCII is its own
/// SASLprep and is judged in constant time; the characters of a non-ASCII
/// password are not hidden from a timing observer on the same machine. The
/// prepared password and every derived key are wiped, and the derivation
/// runs under `sasl`'s dead-stack burn. The server signature is compared in
/// constant time.
pub const ScramClient = struct {
    gpa: std.mem.Allocator,
    inner: sasl.scram.Client,

    /// `nonce` must be non-empty printable ASCII without ',' (RFC 5802 §5.1);
    /// the caller supplies the randomness (see `Options.scram_random`).
    pub fn init(gpa: std.mem.Allocator, username: []const u8, nonce: []const u8) (AuthError || std.mem.Allocator.Error)!ScramClient {
        const user = sasl.saslprep.prepare(gpa, username, .query) catch |e| return saslprepError(e);
        defer gpa.free(user);
        const inner = sasl.scram.Client.init(.{ .hash = .sha256, .user = user, .nonce = nonce }) catch |e| return scramError(e);
        return .{ .gpa = gpa, .inner = inner };
    }

    pub fn deinit(self: *ScramClient) void {
        self.inner.deinit();
        self.* = undefined;
    }

    /// Raw length of `clientFirst`.
    pub fn clientFirstLen(self: *const ScramClient) usize {
        return "n,,".len + self.inner.clientFirstBare().len;
    }

    /// client-first-message: `n,,n=<user>,r=<nonce>` (raw, before base64).
    pub fn clientFirst(self: *const ScramClient, out: []u8) AuthError![]const u8 {
        return self.inner.clientFirst(out) catch |e| scramError(e);
    }

    /// Raw length of `clientFinal`'s output for a server-first with a combined
    /// nonce of `combined_nonce_len` octets.
    pub fn clientFinalLen(combined_nonce_len: usize) usize {
        return "c=biws,r=".len + combined_nonce_len + ",p=".len + b64.Encoder.calcSize(32);
    }

    /// Parse the server-first-message, derive the keys and write the
    /// client-final-message `c=biws,r=<nonce>,p=<proof>` (raw) to `out`. Refuses
    /// a nonce that does not extend ours, a malformed message, a salt that is
    /// not base64 or longer than `scram_max_salt_len`, and an iteration count
    /// outside `scram_min_iterations..scram_max_iterations` — all before any
    /// key derivation. One call per exchange: after a failure the exchange is
    /// over.
    pub fn clientFinal(self: *ScramClient, out: []u8, server_first: []const u8, password: []const u8) (AuthError || std.mem.Allocator.Error)![]const u8 {
        const pw = sasl.saslprep.prepare(self.gpa, password, .stored) catch |e| return saslprepError(e);
        defer sasl.saslprep.free(self.gpa, pw);
        return self.inner.clientFinal(server_first, pw, scram_limits, out) catch |e| scramError(e);
    }

    /// Check the server-final-message. Anything but a correct `v=` is an error;
    /// the comparison is constant time. `server_final` may carry trailing
    /// `,extension` attributes (ignored). Once per exchange.
    pub fn verifyServerFinal(self: *ScramClient, server_final: []const u8) AuthError!void {
        return self.inner.verifyServerFinal(server_final) catch |e| scramError(e);
    }

    /// Whether `verifyServerFinal` accepted the server's signature.
    pub fn verified(self: *const ScramClient) bool {
        return self.inner.verified();
    }
};

// ── tests ──────────────────────────────────────────────────────────────────

const rfc7677_nonce = "rOprNGfwEbeRWgbNEkqO";
const rfc7677_server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const rfc7677_client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const rfc7677_server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

test "SCRAM-SHA-256: RFC 7677 §3 exchange, byte for byte" {
    var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc.deinit();
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("n,,n=user,r=rOprNGfwEbeRWgbNEkqO", try sc.clientFirst(&buf));
    const fin = try sc.clientFinal(&buf, rfc7677_server_first, "pencil");
    try testing.expectEqualStrings(rfc7677_client_final, fin);
    try testing.expect(!sc.verified());
    try sc.verifyServerFinal(rfc7677_server_final);
    try testing.expect(sc.verified());
    // trailing extension attributes are ignored
    var sc2 = try afterFinal("pencil");
    defer sc2.deinit();
    try sc2.verifyServerFinal(rfc7677_server_final ++ ",x=1");
}

/// A client that has sent its client-final for the RFC 7677 exchange.
fn afterFinal(password: []const u8) !ScramClient {
    var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    errdefer sc.deinit();
    var buf: [256]u8 = undefined;
    _ = try sc.clientFinal(&buf, rfc7677_server_first, password);
    return sc;
}

test "SCRAM-SHA-256: a wrong or missing server signature fails" {
    {
        // before clientFinal there is nothing to compare with
        var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
        defer sc.deinit();
        try testing.expectError(error.UnexpectedChallenge, sc.verifyServerFinal(rfc7677_server_final));
    }
    // one flipped character, an error attribute, an empty answer: a mismatch;
    // a short signature or one that is not base64: malformed
    const cases = [_]struct { sf: []const u8, err: AuthError }{
        .{ .sf = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95H4=", .err = error.ServerSignatureMismatch },
        .{ .sf = "e=invalid-proof", .err = error.ServerSignatureMismatch },
        .{ .sf = "", .err = error.MalformedChallenge },
        .{ .sf = "v=AAAA", .err = error.MalformedChallenge },
        .{ .sf = "v=!!!", .err = error.MalformedChallenge },
    };
    for (cases) |c| {
        var sc = try afterFinal("pencil");
        defer sc.deinit();
        try testing.expectError(c.err, sc.verifyServerFinal(c.sf));
        try testing.expect(!sc.verified());
        // the exchange is over: even the right signature is refused now
        try testing.expectError(error.UnexpectedChallenge, sc.verifyServerFinal(rfc7677_server_final));
    }
    // the wrong password derives a different signature too
    var sc2 = try afterFinal("wrong");
    defer sc2.deinit();
    try testing.expectError(error.ServerSignatureMismatch, sc2.verifyServerFinal(rfc7677_server_final));
}

test "SCRAM-SHA-256: server-first is validated before any key is derived" {
    var buf: [256]u8 = undefined;
    const cases = [_]struct { sf: []const u8, err: AuthError }{
        // a nonce that does not start with ours, one shorter than ours
        .{ .sf = "r=XXXXXXXXXXXXXXXXXXXXserver,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", .err = error.UnexpectedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEk,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", .err = error.UnexpectedChallenge },
        // a mandatory extension; missing / reordered attributes
        .{ .sf = "m=ext,r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", .err = error.UnexpectedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==", .err = error.MalformedChallenge },
        .{ .sf = "s=W22ZaJ0SNY7soEsUEjb6gQ==,r=rOprNGfwEbeRWgbNEkqOx,i=4096", .err = error.MalformedChallenge },
        .{ .sf = "", .err = error.MalformedChallenge },
        // iteration count: one past each bound, overflow
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4095", .err = error.ScramIterationsOutOfRange },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=600001", .err = error.ScramIterationsOutOfRange },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=99999999999", .err = error.ScramIterationsOutOfRange },
        // not a posit-number (RFC 5802 §7): zero, a leading zero, junk, a sign, empty
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0", .err = error.MalformedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0000004096", .err = error.MalformedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096x", .err = error.MalformedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=-4096", .err = error.MalformedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=", .err = error.MalformedChallenge },
        // salt: not base64, empty
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=!!!!,i=4096", .err = error.MalformedChallenge },
        .{ .sf = "r=rOprNGfwEbeRWgbNEkqOx,s=,i=4096", .err = error.MalformedChallenge },
    };
    for (cases) |c| {
        var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
        defer sc.deinit();
        try testing.expectError(c.err, sc.clientFinal(&buf, c.sf, "pencil"));
        // nothing to verify against: the exchange is over
        try testing.expectError(error.UnexpectedChallenge, sc.verifyServerFinal(rfc7677_server_final));
    }
    var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc.deinit();
    var tiny: [10]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, sc.clientFinal(&tiny, rfc7677_server_first, "pencil"));
}

test "SCRAM-SHA-256: SASLprep, so an equivalent password derives the same proof" {
    var buf: [256]u8 = undefined;
    var want: [256]u8 = undefined;
    // RFC 4013: U+2168 ROMAN NUMERAL NINE is "IX" after NFKC, and a SOFT
    // HYPHEN maps to nothing.
    var sc0 = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc0.deinit();
    const w = try sc0.clientFinal(&want, rfc7677_server_first, "pencil IX");
    for ([_][]const u8{ "pencil \u{2168}", "pen\u{00AD}cil I\u{00AD}X" }) |pw| {
        var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
        defer sc.deinit();
        try testing.expectEqualStrings(w, try sc.clientFinal(&buf, rfc7677_server_first, pw));
    }
    // a non-ASCII password SASLprep keeps is used as it is
    var sc1 = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc1.deinit();
    _ = try sc1.clientFinal(&buf, rfc7677_server_first, "p\u{00e9}ncil");
    // the user name is prepared too (as a query string), then escaped
    var u = try ScramClient.init(testing.allocator, "us\u{00AD}er\u{2168}", rfc7677_nonce);
    defer u.deinit();
    try testing.expectEqualStrings("n,,n=userIX,r=rOprNGfwEbeRWgbNEkqO", try u.clientFirst(&buf));
}

test "SCRAM-SHA-256: credentials SASLprep refuses, bad nonces, escaping" {
    var buf: [256]u8 = undefined;
    // control characters (prohibited output), an unassigned code point in the
    // password (a stored string), the bidi rule, not UTF-8
    for ([_][]const u8{ "pen\x00cil", "pen\ncil", "pen\x7fcil", "x\u{0221}", "\u{0627}1", "p\xffncil" }) |pw| {
        var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
        defer sc.deinit();
        try testing.expectError(error.InvalidCredential, sc.clientFinal(&buf, rfc7677_server_first, pw));
    }
    try testing.expectError(error.InvalidCredential, ScramClient.init(testing.allocator, "us\x07er", rfc7677_nonce));
    try testing.expectError(error.InvalidCredential, ScramClient.init(testing.allocator, "us\xc3er", rfc7677_nonce));
    // an unassigned code point is allowed in the user name (a query string)
    var q = try ScramClient.init(testing.allocator, "x\u{0221}", rfc7677_nonce);
    q.deinit();
    // bad nonces and a name that needs RFC 5802 escaping
    try testing.expectError(error.InvalidCredential, ScramClient.init(testing.allocator, "u", ""));
    try testing.expectError(error.InvalidCredential, ScramClient.init(testing.allocator, "u", "a,b"));
    try testing.expectError(error.InvalidCredential, ScramClient.init(testing.allocator, "u", "a b"));
    var esc = try ScramClient.init(testing.allocator, "a,b=c", "nonce");
    defer esc.deinit();
    try testing.expectEqualStrings("n,,n=a=2Cb=3Dc,r=nonce", try esc.clientFirst(&buf));
    var small: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, esc.clientFirst(&small));
    // allocation failures are reported, never a half-prepared credential
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, ScramClient.init(fa.allocator(), "user", rfc7677_nonce));
}

test "RFC 4616 §4 worked example" {
    // The RFC's own example: authzid empty, authcid "tim", passwd "tanstaaftanstaaf".
    var buf: [128]u8 = undefined;
    const r = try plainResponse(&buf, "", "tim", "tanstaaftanstaaf");
    try testing.expectEqualStrings("AHRpbQB0YW5zdGFhZnRhbnN0YWFm", r);

    // ...and it really is NUL "tim" NUL "tanstaaftanstaaf".
    var dec: [128]u8 = undefined;
    const back = try decodeChallenge(&dec, r);
    try testing.expectEqualSlices(u8, "\x00tim\x00tanstaaftanstaaf", back);
}

test "RFC 4954 §4 AUTH PLAIN example" {
    // The RFC's example is base64("\0test\0tEsTiNg") = "AHRlc3QAdEVzVGlOZw==".
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("AHRlc3QAdEVzVGlOZw==", try plainResponse(&buf, "", "test", "tEsTiNg"));
}

test "PLAIN with a non-empty authorization identity" {
    var buf: [128]u8 = undefined;
    const r = try plainResponse(&buf, "admin", "tim", "pw");
    var dec: [128]u8 = undefined;
    try testing.expectEqualSlices(u8, "admin\x00tim\x00pw", try decodeChallenge(&dec, r));
}

test "LOGIN challenges are the literal base64 the servers send" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, "Username:", try decodeChallenge(&buf, login_username_challenge));
    try testing.expectEqualSlices(u8, "Password:", try decodeChallenge(&buf, login_password_challenge));
    try testing.expectEqual(LoginStep.username, classifyLoginChallenge(login_username_challenge));
    try testing.expectEqual(LoginStep.password, classifyLoginChallenge(login_password_challenge));
    // A server that sends something else is not fatal — the order rules.
    try testing.expectEqual(LoginStep.unknown, classifyLoginChallenge("Zm9v"));
    try testing.expectEqual(LoginStep.unknown, classifyLoginChallenge("not base64!!"));

    try testing.expectEqualStrings("dXNlckBleGFtcGxlLmNvbQ==", try loginResponse(&buf, "user@example.com"));
    try testing.expectEqualStrings("c2VjcmV0", try loginResponse(&buf, "secret"));
}

test "XOAUTH2 initial response" {
    var buf: [256]u8 = undefined;
    var scratch: [256]u8 = undefined;
    // Fixed vector, base64 computed independently.
    const r = try xoauth2Response(&buf, &scratch, "someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg");
    var dec: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, "user=someuser@example.com\x01auth=Bearer ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg\x01\x01", try decodeChallenge(&dec, r));
    try testing.expectEqualStrings(
        "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ==",
        r,
    );
    // The scratch plaintext is wiped.
    for (scratch[0..xoauth2RawLen("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg")]) |c| try testing.expectEqual(@as(u8, 0), c);
}

test "OAUTHBEARER initial response, RFC 7628 §4.1 shape" {
    var buf: [256]u8 = undefined;
    var scratch: [256]u8 = undefined;
    const r = try oauthbearerResponse(&buf, &scratch, "user@example.com", "vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg==");
    var dec: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, "n,a=user@example.com,\x01auth=Bearer vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg==\x01\x01", try decodeChallenge(&dec, r));
    for (scratch[0..oauthbearerRawLen("user@example.com", "vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg==")]) |c| try testing.expectEqual(@as(u8, 0), c);

    // Empty user: no a= part. ',' and '=' in the user are GS2-escaped.
    const r2 = try oauthbearerResponse(&buf, &scratch, "", "tok");
    try testing.expectEqualSlices(u8, "n,,\x01auth=Bearer tok\x01\x01", try decodeChallenge(&dec, r2));
    const r3 = try oauthbearerResponse(&buf, &scratch, "a,b=c", "tok");
    try testing.expectEqualSlices(u8, "n,a=a=2Cb=3Dc,\x01auth=Bearer tok\x01\x01", try decodeChallenge(&dec, r3));
    try testing.expectEqualSlices(u8, "\x01", try decodeChallenge(&dec, oauthbearer_error_ack));
}

test "OAuth responses refuse forged fields and small buffers" {
    var buf: [256]u8 = undefined;
    var scratch: [256]u8 = undefined;
    const fns = .{ xoauth2Response, oauthbearerResponse };
    inline for (fns) |f| {
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u\x01auth=Bearer x", "tok"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u\r\nQUIT", "tok"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u\x00", "tok"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u", ""));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u", "to ken"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u", "tok\x01\x01"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u", "tok\r\n"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u", "tok\x7f"));
        try testing.expectError(error.InvalidCredential, f(&buf, &scratch, "u", "tok\xc3\xa9"));
        _ = try f(&buf, &scratch, "u", "!~"); // the 0x21 and 0x7e edges
        var small: [8]u8 = undefined;
        try testing.expectError(error.NoSpaceLeft, f(&small, &scratch, "user", "token"));
        var tiny_scratch: [8]u8 = undefined;
        try testing.expectError(error.NoSpaceLeft, f(&buf, &tiny_scratch, "user", "token"));
    }
}

test "credentials that would forge a separator or a command line are refused" {
    var buf: [128]u8 = undefined;
    try testing.expectError(error.InvalidCredential, plainResponse(&buf, "", "ti\x00m", "pw"));
    try testing.expectError(error.InvalidCredential, plainResponse(&buf, "", "tim", "pw\x00extra"));
    try testing.expectError(error.InvalidCredential, plainResponse(&buf, "", "tim", "pw\r\nQUIT"));
    try testing.expectError(error.InvalidCredential, plainResponse(&buf, "a\nb", "tim", "pw"));
    try testing.expectError(error.InvalidCredential, loginResponse(&buf, "user\r\nMAIL FROM:<x@example.com>"));
}

test "buffers that are too small are an error, never a truncation" {
    var small: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, plainResponse(&small, "", "tim", "tanstaaftanstaaf"));
    try testing.expectError(error.NoSpaceLeft, loginResponse(&small, "a-long-username"));
    var out: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, decodeChallenge(&out, "dXNlckBleGFtcGxlLmNvbQ=="));
}

test "a malformed base64 challenge is a typed error" {
    var buf: [64]u8 = undefined;
    try testing.expectError(error.MalformedChallenge, decodeChallenge(&buf, "!!!!"));
    try testing.expectError(error.MalformedChallenge, decodeChallenge(&buf, "AAAAA"));
    try testing.expectEqualSlices(u8, "", try decodeChallenge(&buf, ""));
    try testing.expectEqualSlices(u8, "", try decodeChallenge(&buf, "  "));
}

/// `testkit.fuzz.seed`, aliased so the corpus below reads as the strings it is.
/// A corpus entry is not the frame: `Smith.slice` reads a little-endian `u32`
/// length first, so a raw string would arrive minus its own first four octets.
/// `testkit/src/fuzz.zig` carries the other two hazards.
const seed = @import("testkit").fuzz.seed;

/// Credentials and challenges, in the format `Smith.slice` reads. The harness
/// hands each one to all four entry points, so one string plays both roles.
///
/// The two RFC worked examples, both LOGIN challenges verbatim, the three
/// base64 shapes `decodeChallenge` refuses, and the two credential shapes
/// `checkCredential` refuses. Valid base64 is a structured alphabet with a
/// length that must be a multiple of four: uniform random octets of a random
/// length clear both conditions essentially never, so before this the harness
/// exercised `MalformedChallenge` and nothing beyond it -- and, with the
/// collapsed draw, not even that.
const auth_seeds = [_][]const u8{
    seed("AHRpbQB0YW5zdGFhZnRhbnN0YWFm"), // RFC 4616 §4's own PLAIN response
    seed("AHRlc3QAdEVzVGlOZw=="), // RFC 4954 §4's AUTH PLAIN example
    seed("VXNlcm5hbWU6"), // the LOGIN "Username:" challenge
    seed("UGFzc3dvcmQ6"), // the LOGIN "Password:" challenge
    seed("dXNlckBleGFtcGxlLmNvbQ=="), // base64("user@example.com")
    seed("Zm9v"), // valid base64 that classifies as neither step
    seed("tanstaaftanstaaf"), // a plain password, and NOT valid base64
    seed("tim"), // a three-octet credential
    seed("not base64!!"), // MalformedChallenge: characters outside the alphabet
    seed("!!!!"), // MalformedChallenge: right length, wrong alphabet
    seed("AAAAA"), // MalformedChallenge: a length that is not a multiple of 4
    seed("  "), // whitespace only: trimmed to empty, which is legal
    seed("ti\x00m"), // InvalidCredential: a NUL would forge the RFC 4616 separator
    seed("pw\r\nQUIT"), // InvalidCredential: a CRLF would forge a command line
    seed(strRepeat("A", 200)), // exactly the harness buffer: over the PLAIN output cap
};

test "fuzz: arbitrary challenges and credentials never crash" {
    try testing.fuzz({}, fuzzAuth, .{ .corpus = &auth_seeds });
}

fn fuzzAuth(_: void, smith: *std.testing.Smith) !void {
    var raw: [200]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(raw.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and all four entry points were called with
    // an empty string, with the seed sitting unread in `raw`.
    const len = smith.slice(&raw);
    const s = raw[0..len];
    var buf: [512]u8 = undefined;
    _ = plainResponse(&buf, "", s, s) catch {};
    _ = loginResponse(&buf, s) catch {};
    _ = decodeChallenge(&buf, s) catch {};
    _ = classifyLoginChallenge(s);
}

test "corpus: every auth seed reaches all four entry points, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment. A seed
    // longer than the harness's buffer reads back EMPTY (`Smith.slice` falls
    // back to the range minimum), which is silent everywhere else.
    //
    // ⚠ One "accepted" number would be misleading here: `decodeChallenge("")`
    // is legal by design, so an empty draw already "succeeds" at one of the
    // four entry points -- which is precisely why the collapsed harness looked
    // healthy. Three counts are pinned instead, one per behaviour that a real
    // string is needed to reach: a credential the encoder accepts, a challenge
    // the decoder accepts, and a challenge that classifies as a known LOGIN
    // step.
    var nonempty: usize = 0;
    var credential_ok: usize = 0;
    var challenge_ok: usize = 0;
    var classified: usize = 0;
    for (auth_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [200]u8 = undefined;
        const len = smith.slice(&raw);
        if (len != 0) nonempty += 1;
        const s = raw[0..len];
        var buf: [512]u8 = undefined;
        if (plainResponse(&buf, "", s, s)) |_| {
            credential_ok += 1;
        } else |_| {}
        if (decodeChallenge(&buf, s)) |_| {
            challenge_ok += 1;
        } else |_| {}
        if (classifyLoginChallenge(s) != .unknown) classified += 1;
    }
    try testing.expectEqual(auth_seeds.len, nonempty);
    // Measured: 0 of 15 seeds non-empty before the draw was fixed,
    // 15 of 15 after.
    try testing.expectEqual(@as(usize, 12), credential_ok);
    try testing.expectEqual(@as(usize, 9), challenge_ok);
    // 3 = the two LOGIN challenges plus the PLAIN response, whose decoded
    // "\x00test\x00tEsTiNg" contains "test" and so reads as a username prompt.
    try testing.expectEqual(@as(usize, 3), classified);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "exact-fit buffers and ceilings are accepted, one past is refused" {
    var big: [2048]u8 = undefined;
    // PLAIN: a buffer of exactly the encoded size is enough.
    const want = encodedLen(1 + 3 + 1 + 16);
    try testing.expectEqual(want, (try plainResponse(big[0..want], "", "tim", "tanstaaftanstaaf")).len);
    // The staging buffer is 1024 octets: a 1024-octet raw form fits, 1025 does not.
    var pw: [1022]u8 = undefined;
    @memset(&pw, 'p');
    try testing.expectEqual(encodedLen(1024), (try plainResponse(&big, "", "a", pw[0..1021])).len);
    try testing.expectError(error.NoSpaceLeft, plainResponse(&big, "", "a", pw[0..1022]));
    // LOGIN and challenge decoding: the exact size.
    try testing.expectEqualStrings("c2VjcmV0", try loginResponse(big[0..encodedLen(6)], "secret"));
    try testing.expectEqualStrings("user", try decodeChallenge(big[0..4], "dXNlcg=="));
    // A challenge that decodes to exactly "user" / "pass" is classified (the
    // needle is as long as the haystack).
    try testing.expectEqual(LoginStep.username, classifyLoginChallenge("VXNlcg=="));
    try testing.expectEqual(LoginStep.password, classifyLoginChallenge("cGFzcw=="));
}

test "SCRAM-SHA-256: exact-fit buffers, wide counts, nonce and salt edges are accepted" {
    var buf: [512]u8 = undefined;
    // client-first into a buffer of exactly its length
    var sc0 = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc0.deinit();
    const first = try sc0.clientFirst(&buf);
    var exact: [64]u8 = undefined;
    try testing.expectEqualStrings(first, try sc0.clientFirst(exact[0..first.len]));

    // client-final into a buffer of exactly its length
    var sc1 = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc1.deinit();
    try testing.expectEqualStrings(rfc7677_client_final, try sc1.clientFinal(buf[0..rfc7677_client_final.len], rfc7677_server_first, "pencil"));

    // the first and the last printable nonce octets ('!' and '~') are legal
    var sc3 = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc3.deinit();
    _ = try sc3.clientFinal(&buf, "r=rOprNGfwEbeRWgbNEkqO!~,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "pencil");

    // a salt of exactly scram_max_salt_len octets is accepted, one more is not
    var salt: [scram_max_salt_len + 3]u8 = @splat(7);
    var enc: [400]u8 = undefined;
    const gpa = testing.allocator;
    const ok_salt = b64.Encoder.encode(&enc, salt[0..scram_max_salt_len]);
    const sf_ok = try gpa.print("r=rOprNGfwEbeRWgbNEkqOx,s={s},i=4096", .{ok_salt});
    defer gpa.free(sf_ok);
    var sc4 = try ScramClient.init(gpa, "user", rfc7677_nonce);
    defer sc4.deinit();
    _ = try sc4.clientFinal(&buf, sf_ok, "pencil");
    const big_salt = b64.Encoder.encode(&enc, salt[0 .. scram_max_salt_len + 1]);
    const sf_big = try gpa.print("r=rOprNGfwEbeRWgbNEkqOx,s={s},i=4096", .{big_salt});
    defer gpa.free(sf_big);
    var sc5 = try ScramClient.init(gpa, "user", rfc7677_nonce);
    defer sc5.deinit();
    try testing.expectError(error.MalformedChallenge, sc5.clientFinal(&buf, sf_big, "pencil"));

    // the iteration ceiling itself is accepted (PBKDF2 really runs 600000 rounds)
    var sc6 = try ScramClient.init(gpa, "user", rfc7677_nonce);
    defer sc6.deinit();
    _ = try sc6.clientFinal(&buf, "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=600000", "pencil");
}

test "mutation 2026-12-03: every credential path refuses NUL, CR and LF itself" {
    var buf: [64]u8 = undefined;
    // LOGIN has no SASL framing of its own to refuse a NUL, so the check
    // here is the only one
    for ([_][]const u8{ "a\x00b", "a\rb", "a\nb" }) |bad| {
        try testing.expectError(error.InvalidCredential, loginResponse(&buf, bad));
        // PLAIN: a CR in the authentication identity, which RFC 4616 allows
        // but an SMTP command line cannot carry
        try testing.expectError(error.InvalidCredential, plainResponse(&buf, "", bad, "pw"));
    }
    _ = try loginResponse(&buf, "ab");
}

test "mutation 2026-12-03: a challenge is trimmed of tabs as well as spaces" {
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("Username:", try decodeChallenge(&buf, "\t" ++ login_username_challenge ++ " \t"));
}

test "mutation 2026-12-03: a LOGIN keyword is found at any offset" {
    // "xuser" (eHVzZXI=) and "Your pass" put the keyword at odd offsets
    try testing.expectEqual(LoginStep.username, classifyLoginChallenge("eHVzZXI="));
    try testing.expectEqual(LoginStep.password, classifyLoginChallenge("WW91ciBwYXNz"));
}

test "mutation 2026-12-03: the SCRAM length helpers are the lengths written" {
    var sc = try ScramClient.init(testing.allocator, "user", rfc7677_nonce);
    defer sc.deinit();
    var buf: [256]u8 = undefined;
    try testing.expectEqual((try sc.clientFirst(&buf)).len, sc.clientFirstLen());
    const fin = try sc.clientFinal(&buf, rfc7677_server_first, "pencil");
    const combined = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    try testing.expectEqual(fin.len, ScramClient.clientFinalLen(combined.len));
}
