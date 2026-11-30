// SPDX-License-Identifier: MIT

//! SCRAM-SHA-256 client (RFC 5802, RFC 7677), as PostgreSQL uses it for SASL
//! authentication (protocol documentation, "SASL Authentication"). No
//! allocation and no I/O: the caller supplies the client nonce and moves the
//! messages.
//!
//!     var c = try Client.init("", nonce);         // PostgreSQL ignores the SCRAM user name
//!     send(c.clientFirst());                      // in SASLInitialResponse
//!     send(try c.clientFinal(server_first, password, limits, &buf)); // in SASLResponse
//!     try c.verifyServerFinal(server_final);      // BEFORE trusting AuthenticationOk
//!
//! A server is not trusted: its nonce must extend ours, the salt must decode,
//! the iteration count is capped (a hostile server could otherwise ask for any
//! amount of PBKDF2 work), unknown mandatory extensions are refused, and the
//! server signature is compared in constant time. Secrets (the salted
//! password, the keys) are wiped when they are no longer needed.
//!
//! Not done here: SASLprep (RFC 4013) of the password. For an ASCII password it
//! is the identity, and where it fails libpq and the server use the raw bytes,
//! so the raw password is what is hashed today (SPEC.md, Backlog).
//! Channel binding (SCRAM-SHA-256-PLUS, RFC 5802 §6) with `tls-server-end-point`
//! (RFC 5929 §4): `initBound` with the hash `tlsServerEndPoint` computes from
//! the server's certificate, as libpq does it.

const std = @import("std");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const b64 = std.base64.standard;

pub const mechanism = "SCRAM-SHA-256";
pub const mechanism_plus = "SCRAM-SHA-256-PLUS";
pub const key_len = Sha256.digest_length;

/// What the GS2 header says about channel binding (RFC 5802 §7, `gs2-cbind-flag`).
pub const Binding = union(enum) {
    /// `n`: the client does not bind (no TLS, or `channel_binding=disable`).
    none,
    /// `y`: the client could bind, but the server offered no -PLUS
    /// mechanism (a downgrade the server then detects).
    client_supports,
    /// `p=tls-server-end-point`: bound to this hash of the server's
    /// certificate (`tlsServerEndPoint`); SCRAM-SHA-256-PLUS.
    tls_server_end_point: []const u8,
};

/// The longest `tls-server-end-point` hash (SHA-512).
pub const max_cbind_len = 64;
const max_gs2_len = "p=tls-server-end-point,,".len;

pub const Error = error{
    /// The server's message does not have the shape RFC 5802 requires.
    MalformedServerMessage,
    /// The server's nonce does not extend the client's.
    NonceMismatch,
    /// The server asked for more iterations than `Limits.max_iterations`, or none.
    IterationCountRefused,
    /// The server sent an error attribute (`e=`) instead of its signature.
    ServerRejected,
    /// The server's signature is not the one the password implies: the server
    /// does not know the password (or a man in the middle answered).
    ServerSignatureMismatch,
    /// A message out of order, or a field over this client's fixed buffers.
    InvalidState,
    /// `out` too small for the client-final message.
    NoSpaceLeft,
};

pub const Limits = struct {
    /// The largest PBKDF2 iteration count accepted. PostgreSQL's default is
    /// 4096; libpq accepts any count. Capped here because the server chooses it.
    max_iterations: u32 = 1_000_000,
};

const max_nonce_len = 64;
const max_bare_len = 512;
const max_server_first_len = 1024;
const max_salt_len = 128;

pub const Client = struct {
    bare_buf: [max_bare_len]u8 = undefined,
    bare_len: usize = 0,
    /// The GS2 header, then the channel-binding data: `c=` is their base64.
    cbind_buf: [max_gs2_len + max_cbind_len]u8 = undefined,
    gs2_len: usize = 0,
    cbind_len: usize = 0,
    nonce_len: usize = 0,
    server_signature: [key_len]u8 = undefined,
    state: enum { first_sent, final_sent, verified, failed } = .first_sent,

    /// `user` is escaped as RFC 5802 requires (`=` → `=3D`, `,` → `=2C`).
    /// `nonce` must be printable ASCII without `,` (RFC 5802 §5.1);
    /// `nonceFromRandom` makes one.
    pub fn init(user: []const u8, nonce: []const u8) Error!Client {
        return initBound(user, nonce, .none);
    }

    /// `init`, with the GS2 header `binding` says.
    pub fn initBound(user: []const u8, nonce: []const u8, binding: Binding) Error!Client {
        if (nonce.len == 0 or nonce.len > max_nonce_len) return error.InvalidState;
        for (nonce) |ch| if (ch < 0x21 or ch > 0x7e or ch == ',') return error.InvalidState;
        var c: Client = .{};
        var w: std.Io.Writer = .fixed(&c.bare_buf);
        w.writeAll("n=") catch return error.InvalidState;
        for (user) |ch| switch (ch) {
            '=' => w.writeAll("=3D") catch return error.InvalidState,
            ',' => w.writeAll("=2C") catch return error.InvalidState,
            else => w.writeByte(ch) catch return error.InvalidState,
        };
        w.writeAll(",r=") catch return error.InvalidState;
        w.writeAll(nonce) catch return error.InvalidState;
        c.bare_len = w.buffered().len;
        c.nonce_len = nonce.len;
        const header: []const u8, const data: []const u8 = switch (binding) {
            .none => .{ "n,,", "" },
            .client_supports => .{ "y,,", "" },
            .tls_server_end_point => |h| .{ "p=tls-server-end-point,,", h },
        };
        if (data.len > max_cbind_len or (binding == .tls_server_end_point and data.len == 0)) return error.InvalidState;
        @memcpy(c.cbind_buf[0..header.len], header);
        @memcpy(c.cbind_buf[header.len..][0..data.len], data);
        c.gs2_len = header.len;
        c.cbind_len = header.len + data.len;
        return c;
    }

    /// Whether this exchange binds to the TLS channel (SCRAM-SHA-256-PLUS).
    pub fn channelBound(c: *const Client) bool {
        return c.cbind_buf[0] == 'p';
    }

    /// The client-first-message without its GS2 header ("n=…,r=…").
    pub fn clientFirstBare(c: *const Client) []const u8 {
        return c.bare_buf[0..c.bare_len];
    }

    /// The whole client-first-message, for SASLInitialResponse. Writes into
    /// `out` (at least `max_gs2_len + max_bare_len` bytes suffice).
    pub fn clientFirst(c: *const Client, out: []u8) Error![]const u8 {
        const total = c.gs2_len + c.bare_len;
        if (out.len < total) return error.NoSpaceLeft;
        @memcpy(out[0..c.gs2_len], c.cbind_buf[0..c.gs2_len]);
        @memcpy(out[c.gs2_len..total], c.clientFirstBare());
        return out[0..total];
    }

    fn clientNonce(c: *const Client) []const u8 {
        return c.bare_buf[c.bare_len - c.nonce_len .. c.bare_len];
    }

    /// Takes the server-first-message, derives the keys and writes the
    /// client-final-message (with its proof) into `out`.
    pub fn clientFinal(c: *Client, server_first: []const u8, password: []const u8, limits: Limits, out: []u8) Error![]const u8 {
        if (c.state != .first_sent) return error.InvalidState;
        c.state = .failed; // until this succeeds
        if (server_first.len > max_server_first_len) return error.MalformedServerMessage;

        // r=<nonce>,s=<salt>,i=<count>[,extensions] — in this order (RFC 5802 §7).
        var it = std.mem.splitScalar(u8, server_first, ',');
        const first = it.next() orelse return error.MalformedServerMessage;
        // A leading m= is a mandatory extension we do not know (§5.1).
        if (std.mem.startsWith(u8, first, "m=")) return error.MalformedServerMessage;
        const nonce = try attr(first, 'r');
        const salt_b64 = try attr(it.next() orelse return error.MalformedServerMessage, 's');
        const iter_str = try attr(it.next() orelse return error.MalformedServerMessage, 'i');
        // Anything after must be an optional extension: a letter, '=', a value.
        while (it.next()) |ext| {
            if (ext.len < 2 or ext[1] != '=' or !std.ascii.isAlphabetic(ext[0])) return error.MalformedServerMessage;
        }

        const ours = c.clientNonce();
        if (nonce.len <= ours.len or !std.mem.startsWith(u8, nonce, ours)) return error.NonceMismatch;
        for (nonce) |ch| if (ch < 0x21 or ch > 0x7e or ch == ',') return error.MalformedServerMessage;

        var salt_buf: [max_salt_len]u8 = undefined;
        const salt_len = b64.Decoder.calcSizeForSlice(salt_b64) catch return error.MalformedServerMessage;
        if (salt_len == 0 or salt_len > salt_buf.len) return error.MalformedServerMessage;
        b64.Decoder.decode(salt_buf[0..salt_len], salt_b64) catch return error.MalformedServerMessage;

        if (iter_str.len == 0 or iter_str[0] == '+' or iter_str[0] == '-') return error.MalformedServerMessage;
        const iterations = std.fmt.parseInt(u32, iter_str, 10) catch return error.IterationCountRefused;
        if (iterations == 0 or iterations > limits.max_iterations) return error.IterationCountRefused;

        // The client-final-message without its proof.
        var w: std.Io.Writer = .fixed(out);
        var cbind_b64: [b64.Encoder.calcSize(max_gs2_len + max_cbind_len)]u8 = undefined;
        w.writeAll("c=") catch return error.NoSpaceLeft;
        w.writeAll(b64.Encoder.encode(&cbind_b64, c.cbind_buf[0..c.cbind_len])) catch return error.NoSpaceLeft;
        w.writeAll(",r=") catch return error.NoSpaceLeft;
        w.writeAll(nonce) catch return error.NoSpaceLeft;
        const without_proof = w.buffered();

        var salted: [key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &salted);
        std.crypto.pwhash.pbkdf2(&salted, password, salt_buf[0..salt_len], iterations, Hmac) catch return error.IterationCountRefused;

        var client_key: [key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &client_key);
        Hmac.create(&client_key, "Client Key", &salted);
        var stored_key: [key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &stored_key);
        Sha256.hash(&client_key, &stored_key, .{});
        var server_key: [key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &server_key);
        Hmac.create(&server_key, "Server Key", &salted);

        // AuthMessage = client-first-bare "," server-first "," client-final-without-proof
        var client_signature: [key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &client_signature);
        authMac(&client_signature, &stored_key, c.clientFirstBare(), server_first, without_proof);
        authMac(&c.server_signature, &server_key, c.clientFirstBare(), server_first, without_proof);

        var proof: [key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &proof);
        for (&proof, client_key, client_signature) |*p, k, s| p.* = k ^ s;
        var proof_b64: [b64.Encoder.calcSize(key_len)]u8 = undefined;
        // The proof goes on the wire: declassified for ctgrind before the
        // table-driven base64 indexes by it (a no-op without `-fvalgrind`).
        std.valgrind.memcheck.makeMemDefined(&proof);
        w.writeAll(",p=") catch return error.NoSpaceLeft;
        w.writeAll(b64.Encoder.encode(&proof_b64, &proof)) catch return error.NoSpaceLeft;

        c.state = .final_sent;
        return w.buffered();
    }

    /// Checks the server-final-message. Until this returns, an
    /// AuthenticationOk proves nothing about the server.
    pub fn verifyServerFinal(c: *Client, server_final: []const u8) Error!void {
        if (c.state != .final_sent) return error.InvalidState;
        c.state = .failed;
        if (std.mem.startsWith(u8, server_final, "e=")) return error.ServerRejected;
        var it = std.mem.splitScalar(u8, server_final, ',');
        const v = try attr(it.next() orelse return error.MalformedServerMessage, 'v');
        while (it.next()) |ext| {
            if (ext.len < 2 or ext[1] != '=' or !std.ascii.isAlphabetic(ext[0])) return error.MalformedServerMessage;
        }
        var got: [key_len]u8 = undefined;
        const n = b64.Decoder.calcSizeForSlice(v) catch return error.MalformedServerMessage;
        if (n != key_len) return error.MalformedServerMessage;
        b64.Decoder.decode(&got, v) catch return error.MalformedServerMessage;
        var same = std.crypto.timing_safe.eql([key_len]u8, got, c.server_signature);
        // The verdict is this call's public answer: declassified for ctgrind
        // before the branch on it (a no-op without `-fvalgrind`).
        std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&same));
        if (!same) return error.ServerSignatureMismatch;
        c.state = .verified;
    }

    pub fn verified(c: *const Client) bool {
        return c.state == .verified;
    }

    pub fn deinit(c: *Client) void {
        std.crypto.secureZero(u8, &c.server_signature);
        c.* = undefined;
    }
};

pub const EndPointError = error{
    /// Not a certificate's outer structure.
    MalformedCertificate,
    /// A signature algorithm with no single hash: Ed25519, Ed448, RSASSA-PSS
    /// (whose hash sits in its parameters) or an unknown one. libpq cannot
    /// bind to such a certificate either.
    UnsupportedSignatureAlgorithm,
};

/// RFC 5929 §4.1's `tls-server-end-point`: the certificate hashed with the
/// hash of its own signature algorithm, SHA-256 for MD5 and SHA-1 (libpq's
/// rule, after X509_get_signature_info).
pub fn tlsServerEndPoint(cert_der: []const u8, out: *[max_cbind_len]u8) EndPointError![]const u8 {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE { OID, ... }, ... }
    const cert = try tlv(cert_der, 0);
    if (cert.tag != 0x30 or cert.end != cert_der.len) return error.MalformedCertificate;
    const tbs = try tlv(cert_der, cert.start);
    const alg = try tlv(cert_der, tbs.end);
    if (alg.tag != 0x30 or alg.end > cert.end) return error.MalformedCertificate;
    const oid = try tlv(cert_der, alg.start);
    if (oid.tag != 0x06 or oid.end > alg.end) return error.MalformedCertificate;
    const id = cert_der[oid.start..oid.end];
    const rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01";
    const ecdsa = "\x2a\x86\x48\xce\x3d\x04";
    const Hash = enum { sha224, sha256, sha384, sha512 };
    const hash: Hash = if (std.mem.eql(u8, id, rsa ++ "\x04") or std.mem.eql(u8, id, rsa ++ "\x05") or
        std.mem.eql(u8, id, ecdsa ++ "\x01") or std.mem.eql(u8, id, "\x2a\x86\x48\xce\x38\x04\x03"))
        .sha256 // md5/sha1 with RSA, ecdsa-with-SHA1, dsa-with-SHA1
    else if (std.mem.eql(u8, id, rsa ++ "\x0e") or std.mem.eql(u8, id, ecdsa ++ "\x03\x01"))
        .sha224
    else if (std.mem.eql(u8, id, rsa ++ "\x0b") or std.mem.eql(u8, id, ecdsa ++ "\x03\x02"))
        .sha256
    else if (std.mem.eql(u8, id, rsa ++ "\x0c") or std.mem.eql(u8, id, ecdsa ++ "\x03\x03"))
        .sha384
    else if (std.mem.eql(u8, id, rsa ++ "\x0d") or std.mem.eql(u8, id, ecdsa ++ "\x03\x04"))
        .sha512
    else
        return error.UnsupportedSignatureAlgorithm;
    const sha2 = std.crypto.hash.sha2;
    switch (hash) {
        inline else => |h| {
            const H = switch (h) {
                .sha224 => sha2.Sha224,
                .sha256 => sha2.Sha256,
                .sha384 => sha2.Sha384,
                .sha512 => sha2.Sha512,
            };
            H.hash(cert_der, out[0..H.digest_length], .{});
            return out[0..H.digest_length];
        },
    }
}

/// One DER TLV at `at`: its tag, and where its content starts and ends,
/// every bound checked (std's `der.Element.parse` indexes past the end of a
/// short input).
fn tlv(bytes: []const u8, at: usize) EndPointError!struct { tag: u8, start: usize, end: usize } {
    if (at + 2 > bytes.len) return error.MalformedCertificate;
    const tag = bytes[at];
    const first = bytes[at + 1];
    var start = at + 2;
    var len: usize = first;
    if (first & 0x80 != 0) {
        const n = first & 0x7f;
        if (n == 0 or n > 4 or start + n > bytes.len) return error.MalformedCertificate;
        len = 0;
        for (bytes[start..][0..n]) |b| len = len << 8 | b;
        start += n;
    }
    if (len > bytes.len - start) return error.MalformedCertificate;
    return .{ .tag = tag, .start = start, .end = start + len };
}

/// 18 random bytes as base64 (24 characters), the length libpq uses.
pub const nonce_raw_len = 18;
pub const nonce_len = b64.Encoder.calcSize(nonce_raw_len);

pub fn nonceFromRandom(raw: *const [nonce_raw_len]u8, out: *[nonce_len]u8) []const u8 {
    return b64.Encoder.encode(out, raw);
}

fn attr(field: []const u8, name: u8) Error![]const u8 {
    if (field.len < 2 or field[0] != name or field[1] != '=') return error.MalformedServerMessage;
    return field[2..];
}

fn authMac(out: *[key_len]u8, key: *const [key_len]u8, bare: []const u8, server_first: []const u8, final_without_proof: []const u8) void {
    var h = Hmac.init(key);
    h.update(bare);
    h.update(",");
    h.update(server_first);
    h.update(",");
    h.update(final_without_proof);
    h.final(out);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// RFC 7677 §3: user "user", password "pencil".
const rfc_nonce = "rOprNGfwEbeRWgbNEkqO";
const rfc_server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const rfc_client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const rfc_server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

test "RFC 7677's SCRAM-SHA-256 example, message for message" {
    var c = try Client.init("user", rfc_nonce);
    defer c.deinit();
    var first_buf: [600]u8 = undefined;
    try testing.expectEqualStrings("n,,n=user,r=rOprNGfwEbeRWgbNEkqO", try c.clientFirst(&first_buf));
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(rfc_client_final, try c.clientFinal(rfc_server_first, "pencil", .{}, &buf));
    try testing.expect(!c.verified());
    try c.verifyServerFinal(rfc_server_final);
    try testing.expect(c.verified());
}

test "the user name is escaped, and PostgreSQL's empty user name stays empty" {
    const c = try Client.init("a=b,c", "nonce");
    try testing.expectEqualStrings("n=a=3Db=2Cc,r=nonce", c.clientFirstBare());
    const pg_style = try Client.init("", "nonce");
    try testing.expectEqualStrings("n=,r=nonce", pg_style.clientFirstBare());
}

test "a wrong password or a forged server signature is caught" {
    var buf: [256]u8 = undefined;
    {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal(rfc_server_first, "pencil!", .{}, &buf);
        // The server's real signature does not match what the wrong password implies.
        try testing.expectError(error.ServerSignatureMismatch, c.verifyServerFinal(rfc_server_final));
    }
    {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
        try testing.expectError(error.ServerSignatureMismatch, c.verifyServerFinal("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }
    {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
        try testing.expectError(error.ServerRejected, c.verifyServerFinal("e=invalid-proof"));
    }
}

test "hostile or malformed server-first messages are refused before any PBKDF2 work" {
    const cases = [_]struct { []const u8, Error }{
        .{ "r=XrOprNGfwEbeRWgbNEkqO1,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", error.NonceMismatch }, // does not start with ours
        .{ "r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", error.NonceMismatch }, // does not extend ours
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4294967295", error.IterationCountRefused },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0", error.IterationCountRefused },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=-1", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=99999999999", error.IterationCountRefused },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=not base64!,i=4096", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=,i=4096", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,i=4096,s=W22ZaJ0SNY7soEsUEjb6gQ==", error.MalformedServerMessage }, // out of order
        .{ "m=ext,r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==", error.MalformedServerMessage },
        .{ "r=rOprNGfwEbeRWgbNEkqO\x01,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", error.MalformedServerMessage },
        .{ "", error.MalformedServerMessage },
    };
    var buf: [256]u8 = undefined;
    for (cases) |case| {
        var c = try Client.init("user", rfc_nonce);
        try testing.expectError(case[1], c.clientFinal(case[0], "pencil", .{}, &buf));
        // A failed exchange cannot be continued.
        try testing.expectError(error.InvalidState, c.verifyServerFinal(rfc_server_final));
    }
    // The cap is the caller's: 4096 refused under a cap of 4095.
    var c = try Client.init("user", rfc_nonce);
    try testing.expectError(error.IterationCountRefused, c.clientFinal(rfc_server_first, "pencil", .{ .max_iterations = 4095 }, &buf));
}

test "messages out of order are refused" {
    var c = try Client.init("user", rfc_nonce);
    try testing.expectError(error.InvalidState, c.verifyServerFinal(rfc_server_final));
    var buf: [256]u8 = undefined;
    var d = try Client.init("user", rfc_nonce);
    _ = try d.clientFinal(rfc_server_first, "pencil", .{}, &buf);
    try testing.expectError(error.InvalidState, d.clientFinal(rfc_server_first, "pencil", .{}, &buf));
    try testing.expectError(error.InvalidState, Client.init("user", "has,comma"));
    try testing.expectError(error.InvalidState, Client.init("user", ""));
}

test "a random nonce is 24 printable characters a server cannot confuse" {
    var raw: [nonce_raw_len]u8 = @splat(0xff);
    var out: [nonce_len]u8 = undefined;
    const n = nonceFromRandom(&raw, &out);
    try testing.expectEqual(@as(usize, 24), n.len);
    _ = try Client.init("", n);
}

test "channel binding: the GS2 header and c= for n, y and p=tls-server-end-point" {
    var first: [700]u8 = undefined;
    const hash: [32]u8 = @splat(0xab);
    const cases = [_]struct { b: Binding, first: []const u8, c: []const u8, bound: bool }{
        .{ .b = .none, .first = "n,,n=,r=nonce", .c = "c=biws,", .bound = false },
        .{ .b = .client_supports, .first = "y,,n=,r=nonce", .c = "c=eSws,", .bound = false },
        // base64("p=tls-server-end-point,," ++ 32 x 0xab)
        .{ .b = .{ .tls_server_end_point = &hash }, .first = "p=tls-server-end-point,,n=,r=nonce", .c = "c=cD10bHMtc2VydmVyLWVuZC1wb2ludCwsq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=,", .bound = true },
    };
    for (cases) |case| {
        var c = try Client.initBound("", "nonce", case.b);
        defer c.deinit();
        try testing.expectEqualStrings(case.first, try c.clientFirst(&first));
        try testing.expectEqual(case.bound, c.channelBound());
        var out: [512]u8 = undefined;
        const final = try c.clientFinal("r=nonceSERVER,s=c2FsdA==,i=1", "pw", .{}, &out);
        try testing.expect(std.mem.startsWith(u8, final, case.c));
    }
    try testing.expectError(error.InvalidState, Client.initBound("", "nonce", .{ .tls_server_end_point = "" }));
}

test "tlsServerEndPoint: the hash of the certificate's signature algorithm; a malformed certificate" {
    const fixture = struct {
        fn der(buf: []u8, pem: []const u8) ![]const u8 {
            const begin = std.mem.indexOf(u8, pem, "-----\n").? + 6;
            const end = std.mem.indexOf(u8, pem, "\n-----END").?;
            var clean: [4096]u8 = undefined;
            var n: usize = 0;
            for (pem[begin..end]) |ch| if (ch != '\n') {
                clean[n] = ch;
                n += 1;
            };
            const len = try b64.Decoder.calcSizeForSlice(clean[0..n]);
            try b64.Decoder.decode(buf[0..len], clean[0..n]);
            return buf[0..len];
        }
    };
    var buf: [2048]u8 = undefined;
    // An ecdsa-with-SHA256 certificate.
    const cert = try fixture.der(&buf, @embedFile("testdata/tls/server.pem"));
    var out: [max_cbind_len]u8 = undefined;
    var want: [32]u8 = undefined;
    Sha256.hash(cert, &want, .{});
    try testing.expectEqualSlices(u8, &want, try tlsServerEndPoint(cert, &out));
    // The algorithm OID swapped in place (the signature no longer verifies,
    // which does not matter here): ecdsa-with-SHA384 hashes with SHA-384.
    const ecdsa_sha256 = "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const at = std.mem.lastIndexOf(u8, cert, ecdsa_sha256).?;
    var patched: [2048]u8 = undefined;
    @memcpy(patched[0..cert.len], cert);
    patched[at + ecdsa_sha256.len - 1] = 0x03; // ecdsa-with-SHA384
    var want384: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(patched[0..cert.len], &want384, .{});
    try testing.expectEqualSlices(u8, &want384, try tlsServerEndPoint(patched[0..cert.len], &out));
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(cert[0 .. cert.len - 1], &out));
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint("\x30\x00", &out));
    // Every truncation of a valid certificate, and a few random byte strings,
    // without a panic.
    for (0..cert.len) |n| _ = tlsServerEndPoint(cert[0..n], &out) catch {};
    var prng: std.Random.DefaultPrng = .init(5);
    var junk: [64]u8 = undefined;
    for (0..5000) |_| {
        prng.random().bytes(&junk);
        junk[0] = 0x30;
        _ = tlsServerEndPoint(junk[0..prng.random().uintAtMost(usize, junk.len)], &out) catch {};
    }
}
