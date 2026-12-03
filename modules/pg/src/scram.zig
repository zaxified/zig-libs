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
//! amount of PBKDF2 work), any attribute past the expected ones is refused (as
//! libpq refuses it), and the
//! server signature is compared in constant time. Secrets (the salted
//! password, the keys) are wiped when they are no longer needed.
//!
//! `preparePassword` is SASLprep (RFC 4013) as PostgreSQL applies it to the
//! password, on the server and in libpq alike (src/common's pg_saslprep); the
//! callers prepare the password before it reaches `clientFinal` or
//! `buildSecret`. It branches on the password's characters, as libpq's does.
//! Channel binding (SCRAM-SHA-256-PLUS, RFC 5802 §6) with `tls-server-end-point`
//! (RFC 5929 §4): `initBound` with the hash `tlsServerEndPoint` computes from
//! the server's certificate, as libpq does it.

const std = @import("std");
const x509 = @import("x509");
const unitext = @import("unitext");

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

        // r=<nonce>,s=<salt>,i=<count> — in this order (RFC 5802 §7).
        var it = std.mem.splitScalar(u8, server_first, ',');
        const first = it.next() orelse return error.MalformedServerMessage;
        // A leading m= is a mandatory extension we do not know (§5.1).
        if (std.mem.startsWith(u8, first, "m=")) return error.MalformedServerMessage;
        const nonce = try attr(first, 'r');
        const salt_b64 = try attr(it.next() orelse return error.MalformedServerMessage, 's');
        const iter_str = try attr(it.next() orelse return error.MalformedServerMessage, 'i');
        // Nothing after the count: libpq refuses any extension ("garbage at
        // end of server-first-message"), and PostgreSQL sends none.
        if (it.next() != null) return error.MalformedServerMessage;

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
        // Nothing after the verifier, as libpq refuses it.
        if (it.next() != null) return error.MalformedServerMessage;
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
    /// A signature algorithm with no hash of its own (Ed25519, Ed448), an
    /// unknown one, or RSASSA-PSS parameters that cannot be read. libpq
    /// cannot bind to such a certificate either.
    UnsupportedSignatureAlgorithm,
};

/// RFC 5929 §4.1's `tls-server-end-point`: the certificate hashed with the
/// hash of its own signature algorithm, SHA-256 for MD5 and SHA-1 (libpq's
/// rule, after X509_get_signature_info). For RSASSA-PSS that hash is the
/// parameters' `hashAlgorithm` (RFC 4055 §3.1; SHA-1 when absent).
pub fn tlsServerEndPoint(cert_der: []const u8, out: *[max_cbind_len]u8) EndPointError![]const u8 {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE { OID, ... }, ... }
    const cert = try tlv(cert_der, 0);
    if (cert.tag != 0x30 or cert.end != cert_der.len) return error.MalformedCertificate;
    const tbs = try tlv(cert_der, cert.start);
    const alg = try tlv(cert_der, tbs.end);
    // A signatureValue must follow (a mutation-run finding: a certificate
    // ending after its algorithm was hashed).
    if (alg.tag != 0x30 or alg.end >= cert.end) return error.MalformedCertificate;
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
    else if (std.mem.eql(u8, id, rsa ++ "\x0a")) pss: {
        // RSASSA-PSS: the parameters follow the OID inside the AlgorithmIdentifier.
        const params: ?[]const u8 = if (oid.end < alg.end) cert_der[oid.end..alg.end] else null;
        const p = x509.chain.parsePssParams(params) catch return error.UnsupportedSignatureAlgorithm;
        break :pss switch (p.hash) {
            .sha1, .sha256 => .sha256,
            .sha224 => .sha224,
            .sha384 => .sha384,
            .sha512 => .sha512,
        };
    } else return error.UnsupportedSignatureAlgorithm;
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
/// The salt length of a secret built here (libpq's SCRAM_DEFAULT_SALT_LEN).
pub const secret_salt_len = 16;
/// The secret's longest text: the prefix, a ten-digit count, the salt and
/// two keys in base64.
pub const max_secret_len = "SCRAM-SHA-256$".len + 10 + 1 + b64.Encoder.calcSize(secret_salt_len) + 1 + 2 * b64.Encoder.calcSize(key_len) + 1;

/// The password as PostgreSQL prepares it for SCRAM (pg_saslprep, used by
/// the server and by libpq): SASLprep's mapping (non-ASCII spaces to SPACE,
/// "commonly mapped to nothing" removed), then its checks on the MAPPED
/// string (prohibited output, code points unassigned in Unicode 3.2, the bidi
/// rule), then NFKC. Where that fails — not UTF-8, nothing left after the
/// mapping, a check refuses — the password is used as given, as libpq uses
/// it. A new copy, owned by the caller (a secret: wipe it before freeing).
pub fn preparePassword(gpa: std.mem.Allocator, password: []const u8) std.mem.Allocator.Error![]u8 {
    const sp = unitext.stringprep;
    const mapped = sp.map(gpa, password) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return gpa.dupe(u8, password),
    };
    defer {
        std.crypto.secureZero(u8, mapped);
        gpa.free(mapped);
    }
    if (mapped.len == 0) return gpa.dupe(u8, password);
    sp.check(mapped, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return gpa.dupe(u8, password),
    };
    return unitext.normalize(gpa, mapped, .nfkc, .{}) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        // Well-formed (mapped), and no password nears the 1 GiB cap.
        error.InvalidUtf8, error.TooLarge => gpa.dupe(u8, password),
    };
}

/// The SCRAM-SHA-256 secret the server stores for `password` (RFC 5803's
/// layout as PostgreSQL keeps it): "SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>",
/// base64. `password` is used as it is: prepare it first (`preparePassword`),
/// as libpq's PQencryptPasswordConn does.
pub fn buildSecret(out: *[max_secret_len]u8, password: []const u8, salt: *const [secret_salt_len]u8, iterations: u32) error{IterationCountRefused}![]const u8 {
    if (iterations == 0) return error.IterationCountRefused;
    var salted: [key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &salted);
    std.crypto.pwhash.pbkdf2(&salted, password, salt, iterations, Hmac) catch return error.IterationCountRefused;
    var client_key: [key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &client_key);
    Hmac.create(&client_key, "Client Key", &salted);
    var stored_key: [key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &stored_key);
    Sha256.hash(&client_key, &stored_key, .{});
    var server_key: [key_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &server_key);
    Hmac.create(&server_key, "Server Key", &salted);
    // The secret goes to the server as text: declassified before base64.
    std.valgrind.memcheck.makeMemDefined(&stored_key);
    std.valgrind.memcheck.makeMemDefined(&server_key);
    var w: std.Io.Writer = .fixed(out);
    var salt_b64: [b64.Encoder.calcSize(secret_salt_len)]u8 = undefined;
    var stored_b64: [b64.Encoder.calcSize(key_len)]u8 = undefined;
    var server_b64: [b64.Encoder.calcSize(key_len)]u8 = undefined;
    w.print("SCRAM-SHA-256${d}:{s}${s}:{s}", .{
        iterations,
        b64.Encoder.encode(&salt_b64, salt),
        b64.Encoder.encode(&stored_b64, &stored_key),
        b64.Encoder.encode(&server_b64, &server_key),
    }) catch unreachable;
    return w.buffered();
}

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

test "tlsServerEndPoint: RSASSA-PSS hashes with the hash in its parameters (libpq through X509_get_signature_info)" {
    const der = @embedFile("testdata/tls/server_pss.der");
    var out: [max_cbind_len]u8 = undefined;
    // Signed RSASSA-PSS with SHA-384 (testdata/tls, gen_tls_fixtures.sh --pss).
    var want: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(der, &want, .{});
    try testing.expectEqualSlices(u8, &want, try tlsServerEndPoint(der, &out));
    // The outer AlgorithmIdentifier's hash and MGF1 hash switched to SHA-256.
    const sha384_oid = "\x60\x86\x48\x01\x65\x03\x04\x02\x02";
    var patched: [2048]u8 = undefined;
    @memcpy(patched[0..der.len], der);
    const second = std.mem.lastIndexOf(u8, der, sha384_oid).?;
    const first = std.mem.lastIndexOf(u8, der[0..second], sha384_oid).?;
    patched[first + sha384_oid.len - 1] = 0x01;
    patched[second + sha384_oid.len - 1] = 0x01;
    var want256: [32]u8 = undefined;
    Sha256.hash(patched[0..der.len], &want256, .{});
    try testing.expectEqualSlices(u8, &want256, try tlsServerEndPoint(patched[0..der.len], &out));
    // The same two places naming SHA-224 and SHA-512 (2.16.840.1.101.3.4.2.4 and .3).
    var want224: [28]u8 = undefined;
    patched[first + sha384_oid.len - 1] = 0x04;
    patched[second + sha384_oid.len - 1] = 0x04;
    std.crypto.hash.sha2.Sha224.hash(patched[0..der.len], &want224, .{});
    try testing.expectEqualSlices(u8, &want224, try tlsServerEndPoint(patched[0..der.len], &out));
    var want512: [64]u8 = undefined;
    patched[first + sha384_oid.len - 1] = 0x03;
    patched[second + sha384_oid.len - 1] = 0x03;
    std.crypto.hash.sha2.Sha512.hash(patched[0..der.len], &want512, .{});
    try testing.expectEqualSlices(u8, &want512, try tlsServerEndPoint(patched[0..der.len], &out));
    // Default parameters (an empty SEQUENCE, or none): SHA-1, so SHA-256.
    const pss_oid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
    for ([_][]const u8{ "\x30\x14\x30\x00\x30\x0d" ++ pss_oid ++ "\x30\x00\x03\x01\x00", "\x30\x12\x30\x00\x30\x0b" ++ pss_oid ++ "\x03\x01\x00" }) |tiny| {
        Sha256.hash(tiny, &want256, .{});
        try testing.expectEqualSlices(u8, &want256, try tlsServerEndPoint(tiny, &out));
    }
    // Parameters naming a hash nobody knows: no binding, as in libpq.
    patched[first + sha384_oid.len - 1] = 0x7f;
    patched[second + sha384_oid.len - 1] = 0x7f;
    try testing.expectError(error.UnsupportedSignatureAlgorithm, tlsServerEndPoint(patched[0..der.len], &out));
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

test "the client nonce: printable ASCII without a comma (RFC 5802 §5.1), at most 64 characters" {
    const longest: [64]u8 = @splat('n');
    _ = try Client.init("", &longest);
    const too_long: [65]u8 = @splat('n');
    try testing.expectError(error.InvalidState, Client.init("", &too_long));
    // printable = %x21-2B / %x2D-7E: both ends are allowed, space and DEL are not.
    _ = try Client.init("", "!~");
    try testing.expectError(error.InvalidState, Client.init("", "a b"));
    try testing.expectError(error.InvalidState, Client.init("", "a\x7f"));
}

test "channel-binding data up to a SHA-512 hash (64 bytes), not beyond" {
    const hash64: [64]u8 = @splat(0x5a);
    var c = try Client.initBound("", "nonce", .{ .tls_server_end_point = &hash64 });
    try testing.expect(c.channelBound());
    var out: [512]u8 = undefined;
    // c= is the base64 of the GS2 header and the 64 hash bytes: 24 + 64 = 88 bytes, 120 characters.
    const final = try c.clientFinal("r=nonceS,s=c2FsdA==,i=1", "pw", .{}, &out);
    try testing.expect(std.mem.startsWith(u8, final, "c=cD10bHMtc2VydmVyLWVuZC1wb2ludCws"));
    try testing.expectEqual(@as(?usize, 2 + 120), std.mem.indexOfScalar(u8, final, ','));
    const hash65: [65]u8 = @splat(0x5a);
    try testing.expectError(error.InvalidState, Client.initBound("", "nonce", .{ .tls_server_end_point = &hash65 }));
}

test "clientFirst fills exactly the buffer it needs, and says when there is less" {
    const c = try Client.init("", "nonce");
    var exact: [13]u8 = undefined; // "n,,n=,r=nonce"
    try testing.expectEqualStrings("n,,n=,r=nonce", try c.clientFirst(&exact));
    var short: [12]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, c.clientFirst(&short));
}

test "an exchange that failed cannot be continued, in either step" {
    var buf: [256]u8 = undefined;
    {
        var c = try Client.init("user", rfc_nonce);
        try testing.expectError(error.MalformedServerMessage, c.clientFinal("garbage", "pencil", .{}, &buf));
        // Even with the right server-first now.
        try testing.expectError(error.InvalidState, c.clientFinal(rfc_server_first, "pencil", .{}, &buf));
    }
    {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
        try testing.expectError(error.ServerSignatureMismatch, c.verifyServerFinal("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        // The server's real signature is no second chance.
        try testing.expectError(error.InvalidState, c.verifyServerFinal(rfc_server_final));
        try testing.expect(!c.verified());
    }
}

test "server-first: size limits, the nonce's character range, salt size, iteration bounds" {
    var buf: [256]u8 = undefined;
    var msg: [1100]u8 = undefined;
    // At most 1024 bytes in all (the server's part of the nonce pads it).
    {
        var big: [2048]u8 = undefined;
        const tail = ",s=c2FsdA==,i=1";
        for ([_]struct { len: usize, ok: bool }{ .{ .len = 1024, .ok = true }, .{ .len = 1025, .ok = false } }) |case| {
            const head = "r=" ++ rfc_nonce;
            @memcpy(msg[0..head.len], head);
            @memset(msg[head.len .. case.len - tail.len], 'A');
            @memcpy(msg[case.len - tail.len .. case.len], tail);
            var c = try Client.init("user", rfc_nonce);
            if (case.ok) {
                _ = try c.clientFinal(msg[0..case.len], "pencil", .{}, &big);
            } else {
                try testing.expectError(error.MalformedServerMessage, c.clientFinal(msg[0..case.len], "pencil", .{}, &big));
            }
        }
    }
    // The server's part of the nonce: printable ASCII; both ends of the range are allowed.
    {
        var c = try Client.init("user", rfc_nonce);
        const final = try c.clientFinal("r=rOprNGfwEbeRWgbNEkqO!~,s=c2FsdA==,i=1", "pencil", .{}, &buf);
        try testing.expect(std.mem.startsWith(u8, final, "c=biws,r=rOprNGfwEbeRWgbNEkqO!~,p="));
    }
    for ([_][]const u8{ "r=rOprNGfwEbeRWgbNEkqO \x20,s=c2FsdA==,i=1", "r=rOprNGfwEbeRWgbNEkqO\x7f,s=c2FsdA==,i=1" }) |bad| {
        var c = try Client.init("user", rfc_nonce);
        try testing.expectError(error.MalformedServerMessage, c.clientFinal(bad, "pencil", .{}, &buf));
    }
    // The salt: at most 128 bytes (172 base64 characters with padding).
    var salt128: [172]u8 = @splat('A');
    salt128[171] = '=';
    const salt129: [172]u8 = @splat('A');
    {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal(try std.fmt.bufPrint(&msg, "r={s}x,s={s},i=1", .{ rfc_nonce, &salt128 }), "pencil", .{}, &buf);
        var d = try Client.init("user", rfc_nonce);
        try testing.expectError(error.MalformedServerMessage, d.clientFinal(try std.fmt.bufPrint(&msg, "r={s}x,s={s},i=1", .{ rfc_nonce, &salt129 }), "pencil", .{}, &buf));
    }
    // The iteration count: an empty or signed one is malformed; the cap itself is allowed.
    for ([_][]const u8{ "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=", "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=+1" }) |bad| {
        var c = try Client.init("user", rfc_nonce);
        try testing.expectError(error.MalformedServerMessage, c.clientFinal(bad, "pencil", .{}, &buf));
    }
    {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal("r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=2", "pencil", .{ .max_iterations = 2 }, &buf);
        var d = try Client.init("user", rfc_nonce);
        try testing.expectError(error.IterationCountRefused, d.clientFinal("r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=3", "pencil", .{ .max_iterations = 2 }, &buf));
    }
    // An attribute is "<letter>=<value>": the '=' is required (here "rr…" is not "r=…").
    {
        var c = try Client.init("user", rfc_nonce);
        try testing.expectError(error.MalformedServerMessage, c.clientFinal("rrOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=1", "pencil", .{}, &buf));
    }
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

test "the verifier must be exactly a SHA-256 value (32 bytes)" {
    var buf: [256]u8 = undefined;
    const short = "v=AAAA"; // 3 bytes
    const long_v: [44]u8 = @splat('A'); // 33 bytes
    const long = "v=" ++ long_v;
    for ([_][]const u8{ short, long }) |final| {
        var c = try Client.init("user", rfc_nonce);
        _ = try c.clientFinal(rfc_server_first, "pencil", .{}, &buf);
        try testing.expectError(error.MalformedServerMessage, c.verifyServerFinal(final));
    }
}

/// An X.509 certificate with the given signature algorithm OID content bytes and
/// nothing else of substance: SEQUENCE { SEQUENCE {}, SEQUENCE { OID }, BIT STRING },
/// which is all `tlsServerEndPoint` reads (RFC 5280 §4.1).
fn syntheticCert(buf: []u8, oid: []const u8) []const u8 {
    const alg_len = 2 + oid.len;
    const content = 2 + (2 + alg_len) + 3;
    const parts = [_][]const u8{ &.{ 0x30, @intCast(content) }, "\x30\x00", &.{ 0x30, @intCast(alg_len), 0x06, @intCast(oid.len) }, oid, "\x03\x01\x00" };
    var n: usize = 0;
    for (parts) |p| {
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

test "tlsServerEndPoint: every signature algorithm maps to its hash (RFC 5929 §4.1; MD5, SHA-1 and DSA-SHA1 use SHA-256)" {
    const sha2 = std.crypto.hash.sha2;
    // OIDs as PKIX registers them (RFC 3279, 4055, 5758), content octets only.
    const rows = [_]struct { oid: []const u8, hash_len: usize }{
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04", .hash_len = 32 }, // md5WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05", .hash_len = 32 }, // sha1WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x01", .hash_len = 32 }, // ecdsa-with-SHA1
        .{ .oid = "\x2a\x86\x48\xce\x38\x04\x03", .hash_len = 32 }, // dsa-with-sha1
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0e", .hash_len = 28 }, // sha224WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x01", .hash_len = 28 }, // ecdsa-with-SHA224
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", .hash_len = 32 }, // sha256WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x02", .hash_len = 32 }, // ecdsa-with-SHA256
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c", .hash_len = 48 }, // sha384WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x03", .hash_len = 48 }, // ecdsa-with-SHA384
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d", .hash_len = 64 }, // sha512WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x04", .hash_len = 64 }, // ecdsa-with-SHA512
    };
    for (rows) |row| {
        var cert_buf: [64]u8 = undefined;
        const cert = syntheticCert(&cert_buf, row.oid);
        var want: [64]u8 = undefined;
        switch (row.hash_len) {
            28 => sha2.Sha224.hash(cert, want[0..28], .{}),
            32 => sha2.Sha256.hash(cert, want[0..32], .{}),
            48 => sha2.Sha384.hash(cert, want[0..48], .{}),
            64 => sha2.Sha512.hash(cert, want[0..64], .{}),
            else => unreachable,
        }
        var out: [max_cbind_len]u8 = undefined;
        try testing.expectEqualSlices(u8, want[0..row.hash_len], try tlsServerEndPoint(cert, &out));
    }
    // Ed25519 (1.3.101.112) has no single hash.
    var cert_buf: [64]u8 = undefined;
    var out: [max_cbind_len]u8 = undefined;
    try testing.expectError(error.UnsupportedSignatureAlgorithm, tlsServerEndPoint(syntheticCert(&cert_buf, "\x2b\x65\x70"), &out));
}

test "tlsServerEndPoint refuses a certificate whose outer structure is not DER" {
    var out: [max_cbind_len]u8 = undefined;
    const ecdsa_sha256 = "\x2a\x86\x48\xce\x3d\x04\x03\x02";
    var buf: [64]u8 = undefined;
    const good = syntheticCert(&buf, ecdsa_sha256);
    _ = try tlsServerEndPoint(good, &out);
    var work: [64]u8 = undefined;
    // Layout: 30 LL | 30 00 | 30 0A 06 08 <8 bytes> | 03 01 00 (offsets 0, 2, 4, 6, 16).
    const alg_at = 4;
    const oid_at = 6;

    @memcpy(work[0..good.len], good);
    work[0] = 0x31; // the certificate is not a SEQUENCE
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0..good.len], &out));

    @memcpy(work[0..good.len], good);
    work[good.len] = 0; // bytes after the certificate
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0 .. good.len + 1], &out));

    @memcpy(work[0..good.len], good);
    work[alg_at] = 0x31; // the algorithm is not a SEQUENCE
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0..good.len], &out));

    @memcpy(work[0..good.len], good);
    work[oid_at] = 0x07; // the algorithm's first element is not an OBJECT IDENTIFIER
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0..good.len], &out));

    @memcpy(work[0..good.len], good);
    work[alg_at + 1] = 5; // the OID reaches past the algorithm SEQUENCE that holds it
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0..good.len], &out));

    // Lengths: BER's indefinite form (0x80) and more than four length octets are not DER.
    const bad_oids = [_][]const u8{ "\x06\x80", "\x06\x85\x00\x00\x00\x00\x00" };
    for (bad_oids) |oid_tlv| {
        const content = 2 + (2 + oid_tlv.len) + 3;
        const hdr = [_]u8{ 0x30, @intCast(content), 0x30, 0x00, 0x30, @intCast(oid_tlv.len) };
        @memcpy(work[0..hdr.len], &hdr);
        @memcpy(work[hdr.len..][0..oid_tlv.len], oid_tlv);
        @memcpy(work[hdr.len + oid_tlv.len ..][0..3], "\x03\x01\x00");
        try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0 .. hdr.len + oid_tlv.len + 3], &out));
    }
}

test "tlsServerEndPoint: a certificate over 16 MiB carries its length in four octets" {
    // tbsCertificate of 16 MiB (zeros under a SEQUENCE header), then the algorithm and the signature.
    const tbs_content: usize = 1 << 24;
    const alg = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"; // ecdsa-with-SHA256
    const sig = "\x03\x01\x00";
    const content = (6 + tbs_content) + alg.len + sig.len;
    const cert = try testing.allocator.alloc(u8, 6 + content);
    defer testing.allocator.free(cert);
    @memset(cert, 0);
    cert[0] = 0x30;
    cert[1] = 0x84;
    std.mem.writeInt(u32, cert[2..6], @intCast(content), .big);
    cert[6] = 0x30;
    cert[7] = 0x84;
    std.mem.writeInt(u32, cert[8..12], @intCast(tbs_content), .big);
    @memcpy(cert[12 + tbs_content ..][0..alg.len], alg);
    @memcpy(cert[12 + tbs_content + alg.len ..][0..sig.len], sig);
    var want: [32]u8 = undefined;
    Sha256.hash(cert, &want, .{});
    var out: [max_cbind_len]u8 = undefined;
    try testing.expectEqualSlices(u8, &want, try tlsServerEndPoint(cert, &out));
}

test "tlsServerEndPoint: a certificate must carry a signatureValue after its algorithm" {
    var out: [max_cbind_len]u8 = undefined;
    // SEQUENCE { tbs SEQUENCE {}, SEQUENCE { sha256WithRSAEncryption } }: no signatureValue.
    const alg = "\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
    const no_sig = "\x30\x0f" ++ "\x30\x00" ++ alg;
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(no_sig, &out));
    // With a (short) BIT STRING after it the structure is whole: SHA-256.
    const with_sig = "\x30\x13" ++ "\x30\x00" ++ alg ++ "\x03\x02\x00\x00";
    try testing.expectEqual(@as(usize, 32), (try tlsServerEndPoint(with_sig, &out)).len);
}

test "a SCRAM secret: RFC 7677's test vector keys, PostgreSQL's layout" {
    // RFC 7677 §3: password "pencil", salt W22ZaJ0SNY7soEsUEjb6gQ== (16 bytes), 4096 rounds.
    var salt: [secret_salt_len]u8 = undefined;
    try b64.Decoder.decode(&salt, "W22ZaJ0SNY7soEsUEjb6gQ==");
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
    // Another count gives other keys (PBKDF2 depends on it).
    var out2: [max_secret_len]u8 = undefined;
    const s2 = try buildSecret(&out2, "pencil", &salt, 2);
    try testing.expect(std.mem.startsWith(u8, s2, "SCRAM-SHA-256$2:"));
    const keys1 = s[std.mem.indexOfScalar(u8, s, '$').? + 1 ..];
    const keys2 = s2[std.mem.indexOfScalar(u8, s2, '$').? + 1 ..];
    try testing.expect(!std.mem.eql(u8, keys1[std.mem.indexOfScalar(u8, keys1, '$').?..], keys2[std.mem.indexOfScalar(u8, keys2, '$').?..]));
}

test "preparePassword: PostgreSQL's SASLprep, the password as given where it fails" {
    const a = testing.allocator;
    const cases = [_][2][]const u8{
        .{ "pencil", "pencil" },
        // Mapped: SOFT HYPHEN to nothing, NO-BREAK SPACE and ZERO WIDTH SPACE to SPACE.
        .{ "I\u{00AD}X", "IX" },
        .{ "a\u{00A0}b\u{200B}c", "a b c" },
        // NFKC.
        .{ "\u{2168}", "IX" },
        .{ "\u{00AA}bc\u{FB01}", "abcfi" },
        // Allowed bidi: unchanged.
        .{ "\u{05D0}1\u{05D1}", "\u{05D0}1\u{05D1}" },
        // Refused, so as given: a control character, the bidi rule, an
        // unassigned code point, nothing left after the mapping, not UTF-8.
        .{ "\x07bell", "\x07bell" },
        .{ "\u{0627}1", "\u{0627}1" },
        .{ "x\u{0221}", "x\u{0221}" },
        .{ "\u{00AD}", "\u{00AD}" },
        .{ "a\xffb", "a\xffb" },
        // A Hebrew presentation form (U+FB1D, RandALCat) decomposes under NFKC.
        .{ "\u{FB1D}\u{05D0}", "\u{05D9}\u{05B4}\u{05D0}" },
        // The checks run on the mapped string, and a refusal gives the
        // password as given, not the mapped or normalized text.
        .{ "\u{00AD}\x07\u{2168}", "\u{00AD}\x07\u{2168}" },
        .{ "\u{00AD}\u{0627}1\u{2168}", "\u{00AD}\u{0627}1\u{2168}" },
        .{ "\u{00AD}x\u{0221}\u{2168}", "\u{00AD}x\u{0221}\u{2168}" },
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
