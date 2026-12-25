// SPDX-License-Identifier: MIT
//! DPoP, OAuth 2.0 Demonstrating Proof of Possession (RFC 9449): an access
//! token is bound to a key the client holds, and every request carries a
//! short-lived JWT signed with that key, so a stolen token alone is useless.
//!
//! * Client: `createProof` for one request, `authorizationValue`, the nonces a
//!   server hands out (`responseNonce`, `challengeWantsNonce`, `NonceJar`).
//!   The key is the caller's; `generateEs256` / `generateEd25519` only make one.
//! * Token endpoint and resource server: `Verifier.verify`, every check of
//!   RFC 9449 §4.3 plus the replay check of §11.1.
//! * Resource server on `router`: `Guard`, a sibling of `jwt.ResourceServer`.
//!
//! ## Rules a server gets from here and cannot switch off by omission
//!
//! * The replay check has no default: `Options.replay` is a store or the
//!   written word `.unchecked`.
//! * A full `MemoryReplayStore` refuses the request. It never forgets a proof
//!   that would still be accepted.
//! * `Guard.Options.origin` is what the CLIENT calls the server. It has no
//!   default, and no `Host` or `X-Forwarded-*` field of a request is read.
//! * A token bound to a key is refused under the `Bearer` scheme (§7.2).
//! * An access token to check comes with the thumbprint it is bound to
//!   (`Binding.access_token`): there is no way to ask for one half of check 12.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const root = @import("root.zig");
const burn = @import("burn.zig");
const Sha256 = @import("sha2").Sha256;

const Alg = root.Alg;
const Writer = std.Io.Writer;
const b64 = std.base64.url_safe_no_pad.Encoder;

/// `typ` of a proof (RFC 9449 §4.2). Compared byte for byte.
pub const proof_typ = "dpop+jwt";
/// The `error` code for a proof that did not pass (RFC 9449 §12.2).
pub const error_invalid_proof = "invalid_dpop_proof";
/// The `error` code asking for a (newer) nonce (RFC 9449 §8, §9).
pub const error_use_nonce = "use_dpop_nonce";

/// Base64url length of a SHA-256 value: a thumbprint (`jkt`) and `ath`.
pub const hash_text_len = 43;
/// base64url(SHA-256(…)), as `cnf.jkt`, `dpop_jkt` and `ath` carry it.
pub const HashText = [hash_text_len]u8;
/// Longest `htu` / request URL compared, before normalization.
pub const max_url_len = 2048;
/// Longest server nonce this module stores or sends as a client. The RFC sets
/// no bound; some servers encrypt state into it.
pub const max_nonce_len = 512;
/// Most members a proof's `jwk` may have. RFC 7517 and RFC 7518 name thirteen
/// that a public key can carry.
pub const max_jwk_members = 16;

fn hashText(parts: []const []const u8) HashText {
    var h = Sha256.init(.{});
    for (parts) |p| h.update(p);
    var digest: [Sha256.digest_length]u8 = undefined;
    h.final(&digest);
    var out: HashText = undefined;
    _ = b64.encode(&out, &digest);
    return out;
}

/// The `ath` value for an access token (RFC 9449 §4.2).
pub fn accessTokenHash(token: []const u8) HashText {
    return hashText(&.{token});
}

// ── public keys as JWK ──────────────────────────────────────────────────────

/// The members of a public JWK that RFC 7638 §3.2 puts under the thumbprint,
/// values as base64url text (RFC 9964 §6 for AKP). `write` gives them in
/// lexicographic order without spaces, so the thumbprint is the hash of the
/// very bytes a proof carries.
const PublicJwk = union(enum) {
    ec: struct { crv: []const u8, x: []const u8, y: []const u8 },
    okp: struct { x: []const u8 },
    rsa: struct { n: []const u8, e: []const u8 },
    akp: struct { alg: []const u8, public: []const u8 },

    fn write(j: PublicJwk, w: *Writer) Writer.Error!void {
        switch (j) {
            .ec => |k| try w.print("{{\"crv\":\"{s}\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ k.crv, k.x, k.y }),
            .okp => |k| try w.print("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{s}\"}}", .{k.x}),
            .rsa => |k| try w.print("{{\"e\":\"{s}\",\"kty\":\"RSA\",\"n\":\"{s}\"}}", .{ k.e, k.n }),
            .akp => |k| try w.print("{{\"alg\":\"{s}\",\"kty\":\"AKP\",\"pub\":\"{s}\"}}", .{ k.alg, k.public }),
        }
    }

    fn thumbprint(j: PublicJwk) HashText {
        var h: Writer.Hashing(Sha256) = .initHasher(.init(.{}), &.{});
        j.write(&h.writer) catch unreachable; // a hashing writer has no failing path
        var digest: [Sha256.digest_length]u8 = undefined;
        h.hasher.final(&digest);
        var out: HashText = undefined;
        _ = b64.encode(&out, &digest);
        return out;
    }
};

/// The public half of `key` as a JWK with the required members only (RFC 7638
/// §3.2), what `createProof` puts into the header. A symmetric key has none:
/// `error.InvalidKey`, like an RSA key below 2048 bits.
// secret-api-ok: SigningKey is a union of BORROWED slices / pointers; only the public half is read
pub fn writePublicJwk(w: *Writer, key: root.SigningKey) (Writer.Error || error{InvalidKey})!void {
    var buf: [b64.calcSize(root.MlDsa87.PublicKey.encoded_length)]u8 = undefined;
    var e_buf: [8]u8 = undefined;
    try (try publicJwk(key, &buf, &e_buf)).write(w);
}

/// The RFC 7638 SHA-256 thumbprint of `key`'s public half: the value for
/// `dpop_jkt` (RFC 9449 §10), and the `cnf.jkt` a server binds a token to.
// secret-api-ok: SigningKey is a union of BORROWED slices / pointers; only the public half is read
pub fn thumbprint(key: root.SigningKey) error{InvalidKey}!HashText {
    var buf: [b64.calcSize(root.MlDsa87.PublicKey.encoded_length)]u8 = undefined;
    var e_buf: [8]u8 = undefined;
    return (try publicJwk(key, &buf, &e_buf)).thumbprint();
}

fn publicJwk(key: root.SigningKey, buf: []u8, e_buf: *[8]u8) error{InvalidKey}!PublicJwk {
    switch (key) {
        .hs256, .hs384, .hs512 => return error.InvalidKey,
        inline .es256, .es384, .es512 => |kp, tag| {
            const sec1 = kp.public_key.toUncompressedSec1(); // 0x04 ‖ x ‖ y
            const n = (sec1.len - 1) / 2;
            const x = b64.encode(buf, sec1[1..][0..n]);
            return .{ .ec = .{
                .crv = switch (tag) {
                    .es256 => "P-256",
                    .es384 => "P-384",
                    .es512 => "P-521",
                    else => comptime unreachable,
                },
                .x = x,
                .y = b64.encode(buf[x.len..], sec1[1 + n ..][0..n]),
            } };
        },
        .ed25519 => |kp| return .{ .okp = .{ .x = b64.encode(buf, &kp.public_key.toBytes()) } },
        inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |kp| {
            const raw = kp.public_key.toBytes();
            return .{ .akp = .{ .alg = @tagName(key.alg()), .public = b64.encode(buf, &raw) } };
        },
        .rs256, .rs384, .rs512 => |kp| return rsaJwk(kp, buf, e_buf),
        .ps256, .ps384, .ps512 => |p| return rsaJwk(p.key, buf, e_buf),
    }
}

fn rsaJwk(kp: *const root.rsa.KeyPair, buf: []u8, e_buf: *[8]u8) error{InvalidKey}!PublicJwk {
    const bits = kp.public_key.bits();
    if (bits < root.rsa_min_bits) return error.InvalidKey;
    var n_raw: [root.rsa.max_modulus_len]u8 = undefined;
    const n = n_raw[0 .. (bits + 7) / 8];
    if (b64.calcSize(n.len) > buf.len) return error.InvalidKey;
    kp.public_key.n.toBytes(n, .big) catch return error.InvalidKey;
    var e_raw: [4]u8 = undefined;
    std.mem.writeInt(u32, &e_raw, kp.public_key.e.toPrimitive(u32) catch return error.InvalidKey, .big);
    const e = std.mem.trimStart(u8, &e_raw, &.{0}); // RFC 7518 §2 Base64urlUInt: no leading zero octet
    return .{ .rsa = .{ .n = b64.encode(buf, n), .e = b64.encode(e_buf, e) } };
}

// ── htu (RFC 9449 §4.3, RFC 3986 §6.2.2 and §6.2.3) ─────────────────────────

pub const UrlError = error{InvalidUrl};

/// The buffer `normalizeUrl` needs for the longest URL it takes.
pub const url_buf_len = max_url_len + 8;

const SplitUrl = struct { authority: http.Url, path: []const u8 };

/// `text` up to its query or fragment, cut into authority and raw path.
fn splitUrl(text: []const u8) UrlError!SplitUrl {
    if (text.len > max_url_len) return error.InvalidUrl;
    const scheme_end = std.mem.find(u8, text, "://") orelse return error.InvalidUrl;
    const rest_at = scheme_end + 3;
    const end = std.mem.findAnyPos(u8, text, rest_at, "?#") orelse text.len;
    const slash = std.mem.findScalarPos(u8, text[0..end], rest_at, '/') orelse end;
    // "http://example.com:/" is "http://example.com/" (RFC 3986 §6.2.3).
    const authority_end = if (slash > rest_at and text[slash - 1] == ':') slash - 1 else slash;
    const u = http.Url.parse(text[0..authority_end]) catch return error.InvalidUrl;
    for (text[slash..end]) |c| if (c <= ' ' or c >= 0x7f) return error.InvalidUrl;
    return .{ .authority = u, .path = text[slash..end] };
}

fn writeAuthority(w: *Writer, u: http.Url) Writer.Error!void {
    try w.print("{t}://", .{u.scheme});
    const v6 = std.mem.findScalar(u8, u.host, ':') != null;
    if (v6) try w.writeByte('[');
    for (u.host) |c| try w.writeByte(std.ascii.toLower(c));
    if (v6) try w.writeByte(']');
    if (!u.portIsDefault()) try w.print(":{d}", .{u.port});
}

/// `text` in the form two `htu` values are compared in: query and fragment
/// dropped, scheme and host in lower case, the default port dropped, an empty
/// path as "/", percent-encoded unreserved characters decoded, the hex digits
/// of the others in upper case, dot segments removed. The path keeps its case
/// and its empty segments; a trailing "/" makes a different URL.
///
/// Refused: not `http(s)://host…`, userinfo, longer than `max_url_len`, bytes
/// no URI has, a `%` without two hex digits, and a segment that is `.` or `..`
/// only once decoded (`%2e%2e`). RFC 3986 would remove that one; a server that
/// routes on the raw path does not, so one proof would cover two routes.
pub fn normalizeUrl(out: *[url_buf_len]u8, text: []const u8) UrlError![]const u8 {
    const s = try splitUrl(text);
    var w: Writer = .fixed(out);
    writeAuthority(&w, s.authority) catch return error.InvalidUrl;
    const path_at = w.end;
    if (s.path.len == 0) {
        w.writeByte('/') catch return error.InvalidUrl;
        return w.buffered();
    }
    var it = std.mem.splitScalar(u8, s.path[1..], '/');
    while (it.next()) |seg| {
        const last = it.peek() == null;
        const dots = dotSegment(seg);
        if (dots == 2) w.end = path_at + (std.mem.findScalarLast(u8, out[path_at..w.end], '/') orelse 0);
        if (dots != 0) {
            if (last) w.writeByte('/') catch return error.InvalidUrl;
            continue;
        }
        w.writeByte('/') catch return error.InvalidUrl;
        const at = w.end;
        try normalizeSegment(&w, seg);
        if (dotSegment(out[at..w.end]) != 0) return error.InvalidUrl;
    }
    return w.buffered();
}

fn dotSegment(seg: []const u8) u2 {
    if (std.mem.eql(u8, seg, ".")) return 1;
    if (std.mem.eql(u8, seg, "..")) return 2;
    return 0;
}

fn normalizeSegment(w: *Writer, seg: []const u8) UrlError!void {
    var i: usize = 0;
    while (i < seg.len) : (i += 1) {
        if (seg[i] != '%') {
            w.writeByte(seg[i]) catch return error.InvalidUrl;
            continue;
        }
        if (seg.len - i < 3) return error.InvalidUrl;
        const hi = std.fmt.charToDigit(seg[i + 1], 16) catch return error.InvalidUrl;
        const lo = std.fmt.charToDigit(seg[i + 2], 16) catch return error.InvalidUrl;
        const c = hi << 4 | lo;
        i += 2;
        switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => w.writeByte(c) catch return error.InvalidUrl,
            else => w.print("%{X:0>2}", .{c}) catch return error.InvalidUrl,
        }
    }
}

// ── client ──────────────────────────────────────────────────────────────────

/// Draw an ES256 key pair for proofs into `out`, from the system's secure
/// source: no entropy is an error, never a weak key. Keep it as long as the
/// tokens bound to it live, and wipe it (`std.crypto.secureZero`) after.
// secret-api-ok: the seed is drawn in place and wiped here; `generateDeterministicInto` writes to `out` and burns its own stack
pub fn generateEs256(out: *root.EcdsaP256Sha256.KeyPair, io: std.Io) (std.Io.RandomSecureError || error{InvalidKey})!void {
    const KP = root.EcdsaP256Sha256.KeyPair;
    var seed: [KP.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try io.randomSecure(&seed);
    KP.generateDeterministicInto(out, &seed) catch return error.InvalidKey; // the identity: probability 2^-256
}

/// As `generateEs256`, for EdDSA over Ed25519.
pub fn generateEd25519(out: *root.Ed25519.KeyPair, io: std.Io) (std.Io.RandomSecureError || error{InvalidKey})!void {
    var seed: [root.Ed25519.KeyPair.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try io.randomSecure(&seed);
    return burn.run(burn.ec_burn, error{InvalidKey}!void, ed25519FromSeed, .{ out, &seed });
}

fn ed25519FromSeed(out: *root.Ed25519.KeyPair, seed: *const [root.Ed25519.KeyPair.seed_length]u8) error{InvalidKey}!void {
    out.* = root.Ed25519.KeyPair.generateDeterministic(seed.*) catch return error.InvalidKey;
}

/// One request a proof is made for.
pub const ProofOptions = struct {
    /// The method as sent ("GET"). Case matters.
    method: []const u8,
    /// The absolute URL of the request. Query and fragment may be there; they
    /// do not go into the proof.
    url: []const u8,
    /// Seconds since the epoch, for `iat`.
    now_s: i64,
    /// The access token sent along: a resource request needs it (`ath`), a
    /// token request has none.
    access_token: ?[]const u8 = null,
    /// The nonce this server last gave (`NonceJar`, `responseNonce`). Never
    /// one of another server (RFC 9449 §9).
    nonce: ?[]const u8 = null,
    /// `jti`; null draws 128 bits from `io.randomSecure`. Every request needs
    /// a new one, a retry too (RFC 9449 §7.3).
    jti: ?[]const u8 = null,
};

pub const CreateProofError = std.Io.RandomSecureError || error{
    /// A symmetric key, or an RSA key below 2048 bits.
    InvalidKey,
    /// Not an absolute `http(s)` URL, or longer than `max_url_len`.
    InvalidUrl,
    /// Empty, or not a method token (RFC 9110 §9.1).
    InvalidMethod,
    /// `nonce` or `jti` is empty, too long, or has a byte a nonce cannot have.
    InvalidNonce,
    /// The signature primitive refused, see `jwt.EncodeError`.
    SigningFailed,
    OutOfMemory,
};

/// A DPoP proof for one request: the value of its `DPoP` field. The header
/// carries the public half of `key` and nothing else of it. The caller owns
/// the result.
///
/// `htu` is the URL as it goes over the wire, without query and fragment;
/// scheme and host are put in lower case, a default port is dropped and an
/// empty path is "/". The path is left alone: a server that only compares
/// bytes sees the same path in the request.
// secret-api-ok: SigningKey is a union of BORROWED slices / pointers; `SigningKey.sign` runs the primitive under its burn
pub fn createProof(gpa: std.mem.Allocator, io: std.Io, key: root.SigningKey, opts: ProofOptions) CreateProofError![]u8 {
    if (opts.method.len == 0) return error.InvalidMethod;
    for (opts.method) |c| if (!isTokenByte(c)) return error.InvalidMethod;
    if (opts.nonce) |n| if (!validNonce(n)) return error.InvalidNonce;
    var jti_raw: [16]u8 = undefined;
    var jti_text: [b64.calcSize(jti_raw.len)]u8 = undefined;
    const jti = if (opts.jti) |j| blk: {
        if (!validNonce(j)) return error.InvalidNonce;
        break :blk j;
    } else blk: {
        try io.randomSecure(&jti_raw);
        break :blk b64.encode(&jti_text, &jti_raw);
    };

    const u = try splitUrl(opts.url);
    var url_buf: [url_buf_len]u8 = undefined;
    var url_w: Writer = .fixed(&url_buf);
    writeAuthority(&url_w, u.authority) catch return error.InvalidUrl;
    url_w.writeAll(if (u.path.len == 0) "/" else u.path) catch return error.InvalidUrl;

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var header: Writer.Allocating = .init(arena);
    header.writer.print("{{\"typ\":\"{s}\",\"alg\":\"{t}\",\"jwk\":", .{ proof_typ, key.alg() }) catch return error.OutOfMemory;
    writePublicJwk(&header.writer, key) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        error.InvalidKey => return error.InvalidKey,
    };
    header.writer.writeByte('}') catch return error.OutOfMemory;

    const ath: ?HashText = if (opts.access_token) |t| accessTokenHash(t) else null;
    const Payload = struct { jti: []const u8, htm: []const u8, htu: []const u8, iat: i64, ath: ?[]const u8, nonce: ?[]const u8 };
    const payload = std.json.Stringify.valueAlloc(arena, Payload{
        .jti = jti,
        .htm = opts.method,
        .htu = url_w.buffered(),
        .iat = opts.now_s,
        .ath = if (ath) |*a| a else null,
        .nonce = opts.nonce,
    }, .{ .emit_null_optional_fields = false }) catch return error.OutOfMemory;

    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    b64.encodeWriter(w, header.written()) catch return error.OutOfMemory;
    w.writeByte('.') catch return error.OutOfMemory;
    b64.encodeWriter(w, payload) catch return error.OutOfMemory;
    var sig_buf: [root.SigningKey.max_signature_len]u8 = undefined;
    const sig = key.sign(out.written(), &sig_buf) catch |err| switch (err) {
        error.InvalidClaims => return error.SigningFailed, // `sign` parses no claims
        else => |e| return e,
    };
    w.writeByte('.') catch return error.OutOfMemory;
    b64.encodeWriter(w, sig) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// `DPoP <token>`, the `Authorization` value for a token whose `token_type` is
/// `DPoP` (RFC 9449 §7.1). `InvalidToken` when the token is not a `token68`,
/// which a line break is not. The caller owns the result.
pub fn authorizationValue(gpa: std.mem.Allocator, token: []const u8) error{ InvalidToken, OutOfMemory }![]u8 {
    if (!isToken68(token)) return error.InvalidToken;
    return std.mem.concat(gpa, u8, &.{ "DPoP ", token });
}

/// The nonce a response carries (RFC 9449 §8.2, any status), or null: no
/// `DPoP-Nonce` field, more than one (§8.1 forbids it), or a value that is not
/// a nonce. It points into the response.
pub fn responseNonce(head: *const http.h1.ResponseHead) ?[]const u8 {
    var found: ?[]const u8 = null;
    var it = head.iterate();
    while (it.next()) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "dpop-nonce")) continue;
        if (found != null) return null;
        found = f.value;
    }
    const n = found orelse return null;
    return if (validNonce(n)) n else null;
}

/// Whether a resource server's `WWW-Authenticate` value asks for a nonce: a
/// `DPoP` challenge with `error="use_dpop_nonce"` (RFC 9449 §9), wherever it
/// stands among the challenges of the field. With `responseNonce` it says:
/// make a new proof and send the request again, once.
pub fn challengeWantsNonce(www_authenticate: []const u8) bool {
    const v = www_authenticate;
    var i: usize = 0;
    var in_dpop = false;
    while (i < v.len) {
        const start = i;
        while (i < v.len and isTokenByte(v[i])) i += 1;
        const name = v[start..i];
        if (name.len == 0) { // a separator, or a byte of a token68
            if (v[i] == '"') i = closingQuote(v, i) orelse return false;
            i += 1;
            continue;
        }
        var j = i;
        while (j < v.len and (v[j] == ' ' or v[j] == '\t')) j += 1;
        if (j == v.len or v[j] != '=') { // no "=": an auth-scheme
            in_dpop = std.ascii.eqlIgnoreCase(name, "dpop");
            continue;
        }
        j += 1;
        while (j < v.len and (v[j] == ' ' or v[j] == '\t')) j += 1;
        const value = blk: {
            if (j < v.len and v[j] == '"') {
                const end = closingQuote(v, j) orelse return false;
                i = end + 1;
                break :blk v[j + 1 .. end];
            }
            i = j;
            while (i < v.len and isTokenByte(v[i])) i += 1;
            break :blk v[j..i];
        };
        if (in_dpop and std.ascii.eqlIgnoreCase(name, "error") and std.mem.eql(u8, value, error_use_nonce)) return true;
    }
    return false;
}

/// The closing quote of the quoted-string that opens at `at`.
fn closingQuote(v: []const u8, at: usize) ?usize {
    var i = at + 1;
    while (i < v.len) : (i += 1) switch (v[i]) {
        '\\' => i += 1,
        '"' => return i,
        else => {},
    };
    return null;
}

/// Whether a token endpoint's error (`jwt.parseTokenEndpointResponse`) asks for
/// a nonce (RFC 9449 §8).
pub fn oauthErrorWantsNonce(e: *const root.OAuthError) bool {
    return std.mem.eql(u8, e.code_text, error_use_nonce);
}

/// `1*NQCHAR` (RFC 9449 §8.1), bounded.
fn validNonce(n: []const u8) bool {
    if (n.len == 0 or n.len > max_nonce_len) return false;
    for (n) |c| switch (c) {
        0x21, 0x23...0x5b, 0x5d...0x7e => {},
        else => return false,
    };
    return true;
}

fn isTokenByte(c: u8) bool {
    return switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9' => true,
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

fn isToken68(s: []const u8) bool {
    const body = std.mem.trimEnd(u8, s, "=");
    if (body.len == 0) return false;
    for (body) |c| switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~', '+', '/' => {},
        else => return false,
    };
    return true;
}

/// The last nonce of each server a client talks to, by origin: RFC 9449 §9
/// lets a nonce go only to the server that issued it. Holds `max_origins`
/// origins in place and drops the one longest unused; a dropped nonce costs
/// one more round trip. Safe from several threads.
pub const NonceJar = struct {
    lock: std.atomic.Mutex = .unlocked,
    tick: u64 = 0,
    slots: [max_origins]Slot = @splat(.{}),

    pub const max_origins = 16;

    const Slot = struct {
        used: u64 = 0,
        origin: HashText = undefined,
        len: u16 = 0,
        nonce: [max_nonce_len]u8 = undefined,
    };

    /// The nonce for the server of `url`, copied into `out`; null when there
    /// is none or `url` is not an `http(s)` URL.
    pub fn get(jar: *NonceJar, url: []const u8, out: *[max_nonce_len]u8) ?[]const u8 {
        const key = originKey(url) orelse return null;
        spinLock(&jar.lock);
        defer jar.lock.unlock();
        const s = jar.find(&key) orelse return null;
        jar.tick += 1;
        s.used = jar.tick;
        @memcpy(out[0..s.len], s.nonce[0..s.len]);
        return out[0..s.len];
    }

    /// Remember `nonce` for the server of `url`. A value that is not a nonce
    /// or a URL that is not one changes nothing.
    pub fn put(jar: *NonceJar, url: []const u8, nonce: []const u8) void {
        if (!validNonce(nonce)) return;
        const key = originKey(url) orelse return;
        spinLock(&jar.lock);
        defer jar.lock.unlock();
        const s = jar.find(&key) orelse blk: {
            var oldest = &jar.slots[0];
            for (&jar.slots) |*s| if (s.used < oldest.used) {
                oldest = s;
            };
            break :blk oldest;
        };
        jar.tick += 1;
        s.used = jar.tick;
        s.origin = key;
        s.len = @intCast(nonce.len);
        @memcpy(s.nonce[0..nonce.len], nonce);
    }

    /// `put` what the answer to a request for `url` carries, if anything.
    /// Call it for every answer, 200 included (§8.2).
    pub fn observe(jar: *NonceJar, url: []const u8, head: *const http.h1.ResponseHead) void {
        jar.put(url, responseNonce(head) orelse return);
    }

    fn find(jar: *NonceJar, key: *const HashText) ?*Slot {
        for (&jar.slots) |*s| if (s.used != 0 and std.mem.eql(u8, &s.origin, key)) return s;
        return null;
    }

    fn originKey(url: []const u8) ?HashText {
        const s = splitUrl(url) catch return null;
        var buf: [url_buf_len]u8 = undefined;
        var w: Writer = .fixed(&buf);
        writeAuthority(&w, s.authority) catch return null;
        return accessTokenHash(w.buffered());
    }
};

fn spinLock(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

// ── server nonces ───────────────────────────────────────────────────────────

/// Nonces a server hands out and recognizes without storing any (RFC 9449 §8,
/// §9): the nonce of a time step is HMAC-SHA-256 of the step's number under a
/// secret key. Servers sharing the key and the clock accept each other's.
///
/// A nonce is accepted during its step and the next one, so for `step_s` to
/// twice that; and one step early, for a peer whose clock runs ahead. Within
/// that time it is good for any number of proofs (§11.1 allows it; the replay
/// store catches a repeated proof).
pub const StatelessNonces = struct {
    key: [key_len]u8,
    step_s: u32,

    pub const key_len = 32;
    /// 144 bits of the MAC as base64url.
    pub const nonce_len = 24;
    pub const Nonce = [nonce_len]u8;
    pub const default_step_s = 120;

    const Mac = std.crypto.auth.hmac.Hmac(Sha256);

    /// With a key of the caller's, for several servers behind one name.
    /// `step_s` 0 is taken as 1. `deinit` wipes the copy held here.
    pub fn init(out: *StatelessNonces, key: *const [key_len]u8, step_s: u32) void {
        out.key = key.*;
        out.step_s = @max(step_s, 1);
    }

    /// With a key drawn now, for one server; after a restart the clients get a
    /// `use_dpop_nonce` answer and go on.
    // secret-api-ok: the key is drawn straight into `out`; no other copy of it exists
    pub fn initRandom(out: *StatelessNonces, io: std.Io, step_s: u32) std.Io.RandomSecureError!void {
        out.* = .{ .key = @splat(0), .step_s = @max(step_s, 1) };
        try io.randomSecure(&out.key);
    }

    pub fn deinit(n: *StatelessNonces) void {
        std.crypto.secureZero(u8, &n.key);
    }

    /// The nonce to hand out at `now_s`.
    pub fn current(n: *const StatelessNonces, now_s: i64) Nonce {
        return n.at(n.stepOf(now_s));
    }

    /// Null when `nonce` is not one this key makes for the steps around
    /// `now_s`; else the last second it will be accepted.
    pub fn check(n: *const StatelessNonces, nonce: []const u8, now_s: i64) ?i64 {
        if (nonce.len != nonce_len) return null;
        const cur = n.stepOf(now_s);
        var found: ?i64 = null;
        for ([_]i64{ cur -| 1, cur, cur +| 1 }) |s| {
            const want = n.at(s);
            if (std.crypto.timing_safe.eql(Nonce, want, nonce[0..nonce_len].*)) found = (s +| 2) *| n.step_s -| 1;
        }
        return found;
    }

    fn stepOf(n: *const StatelessNonces, now_s: i64) i64 {
        return @divFloor(now_s, n.step_s);
    }

    fn at(n: *const StatelessNonces, step: i64) Nonce {
        var out: Nonce = undefined;
        burn.run(burn.hmac_burn, void, mac, .{ &out, &n.key, step });
        return out;
    }

    fn mac(out: *Nonce, key: *const [key_len]u8, step: i64) void {
        const label = "DPoP-Nonce v1\x00";
        var msg: [label.len + 8]u8 = undefined;
        @memcpy(msg[0..label.len], label);
        std.mem.writeInt(i64, msg[label.len..], step, .big);
        var full: [Mac.mac_length]u8 = undefined;
        Mac.create(&full, &msg, key);
        _ = b64.encode(out, full[0..18]);
    }
};

// ── replay (RFC 9449 §11.1) ─────────────────────────────────────────────────

/// What a proof is remembered by: SHA-256 over the key's thumbprint and `jti`.
/// The key is in it so that one client cannot use up another's `jti`; the URL
/// is not, so a `jti` is good once at all, not once per URL.
pub const ReplayId = [Sha256.digest_length]u8;

/// Where used proofs are remembered. `claim` MUST be one atomic step, and an id
/// it has said `.fresh` for MUST be kept through second `expires_s`: until then
/// the proof would be accepted. In Redis: `SET id 1 NX EXAT t`, where `t` is
/// `expires_s + 1` (`EXAT expires_s` drops the id as that second BEGINS) plus
/// the most the clocks of the servers and of Redis differ.
pub const ReplayStore = struct {
    ctx: *anyopaque,
    claimFn: *const fn (ctx: *anyopaque, id: *const ReplayId, expires_s: i64, now_s: i64) Verdict,

    pub const Verdict = enum {
        /// Not seen before, and remembered now.
        fresh,
        /// Seen before, or the store cannot tell.
        replayed,
        /// No room without forgetting a proof that is still good.
        full,
        /// The store did not answer. The request is refused.
        unavailable,
    };

    pub fn claim(s: ReplayStore, id: *const ReplayId, expires_s: i64, now_s: i64) Verdict {
        return s.claimFn(s.ctx, id, expires_s, now_s);
    }
};

/// A bounded replay store in this process, about 40 bytes per proof, all
/// allocated by `init`. Safe from several threads. One process only: servers
/// that share an origin need a shared store, or a proof is good once at each.
///
/// **Full means refuse.** An entry goes when its proof has expired and never
/// before. When `capacity` proofs that are still good are remembered, the next
/// one gets `.full` (503 from `Guard`). Size it for the proofs of one window:
/// peak requests per second times (`max_age_s` + `max_future_s`); with
/// `time = .nonce` an entry lives as long as its nonce, up to 3 `step_s`.
///
/// **Who can fill it.** Behind `Guard`, whoever holds a valid access token. At
/// a token endpoint (`Binding.none`), ANYONE with a key of his own: give that
/// endpoint a store of its own and a rate limit or client authentication in
/// front. In a store shared with `Guard`, filling it there makes the resource
/// server answer 503.
///
/// A restart empties it: a proof accepted before passes once more until it
/// expires, unless the nonces are from `StatelessNonces.initRandom`.
pub const MemoryReplayStore = struct {
    gpa: std.mem.Allocator,
    lock: std.atomic.Mutex = .unlocked,
    /// Keys the bucket choice: ids come from the client, who could pick them
    /// to land in one bucket.
    key: [Sip.key_length]u8,
    /// Heads of the chains, `none` when empty. A power of two.
    buckets: []u32,
    nodes: []Node,
    /// Indexes into `nodes`: [0..len] is a min-heap by expiry, the rest is free.
    heap: []u32,
    len: u32 = 0,
    /// The latest expiry dropped so far. After the clock stepped back, a proof
    /// that expires no later may be one of the dropped ones.
    horizon: i64 = std.math.minInt(i64),

    const Sip = std.crypto.auth.siphash.SipHash64(1, 3);
    const none = std.math.maxInt(u32);
    const Id = [16]u8;
    const Node = struct { expires_s: i64, id: Id, next: u32 };
    /// Expired entries dropped per call at most: the lock is held shortly, and
    /// the store still shrinks faster than it grows.
    const drop_per_claim = 8;

    pub const InitError = error{ OutOfMemory, InvalidCapacity } || std.Io.RandomSecureError;

    /// Room for exactly `capacity` proofs, 1 to 2^31.
    // secret-api-ok: the key only spreads ids over buckets; who learns it can make lookups slow, nothing else
    pub fn init(gpa: std.mem.Allocator, io: std.Io, capacity: usize) InitError!MemoryReplayStore {
        if (capacity == 0 or capacity > 1 << 31) return error.InvalidCapacity;
        var key: [Sip.key_length]u8 = undefined;
        try io.randomSecure(&key);
        const buckets = try gpa.alloc(u32, std.math.ceilPowerOfTwoAssert(usize, capacity));
        errdefer gpa.free(buckets);
        const nodes = try gpa.alloc(Node, capacity);
        errdefer gpa.free(nodes);
        const heap = try gpa.alloc(u32, capacity);
        @memset(buckets, none);
        for (heap, 0..) |*h, i| h.* = @intCast(i);
        return .{ .gpa = gpa, .key = key, .buckets = buckets, .nodes = nodes, .heap = heap };
    }

    pub fn deinit(s: *MemoryReplayStore) void {
        s.gpa.free(s.buckets);
        s.gpa.free(s.nodes);
        s.gpa.free(s.heap);
        s.* = undefined;
    }

    /// The interface `Options.replay` takes. `s` must not move after that.
    pub fn store(s: *MemoryReplayStore) ReplayStore {
        return .{ .ctx = s, .claimFn = claimOpaque };
    }

    fn claimOpaque(ctx: *anyopaque, id: *const ReplayId, expires_s: i64, now_s: i64) ReplayStore.Verdict {
        const s: *MemoryReplayStore = @ptrCast(@alignCast(ctx));
        return s.claim(id, expires_s, now_s);
    }

    /// Entries held, expired ones not yet dropped included.
    pub fn count(s: *MemoryReplayStore) usize {
        spinLock(&s.lock);
        defer s.lock.unlock();
        return s.len;
    }

    pub fn claim(s: *MemoryReplayStore, id: *const ReplayId, expires_s: i64, now_s: i64) ReplayStore.Verdict {
        spinLock(&s.lock);
        defer s.lock.unlock();
        for (0..drop_per_claim) |_| {
            if (s.len == 0 or s.nodes[s.heap[0]].expires_s >= now_s) break;
            s.dropFirst();
        }
        if (expires_s <= s.horizon) return .replayed;
        const short = id[0..@sizeOf(Id)];
        const bucket = s.bucketOf(short);
        var at = bucket.*;
        while (at != none) : (at = s.nodes[at].next)
            if (std.mem.eql(u8, &s.nodes[at].id, short)) return .replayed;
        if (s.len == s.nodes.len) return .full;
        const n = s.heap[s.len];
        s.nodes[n] = .{ .expires_s = expires_s, .id = short.*, .next = bucket.* };
        bucket.* = n;
        s.siftUp(s.len);
        s.len += 1;
        return .fresh;
    }

    fn bucketOf(s: *MemoryReplayStore, id: *const Id) *u32 {
        return &s.buckets[@as(usize, @truncate(Sip.toInt(id, &s.key))) & (s.buckets.len - 1)];
    }

    fn dropFirst(s: *MemoryReplayStore) void {
        const n = s.heap[0];
        s.horizon = @max(s.horizon, s.nodes[n].expires_s);
        var link = s.bucketOf(&s.nodes[n].id);
        while (link.* != n) link = &s.nodes[link.*].next;
        link.* = s.nodes[n].next;
        s.len -= 1;
        s.heap[0] = s.heap[s.len];
        s.heap[s.len] = n;
        s.siftDown();
    }

    fn siftUp(s: *MemoryReplayStore, from: usize) void {
        var i = from;
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (s.expiry(parent) <= s.expiry(i)) return;
            std.mem.swap(u32, &s.heap[parent], &s.heap[i]);
            i = parent;
        }
    }

    fn siftDown(s: *MemoryReplayStore) void {
        var i: usize = 0;
        while (true) {
            var least = i;
            for ([_]usize{ 2 * i + 1, 2 * i + 2 }) |child| {
                if (child < s.len and s.expiry(child) < s.expiry(least)) least = child;
            }
            if (least == i) return;
            std.mem.swap(u32, &s.heap[least], &s.heap[i]);
            i = least;
        }
    }

    fn expiry(s: *const MemoryReplayStore, i: usize) i64 {
        return s.nodes[s.heap[i]].expires_s;
    }
};

// ── checking proofs (RFC 9449 §4.3) ─────────────────────────────────────────

/// What the proof has to belong to besides the request itself.
pub const Binding = union(enum) {
    /// A first token request: the proof brings the key (`Proof.jkt`), and the
    /// server binds the new token to it.
    none,
    /// A thumbprint known before: the refresh token of a public client
    /// (RFC 9449 §5), or `dpop_jkt` of the authorization request (§10).
    key: []const u8,
    /// A request to a protected resource: the access token as received, and
    /// the thumbprint it is bound to (`boundThumbprint`, or `cnf.jkt` of an
    /// introspection response, §6.2).
    access_token: struct { token: []const u8, jkt: []const u8 },
};

/// One request to check. `Guard` fills it from a `http.Server.Request`.
pub const Request = struct {
    /// The value of EVERY `DPoP` field of the request, so that check 1 is made
    /// here and not forgotten.
    fields: []const []const u8,
    /// The method as received.
    method: []const u8,
    /// The absolute URL as the client knows it. Behind a proxy that is not
    /// what this server sees. The query is ignored. A URL with a `#` matches no
    /// proof: a request has no fragment, and a router that cuts a target at `?`
    /// only reads what follows `#` as path. A caller that routes on the raw
    /// path refuses `.` and `..` segments itself: the comparison removes them.
    url: []const u8,
    binding: Binding,
};

/// Why a proof was refused. `oauthErrorCode` and `Guard` turn it into the
/// answer.
pub const VerifyError = error{
    /// Check 1: no `DPoP` field.
    MissingProof,
    /// Check 1: more than one `DPoP` field.
    MultipleProofs,
    /// Check 2: longer than `Options.max_proof_len`, not a JWT, a duplicate or
    /// mistyped member, a `crit` list.
    MalformedProof,
    /// Check 3: `jti`, `htm`, `htu` or `iat` is not there.
    MissingClaim,
    /// Check 3: an empty `jti`, or one longer than `Options.max_jti_len`.
    InvalidJti,
    /// Check 4: `typ` is not `dpop+jwt`.
    WrongType,
    /// Check 5: `alg` is not in `Options.algs`. `none` and HMAC never are.
    UnacceptableAlg,
    /// Check 7: the `jwk` holds a private or symmetric key.
    PrivateKeyInProof,
    /// Check 6: no `jwk`, or not a usable public key for `alg`.
    InvalidJwk,
    /// Check 6: the signature does not verify under that key.
    BadSignature,
    /// Check 8.
    MethodMismatch,
    /// Check 9.
    UrlMismatch,
    /// Check 10: this server hands out nonces and the proof has none.
    NonceRequired,
    /// Check 10: the nonce is not one of ours, or too old.
    NonceMismatch,
    /// Check 11: `iat` is older than `Options.max_age_s`.
    ProofExpired,
    /// Check 11: `iat` is further ahead than `Options.max_future_s`.
    ProofFromFuture,
    /// Check 12: `ath` is missing or not the hash of the access token; or it
    /// is there and no access token is.
    TokenHashMismatch,
    /// Check 12: the proof's key is not the bound one.
    KeyMismatch,
    /// §11.1: this proof was used before.
    Replayed,
    /// §11.1: the replay store has no room. The server's trouble, not the
    /// client's.
    ReplayStoreFull,
    /// §11.1: the replay store did not answer.
    ReplayStoreUnavailable,
    OutOfMemory,
};

/// The `error` code for a token endpoint's 400 answer (RFC 9449 §5, §8), or
/// null when the fault is the server's (answer 503, or 500 for `OutOfMemory`).
pub fn oauthErrorCode(err: VerifyError) ?[]const u8 {
    return switch (err) {
        error.NonceRequired, error.NonceMismatch => error_use_nonce,
        error.ReplayStoreFull, error.ReplayStoreUnavailable, error.OutOfMemory => null,
        else => error_invalid_proof,
    };
}

/// What a checked proof says.
pub const Proof = struct {
    /// Thumbprint of the key it was signed with: `cnf.jkt` for a new token.
    jkt: HashText,
    iat: i64,
    /// The nonce for the client's next request, to send as `DPoP-Nonce`. Null
    /// when the server uses no nonces or the client has the newest one.
    next_nonce: ?StatelessNonces.Nonce,
};

/// Checks proofs under one policy. Plain data; use it from any thread.
pub const Verifier = struct {
    options: Options,

    pub const Replay = union(enum) {
        store: ReplayStore,
        /// No replay check: whoever gets hold of a proof can use it again until
        /// it expires, at the same URL with the same method.
        unchecked,
    };

    pub const Options = struct {
        /// Whether a proof is good once. No default.
        replay: Replay,
        /// Accepted signature algorithms; they are also the `algs` of a
        /// challenge. `EdDSA` stands for `Ed25519` (RFC 9864) too.
        algs: []const Alg = &.{ .ES256, .EdDSA },
        /// How long after `iat` a proof is accepted.
        max_age_s: u32 = 60,
        /// How far `iat` may lie ahead of this server's clock.
        max_future_s: u32 = 30,
        /// Hand out nonces and require one in each proof. Must not move.
        nonces: ?*const StatelessNonces = null,
        /// Check 11 by `iat`, or by the age of the nonce: §4.3 allows both.
        /// `.nonce` serves clients whose clock is wrong, needs `nonces`, and
        /// then `max_age_s` and `max_future_s` are not used.
        time: enum { iat, nonce } = .iat,
        /// Longest `DPoP` field. 4 KiB holds an RSA-4096 proof; ML-DSA needs
        /// up to 12 KiB. Never above `jwt.max_token_len`.
        max_proof_len: usize = 4096,
        /// Longest `jti`. A UUID has 36 characters. Only its hash is kept.
        max_jti_len: usize = 256,
    };

    /// `algs` empty, `none`, unknown or symmetric; `time = .nonce` without
    /// `nonces`.
    pub const InitError = error{InvalidOptions};

    pub fn init(options: Options) InitError!Verifier {
        if (options.algs.len == 0) return error.InvalidOptions;
        for (options.algs) |a| switch (a) {
            .none, .unknown, .HS256, .HS384, .HS512 => return error.InvalidOptions,
            else => {},
        };
        if (options.time == .nonce and options.nonces == null) return error.InvalidOptions;
        return .{ .options = options };
    }

    /// Every check of RFC 9449 §4.3, in its order, except that 7 comes before
    /// 6 (the key is looked at before it is used); then the replay check, last,
    /// so that only a proof that is good otherwise takes room in the store.
    /// `gpa` holds the decoded proof during the call.
    ///
    /// Verify the access token itself BEFORE this and take `jkt` from it: a
    /// proof alone says nothing about access (§4).
    // secret-api-ok: `Proof` holds a public key's thumbprint and a nonce that is sent to the client
    pub fn verify(v: *const Verifier, gpa: std.mem.Allocator, req: Request, now_s: i64) VerifyError!Proof {
        const o = &v.options;
        // 1.
        if (req.fields.len == 0) return error.MissingProof;
        if (req.fields.len != 1) return error.MultipleProofs;
        // 2.
        if (req.fields[0].len > o.max_proof_len) return error.MalformedProof;
        var token = root.parse(gpa, req.fields[0]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedProof,
        };
        defer token.deinit();
        // 3.
        const jti = token.claims.jti orelse return error.MissingClaim;
        if (jti.len == 0 or jti.len > o.max_jti_len) return error.InvalidJti;
        const htm = (try stringClaim(&token, "htm")) orelse return error.MissingClaim;
        const htu = (try stringClaim(&token, "htu")) orelse return error.MissingClaim;
        const iat = token.claims.iat orelse return error.MissingClaim;
        // 4.
        if (!std.mem.eql(u8, token.header.typ orelse "", proof_typ)) return error.WrongType;
        // 5. RFC 9864 names EdDSA over Ed25519 "Ed25519"; the key decides the curve either way.
        if (std.mem.eql(u8, token.header.alg, "Ed25519")) token.alg = .EdDSA;
        if (std.mem.findScalar(Alg, o.algs, token.alg) == null) return error.UnacceptableAlg;
        // 7, 6.
        const jkt = try checkSignature(&token);
        // 8.
        if (req.method.len == 0 or !std.mem.eql(u8, htm, req.method)) return error.MethodMismatch;
        // 9.
        if (!sameUrl(htu, req.url)) return error.UrlMismatch;
        // 10.
        var next_nonce: ?StatelessNonces.Nonce = null;
        var nonce_expires_s: i64 = 0;
        if (o.nonces) |nonces| {
            const nonce = (try stringClaim(&token, "nonce")) orelse return error.NonceRequired;
            nonce_expires_s = nonces.check(nonce, now_s) orelse return error.NonceMismatch;
            const newest = nonces.current(now_s);
            if (!std.mem.eql(u8, nonce, &newest)) next_nonce = newest;
        }
        // 11.
        const expires_s = switch (o.time) {
            .iat => blk: {
                if (iat > now_s +| o.max_future_s) return error.ProofFromFuture;
                const until = iat +| o.max_age_s;
                if (until < now_s) return error.ProofExpired;
                break :blk until;
            },
            .nonce => nonce_expires_s,
        };
        // 12.
        const ath = try stringClaim(&token, "ath");
        const bound: ?[]const u8 = switch (req.binding) {
            .none => null,
            .key => |k| k,
            .access_token => |t| t.jkt,
        };
        switch (req.binding) {
            .access_token => |t| if (!std.mem.eql(u8, ath orelse "", &accessTokenHash(t.token))) return error.TokenHashMismatch,
            // §7: a proof made for an access token is not usable without it.
            .none, .key => if (ath != null) return error.TokenHashMismatch,
        }
        if (bound) |k| if (!std.mem.eql(u8, k, &jkt)) return error.KeyMismatch;
        // §11.1.
        switch (o.replay) {
            .unchecked => {},
            .store => |s| {
                var id: ReplayId = undefined;
                var h = Sha256.init(.{});
                h.update(&jkt); // fixed length, so the two parts cannot be shifted
                h.update(jti);
                h.final(&id);
                switch (s.claim(&id, expires_s, now_s)) {
                    .fresh => {},
                    .replayed => return error.Replayed,
                    .full => return error.ReplayStoreFull,
                    .unavailable => return error.ReplayStoreUnavailable,
                }
            },
        }
        return .{ .jkt = jkt, .iat = iat, .next_nonce = next_nonce };
    }
};

/// A string claim, null when absent; any other type is a malformed proof.
fn stringClaim(token: *const root.ParsedToken, name: []const u8) error{MalformedProof}!?[]const u8 {
    return switch (token.claims.claim(name) orelse return null) {
        .string => |s| s,
        else => error.MalformedProof,
    };
}

fn sameUrl(htu: []const u8, url: []const u8) bool {
    // Only the proof's side may carry a fragment (§4.3 says to ignore it there).
    if (std.mem.findScalar(u8, url, '#') != null) return false;
    var a_buf: [url_buf_len]u8 = undefined;
    var b_buf: [url_buf_len]u8 = undefined;
    const a = normalizeUrl(&a_buf, htu) catch return false;
    const b = normalizeUrl(&b_buf, url) catch return false;
    return std.mem.eql(u8, a, b);
}

/// Members only a private or symmetric JWK has (RFC 7518 §6.2.2, §6.3.2, §6.4,
/// RFC 8037 §2, RFC 9964 §5).
const private_members = [_][]const u8{ "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv" };

/// Checks 7 and 6; the thumbprint of the key.
fn checkSignature(token: *const root.ParsedToken) VerifyError!HashText {
    const value = token.header.param("jwk") orelse return error.InvalidJwk;
    if (value != .object) return error.InvalidJwk;
    const obj = &value.object;
    for (private_members) |m| if (obj.contains(m)) return error.PrivateKeyInProof;
    if (obj.count() > max_jwk_members) return error.InvalidJwk;
    const jwk = root.jwkFromValue(token.arena.allocator(), value, .network) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.OctFromNetwork, error.PrivFromNetwork => return error.PrivateKeyInProof,
        else => return error.InvalidJwk,
    };
    // A key that says it is not for this: `use`, `key_ops`, `alg`.
    if (!jwk.may_verify or (jwk.use orelse .sig) != .sig) return error.InvalidJwk;
    if (obj.get("alg")) |a| {
        const pinned = if (std.mem.eql(u8, a.string, "Ed25519")) Alg.EdDSA else Alg.fromString(a.string);
        if (pinned != token.alg) return error.InvalidJwk;
    }
    root.verify(token, jwk.key) catch |err| switch (err) {
        error.BadSignature => return error.BadSignature,
        else => return error.InvalidJwk, // `alg` and key type disagree
    };
    return (parsedPublicJwk(obj) orelse return error.InvalidJwk).thumbprint();
}

/// The thumbprint members of a JWK that `jwkFromValue` accepted, so each is a
/// string of canonical base64url and `crv` / `alg` a name we know. An RSA
/// integer with a leading zero octet is refused (RFC 7518 §6.3.1): it would
/// give one key a second thumbprint.
fn parsedPublicJwk(obj: *const std.json.ObjectMap) ?PublicJwk {
    const kty = memberText(obj, "kty") orelse return null;
    if (std.mem.eql(u8, kty, "EC")) return .{ .ec = .{
        .crv = memberText(obj, "crv") orelse return null,
        .x = memberText(obj, "x") orelse return null,
        .y = memberText(obj, "y") orelse return null,
    } };
    if (std.mem.eql(u8, kty, "OKP")) return .{ .okp = .{ .x = memberText(obj, "x") orelse return null } };
    if (std.mem.eql(u8, kty, "AKP")) return .{ .akp = .{
        .alg = memberText(obj, "alg") orelse return null,
        .public = memberText(obj, "pub") orelse return null,
    } };
    if (std.mem.eql(u8, kty, "RSA")) {
        const n = memberText(obj, "n") orelse return null;
        const e = memberText(obj, "e") orelse return null;
        if (leadingZeroOctet(n) or leadingZeroOctet(e)) return null;
        return .{ .rsa = .{ .n = n, .e = e } };
    }
    return null;
}

fn memberText(obj: *const std.json.ObjectMap, name: []const u8) ?[]const u8 {
    return switch (obj.get(name) orelse return null) {
        .string => |s| s,
        else => null,
    };
}

/// Whether base64url `s` decodes to a first octet of zero: 'A', then one of
/// the sixteen letters whose upper two bits are zero.
fn leadingZeroOctet(s: []const u8) bool {
    return s.len < 2 or (s[0] == 'A' and s[1] >= 'A' and s[1] <= 'P');
}

/// The thumbprint an access token is bound to: `cnf.jkt` (RFC 9449 §6.1).
/// Null: the token is not bound to a DPoP key. A `cnf` that is no object, or a
/// `jkt` that is no thumbprint, is an error and not "unbound".
pub fn boundThumbprint(claims: root.Claims) error{InvalidConfirmation}!?[]const u8 {
    const cnf = claims.claim("cnf") orelse return null;
    if (cnf != .object) return error.InvalidConfirmation;
    const jkt = switch (cnf.object.get("jkt") orelse return null) {
        .string => |s| s,
        else => return error.InvalidConfirmation,
    };
    if (jkt.len != hash_text_len) return error.InvalidConfirmation;
    return jkt;
}

// ── challenges and the guard (RFC 9449 §7, §9) ──────────────────────────────

pub const ChallengeParams = struct {
    /// No '"', CR, LF or NUL in it.
    realm: ?[]const u8 = null,
    error_code: ?[]const u8 = null,
    /// Text for developers, same characters as `realm`.
    error_description: ?[]const u8 = null,
    scopes: []const []const u8 = &.{},
    algs: []const Alg = &.{},
};

/// Write a `WWW-Authenticate: DPoP …` value (RFC 9449 §7.1). For `.EdDSA` both
/// its names are listed: a client may know only one.
pub fn writeChallenge(w: *Writer, p: ChallengeParams) Writer.Error!void {
    try w.writeAll("DPoP");
    var sep: []const u8 = " ";
    const quoted = [_]struct { []const u8, ?[]const u8 }{
        .{ "realm", p.realm }, .{ "error", p.error_code }, .{ "error_description", p.error_description },
    };
    for (quoted) |q| if (q[1]) |value| {
        try w.print("{s}{s}=\"{s}\"", .{ sep, q[0], value });
        sep = ", ";
    };
    if (p.scopes.len != 0) {
        try w.print("{s}scope=\"", .{sep});
        for (p.scopes, 0..) |s, i| try w.print("{s}{s}", .{ if (i == 0) "" else " ", s });
        try w.writeByte('"');
        sep = ", ";
    }
    if (p.algs.len != 0) {
        try w.print("{s}algs=\"", .{sep});
        for (p.algs, 0..) |a, i| {
            try w.print("{s}{t}", .{ if (i == 0) "" else " ", a });
            if (a == .EdDSA) try w.writeAll(" Ed25519");
        }
        try w.writeByte('"');
    }
}

/// A resource server's check of a whole request: the access token under the
/// policy of a `jwt.Guard`, then the proof. `authenticate` for any host,
/// `middleware` for `router`. The guard, its `tokens` and its `verifier` must
/// outlive every request, at stable addresses.
pub const Guard = struct {
    gpa: std.mem.Allocator,
    tokens: *root.Guard,
    verifier: *const Verifier,
    /// Scheme, authority and path prefix, without the final "/". Owned.
    base: []const u8,
    bearer: Bearer,
    protect: root.Protect,
    challenges: std.EnumArray(Challenge, []const u8),

    /// Whether tokens without a key are let in under the `Bearer` scheme.
    pub const Bearer = enum {
        /// Only DPoP. The default.
        refused,
        /// `Authorization: Bearer` too, for a token that is NOT bound to a
        /// key; a bound one is refused there (RFC 9449 §7.2).
        unbound_tokens,
    };

    pub const Options = struct {
        /// Checks the access token: key source, issuer, audience, `at+jwt`,
        /// scopes, clock and lock are its.
        tokens: *root.Guard,
        verifier: *const Verifier,
        /// What a client writes in front of the path: `https://api.example.com`,
        /// with a port if it is not the default, and with a path prefix if a
        /// proxy strips one. REQUIRED, and the only source: the `Host` and
        /// `X-Forwarded-*` fields are the sender's to choose. A server with
        /// several names needs a guard for each.
        origin: []const u8,
        bearer: Bearer = .refused,
        /// Which methods are checked by `middleware`.
        protect: root.Protect = .all,
        /// `realm` of the challenges. No '"', CR, LF or NUL.
        realm: ?[]const u8 = null,
    };

    pub const InitError = error{ OutOfMemory, InvalidOrigin, InvalidRealm };

    const Challenge = enum { none, request, token, proof, nonce, scope, bearer_token, bearer_scope };

    pub fn init(gpa: std.mem.Allocator, options: Options) InitError!Guard {
        if (options.realm) |r| for (r) |c| if (c == '"' or c == '\r' or c == '\n' or c == 0) return error.InvalidRealm;
        if (std.mem.findAny(u8, options.origin, "?#") != null) return error.InvalidOrigin;
        var buf: [url_buf_len]u8 = undefined;
        const normal = normalizeUrl(&buf, options.origin) catch return error.InvalidOrigin;

        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        var g: Guard = .{
            .gpa = gpa,
            .tokens = options.tokens,
            .verifier = options.verifier,
            .base = try gpa.dupe(u8, std.mem.trimEnd(u8, normal, "/")),
            .bearer = options.bearer,
            .protect = options.protect,
            .challenges = .initFill(""),
        };
        errdefer g.deinit();
        for (std.enums.values(Challenge)) |c| {
            var w: Writer.Allocating = .init(arena_state.allocator());
            g.writeChallenges(&w.writer, c, options.realm) catch return error.OutOfMemory;
            g.challenges.set(c, try gpa.dupe(u8, w.written()));
        }
        return g;
    }

    pub fn deinit(g: *Guard) void {
        for (g.challenges.values) |c| g.gpa.free(c);
        g.gpa.free(g.base);
        g.* = undefined;
    }

    /// RFC 9449 §7.2: the scheme the client used gets the error, the other one
    /// is only listed; both get it when both were used.
    fn writeChallenges(g: *const Guard, w: *Writer, c: Challenge, realm: ?[]const u8) Writer.Error!void {
        const scopes: []const []const u8 = switch (c) {
            .scope, .bearer_scope => g.tokens.required_scopes,
            else => &.{},
        };
        const code: ?[]const u8 = switch (c) {
            .none => null,
            .request => "invalid_request",
            .token, .bearer_token => "invalid_token",
            .proof => error_invalid_proof,
            .nonce => error_use_nonce,
            .scope, .bearer_scope => "insufficient_scope",
        };
        const by_bearer = c == .bearer_token or c == .bearer_scope;
        if (g.bearer == .unbound_tokens) {
            const mine = by_bearer or c == .request;
            try root.writeBearerChallenge(w, .{
                .realm = realm,
                .error_code = if (mine) code else null,
                .scopes = if (mine) scopes else &.{},
            });
            try w.writeAll(", ");
        }
        try writeChallenge(w, .{
            .realm = realm,
            .error_code = if (by_bearer) null else code,
            .scopes = if (by_bearer) &.{} else scopes,
            .algs = g.verifier.options.algs,
        });
    }

    pub const Reason = VerifyError || error{
        /// No `Authorization` field, another scheme, or no token in it.
        MissingToken,
        /// More than one `Authorization` field (§7.2, Figure 19).
        MultipleAuthorization,
        /// The access token did not pass `tokens`, or its `cnf` is malformed.
        InvalidToken,
        /// A `DPoP` token that is not bound to a key.
        TokenNotBound,
        /// A bound token under the `Bearer` scheme (§7.2).
        BoundTokenAsBearer,
        /// Under the `DPoP` scheme: a request-target with a `#`, or with a `.`
        /// or `..` segment (`%2e` too). `htu` could not tell which resource a
        /// router serves for it. 400, since no new proof would help.
        InvalidTarget,
        InsufficientScope,
    };

    /// A refusal, ready to be sent.
    pub const Denial = struct {
        status: u16,
        /// For a log. The answer to the client carries only the `error` code.
        reason: Reason,
        /// The `WWW-Authenticate` value; it lives as long as the guard. Null
        /// for 503.
        challenge: ?[]const u8,
        /// The `DPoP-Nonce` value, when the server uses nonces.
        nonce: ?StatelessNonces.Nonce,

        /// Send it: status, `WWW-Authenticate`, `DPoP-Nonce`, `Cache-Control:
        /// no-store` (§8.2) and a short body.
        // secret-api-ok: the nonce in it is what this sends to the client
        pub fn write(d: *const Denial, res: *http.Server.ResponseWriter) !void {
            res.setStatus(d.status);
            if (d.challenge) |c| try res.setHeader("WWW-Authenticate", c);
            if (d.nonce) |*n| try res.setHeader("DPoP-Nonce", n);
            try res.setHeader("Cache-Control", "no-store");
            try res.setHeader("Content-Type", "text/plain");
            try res.writeAll(switch (d.status) {
                400 => "Bad request\n",
                403 => "Insufficient scope\n",
                503 => "Service unavailable\n",
                else => "Unauthorized\n",
            });
        }
    };

    /// A request that passed. Owns the token; `deinit` it.
    pub const Access = struct {
        token: root.ParsedToken,
        /// The key the client proved to hold; null for a `Bearer` token.
        jkt: ?HashText,
        /// To send as `DPoP-Nonce` with the answer (`middleware` does).
        next_nonce: ?StatelessNonces.Nonce,

        pub fn deinit(a: *Access) void {
            a.token.deinit();
        }
    };

    pub const Outcome = union(enum) { granted: Access, denied: Denial };

    /// Check one request: the access token first, then the proof against the
    /// key the token names, then the scopes. A proof is written down as used
    /// only for a token that is good. An allocation failure is an error, not a
    /// refusal.
    // secret-api-ok: `Outcome` holds the caller's own token and a nonce for the client; the nonce key stays under the burn in `StatelessNonces`
    pub fn authenticate(g: *Guard, gpa: std.mem.Allocator, req: *const http.Server.Request) error{OutOfMemory}!Outcome {
        const now_s = g.tokens.clock.now();
        var scheme: Scheme = .dpop;
        const access = g.check(gpa, req, now_s, &scheme) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return .{ .denied = g.denial(err, scheme, now_s) };
        };
        return .{ .granted = access };
    }

    const Scheme = enum { dpop, bearer };

    fn check(g: *Guard, gpa: std.mem.Allocator, req: *const http.Server.Request, now_s: i64, scheme: *Scheme) Reason!Access {
        var auth = req.headerAll("authorization");
        const value = std.mem.trim(u8, auth.next() orelse return error.MissingToken, " \t");
        if (auth.next() != null) return error.MultipleAuthorization;
        const sp = std.mem.findScalar(u8, value, ' ') orelse return error.MissingToken;
        const credential = std.mem.trimStart(u8, value[sp..], " ");
        if (std.ascii.eqlIgnoreCase(value[0..sp], "DPoP")) {
            scheme.* = .dpop;
        } else if (g.bearer == .unbound_tokens and std.ascii.eqlIgnoreCase(value[0..sp], "Bearer")) {
            scheme.* = .bearer;
        } else return error.MissingToken;

        if (scheme.* == .dpop and !plainTarget(req.target)) return error.InvalidTarget;

        var ctx = g.tokens.verifyToken(gpa, credential) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidToken,
        };
        errdefer ctx.deinit();
        const bound = boundThumbprint(ctx.claims()) catch return error.InvalidToken;

        var access: Access = .{ .token = ctx.token, .jkt = null, .next_nonce = null };
        switch (scheme.*) {
            .bearer => if (bound != null) return error.BoundTokenAsBearer,
            .dpop => {
                var fields: [2][]const u8 = undefined; // two are as wrong as ten
                var n: usize = 0;
                var it = req.headerAll("dpop");
                while (n < fields.len) : (n += 1) fields[n] = it.next() orelse break;
                var url_buf: [max_url_len]u8 = undefined;
                const proof = try g.verifier.verify(gpa, .{
                    .fields = fields[0..n],
                    .method = req.methodName(),
                    .url = g.externalUrl(&url_buf, req.target) orelse return error.UrlMismatch,
                    .binding = .{ .access_token = .{ .token = credential, .jkt = bound orelse return error.TokenNotBound } },
                }, now_s);
                access.jkt = proof.jkt;
                access.next_nonce = proof.next_nonce;
            },
        }
        root.requireAllScopes(ctx.claims(), g.tokens.required_scopes) catch return error.InsufficientScope;
        return access;
    }

    /// False for a target whose `htu` would not be what a router serves: one
    /// with a `#` anywhere, or with a path segment that is `.` or `..` as
    /// written or percent-decoded.
    fn plainTarget(target: []const u8) bool {
        if (std.mem.findScalar(u8, target, '#') != null) return false;
        const end = std.mem.findScalar(u8, target, '?') orelse target.len;
        var it = std.mem.splitScalar(u8, target[0..end], '/');
        while (it.next()) |seg| {
            var rest = seg;
            var dots: usize = 0;
            while (rest.len != 0) : (dots += 1) {
                if (rest[0] == '.') {
                    rest = rest[1..];
                } else if (std.ascii.startsWithIgnoreCase(rest, "%2e")) {
                    rest = rest[3..];
                } else break;
            }
            if (rest.len == 0 and (dots == 1 or dots == 2)) return false;
        }
        return true;
    }

    /// `base` and the path of the request-target; null for one without a path
    /// (`*`, CONNECT) and one that does not fit.
    fn externalUrl(g: *const Guard, buf: *[max_url_len]u8, target: []const u8) ?[]const u8 {
        const end = std.mem.findScalar(u8, target, '?') orelse target.len;
        const path = if (std.mem.startsWith(u8, target, "/"))
            target[0..end]
        else blk: { // absolute-form: its authority is not what counts here
            const at = std.mem.find(u8, target[0..end], "://") orelse return null;
            const slash = std.mem.findScalarPos(u8, target[0..end], at + 3, '/') orelse break :blk "/";
            break :blk target[slash..end];
        };
        return std.mem.print(buf, "{s}{s}", .{ g.base, path }) catch null;
    }

    fn denial(g: *const Guard, err: Reason, scheme: Scheme, now_s: i64) Denial {
        const c: ?Challenge = switch (err) {
            error.MissingToken => .none,
            error.MultipleAuthorization, error.InvalidTarget => .request,
            error.InvalidToken => if (scheme == .bearer) .bearer_token else .token,
            error.BoundTokenAsBearer => .bearer_token,
            error.TokenNotBound, error.KeyMismatch => .token, // Figure 16
            error.InsufficientScope => if (scheme == .bearer) .bearer_scope else .scope,
            error.NonceRequired, error.NonceMismatch => .nonce,
            error.ReplayStoreFull, error.ReplayStoreUnavailable, error.OutOfMemory => null,
            else => .proof,
        };
        return .{
            .status = if (c) |k| switch (k) {
                .request => 400,
                .scope, .bearer_scope => 403,
                else => 401,
            } else 503,
            .reason = err,
            .challenge = if (c) |k| g.challenges.get(k) else null,
            .nonce = if (g.verifier.options.nonces) |n| n.current(now_s) else null,
        };
    }

    /// A `router.Middleware` with this policy: a refused request is answered
    /// here; for an admitted one `jwt.identityOf(ctx)` works as behind
    /// `jwt.ResourceServer`, and a client whose nonce is not the newest gets
    /// the next one with the answer.
    pub fn middleware(g: *Guard) router.Middleware {
        return .{ .state = g, .run = run };
    }

    fn run(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const g: *Guard = @ptrCast(@alignCast(state.?));
        if (!g.protect.covers(ctx.req.method)) return next.run(ctx);
        var outcome = try g.authenticate(g.gpa, ctx.req);
        switch (outcome) {
            .denied => |*d| return d.write(ctx.res),
            .granted => |*access| {
                defer access.deinit();
                if (access.next_nonce) |*n| {
                    try ctx.res.setHeader("DPoP-Nonce", n);
                    try ctx.res.setHeader("Cache-Control", "no-store");
                }
                var ident: root.Identity = .{ .token = &access.token };
                const saved = ctx.data;
                ctx.data = &ident;
                defer ctx.data = saved;
                const saved_typed = try ctx.setTyped(root.Identity, &ident);
                defer _ = ctx.setTyped(root.Identity, saved_typed) catch {};
                return next.run(ctx);
            },
        }
    }
};

test "RFC 7638 §3.1: the published RSA key's thumbprint, other members ignored" {
    const text =
        \\{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, text, .{});
    defer parsed.deinit();
    const jwk = parsedPublicJwk(&parsed.value.object).?;
    try std.testing.expectEqualStrings("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", &jwk.thumbprint());
    // One key, one thumbprint: a padded integer is not another name for it.
    for ([_][]const u8{ "AAEAAQ", "AQAB", "", "AP8", "AQ" }, [_]bool{ true, false, true, true, false }) |s, want|
        try std.testing.expectEqual(want, leadingZeroOctet(s));
}

test "Guard.plainTarget: a `#` or a dot segment, as written or percent-decoded, is no plain target" {
    for ([_][]const u8{
        "/public#/../admin", "/things/1#2", "/admin#",             "/admin?x=1#y",
        "/files/../admin",   "/admin/.",    "/files/%2E%2e/admin", "http://internal:8080/files/../admin",
    }) |t| try std.testing.expect(!Guard.plainTarget(t));
    for ([_][]const u8{ "/", "/files/...", "/files/.a", "/admin?next=/a/../b", "/a%23b" }) |t|
        try std.testing.expect(Guard.plainTarget(t));
}
