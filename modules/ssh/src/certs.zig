// SPDX-License-Identifier: MIT

//! OpenSSH certificates (`*-cert-v01@openssh.com`, OpenSSH `PROTOCOL.certkeys`):
//! a public key, signed by a certificate authority (CA) key together with
//! what it is valid for — the shape of Go `x/crypto/ssh`'s `Certificate`,
//! `CertChecker` and `Certificate.SignCert`.
//!
//! Wire format (`PROTOCOL.certkeys`), every certificate type alike:
//!
//!     string    cert type ("ssh-ed25519-cert-v01@openssh.com", …)
//!     string    nonce
//!     ....      the certified key's fields: what its plain blob carries
//!               after its type string (ed25519: string pk; rsa: mpint e,
//!               mpint n; ecdsa: string curve, string Q; mldsa44-ed25519
//!               and mldsa87-p384: string pk)
//!     uint64    serial
//!     uint32    type (1 user, 2 host)
//!     string    key id
//!     string    valid principals (a packed list of strings)
//!     uint64    valid after
//!     uint64    valid before
//!     string    critical options
//!     string    extensions
//!     string    reserved
//!     string    signature key (the CA's public key blob)
//!     string    signature (by the CA, over every byte above it)
//!
//! Options and extensions are `string name || string data`, `data` either
//! empty or one `string` holding the value; names strictly increasing
//! (`PROTOCOL.certkeys`: "lexically ordered", Go refuses anything else).
//!
//! Algorithm names: a certificate's KEXINIT host-key / `publickey` algorithm
//! is its type for every key type but RSA, whose certificate type
//! `ssh-rsa-cert-v01@openssh.com` signs as `rsa-sha2-256-cert-v01@openssh.com`
//! or `rsa-sha2-512-cert-v01@openssh.com` (`PROTOCOL.certkeys`, RFC 8332's
//! split carried over). The signature inside the request or the KEX reply is
//! the PLAIN one (`ssh-ed25519`, `rsa-sha2-512`, …), made by the certified
//! key. `ssh-rsa-cert-v01@openssh.com` as an algorithm (SHA-1) is refused, as
//! the plain `ssh-rsa` is.
//!
//! Checking a certificate is `CertChecker`'s job (Go's): the CA's signature,
//! the certificate type, the validity window against the caller's clock, the
//! principal, the critical options the caller understands and a revocation
//! callback. `CertChecker` plugs in as a `transport.HostKeyVerifier` (host
//! certificates, client side) and as a `userauth.PublickeyCallback` (user
//! certificates, server side); a client offers a user certificate through
//! `userauth.Signer.fromCertificate`.
//!
//! Every slice a parsed `Certificate` carries is borrowed from the blob it was
//! parsed from, except the certified key's plain blob, which `parse`
//! reassembles in the `Certificate` itself (`key()`). Nothing here allocates
//! except `sign`.

const std = @import("std");
const messages = @import("messages.zig");
const keys = @import("keys.zig");
const transport = @import("transport.zig");
const server = @import("server.zig");
const userauth = @import("userauth.zig");
const mldsa_ed25519 = @import("mldsa_ed25519.zig");
const mldsa_p384 = @import("mldsa_p384.zig");

const Cursor = messages.Cursor;
const PublicKey = keys.PublicKey;
const KeyType = keys.KeyType;

/// `PROTOCOL.certkeys` certificate types.
pub const CertType = enum(u32) {
    user = 1,
    host = 2,
    _,
};

/// `valid before` meaning "forever" (Go `CertTimeInfinity`).
pub const time_infinity: u64 = std.math.maxInt(u64);

/// Largest certificate blob `Certificate.parse` takes: room for a
/// `ssh-mldsa87-p384` key certified by a `ssh-mldsa87-p384` CA (about
/// 10.3 KiB) plus principals and options. `userauth.max_key_blob_len` is
/// smaller.
pub const max_cert_blob_len = 16 * 1024;

/// One certificate algorithm: the name negotiated in KEXINIT or named in a
/// `publickey` request, the certificate type inside the blob, and the plain
/// signature algorithm the certified key signs with.
pub const Algorithm = struct {
    name: []const u8,
    cert_type: []const u8,
    plain: []const u8,
    kind: KeyType,
};

/// The certificate algorithms this module verifies and signs with, in
/// OpenSSH's preference order for certificates (`myproposal.h` 1.89, OpenSSH
/// 10.7: the hybrids, P-384 and P-521, then the 256-bit curves).
pub const algorithms = [_]Algorithm{
    .{ .name = mldsa_cert_type, .cert_type = mldsa_cert_type, .plain = mldsa_ed25519.name, .kind = .mldsa44_ed25519 },
    .{ .name = mldsa87_cert_type, .cert_type = mldsa87_cert_type, .plain = mldsa_p384.name, .kind = .mldsa87_p384 },
    .{ .name = "ecdsa-sha2-nistp384-cert-v01@openssh.com", .cert_type = "ecdsa-sha2-nistp384-cert-v01@openssh.com", .plain = "ecdsa-sha2-nistp384", .kind = .ecdsa_p384 },
    .{ .name = "ecdsa-sha2-nistp521-cert-v01@openssh.com", .cert_type = "ecdsa-sha2-nistp521-cert-v01@openssh.com", .plain = "ecdsa-sha2-nistp521", .kind = .ecdsa_p521 },
    .{ .name = "ssh-ed25519-cert-v01@openssh.com", .cert_type = "ssh-ed25519-cert-v01@openssh.com", .plain = "ssh-ed25519", .kind = .ed25519 },
    .{ .name = "ecdsa-sha2-nistp256-cert-v01@openssh.com", .cert_type = "ecdsa-sha2-nistp256-cert-v01@openssh.com", .plain = "ecdsa-sha2-nistp256", .kind = .ecdsa_p256 },
    .{ .name = "rsa-sha2-512-cert-v01@openssh.com", .cert_type = rsa_cert_type, .plain = "rsa-sha2-512", .kind = .rsa },
    .{ .name = "rsa-sha2-256-cert-v01@openssh.com", .cert_type = rsa_cert_type, .plain = "rsa-sha2-256", .kind = .rsa },
};

/// The certificate form of `ssh-mldsa44-ed25519`. Unlike the older
/// certificate types it has no `-v01@openssh.com` suffix: OpenSSH 10.6p2's
/// `ssh -Q key` lists `ssh-mldsa44-ed25519-cert`, its `ssh-keygen -s` writes
/// that type string into the blob, and its `sshd` refuses the suffixed name
/// ("Bad key types") as a `HostKeyAlgorithms` value.
pub const mldsa_cert_type = "ssh-mldsa44-ed25519-cert";
/// The certificate form of `ssh-mldsa87-p384`, named the same way.
pub const mldsa87_cert_type = "ssh-mldsa87-p384-cert";
const rsa_cert_type = "ssh-rsa-cert-v01@openssh.com";

/// The algorithm names of `algorithms`, for `transport.supported_host_key_algorithms`.
pub const algorithm_names = blk: {
    var names: [algorithms.len][]const u8 = undefined;
    for (algorithms, 0..) |a, i| names[i] = a.name;
    break :blk names;
};

/// The certificate algorithm named `name` (KEXINIT / `publickey`), or null.
pub fn algorithmFor(name: []const u8) ?Algorithm {
    for (algorithms) |a| if (std.mem.eql(u8, a.name, name)) return a;
    return null;
}

/// The certificate algorithm a key signing with plain algorithm `plain`
/// uses when it presents a certificate (`rsa-sha2-512` ->
/// `rsa-sha2-512-cert-v01@openssh.com`), or null.
pub fn algorithmForPlain(plain: []const u8) ?Algorithm {
    for (algorithms) |a| if (std.mem.eql(u8, a.plain, plain)) return a;
    return null;
}

/// The key type a certificate TYPE string certifies, or null.
pub fn kindOfCertType(cert_type: []const u8) ?KeyType {
    for (algorithms) |a| if (std.mem.eql(u8, a.cert_type, cert_type)) return a.kind;
    return null;
}

/// True when `type_name` is a certificate type this module knows.
pub fn isCertType(type_name: []const u8) bool {
    return kindOfCertType(type_name) != null;
}

/// The certificate type string for key type `kind`.
pub fn certTypeFor(kind: KeyType) []const u8 {
    for (algorithms) |a| if (a.kind == kind) return a.cert_type;
    unreachable; // every KeyType has a certificate type above (test-pinned)
}

pub const ParseError = error{
    /// Truncated, trailing bytes, a field of the wrong shape, options out of
    /// order or duplicated, a signature key that does not parse.
    InvalidCertificate,
    /// A certificate type, or a CA key type, this module does not support.
    UnsupportedKeyType,
};

pub const CheckError = error{
    /// The CA's signature does not verify, or names an algorithm that is not
    /// the CA key's (or the SHA-1 `ssh-rsa`).
    BadSignature,
    /// A host certificate where a user one was needed, or the reverse.
    WrongCertType,
    /// The principal is not among the certificate's valid principals.
    PrincipalNotAllowed,
    /// The clock is before `valid after`.
    NotYetValid,
    /// The clock is at or after `valid before`.
    Expired,
    /// A critical option the checker does not support (`source-address`
    /// excepted: `serveUserauth` enforces it).
    UnsupportedCriticalOption,
    /// The CA is not trusted for this principal / host (`is_user_authority`
    /// / `is_host_authority` said no, or is not set).
    UnknownAuthority,
    /// `is_revoked` said so.
    Revoked,
    /// The key is not a certificate and the checker has no fallback.
    NotACertificate,
    /// The certificate does not parse (`ParseError` folded in).
    InvalidCertificate,
    /// The certificate's options do not fit the checker's grant storage
    /// (`CertChecker.max_grant_options`, `max_grant_bytes`).
    TooManyOptions,
};

/// One option or extension, `value` decoded from its inner string (`""` for
/// a flag). Same type as `userauth.Permissions.Option`.
pub const Option = userauth.Permissions.Option;

/// A parsed certificate. Large (it holds the certified key's reassembled
/// blob), so it is parsed into the caller's storage.
pub const Certificate = struct {
    /// The whole certificate blob, borrowed.
    blob: []const u8,
    /// Its certificate type string (borrowed).
    type_name: []const u8,
    /// The certified key's type.
    kind: KeyType,
    nonce: []const u8,
    serial: u64,
    cert_type: CertType,
    key_id: []const u8,
    /// The packed `valid principals` field; walk it with `principals()`.
    principals_raw: []const u8,
    valid_after: u64,
    valid_before: u64,
    critical_options_raw: []const u8,
    extensions_raw: []const u8,
    reserved: []const u8,
    /// The CA's public key (its blob borrowed from `blob`).
    signature_key: PublicKey,
    /// The CA's signature blob (`string alg || string sig`).
    signature: []const u8,
    /// Bytes of `blob` the signature covers (everything before it).
    signed_len: usize,
    key_buf: [keys.max_blob_len]u8,
    key_len: usize,

    /// Parse a certificate blob (Go's `parseCert` through `ParsePublicKey`):
    /// every field read, the certified key validated as `PublicKey.parse`
    /// validates a plain key, the CA key parsed, the option lists checked
    /// for order and shape, no trailing bytes. Does NOT check the CA's
    /// signature (`verifySignature`, or `CertChecker`).
    pub fn parse(out: *Certificate, blob: []const u8) ParseError!void {
        if (blob.len > max_cert_blob_len) return error.InvalidCertificate;
        var c = Cursor{ .b = blob };
        const type_name = c.string() catch return error.InvalidCertificate;
        const kind = kindOfCertType(type_name) orelse return error.UnsupportedKeyType;
        out.blob = blob;
        out.type_name = type_name;
        out.kind = kind;
        out.nonce = c.string() catch return error.InvalidCertificate;
        // The certified key's own fields, then its plain blob reassembled.
        const key_start = c.i;
        const n_fields: usize = switch (kind) {
            .ed25519, .mldsa44_ed25519, .mldsa87_p384 => 1,
            .rsa, .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => 2,
        };
        for (0..n_fields) |_| _ = c.string() catch return error.InvalidCertificate;
        const fields = blob[key_start..c.i];
        const plain_name = kind.name();
        if (4 + plain_name.len + fields.len > out.key_buf.len) return error.InvalidCertificate;
        std.mem.writeInt(u32, out.key_buf[0..4], @intCast(plain_name.len), .big);
        @memcpy(out.key_buf[4..][0..plain_name.len], plain_name);
        @memcpy(out.key_buf[4 + plain_name.len ..][0..fields.len], fields);
        out.key_len = 4 + plain_name.len + fields.len;
        _ = PublicKey.parse(out.key_buf[0..out.key_len]) catch return error.InvalidCertificate;

        out.serial = try readU64(&c);
        out.cert_type = @fromBackingInt(@intCast(c.uint32() catch return error.InvalidCertificate));
        out.key_id = c.string() catch return error.InvalidCertificate;
        out.principals_raw = c.string() catch return error.InvalidCertificate;
        {
            var pc = Cursor{ .b = out.principals_raw };
            while (!pc.atEnd()) _ = pc.string() catch return error.InvalidCertificate;
        }
        out.valid_after = try readU64(&c);
        out.valid_before = try readU64(&c);
        out.critical_options_raw = c.string() catch return error.InvalidCertificate;
        try checkOptionList(out.critical_options_raw);
        out.extensions_raw = c.string() catch return error.InvalidCertificate;
        try checkOptionList(out.extensions_raw);
        out.reserved = c.string() catch return error.InvalidCertificate;
        const ca_blob = c.string() catch return error.InvalidCertificate;
        out.signature_key = PublicKey.parse(ca_blob) catch |e| return switch (e) {
            // A certificate as the CA key (OpenSSH refuses it too) lands here.
            error.UnsupportedKeyType => error.UnsupportedKeyType,
            error.InvalidKey => error.InvalidCertificate,
        };
        out.signed_len = c.i;
        out.signature = c.string() catch return error.InvalidCertificate;
        {
            // The signature blob's own framing: string alg || string sig.
            var sc = Cursor{ .b = out.signature };
            _ = sc.string() catch return error.InvalidCertificate;
            _ = sc.string() catch return error.InvalidCertificate;
            if (!sc.atEnd()) return error.InvalidCertificate;
        }
        if (!c.atEnd()) return error.InvalidCertificate;
    }

    /// The certified key (a plain key, blob borrowed from `self`).
    pub fn key(self: *const Certificate) PublicKey {
        return .{ .kind = self.kind, .blob = self.key_buf[0..self.key_len] };
    }

    /// Walk the valid principals.
    pub fn principals(self: *const Certificate) StringIterator {
        return .{ .c = .{ .b = self.principals_raw } };
    }

    /// Walk the critical options.
    pub fn criticalOptions(self: *const Certificate) OptionIterator {
        return .{ .c = .{ .b = self.critical_options_raw } };
    }

    /// Walk the extensions.
    pub fn extensions(self: *const Certificate) OptionIterator {
        return .{ .c = .{ .b = self.extensions_raw } };
    }

    /// The certificate names `principal`. One without principals is good for
    /// nobody, and an empty name matches nothing: as OpenSSH since 10.3 and
    /// Go, for user and host certificates alike. (`PROTOCOL.certkeys` had an
    /// empty list mean any principal, so a certificate signed without names
    /// by mistake opened every account: CVE-2024-7594.)
    pub fn allowsPrincipal(self: *const Certificate, principal: []const u8) bool {
        if (principal.len == 0) return false;
        var it = self.principals();
        while (it.next()) |p| if (std.mem.eql(u8, p, principal)) return true;
        return false;
    }

    /// The CA's signature over the certificate (Go: `cert.SignatureKey.Verify(
    /// cert.bytesForSigning(), cert.Signature)`).
    pub fn verifySignature(self: *const Certificate) CheckError!void {
        self.signature_key.verify(self.signature, self.blob[0..self.signed_len]) catch return error.BadSignature;
    }
};

fn readU64(c: *Cursor) ParseError!u64 {
    const hi = c.uint32() catch return error.InvalidCertificate;
    const lo = c.uint32() catch return error.InvalidCertificate;
    return (@as(u64, hi) << 32) | lo;
}

/// Names strictly increasing, each data field empty or exactly one string
/// (Go `parseTuples`).
fn checkOptionList(raw: []const u8) ParseError!void {
    var c = Cursor{ .b = raw };
    var prev: ?[]const u8 = null;
    while (!c.atEnd()) {
        const name = c.string() catch return error.InvalidCertificate;
        if (prev) |p| if (std.mem.order(u8, p, name) != .lt) return error.InvalidCertificate;
        prev = name;
        const data = c.string() catch return error.InvalidCertificate;
        if (data.len != 0) {
            var dc = Cursor{ .b = data };
            _ = dc.string() catch return error.InvalidCertificate;
            if (!dc.atEnd()) return error.InvalidCertificate;
        }
    }
}

pub const StringIterator = struct {
    c: Cursor,

    pub fn next(self: *StringIterator) ?[]const u8 {
        if (self.c.atEnd()) return null;
        return self.c.string() catch null;
    }
};

pub const OptionIterator = struct {
    c: Cursor,

    pub fn next(self: *OptionIterator) ?Option {
        if (self.c.atEnd()) return null;
        const name = self.c.string() catch return null;
        const data = self.c.string() catch return null;
        if (data.len == 0) return .{ .name = name };
        var dc = Cursor{ .b = data };
        return .{ .name = name, .value = dc.string() catch return null };
    }
};

// ── signing (Go `Certificate.SignCert`) ─────────────────────────────────────

/// What a CA puts into a certificate besides the key.
pub const Fields = struct {
    /// Go fills 32 random bytes; the caller supplies them here (this module
    /// draws no randomness of its own in this path, so a test is
    /// reproducible).
    nonce: []const u8,
    serial: u64 = 0,
    cert_type: CertType,
    key_id: []const u8 = "",
    /// The user or host names it is good for: at least one, none empty
    /// (`sign` refuses it otherwise, as Go's `SignCert`).
    principals: []const []const u8,
    valid_after: u64 = 0,
    valid_before: u64 = time_infinity,
    /// Written in name order whatever order they come in (Go sorts too);
    /// a duplicate name is `error.InvalidCertificate`.
    critical_options: []const Option = &.{},
    extensions: []const Option = &.{},
};

pub const SignError = std.mem.Allocator.Error || error{
    /// No principal or an empty one, a duplicated option name, or the
    /// result would exceed `max_cert_blob_len`.
    InvalidCertificate,
    /// The CA key cannot sign (`HostKey.SignError`): only one assembled by
    /// hand, never one that `fromOpenSSH` loaded.
    InvalidPrivateKey,
};

/// Certify `subject` with the CA key `ca` (Go `Certificate.SignCert`),
/// returning the certificate blob (owned by `gpa`). An RSA CA signs with
/// `rsa_hash` (null: its own hash; Go and `ssh-keygen` use SHA-512).
// secret-api-ok: the key is touched only by `HostKey.signWithHash`, which burns its own frames.
pub fn sign(gpa: std.mem.Allocator, subject: PublicKey, fields: Fields, ca: *const server.HostKey, rsa_hash: ?server.HostKey.RsaHash) SignError![]u8 {
    if (fields.principals.len == 0) return error.InvalidCertificate;
    for (fields.principals) |p| if (p.len == 0) return error.InvalidCertificate;
    return signAnyPrincipals(gpa, subject, fields, ca, rsa_hash);
}

/// `sign` without its check of the principals.
fn signAnyPrincipals(gpa: std.mem.Allocator, subject: PublicKey, fields: Fields, ca: *const server.HostKey, rsa_hash: ?server.HostKey.RsaHash) SignError![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const w = &aw.writer;
    writeUnsigned(w, gpa, subject, fields, ca) catch |e| return switch (e) {
        error.WriteFailed => error.OutOfMemory,
        else => |x| x,
    };
    if (aw.written().len > max_cert_blob_len) return error.InvalidCertificate;
    const sig = try ca.signWithHash(gpa, aw.written(), rsa_hash);
    defer gpa.free(sig);
    messages.writeString(w, sig) catch return error.OutOfMemory;
    if (aw.written().len > max_cert_blob_len) return error.InvalidCertificate;
    return aw.toOwnedSlice();
}

fn writeUnsigned(w: *std.Io.Writer, gpa: std.mem.Allocator, subject: PublicKey, fields: Fields, ca: *const server.HostKey) (std.Io.Writer.Error || SignError)!void {
    try messages.writeString(w, certTypeFor(subject.kind));
    try messages.writeString(w, fields.nonce);
    // The key's fields: its plain blob after the type string.
    var kc = Cursor{ .b = subject.blob };
    _ = kc.string() catch unreachable; // `PublicKey` blobs are parsed
    try w.writeAll(subject.blob[kc.i..]);
    try writeU64(w, fields.serial);
    try writeU32(w, @backingInt(fields.cert_type));
    try messages.writeString(w, fields.key_id);
    {
        var len: usize = 0;
        for (fields.principals) |p| len += 4 + p.len;
        try writeU32(w, std.math.cast(u32, len) orelse return error.InvalidCertificate);
        for (fields.principals) |p| try messages.writeString(w, p);
    }
    try writeU64(w, fields.valid_after);
    try writeU64(w, fields.valid_before);
    try writeOptions(w, gpa, fields.critical_options);
    try writeOptions(w, gpa, fields.extensions);
    try messages.writeString(w, ""); // reserved
    const ca_blob = try ca.publicBlob(gpa);
    defer gpa.free(ca_blob);
    try messages.writeString(w, ca_blob);
}

fn writeOptions(w: *std.Io.Writer, gpa: std.mem.Allocator, options: []const Option) (std.Io.Writer.Error || SignError)!void {
    const order = try gpa.alloc(usize, options.len);
    defer gpa.free(order);
    for (order, 0..) |*o, i| o.* = i;
    const Ctx = struct {
        opts: []const Option,
        fn lessThan(ctx: @This(), a: usize, b: usize) bool {
            return std.mem.order(u8, ctx.opts[a].name, ctx.opts[b].name) == .lt;
        }
    };
    std.mem.sort(usize, order, Ctx{ .opts = options }, Ctx.lessThan);
    var len: usize = 0;
    for (order, 0..) |idx, i| {
        if (i > 0 and std.mem.eql(u8, options[order[i - 1]].name, options[idx].name)) return error.InvalidCertificate;
        const o = options[idx];
        len += 4 + o.name.len + 4 + (if (o.value.len == 0) 0 else 4 + o.value.len);
    }
    try writeU32(w, std.math.cast(u32, len) orelse return error.InvalidCertificate);
    for (order) |idx| {
        const o = options[idx];
        try messages.writeString(w, o.name);
        if (o.value.len == 0) {
            try messages.writeString(w, "");
        } else {
            try writeU32(w, std.math.cast(u32, 4 + o.value.len) orelse return error.InvalidCertificate);
            try messages.writeString(w, o.value);
        }
    }
}

fn writeU32(w: *std.Io.Writer, v: u32) std.Io.Writer.Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try w.writeAll(&b);
}

fn writeU64(w: *std.Io.Writer, v: u64) std.Io.Writer.Error!void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .big);
    try w.writeAll(&b);
}

// ── CertChecker (Go `ssh.CertChecker`) ──────────────────────────────────────

/// Seconds since the Unix epoch, from the caller (Go `CertChecker.Clock`;
/// this module reads no clock of its own).
pub const Clock = struct {
    ctx: *anyopaque = transport.no_context,
    nowFn: *const fn (ctx: *anyopaque) i64,

    pub fn now(self: Clock) i64 {
        return self.nowFn(self.ctx);
    }
};

/// Go `CertChecker`: what a certificate must satisfy, and the hooks that say
/// which CAs are trusted. Use it as a client's host-key verifier
/// (`hostKeyVerifier`) or a server's `publickey` callback
/// (`publickeyCallback`); `checkCert` is the shared core.
///
/// The checker is the `ctx` of both: it must outlive the call it is handed
/// to, and since a user certificate's grant (`Permissions`) is copied into
/// the checker's own storage, a checker serves ONE `serveUserauth` at a time
/// (its last accepted grant is what `AuthResult.permissions` borrows).
pub const CertChecker = struct {
    /// Critical options the caller understands and will enforce; any other
    /// one in a certificate refuses it. `source-address` is always allowed
    /// here: `serveUserauth` enforces it (Go likewise skips it).
    supported_critical_options: []const []const u8 = &.{},
    /// Is `ca` trusted to sign USER certificates? Null: none is.
    is_user_authority: ?AuthorityCheck = null,
    /// Is `ca` trusted to sign HOST certificates for `host`:`port`? Null:
    /// none is.
    is_host_authority: ?HostAuthorityCheck = null,
    /// Is this certificate revoked (a KRL, a serial list)? Null: never.
    is_revoked: ?RevocationCheck = null,
    /// Required: certificates are checked against this clock.
    clock: Clock,
    /// Plain (non-certificate) user keys go here (Go `UserKeyFallback`);
    /// null refuses them.
    user_key_fallback: ?userauth.PublickeyCallback = null,
    /// Plain host keys go here (Go `HostKeyFallback`, e.g. a `known_hosts`
    /// verifier); null refuses them.
    host_key_fallback: ?transport.HostKeyVerifier = null,
    /// Why the last check refused, for a log line (Go returns it as the
    /// error; the verifier and callback shapes here carry no error).
    last_error: ?CheckError = null,

    /// Storage the accepted user certificate's options are copied into.
    grant_options: [max_grant_options]Option = undefined,
    grant_bytes: [max_grant_bytes]u8 = undefined,

    pub const max_grant_options = 32;
    pub const max_grant_bytes = 4096;

    pub const AuthorityCheck = struct {
        ctx: *anyopaque = transport.no_context,
        checkFn: *const fn (ctx: *anyopaque, ca: PublicKey) bool,
    };
    pub const HostAuthorityCheck = struct {
        ctx: *anyopaque = transport.no_context,
        checkFn: *const fn (ctx: *anyopaque, ca: PublicKey, host: []const u8, port: u16) bool,
        /// Is there any CA trusted for this host and port? Then the client
        /// asks for a certificate before a plain key. Null: cannot tell, and
        /// the order of `Algorithms.host_keys` stays as it is.
        /// `knownhosts.HostAuthorities` answers.
        hasFn: ?*const fn (ctx: *anyopaque, host: []const u8, port: u16) bool = null,
    };
    pub const RevocationCheck = struct {
        ctx: *anyopaque = transport.no_context,
        checkFn: *const fn (ctx: *anyopaque, cert: *const Certificate) bool,
    };

    /// Go `CertChecker.CheckCert`: revocation, critical options, principal,
    /// validity window (`valid after <= now < valid before`, `valid before`
    /// = `time_infinity` never expires), then the CA's signature. Does not
    /// check the certificate type or whether the CA is trusted (the two
    /// callers below do).
    pub fn checkCert(self: *const CertChecker, principal: []const u8, cert: *const Certificate) CheckError!void {
        if (self.is_revoked) |r| if (r.checkFn(r.ctx, cert)) return error.Revoked;
        var it = cert.criticalOptions();
        while (it.next()) |o| {
            if (std.mem.eql(u8, o.name, "source-address")) continue;
            for (self.supported_critical_options) |s| {
                if (std.mem.eql(u8, s, o.name)) break;
            } else return error.UnsupportedCriticalOption;
        }
        if (!cert.allowsPrincipal(principal)) return error.PrincipalNotAllowed;
        const now = self.clock.now();
        // Go compares as int64 and refuses a negative `valid after`/`before`
        // (a u64 above 2^63) outright; so does this.
        const after = std.math.cast(i64, cert.valid_after) orelse return error.NotYetValid;
        if (now < after) return error.NotYetValid;
        if (cert.valid_before != time_infinity) {
            const before = std.math.cast(i64, cert.valid_before) orelse return error.Expired;
            if (now >= before) return error.Expired;
        }
        try cert.verifySignature();
    }

    /// Go `CertChecker.CheckHostKey`, as a `transport.HostKeyVerifier`. A
    /// host certificate must be signed by a CA `is_host_authority` trusts for
    /// the host and port dialled and name the host (without the port) among
    /// its principals.
    pub fn hostKeyVerifier(self: *CertChecker) transport.HostKeyVerifier {
        return .{ .ctx = self, .verifyFn = verifyHostKey, .knownFn = knownHostKeys };
    }

    /// Certificates when a CA is trusted for the host, and the plain keys the
    /// fallback has on file. When either cannot tell, it might have a key for
    /// any of its algorithms, so the caller's order stays.
    fn knownHostKeys(ctx: *anyopaque, host: []const u8, port: u16, names: []const []const u8, known: []bool) void {
        const self: *CertChecker = @ptrCast(@alignCast(ctx));
        const certified = if (self.is_host_authority) |h| (h.hasFn orelse return)(h.ctx, host, port) else false;
        if (self.host_key_fallback) |f| (f.knownFn orelse return)(f.ctx, host, port, names, known);
        for (names, known) |name, *k| {
            if (algorithmFor(name) != null) k.* = certified;
        }
    }

    fn verifyHostKey(ctx: *anyopaque, info: transport.HostKeyInfo) transport.HostKeyVerdict {
        const self: *CertChecker = @ptrCast(@alignCast(ctx));
        self.last_error = null;
        if (!isCertType(info.key_type)) {
            if (self.host_key_fallback) |f| return f.verify(info);
            self.last_error = error.NotACertificate;
            return .{ .reject = .other };
        }
        var cert: Certificate = undefined;
        if (self.checkHostCert(&cert, info)) |_| return .accept else |e| {
            self.last_error = e;
            return .{ .reject = if (e == error.Revoked) .revoked else .other };
        }
    }

    fn checkHostCert(self: *const CertChecker, cert: *Certificate, info: transport.HostKeyInfo) CheckError!void {
        cert.parse(info.key_blob) catch return error.InvalidCertificate;
        if (cert.cert_type != .host) return error.WrongCertType;
        const h = self.is_host_authority orelse return error.UnknownAuthority;
        if (!h.checkFn(h.ctx, cert.signature_key, info.host, info.port)) return error.UnknownAuthority;
        try self.checkCert(info.host, cert);
    }

    /// Go `CertChecker.Authenticate`, as a `userauth.PublickeyCallback`. A
    /// user certificate must be signed by a CA `is_user_authority` trusts and
    /// name the user among its principals; the grant carries its critical
    /// options and extensions (`source-address` is then enforced by
    /// `serveUserauth`). A plain key goes to `user_key_fallback`.
    pub fn publickeyCallback(self: *CertChecker) userauth.PublickeyCallback {
        return .{ .ctx = self, .decideFn = decideUserKey };
    }

    fn decideUserKey(ctx: *anyopaque, req: *const userauth.AuthRequest, algorithm: []const u8, key_blob: []const u8) userauth.Decision {
        const self: *CertChecker = @ptrCast(@alignCast(ctx));
        self.last_error = null;
        if (algorithmFor(algorithm) == null) {
            if (self.user_key_fallback) |f| return f.decideFn(f.ctx, req, algorithm, key_blob);
            self.last_error = error.NotACertificate;
            return .reject;
        }
        var cert: Certificate = undefined;
        return self.authenticateCert(&cert, req.user, key_blob) catch |e| {
            self.last_error = e;
            return .reject;
        };
    }

    fn authenticateCert(self: *CertChecker, cert: *Certificate, user: []const u8, key_blob: []const u8) CheckError!userauth.Decision {
        cert.parse(key_blob) catch return error.InvalidCertificate;
        if (cert.cert_type != .user) return error.WrongCertType;
        const a = self.is_user_authority orelse return error.UnknownAuthority;
        if (!a.checkFn(a.ctx, cert.signature_key)) return error.UnknownAuthority;
        try self.checkCert(user, cert);
        // Copy the grant out of the packet scratch it was parsed from.
        var n: usize = 0;
        var used: usize = 0;
        const crit_start = n;
        try self.copyOptions(cert.criticalOptions(), &n, &used);
        const crit_end = n;
        try self.copyOptions(cert.extensions(), &n, &used);
        return .{ .accept = .{
            .critical_options = self.grant_options[crit_start..crit_end],
            .extensions = self.grant_options[crit_end..n],
        } };
    }

    fn copyOptions(self: *CertChecker, it_in: OptionIterator, n: *usize, used: *usize) CheckError!void {
        var it = it_in;
        while (it.next()) |o| {
            if (n.* == max_grant_options) return error.TooManyOptions;
            if (used.* + o.name.len + o.value.len > max_grant_bytes) return error.TooManyOptions;
            const name = self.grant_bytes[used.*..][0..o.name.len];
            @memcpy(name, o.name);
            used.* += o.name.len;
            const value = self.grant_bytes[used.*..][0..o.value.len];
            @memcpy(value, o.value);
            used.* += o.value.len;
            self.grant_options[n.*] = .{ .name = name, .value = value };
            n.* += 1;
        }
    }
};

// ── tests ──────────────────────────────────────────────────────────────────

const tt = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;

fn edKey(seed: u8) server.HostKey {
    return .{ .ed25519 = Ed25519.KeyPair.generateDeterministic(@splat(seed)) catch unreachable };
}

fn blobOf(gpa: std.mem.Allocator, k: *const server.HostKey) ![]u8 {
    return k.publicBlob(gpa);
}

const FixedClock = struct {
    t: i64,
    fn now(ctx: *anyopaque) i64 {
        const self: *FixedClock = @ptrCast(@alignCast(ctx));
        return self.t;
    }
};

const TrustCa = struct {
    ca: []const u8,
    fn user(ctx: *anyopaque, ca: PublicKey) bool {
        const self: *TrustCa = @ptrCast(@alignCast(ctx));
        return std.mem.eql(u8, ca.blob, self.ca);
    }
    fn host(ctx: *anyopaque, ca: PublicKey, _: []const u8, _: u16) bool {
        return user(ctx, ca);
    }
};

test "hybrid certificate type string is OpenSSH 10.6's (no -v01 suffix)" {
    // Expected value from OpenSSH 10.6p2 `ssh -Q key` / the type string
    // `ssh-keygen -s` writes; the interop lane checks it against a live sshd.
    try std.testing.expectEqualStrings("ssh-mldsa44-ed25519-cert", mldsa_cert_type);
    try std.testing.expectEqualStrings("ssh-mldsa87-p384-cert", mldsa87_cert_type);
}

test "every key type has a certificate type, and each table name round-trips" {
    inline for (@typeInfo(KeyType).@"enum".field_names) |f| {
        const k = @field(KeyType, f);
        try tt.expectEqual(k, kindOfCertType(certTypeFor(k)).?);
    }
    for (algorithms) |a| {
        try tt.expectEqualStrings(a.name, algorithmFor(a.name).?.name);
        try tt.expectEqualStrings(a.name, algorithmForPlain(a.plain).?.name);
        try tt.expectEqualStrings(a.kind.name(), transport.keyBlobTypeFor(a.plain).?);
    }
    // The SHA-1 RSA certificate algorithm is not one.
    try tt.expectEqual(@as(?Algorithm, null), algorithmFor(rsa_cert_type));
}

test "sign then parse: every field read back, the key reassembled, the CA signature verifies" {
    const gpa = tt.allocator;
    const ca = edKey(1);
    const subj = edKey(2);
    const sb = try blobOf(gpa, &subj);
    defer gpa.free(sb);
    const blob = try sign(gpa, try PublicKey.parse(sb), .{
        .nonce = "0123456789abcdef0123456789abcdef",
        .serial = 77,
        .cert_type = .user,
        .key_id = "alice@example",
        .principals = &.{ "alice", "root" },
        .valid_after = 100,
        .valid_before = 200,
        .critical_options = &.{ .{ .name = "source-address", .value = "10.0.0.0/8" }, .{ .name = "force-command", .value = "/bin/true" } },
        .extensions = &.{ .{ .name = "permit-pty" }, .{ .name = "permit-X11-forwarding" } },
    }, &ca, null);
    defer gpa.free(blob);

    var cert: Certificate = undefined;
    try cert.parse(blob);
    try tt.expectEqualStrings("ssh-ed25519-cert-v01@openssh.com", cert.type_name);
    try tt.expectEqual(KeyType.ed25519, cert.kind);
    try tt.expectEqualSlices(u8, sb, cert.key().blob);
    try tt.expectEqual(@as(u64, 77), cert.serial);
    try tt.expectEqual(CertType.user, cert.cert_type);
    try tt.expectEqualStrings("alice@example", cert.key_id);
    try tt.expectEqual(@as(u64, 100), cert.valid_after);
    try tt.expectEqual(@as(u64, 200), cert.valid_before);
    var pi = cert.principals();
    try tt.expectEqualStrings("alice", pi.next().?);
    try tt.expectEqualStrings("root", pi.next().?);
    try tt.expectEqual(@as(?[]const u8, null), pi.next());
    // Options written in name order whatever order they came in.
    var oi = cert.criticalOptions();
    const o1 = oi.next().?;
    try tt.expectEqualStrings("force-command", o1.name);
    try tt.expectEqualStrings("/bin/true", o1.value);
    try tt.expectEqualStrings("source-address", oi.next().?.name);
    try tt.expectEqual(@as(?Option, null), oi.next());
    var ei = cert.extensions();
    try tt.expectEqualStrings("permit-X11-forwarding", ei.next().?.name);
    const e2 = ei.next().?;
    try tt.expectEqualStrings("permit-pty", e2.name);
    try tt.expectEqualStrings("", e2.value);
    const cab = try blobOf(gpa, &ca);
    defer gpa.free(cab);
    try tt.expectEqualSlices(u8, cab, cert.signature_key.blob);
    try cert.verifySignature();
    try tt.expect(cert.allowsPrincipal("root"));
    try tt.expect(!cert.allowsPrincipal("bob"));

    // One flipped bit in any signed byte breaks the CA signature.
    const bad = try gpa.dupe(u8, blob);
    defer gpa.free(bad);
    bad[cert.signed_len - 10] ^= 1; // inside the CA key blob? no: before the signature string
    var c2: Certificate = undefined;
    if (c2.parse(bad)) |_| {
        try tt.expectError(error.BadSignature, c2.verifySignature());
    } else |_| {}
    const bad2 = try gpa.dupe(u8, blob);
    defer gpa.free(bad2);
    bad2[60] ^= 1; // inside the certified key's 32 bytes
    var c3: Certificate = undefined;
    if (c3.parse(bad2)) |_| {
        try tt.expectError(error.BadSignature, c3.verifySignature());
    } else |e| try tt.expectEqual(error.InvalidCertificate, e);
}

test "every key type certifies and verifies, under ed25519, ecdsa and ssh-mldsa87-p384 CAs" {
    const gpa = tt.allocator;
    var subjects = [_]server.HostKey{
        edKey(3),
        .{ .ecdsa_p256 = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(4)) catch unreachable },
        .{ .ecdsa_p384 = std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generateDeterministic(@splat(5)) catch unreachable },
        .{ .mldsa44_ed25519 = try mldsa_ed25519.KeyPair.fromSeed(&@as([64]u8, @splat(6))) },
        .{ .mldsa87_p384 = try mldsa_p384.KeyPair.fromSeed(&@splat(6)) },
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&subjects));
    const cas = [_]server.HostKey{ edKey(7), .{ .ecdsa_p256 = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(8)) catch unreachable }, .{ .mldsa87_p384 = try mldsa_p384.KeyPair.fromSeed(&@splat(11)) } };
    for (&cas) |*ca| for (&subjects) |*s| {
        const sb = try s.publicBlob(gpa);
        defer gpa.free(sb);
        const blob = try sign(gpa, try PublicKey.parse(sb), .{ .nonce = "n", .cert_type = .host, .principals = &.{"p"} }, ca, null);
        defer gpa.free(blob);
        var cert: Certificate = undefined;
        try cert.parse(blob);
        try tt.expectEqualSlices(u8, sb, cert.key().blob);
        try cert.verifySignature();
    };
}

test "parse refuses: trailing bytes, a truncation, options out of order or duplicated, a bad option value, a certificate as CA" {
    const gpa = tt.allocator;
    const ca = edKey(9);
    const subj = edKey(10);
    const sb = try blobOf(gpa, &subj);
    defer gpa.free(sb);
    const blob = try sign(gpa, try PublicKey.parse(sb), .{ .nonce = "nonce", .cert_type = .user, .principals = &.{"p"}, .extensions = &.{.{ .name = "permit-pty" }} }, &ca, null);
    defer gpa.free(blob);
    var cert: Certificate = undefined;
    try cert.parse(blob);

    // Trailing byte.
    const longer = try gpa.alloc(u8, blob.len + 1);
    defer gpa.free(longer);
    @memcpy(longer[0..blob.len], blob);
    longer[blob.len] = 0;
    try tt.expectError(error.InvalidCertificate, cert.parse(longer));
    // Every truncation.
    for (0..blob.len) |n| {
        if (cert.parse(blob[0..n])) |_| return error.TestUnexpectedResult else |_| {}
    }
    // Unknown type.
    try tt.expectError(error.UnsupportedKeyType, cert.parse(sb));

    // Option lists, checked directly.
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try messages.writeString(&w, "b");
    try messages.writeString(&w, "");
    try messages.writeString(&w, "a");
    try messages.writeString(&w, "");
    try tt.expectError(error.InvalidCertificate, checkOptionList(w.buffered()));
    w = .fixed(&buf);
    try messages.writeString(&w, "a");
    try messages.writeString(&w, "");
    try messages.writeString(&w, "a");
    try messages.writeString(&w, "");
    try tt.expectError(error.InvalidCertificate, checkOptionList(w.buffered()));
    w = .fixed(&buf);
    try messages.writeString(&w, "a");
    try messages.writeString(&w, "xx"); // not a string inside
    try tt.expectError(error.InvalidCertificate, checkOptionList(w.buffered()));
    w = .fixed(&buf);
    try messages.writeString(&w, "a");
    try messages.writeString(&w, "\x00\x00\x00\x01xy"); // trailing byte after the value
    try tt.expectError(error.InvalidCertificate, checkOptionList(w.buffered()));
    w = .fixed(&buf);
    try messages.writeString(&w, "a");
    try messages.writeString(&w, "\x00\x00\x00\x01x");
    try messages.writeString(&w, "b");
    try messages.writeString(&w, "");
    try checkOptionList(w.buffered());

    // Duplicate names are refused when signing too.
    try tt.expectError(error.InvalidCertificate, sign(gpa, try PublicKey.parse(sb), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"}, .extensions = &.{ .{ .name = "x" }, .{ .name = "x" } } }, &ca, null));
}

test "CertChecker.checkCert: Go's order and verdicts" {
    const gpa = tt.allocator;
    const ca = edKey(11);
    const subj = edKey(12);
    const sb = try blobOf(gpa, &subj);
    defer gpa.free(sb);
    const blob = try sign(gpa, try PublicKey.parse(sb), .{
        .nonce = "n",
        .cert_type = .user,
        .principals = &.{"alice"},
        .valid_after = 1000,
        .valid_before = 2000,
        .critical_options = &.{.{ .name = "force-command", .value = "ls" }},
    }, &ca, null);
    defer gpa.free(blob);
    var cert: Certificate = undefined;
    try cert.parse(blob);

    var clock: FixedClock = .{ .t = 1500 };
    var ch: CertChecker = .{ .clock = .{ .ctx = &clock, .nowFn = FixedClock.now } };
    try tt.expectError(error.UnsupportedCriticalOption, ch.checkCert("alice", &cert));
    ch.supported_critical_options = &.{"force-command"};
    try ch.checkCert("alice", &cert);
    try tt.expectError(error.PrincipalNotAllowed, ch.checkCert("bob", &cert));
    clock.t = 999;
    try tt.expectError(error.NotYetValid, ch.checkCert("alice", &cert));
    clock.t = 1000;
    try ch.checkCert("alice", &cert);
    clock.t = 1999;
    try ch.checkCert("alice", &cert);
    clock.t = 2000;
    try tt.expectError(error.Expired, ch.checkCert("alice", &cert));
    clock.t = 1500;
    const Rev = struct {
        fn yes(_: *anyopaque, c: *const Certificate) bool {
            return c.serial == 0;
        }
    };
    ch.is_revoked = .{ .checkFn = Rev.yes };
    try tt.expectError(error.Revoked, ch.checkCert("alice", &cert));
    ch.is_revoked = null;
    // A forged signature: the right CA key, another key's signature.
    const other = edKey(13);
    const forged = try sign(gpa, try PublicKey.parse(sb), .{
        .nonce = "n",
        .cert_type = .user,
        .principals = &.{"alice"},
        .valid_after = 1000,
        .valid_before = 2000,
        .critical_options = &.{.{ .name = "force-command", .value = "ls" }},
    }, &other, null);
    defer gpa.free(forged);
    // Swap the CA key blob of `forged` for `ca`'s: same length (both ed25519).
    const cab = try blobOf(gpa, &ca);
    defer gpa.free(cab);
    const ob = try blobOf(gpa, &other);
    defer gpa.free(ob);
    const at = std.mem.find(u8, forged, ob).?;
    @memcpy(forged[at..][0..cab.len], cab);
    var fc: Certificate = undefined;
    try fc.parse(forged);
    try tt.expectError(error.BadSignature, ch.checkCert("alice", &fc));
}

test "a certificate without principals, or for an empty one, is good for nobody" {
    const gpa = tt.allocator;
    const ca = edKey(21);
    const cab = try blobOf(gpa, &ca);
    defer gpa.free(cab);
    const subj = edKey(22);
    const sb = try blobOf(gpa, &subj);
    defer gpa.free(sb);
    const pk = try PublicKey.parse(sb);
    var clock: FixedClock = .{ .t = 5 };
    var trust: TrustCa = .{ .ca = cab };
    var ch: CertChecker = .{
        .clock = .{ .ctx = &clock, .nowFn = FixedClock.now },
        .is_user_authority = .{ .ctx = &trust, .checkFn = TrustCa.user },
        .is_host_authority = .{ .ctx = &trust, .checkFn = TrustCa.host },
    };
    const cb = ch.publickeyCallback();
    const v = ch.hostKeyVerifier();
    const alg = "ssh-ed25519-cert-v01@openssh.com";
    for ([_][]const []const u8{ &.{}, &.{""}, &.{ "", "alice" } }) |principals| {
        try tt.expectError(error.InvalidCertificate, sign(gpa, pk, .{ .nonce = "n", .cert_type = .user, .principals = principals }, &ca, null));
        const user = try signAnyPrincipals(gpa, pk, .{ .nonce = "n", .cert_type = .user, .principals = principals }, &ca, null);
        defer gpa.free(user);
        const host = try signAnyPrincipals(gpa, pk, .{ .nonce = "n", .cert_type = .host, .principals = principals }, &ca, null);
        defer gpa.free(host);
        for ([_][]const u8{ "root", "", "alice" }) |name| {
            const ok = principals.len == 2 and name.len != 0 and !std.mem.eql(u8, name, "root");
            const req: userauth.AuthRequest = .{ .user = name, .completed = .empty, .session_id = "sid" };
            try tt.expectEqual(ok, cb.decideFn(cb.ctx, &req, alg, user) == .accept);
            if (!ok) try tt.expectEqual(@as(?CheckError, error.PrincipalNotAllowed), ch.last_error);
            try tt.expectEqual(ok, v.verify(.{ .host = name, .port = 22, .key_type = alg, .key_blob = host }) == .accept);
            if (!ok) try tt.expectEqual(@as(?CheckError, error.PrincipalNotAllowed), ch.last_error);
        }
    }
}

test "CertChecker as a publickey callback: CA trust, cert type, grant copied, plain keys to the fallback" {
    const gpa = tt.allocator;
    const ca = edKey(14);
    const cab = try blobOf(gpa, &ca);
    defer gpa.free(cab);
    const subj = edKey(15);
    const sb = try blobOf(gpa, &subj);
    defer gpa.free(sb);
    const user_cert = try sign(gpa, try PublicKey.parse(sb), .{
        .nonce = "n",
        .cert_type = .user,
        .principals = &.{"alice"},
        .critical_options = &.{.{ .name = "source-address", .value = "192.0.2.0/24" }},
        .extensions = &.{.{ .name = "permit-pty" }},
    }, &ca, null);
    defer gpa.free(user_cert);
    const host_cert = try sign(gpa, try PublicKey.parse(sb), .{ .nonce = "n", .cert_type = .host, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(host_cert);

    var clock: FixedClock = .{ .t = 5 };
    var trust: TrustCa = .{ .ca = cab };
    var ch: CertChecker = .{ .clock = .{ .ctx = &clock, .nowFn = FixedClock.now } };
    const cb = ch.publickeyCallback();
    const req: userauth.AuthRequest = .{ .user = "alice", .completed = .empty, .session_id = "sid" };
    const alg = "ssh-ed25519-cert-v01@openssh.com";

    // No authority hook: refused.
    try tt.expect(cb.decideFn(cb.ctx, &req, alg, user_cert) == .reject);
    try tt.expectEqual(@as(?CheckError, error.UnknownAuthority), ch.last_error);
    ch.is_user_authority = .{ .ctx = &trust, .checkFn = TrustCa.user };
    // Copy the cert into scratch, decide, then wipe the scratch: the grant
    // must not borrow from it.
    const scratch = try gpa.dupe(u8, user_cert);
    defer gpa.free(scratch);
    const d = cb.decideFn(cb.ctx, &req, alg, scratch);
    @memset(scratch, 0);
    try tt.expect(d == .accept);
    try tt.expectEqualStrings("192.0.2.0/24", d.accept.criticalOption("source-address").?);
    try tt.expectEqualStrings("", d.accept.extension("permit-pty").?);
    // Another user, a host certificate, an untrusted CA.
    const bob: userauth.AuthRequest = .{ .user = "bob", .completed = .empty, .session_id = "sid" };
    try tt.expect(cb.decideFn(cb.ctx, &bob, alg, user_cert) == .reject);
    try tt.expectEqual(@as(?CheckError, error.PrincipalNotAllowed), ch.last_error);
    try tt.expect(cb.decideFn(cb.ctx, &req, alg, host_cert) == .reject);
    try tt.expectEqual(@as(?CheckError, error.WrongCertType), ch.last_error);
    trust.ca = sb;
    try tt.expect(cb.decideFn(cb.ctx, &req, alg, user_cert) == .reject);
    try tt.expectEqual(@as(?CheckError, error.UnknownAuthority), ch.last_error);
    // A plain key: no fallback refuses, a fallback decides.
    try tt.expect(cb.decideFn(cb.ctx, &req, "ssh-ed25519", sb) == .reject);
    try tt.expectEqual(@as(?CheckError, error.NotACertificate), ch.last_error);
    const Fb = struct {
        fn yes(_: *anyopaque, _: *const userauth.AuthRequest, _: []const u8, _: []const u8) userauth.Decision {
            return .{ .accept = .{} };
        }
    };
    ch.user_key_fallback = .{ .decideFn = Fb.yes };
    try tt.expect(cb.decideFn(cb.ctx, &req, "ssh-ed25519", sb) == .accept);
}

test "CertChecker as a host-key verifier: host cert for the dialled name, plain keys to the fallback" {
    const gpa = tt.allocator;
    const ca = edKey(16);
    const cab = try blobOf(gpa, &ca);
    defer gpa.free(cab);
    const hk = edKey(17);
    const hb = try blobOf(gpa, &hk);
    defer gpa.free(hb);
    const host_cert = try sign(gpa, try PublicKey.parse(hb), .{ .nonce = "n", .cert_type = .host, .principals = &.{"server.example"} }, &ca, null);
    defer gpa.free(host_cert);
    const user_cert = try sign(gpa, try PublicKey.parse(hb), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(user_cert);

    var clock: FixedClock = .{ .t = 5 };
    var trust: TrustCa = .{ .ca = cab };
    var ch: CertChecker = .{ .clock = .{ .ctx = &clock, .nowFn = FixedClock.now }, .is_host_authority = .{ .ctx = &trust, .checkFn = TrustCa.host } };
    const v = ch.hostKeyVerifier();
    const ct = "ssh-ed25519-cert-v01@openssh.com";
    try tt.expect(v.verify(.{ .host = "server.example", .port = 22, .key_type = ct, .key_blob = host_cert }) == .accept);
    try tt.expect(v.verify(.{ .host = "other.example", .port = 22, .key_type = ct, .key_blob = host_cert }) != .accept);
    try tt.expectEqual(@as(?CheckError, error.PrincipalNotAllowed), ch.last_error);
    try tt.expect(v.verify(.{ .host = "server.example", .port = 22, .key_type = ct, .key_blob = user_cert }) != .accept);
    try tt.expectEqual(@as(?CheckError, error.WrongCertType), ch.last_error);
    try tt.expect(v.verify(.{ .host = "server.example", .port = 22, .key_type = "ssh-ed25519", .key_blob = hb }) != .accept);
    try tt.expectEqual(@as(?CheckError, error.NotACertificate), ch.last_error);
    const Fb = struct {
        fn yes(_: *anyopaque, _: transport.HostKeyInfo) transport.HostKeyVerdict {
            return .accept;
        }
    };
    ch.host_key_fallback = .{ .verifyFn = Fb.yes };
    try tt.expect(v.verify(.{ .host = "server.example", .port = 22, .key_type = "ssh-ed25519", .key_blob = hb }) == .accept);
    // A revoked host certificate is reported as revoked, not as "other"
    // (`HostKeyFailure.revoked` is what a caller shows the user).
    const Rev = struct {
        fn yes(_: *anyopaque, _: *const Certificate) bool {
            return true;
        }
    };
    ch.is_revoked = .{ .checkFn = Rev.yes };
    const verdict = v.verify(.{ .host = "server.example", .port = 22, .key_type = ct, .key_blob = host_cert });
    try tt.expect(verdict == .reject and verdict.reject == .revoked);
}

/// A certificate blob written field by field, for the parse refusals no
/// `sign` call can produce. `pk` is the ed25519 key field.
const RawCert = struct {
    nonce: []const u8 = "n",
    pk: []const u8 = &@as([32]u8, @splat(7)),
    principals_raw: []const u8 = "",
    crit_raw: []const u8 = "",
    ext_raw: []const u8 = "",
    sig_raw: ?[]const u8 = null,

    fn build(self: RawCert, gpa: std.mem.Allocator) ![]u8 {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        errdefer aw.deinit();
        const w = &aw.writer;
        try messages.writeString(w, "ssh-ed25519-cert-v01@openssh.com");
        try messages.writeString(w, self.nonce);
        try messages.writeString(w, self.pk);
        try w.writeInt(u64, 1, .big);
        try w.writeInt(u32, 1, .big);
        try messages.writeString(w, "id");
        try messages.writeString(w, self.principals_raw);
        try w.writeInt(u64, 0, .big);
        try w.writeInt(u64, time_infinity, .big);
        try messages.writeString(w, self.crit_raw);
        try messages.writeString(w, self.ext_raw);
        try messages.writeString(w, "");
        const ca = edKey(30);
        const cab = try blobOf(gpa, &ca);
        defer gpa.free(cab);
        try messages.writeString(w, cab);
        if (self.sig_raw) |sr| {
            try messages.writeString(w, sr);
        } else {
            var sb: [128]u8 = undefined;
            var sw: std.Io.Writer = .fixed(&sb);
            try messages.writeString(&sw, "ssh-ed25519");
            try messages.writeString(&sw, &@as([64]u8, @splat(1)));
            try messages.writeString(w, sw.buffered());
        }
        return aw.toOwnedSlice();
    }
};

test "parse refuses, field by field: oversize blob, oversize or malformed key, bad principals, unordered options, a padded signature" {
    const gpa = tt.allocator;
    var cert: Certificate = undefined;
    {
        // The well-formed baseline parses: each case below changes one field.
        const ok = try (RawCert{}).build(gpa);
        defer gpa.free(ok);
        try cert.parse(ok);
    }
    const big_nonce = try gpa.alloc(u8, max_cert_blob_len);
    defer gpa.free(big_nonce);
    @memset(big_nonce, 'n');
    const big_pk = try gpa.alloc(u8, keys.max_blob_len);
    defer gpa.free(big_pk);
    @memset(big_pk, 'k');
    var ord: [64]u8 = undefined;
    var ow: std.Io.Writer = .fixed(&ord);
    try messages.writeString(&ow, "b");
    try messages.writeString(&ow, "");
    try messages.writeString(&ow, "a");
    try messages.writeString(&ow, "");
    var padded: [128]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&padded);
    try messages.writeString(&pw, "ssh-ed25519");
    try messages.writeString(&pw, &@as([64]u8, @splat(1)));
    try pw.writeByte(0);
    const cases = [_]RawCert{
        .{ .nonce = big_nonce }, // the whole blob over max_cert_blob_len
        .{ .pk = big_pk }, // the reassembled key would not fit key_buf
        .{ .pk = &@as([31]u8, @splat(7)) }, // not an ed25519 key
        .{ .principals_raw = "\x00\x00\x00\x05ab" }, // a principal runs past its list
        .{ .crit_raw = ow.buffered() },
        .{ .ext_raw = ow.buffered() },
        .{ .sig_raw = pw.buffered() }, // a byte after the signature's two strings
    };
    for (cases, 0..) |c, i| {
        const blob = try c.build(gpa);
        defer gpa.free(blob);
        cert.parse(blob) catch |e| {
            try tt.expectEqual(error.InvalidCertificate, e);
            continue;
        };
        std.debug.print("case {d} parsed\n", .{i});
        return error.TestUnexpectedResult;
    }
}

test "CertChecker grant limits: more than max_grant_options options, or more than max_grant_bytes, is TooManyOptions" {
    const gpa = tt.allocator;
    const max_grant_options = CertChecker.max_grant_options;
    const max_grant_bytes = CertChecker.max_grant_bytes;
    const ca = edKey(31);
    const cab = try blobOf(gpa, &ca);
    defer gpa.free(cab);
    const subj = edKey(32);
    const sb = try blobOf(gpa, &subj);
    defer gpa.free(sb);
    var clock: FixedClock = .{ .t = 5 };
    var trust: TrustCa = .{ .ca = cab };
    var ch: CertChecker = .{ .clock = .{ .ctx = &clock, .nowFn = FixedClock.now }, .is_user_authority = .{ .ctx = &trust, .checkFn = TrustCa.user } };
    const cb = ch.publickeyCallback();
    const req: userauth.AuthRequest = .{ .user = "alice", .completed = .empty, .session_id = "sid" };
    const alg = "ssh-ed25519-cert-v01@openssh.com";

    var names: [max_grant_options + 1][4]u8 = undefined;
    var opts: [max_grant_options + 1]Option = undefined;
    for (&names, &opts, 0..) |*n, *o, i| {
        n.* = .{ 'e', '0' + @as(u8, @intCast(i / 10)), '0' + @as(u8, @intCast(i % 10)), 'x' };
        o.* = .{ .name = n };
    }
    // Exactly the limit is granted; one more is refused.
    for ([_]usize{ max_grant_options, max_grant_options + 1 }) |count| {
        const cert = try sign(gpa, try PublicKey.parse(sb), .{ .nonce = "n", .cert_type = .user, .principals = &.{"alice"}, .extensions = opts[0..count] }, &ca, null);
        defer gpa.free(cert);
        const d = cb.decideFn(cb.ctx, &req, alg, cert);
        if (count == max_grant_options) {
            try tt.expect(d == .accept);
            try tt.expectEqual(max_grant_options, d.accept.extensions.len);
        } else {
            try tt.expect(d == .reject);
            try tt.expectEqual(@as(?CheckError, error.TooManyOptions), ch.last_error);
        }
    }
    const big = try gpa.alloc(u8, max_grant_bytes);
    defer gpa.free(big);
    @memset(big, 'v');
    const cert = try sign(gpa, try PublicKey.parse(sb), .{ .nonce = "n", .cert_type = .user, .principals = &.{"alice"}, .extensions = &.{.{ .name = "x", .value = big }} }, &ca, null);
    defer gpa.free(cert);
    try tt.expect(cb.decideFn(cb.ctx, &req, alg, cert) == .reject);
    try tt.expectEqual(@as(?CheckError, error.TooManyOptions), ch.last_error);
}
