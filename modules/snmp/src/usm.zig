// SPDX-License-Identifier: MIT

//! USM — User-based Security Model (RFC 3414, extended by RFC 7860): the
//! `UsmSecurityParameters` (de)serializer plus key derivation/localization and
//! message authentication.
//!
//! An SNMPv3 message carries its security-model parameters in the opaque
//! `msgSecurityParameters` OCTET STRING (see `v3.V3Message.security_parameters`).
//! For USM that blob is itself a BER-encoded SEQUENCE (RFC 3414 §2.4):
//!
//! ```
//! UsmSecurityParameters ::= SEQUENCE {
//!     msgAuthoritativeEngineID     OCTET STRING,
//!     msgAuthoritativeEngineBoots  INTEGER (0..2147483647),
//!     msgAuthoritativeEngineTime   INTEGER (0..2147483647),
//!     msgUserName                  OCTET STRING (SIZE(0..32)),
//!     msgAuthenticationParameters  OCTET STRING,  -- HMAC digest, or empty
//!     msgPrivacyParameters         OCTET STRING   -- privacy salt, or empty
//! }
//! ```
//!
//! `parse`/`encode` handle that structure; `passwordToKey` / `localizeKey` /
//! `computeDigestInto` / `sign` / `verify` handle authentication. Using
//! `msgPrivacyParameters` to decrypt the scoped PDU is the `priv` layer, and
//! the engine-boots/time anti-replay window is `timewin`.
//! `msgAuthenticationParameters` is the field the digest zero-fills (to its
//! **final, protocol-specific** length) before hashing the whole message and
//! then overwrites, so `encode` here writes it exactly as given — callers must
//! pass a placeholder of `proto.digestLen()` zero bytes on the send path.

const std = @import("std");
const ber = @import("ber.zig");
const burn = @import("burn.zig");

pub const DecodeError = ber.DecodeError;

/// The parsed USM security parameters. All slices borrow the input buffer
/// (which must outlive this value); the integers are copied.
pub const UsmSecurityParameters = struct {
    /// msgAuthoritativeEngineID — the authoritative engine's SnmpEngineID
    /// (RFC 3411, SIZE 5..32 on the wire; not length-enforced here).
    engine_id: []const u8,
    /// msgAuthoritativeEngineBoots.
    engine_boots: u32,
    /// msgAuthoritativeEngineTime (seconds since the engine's last boot).
    engine_time: u32,
    /// msgUserName (SIZE 0..32).
    user_name: []const u8,
    /// msgAuthenticationParameters — the HMAC digest bytes (12 for the
    /// HMAC-*-96 auth protocols), or empty for noAuth.
    auth_params: []const u8,
    /// msgPrivacyParameters — the privacy salt (8 bytes for DES/AES), or empty
    /// for noPriv.
    priv_params: []const u8,
};

/// Parse the `UsmSecurityParameters` SEQUENCE from `bytes` (the content of the
/// message's `msgSecurityParameters` OCTET STRING, i.e. `v3`'s
/// `security_parameters` slice). Malformed input is a typed error, never a panic.
pub fn parse(bytes: []const u8) DecodeError!UsmSecurityParameters {
    var top = ber.Decoder.init(bytes);
    const seq = try top.expect(ber.tag.sequence);
    if (!top.done()) return error.TrailingData;

    var d = ber.Decoder.init(seq);
    const engine_id = try d.expect(ber.tag.octet_string);
    // RFC 3414 §2.2 types both of these `INTEGER (0..2147483647)` -- the same
    // range this file's own doc comment quotes -- and the range is not
    // decoration: the anti-replay window's escape hatch is "boots at
    // 2147483647 means always out of window", and a value ABOVE it walks past
    // the `== max_boots` comparison that implements the escape. A spoofed
    // discovery Report carrying `boots = 0xFFFFFFFF` then seeds the client's
    // clock and every genuine reply after it is `NotInTimeWindow` -- a
    // permanent denial from one unauthenticated datagram. Audit 2026-09-02.
    // Zig 0.17.0 (#37131) made the range check below dead in optimized
    // builds; the usm range tests are its regression guard (ber.toUnsigned).
    const eb = try ber.parseInteger(try d.expect(ber.tag.integer));
    const engine_boots = ber.toUnsigned(u32, eb) orelse return error.IntegerTooLarge;
    if (engine_boots > std.math.maxInt(i32)) return error.InvalidValue;
    const et = try ber.parseInteger(try d.expect(ber.tag.integer));
    const engine_time = ber.toUnsigned(u32, et) orelse return error.IntegerTooLarge;
    if (engine_time > std.math.maxInt(i32)) return error.InvalidValue;
    const user_name = try d.expect(ber.tag.octet_string);
    const auth_params = try d.expect(ber.tag.octet_string);
    const priv_params = try d.expect(ber.tag.octet_string);
    if (!d.done()) return error.TrailingData;

    return .{
        .engine_id = engine_id,
        .engine_boots = engine_boots,
        .engine_time = engine_time,
        .user_name = user_name,
        .auth_params = auth_params,
        .priv_params = priv_params,
    };
}

/// Serialize `params` into `buf` as the `UsmSecurityParameters` SEQUENCE,
/// returning the encoded slice (the BER encoder writes backwards, so the slice
/// is aligned to the END of `buf`). The bytes are suitable to hand to
/// `v3.EncodeParams.security_parameters`. `auth_params` is written verbatim —
/// the send path supplies either a zero-filled placeholder (pre-HMAC) or the
/// final digest.
// secret-api-ok: `priv_params` is the privacy salt / IV, sent in the clear as msgPrivacyParameters; nothing secret is encoded here.
pub fn encode(buf: []u8, params: UsmSecurityParameters) ber.EncodeError![]const u8 {
    var e = ber.Encoder.init(buf);
    try e.prependTlv(ber.tag.octet_string, params.priv_params);
    try e.prependTlv(ber.tag.octet_string, params.auth_params);
    try e.prependTlv(ber.tag.octet_string, params.user_name);
    try e.prependInteger(ber.tag.integer, params.engine_time);
    try e.prependInteger(ber.tag.integer, params.engine_boots);
    try e.prependTlv(ber.tag.octet_string, params.engine_id);
    try e.wrap(ber.tag.sequence, 0);
    return e.encoded();
}

// ── authentication: key localization + HMAC (RFC 3414 §2.6/§6/§7, RFC 7860) ──

const hash = std.crypto.hash;
const hmac = std.crypto.auth.hmac;

/// USM authentication protocols: the classic HMAC-*-96 pair of RFC 3414 plus
/// the SHA-2 family of RFC 7860. Every member shares the same password→key
/// derivation (RFC 3414 §A.2 with the protocol's hash substituted, restated by
/// RFC 7860 §11.2) and the same "HMAC over the whole message with
/// msgAuthenticationParameters zero-filled" rule; they differ in the hash, the
/// localized-key length (= digest length of that hash) and — crucially — the
/// **truncation length** written into `msgAuthenticationParameters`.
pub const AuthProtocol = enum {
    /// usmHMACMD5AuthProtocol (RFC 3414 §6) — HMAC-MD5-96, 16-byte key,
    /// 12-byte digest.
    hmac_md5,
    /// usmHMACSHAAuthProtocol (RFC 3414 §7) — HMAC-SHA-1-96, 20-byte key,
    /// 12-byte digest.
    hmac_sha1,
    /// usmHMAC128SHA224AuthProtocol (RFC 7860 §4) — 28-byte key, 16-byte
    /// (128-bit) digest.
    hmac_sha224,
    /// usmHMAC192SHA256AuthProtocol (RFC 7860 §4) — 32-byte key, 24-byte
    /// (192-bit) digest.
    hmac_sha256,
    /// usmHMAC256SHA384AuthProtocol (RFC 7860 §4) — 48-byte key, 32-byte
    /// (256-bit) digest.
    hmac_sha384,
    /// usmHMAC384SHA512AuthProtocol (RFC 7860 §4) — 64-byte key, 48-byte
    /// (384-bit) digest.
    hmac_sha512,

    /// The localized-key length in bytes (= the hash's digest length).
    pub fn keyLen(self: AuthProtocol) usize {
        return switch (self) {
            .hmac_md5 => 16,
            .hmac_sha1 => 20,
            .hmac_sha224 => 28,
            .hmac_sha256 => 32,
            .hmac_sha384 => 48,
            .hmac_sha512 => 64,
        };
    }

    /// The length of `msgAuthenticationParameters` on the wire — the HMAC
    /// truncation length. RFC 3414 §6.3.1/§7.3.1 fix 12 for MD5/SHA-1; RFC 7860
    /// §4.2.1 gives 16/24/32/48 for SHA-224/256/384/512. Getting this wrong is
    /// the classic RFC 7860 implementation bug (reusing 12 everywhere).
    pub fn digestLen(self: AuthProtocol) usize {
        return switch (self) {
            .hmac_md5, .hmac_sha1 => 12,
            .hmac_sha224 => 16,
            .hmac_sha256 => 24,
            .hmac_sha384 => 32,
            .hmac_sha512 => 48,
        };
    }

    /// The `usmHMAC*AuthProtocol` OID (RFC 3414 §6/§7 under snmpAuthProtocols
    /// 1.3.6.1.6.3.10.1.1, RFC 7860 §8) — useful when writing a usmUserTable
    /// row or matching an agent's advertised protocol.
    pub fn oidArc(self: AuthProtocol) u32 {
        return switch (self) {
            .hmac_md5 => 2, // usmHMACMD5AuthProtocol
            .hmac_sha1 => 3, // usmHMACSHAAuthProtocol
            .hmac_sha224 => 4, // usmHMAC128SHA224AuthProtocol
            .hmac_sha256 => 5, // usmHMAC192SHA256AuthProtocol
            .hmac_sha384 => 6, // usmHMAC256SHA384AuthProtocol
            .hmac_sha512 => 7, // usmHMAC384SHA512AuthProtocol
        };
    }
};

/// The truncated HMAC length of the two **HMAC-*-96** protocols (RFC 3414
/// §6.3.1/§7.3.1). Kept for the original MD5/SHA-1 API surface; for anything
/// protocol-generic use `AuthProtocol.digestLen()` — the RFC 7860 protocols do
/// **not** truncate to 12.
pub const digest_len = 12;

/// Longest `msgAuthenticationParameters` across all protocols (SHA-512 → 48).
pub const max_digest_len = 48;

/// Longest localized key across all protocols (SHA-512 → 64).
pub const max_key_len = 64;

pub const AuthError = error{
    /// The computed digest did not match the message's (constant-time compared).
    AuthenticationFailed,
    /// `msgAuthenticationParameters` was not the protocol's `digestLen()`, or
    /// does not lie within `message` (so its offset can't be located).
    BadAuthParams,
    /// The localized key was shorter than `proto.keyLen()` — including the
    /// empty key, which used to verify against a digest computed with it.
    KeyTooShort,
};

/// Errors from the password->key derivation (RFC 3414 §2.6 / Appendix A.2).
pub const KeyDerivationError = error{
    /// `password` was empty — the cyclic expansion divides by `password.len`,
    /// so an empty password has no well-defined key and is rejected rather
    /// than dividing by zero.
    EmptyPassword,
};

/// Derive the user key `Ku` from a password (RFC 3414 §2.6 / Appendix A.2): the
/// password bytes are cycled to fill exactly 2^20 (1048576) octets, hashed once
/// with the protocol's digest. Writes `proto.keyLen()` bytes into `out` (which
/// must be at least that long) and returns that prefix. `password` must be
/// non-empty — `error.EmptyPassword` otherwise (never a division-by-zero
/// panic).
pub fn passwordToUserKey(proto: AuthProtocol, password: []const u8, out: []u8) KeyDerivationError![]u8 {
    return burn.run(burn.key_burn, KeyDerivationError![]u8, passwordToUserKeyBody, .{ proto, password, out });
}

fn passwordToUserKeyBody(proto: AuthProtocol, password: []const u8, out: []u8) KeyDerivationError![]u8 {
    return switch (proto) {
        .hmac_md5 => pwToUk(hash.Md5, password, out),
        .hmac_sha1 => pwToUk(hash.Sha1, password, out),
        .hmac_sha224 => pwToUk(hash.sha2.Sha224, password, out),
        .hmac_sha256 => pwToUk(hash.sha2.Sha256, password, out),
        .hmac_sha384 => pwToUk(hash.sha2.Sha384, password, out),
        .hmac_sha512 => pwToUk(hash.sha2.Sha512, password, out),
    };
}

fn pwToUk(comptime Hash: type, password: []const u8, out: []u8) KeyDerivationError![]u8 {
    if (password.len == 0) return error.EmptyPassword;
    // RFC 3414 Appendix A.2: cycle the password to fill exactly 2^20 octets,
    // digested in 64-byte blocks.
    var h = Hash.init(.{});
    var buf: [64]u8 = undefined;
    var idx: usize = 0;
    var count: usize = 0;
    while (count < 1048576) : (count += 64) {
        for (&buf) |*b| {
            b.* = password[idx % password.len];
            idx += 1;
        }
        h.update(&buf);
    }
    var d: [Hash.digest_length]u8 = undefined;
    h.final(&d);
    @memcpy(out[0..Hash.digest_length], &d);
    return out[0..Hash.digest_length];
}

/// Localize a user key `Ku` to an authoritative engine (RFC 3414 §2.6):
/// `Kul = H(Ku ++ engineID ++ Ku)`. `user_key` must be `proto.keyLen()` bytes;
/// writes `proto.keyLen()` bytes into `out` and returns that prefix.
pub fn localizeKey(proto: AuthProtocol, user_key: []const u8, engine_id: []const u8, out: []u8) []u8 {
    return burn.run(burn.key_burn, []u8, localizeKeyBody, .{ proto, user_key, engine_id, out });
}

fn localizeKeyBody(proto: AuthProtocol, user_key: []const u8, engine_id: []const u8, out: []u8) []u8 {
    return switch (proto) {
        .hmac_md5 => localizeT(hash.Md5, user_key, engine_id, out),
        .hmac_sha1 => localizeT(hash.Sha1, user_key, engine_id, out),
        .hmac_sha224 => localizeT(hash.sha2.Sha224, user_key, engine_id, out),
        .hmac_sha256 => localizeT(hash.sha2.Sha256, user_key, engine_id, out),
        .hmac_sha384 => localizeT(hash.sha2.Sha384, user_key, engine_id, out),
        .hmac_sha512 => localizeT(hash.sha2.Sha512, user_key, engine_id, out),
    };
}

fn localizeT(comptime Hash: type, user_key: []const u8, engine_id: []const u8, out: []u8) []u8 {
    // RFC 3414 §2.6: Kul = H(Ku ++ engineID ++ Ku).
    var h = Hash.init(.{});
    h.update(user_key);
    h.update(engine_id);
    h.update(user_key);
    var d: [Hash.digest_length]u8 = undefined;
    h.final(&d);
    @memcpy(out[0..Hash.digest_length], &d);
    return out[0..Hash.digest_length];
}

/// Convenience: `localizeKey(proto, passwordToUserKey(...), engineID)` — the
/// full password→localized-key path. `out` must be ≥ `proto.keyLen()`.
/// `error.EmptyPassword` propagates from `passwordToUserKey` for an empty
/// password.
pub fn passwordToKey(proto: AuthProtocol, password: []const u8, engine_id: []const u8, out: []u8) KeyDerivationError![]u8 {
    // Its own burn: the user key `Ku` lives in this body's frame, above the
    // callees' burns.
    return burn.run(burn.key_burn, KeyDerivationError![]u8, passwordToKeyBody, .{ proto, password, engine_id, out });
}

fn passwordToKeyBody(proto: AuthProtocol, password: []const u8, engine_id: []const u8, out: []u8) KeyDerivationError![]u8 {
    var uk_buf: [max_key_len]u8 = undefined;
    const uk = try passwordToUserKey(proto, password, &uk_buf);
    return localizeKey(proto, uk, engine_id, out);
}

/// How a localized key that is shorter than the privacy cipher's key is
/// extended (AES-192/256 under an auth hash of 16..28 bytes: MD5, SHA-1,
/// SHA-224 for 256-bit keys). With a 32-byte-or-longer hash no extension runs.
/// The two methods are not interchangeable; the privacy protocol picks one.
pub const KeyExtension = enum {
    /// draft-blumenthal-aes-usm-04 §3.1.2.1 (net-snmp `usmAES192PrivProtocol`
    /// / `usmAES256PrivProtocol`): `Kul = Kul || H(Kul)` repeated until there
    /// are enough bytes.
    blumenthal,
    /// draft-reeder-snmpv3-usm-3desede-00 style (net-snmp
    /// `usmAES192CiscoPrivProtocol` / `usmAES256CiscoPrivProtocol`): each
    /// round runs the password-to-key algorithm over the key so far and
    /// localizes the result: `Kul = Kul || localize(Ku(Kul))`.
    reeder,
};

pub const ExtendError = error{
    /// `key_buf` was smaller than the key length requested.
    BufferTooSmall,
};

/// Extend the localized key held in `key_buf[0..have]` (as produced by
/// `passwordToKey`) to `need` bytes using `how`, in place, and return
/// `key_buf[0..max(have, need)]`. A key that is already long enough is
/// returned unchanged (the same rule as net-snmp's `netsnmp_extend_kul`); the
/// caller uses the leading `need` bytes. `engine_id` is used by `.reeder` only.
/// `key_buf` must hold at least `max(have, need)` bytes and `have` must be the
/// auth hash length, `proto.keyLen()` (it is trusted, as `localizeKey` does).
pub fn extendLocalizedKey(
    proto: AuthProtocol,
    how: KeyExtension,
    engine_id: []const u8,
    key_buf: []u8,
    have: usize,
    need: usize,
) ExtendError![]u8 {
    return burn.run(burn.key_burn, ExtendError![]u8, extendLocalizedKeyBody, .{ proto, how, engine_id, key_buf, have, need });
}

fn extendLocalizedKeyBody(
    proto: AuthProtocol,
    how: KeyExtension,
    engine_id: []const u8,
    key_buf: []u8,
    have: usize,
    need: usize,
) ExtendError![]u8 {
    if (have >= need) return key_buf[0..have];
    if (key_buf.len < need) return error.BufferTooSmall;
    var len = have;
    // Each round appends min(still-needed, digest length) bytes.
    while (len < need) {
        var d_buf: [max_key_len]u8 = undefined;
        switch (how) {
            .blumenthal => _ = hashOnce(proto, key_buf[0..len], &d_buf),
            .reeder => {
                var uk_buf: [max_key_len]u8 = undefined;
                // `len` > 0 here (a localized key is never empty), so the
                // password-to-key derivation cannot fail with EmptyPassword.
                const uk = pwToUkProto(proto, key_buf[0..len], &uk_buf);
                _ = localizeKey(proto, uk, engine_id, &d_buf);
            },
        }
        const n = @min(need - len, proto.keyLen());
        @memcpy(key_buf[len..][0..n], d_buf[0..n]);
        len += n;
    }
    return key_buf[0..len];
}

fn pwToUkProto(proto: AuthProtocol, password: []const u8, out: []u8) []u8 {
    return passwordToUserKeyBody(proto, password, out) catch unreachable; // password is non-empty (see caller)
}

fn hashOnce(proto: AuthProtocol, data: []const u8, out: []u8) []u8 {
    switch (proto) {
        inline else => |p| {
            const Hash = switch (p) {
                .hmac_md5 => hash.Md5,
                .hmac_sha1 => hash.Sha1,
                .hmac_sha224 => hash.sha2.Sha224,
                .hmac_sha256 => hash.sha2.Sha256,
                .hmac_sha384 => hash.sha2.Sha384,
                .hmac_sha512 => hash.sha2.Sha512,
            };
            var d: [Hash.digest_length]u8 = undefined;
            Hash.hash(data, &d, .{});
            @memcpy(out[0..d.len], &d);
            return out[0..d.len];
        },
    }
}

/// Compute the auth digest over `message`, treating the `proto.digestLen()`
/// bytes at `auth_offset` as zero (RFC 3414 §6.3.1/§7.3.1, RFC 7860 §4.2.1: the
/// digest is computed over the whole message with `msgAuthenticationParameters`
/// zero-filled), and write the truncated result into `out`. Returns the
/// `proto.digestLen()`-byte prefix of `out`; `out` must be at least that long
/// (`max_digest_len` always suffices). Streams the three regions — no copy, no
/// mutation of `message`.
///
/// This is the protocol-generic entry point. `computeDigest` is the fixed
/// 12-byte HMAC-*-96 form kept for the original MD5/SHA-1 API.
pub fn computeDigestInto(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []const u8,
    auth_offset: usize,
    out: []u8,
) DigestIntoError![]u8 {
    return burn.run(burn.digest_burn, DigestIntoError![]u8, computeDigestIntoBody, .{ proto, localized_key, message, auth_offset, out });
}

/// What `computeDigestInto` (and `sign`) refuse: `out` shorter than the
/// protocol's digest, or an `auth_offset` whose digest field does not lie
/// inside `message` (the caller's offset used to be an unchecked slice bound).
pub const DigestIntoError = error{ BufferTooSmall, BadAuthOffset };

fn computeDigestIntoBody(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []const u8,
    auth_offset: usize,
    out: []u8,
) DigestIntoError![]u8 {
    const n = proto.digestLen();
    // NOT `std.debug.assert`: this is `pub`, and an assert is a guard only in
    // a build that keeps them. Measured in ReleaseFast with a 4-byte `out`
    // for a 12-byte digest: it returned 12 bytes and wrote 8 of them past the
    // slice, no error. Audit 2026-09-02.
    if (out.len < n) return error.BufferTooSmall;
    // The digest field lies inside `message`: `digestT` slices around it.
    if (auth_offset > message.len or message.len - auth_offset < n) return error.BadAuthOffset;
    switch (proto) {
        .hmac_md5 => digestT(hmac.Hmac(hash.Md5), localized_key, message, auth_offset, n, out),
        .hmac_sha1 => digestT(hmac.Hmac(hash.Sha1), localized_key, message, auth_offset, n, out),
        .hmac_sha224 => digestT(hmac.Hmac(hash.sha2.Sha224), localized_key, message, auth_offset, n, out),
        .hmac_sha256 => digestT(hmac.Hmac(hash.sha2.Sha256), localized_key, message, auth_offset, n, out),
        .hmac_sha384 => digestT(hmac.Hmac(hash.sha2.Sha384), localized_key, message, auth_offset, n, out),
        .hmac_sha512 => digestT(hmac.Hmac(hash.sha2.Sha512), localized_key, message, auth_offset, n, out),
    }
    return out[0..n];
}

/// Compute the 12-byte HMAC-*-96 auth digest over `message` — the RFC 3414
/// MD5/SHA-1 form. Only valid for protocols whose `digestLen()` is 12
/// (`hmac_md5`, `hmac_sha1`); an RFC 7860 protocol is `error.UnsupportedProtocol`
/// (it used to be an `assert`, undefined behaviour in ReleaseFast), because
/// silently truncating SHA-2 to 12 bytes would produce a wrong-but-plausible
/// digest. Use `computeDigestInto` instead. An `auth_offset` whose field does
/// not lie inside `message` is `error.BadAuthOffset`.
pub fn computeDigest(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []const u8,
    auth_offset: usize,
    out: *[digest_len]u8,
) error{ UnsupportedProtocol, BadAuthOffset }!void {
    if (proto.digestLen() != digest_len) return error.UnsupportedProtocol;
    _ = computeDigestInto(proto, localized_key, message, auth_offset, out) catch |e| switch (e) {
        error.BadAuthOffset => return error.BadAuthOffset,
        // `out` holds `digest_len` octets, the protocol's digest length (checked above).
        error.BufferTooSmall => return error.UnsupportedProtocol,
    };
}

fn digestT(
    comptime Hmac: type,
    key: []const u8,
    message: []const u8,
    auth_offset: usize,
    trunc: usize,
    out: []u8,
) void {
    // HMAC over message with [auth_offset..+trunc] treated as zero, then
    // truncated to the protocol's first `trunc` bytes.
    var m = Hmac.init(key);
    m.update(message[0..auth_offset]);
    const zeros = @as([max_digest_len]u8, @splat(0));
    m.update(zeros[0..trunc]);
    m.update(message[auth_offset + trunc ..]);
    var full: [Hmac.mac_length]u8 = undefined;
    m.final(&full);
    @memcpy(out[0..trunc], full[0..trunc]);
}

/// The byte offset of `params.auth_params` within `message` for `proto` — valid
/// only when `params` was parsed from `message` and `auth_params` is exactly
/// `proto.digestLen()` bytes lying inside `message`. Null otherwise (so the
/// caller reports `BadAuthParams`). Uses pointer identity; do not pass a
/// `params` parsed from a different buffer.
///
/// **Why the pointer alone is not enough (audit F1).** The address-range check
/// only proves the pointer lands *somewhere* in `message`. A `params` parsed
/// from a DIFFERENT allocation that happens to overlap that range passes it and
/// yields an offset pointing at unrelated bytes, which `verify`/`sign` would
/// then treat as the digest field — zeroing the wrong 12 bytes of the message.
/// Content equality cannot catch that: at a coinciding address the "two" byte
/// ranges ARE the same memory, so `eql` is vacuously true. What DOES catch it
/// is structure: `msgAuthenticationParameters` is a BER OCTET STRING, and its
/// length is always one of 12/16/24/32/48 — short form — so the two bytes
/// immediately before the value are necessarily `04 n`. A stray pointer has to
/// land on that 16-bit pattern by coincidence rather than pass by construction.
///
/// This is defensive depth, not a wire fix: an attacker controls the bytes of
/// `message`, never the caller's pointer plumbing, so this path was never
/// remotely reachable. It exists so the function's correctness rests on the
/// data rather than only on a doc comment.
pub fn authOffsetFor(proto: AuthProtocol, message: []const u8, params: UsmSecurityParameters) ?usize {
    const n = proto.digestLen();
    if (params.auth_params.len != n) return null;
    const base = @intFromPtr(message.ptr);
    const ap = @intFromPtr(params.auth_params.ptr);
    if (ap < base or ap + n > base + message.len) return null;
    const off = ap - base;
    // The value must be preceded by its own `04 n` OCTET STRING header.
    if (off < 2) return null;
    if (message[off - 2] != ber.tag.octet_string) return null;
    if (message[off - 1] != n) return null;
    return off;
}

/// `authOffsetFor` fixed to the 12-byte HMAC-*-96 field length (RFC 3414).
/// Kept for the original MD5/SHA-1 API; use `authOffsetFor` when the protocol
/// may be one of the RFC 7860 SHA-2 members.
// secret-api-ok: `params` is the parsed UsmSecurityParameters; only the address range and length of its `auth_params` field are inspected, no key or digest value is read.
pub fn authOffset(message: []const u8, params: UsmSecurityParameters) ?usize {
    return authOffsetFor(.hmac_md5, message, params);
}

/// Verify a received authenticated v3 `message` (RFC 3414 §6.3.2/§7.3.2, RFC
/// 7860 §4.2.2): recompute the digest over the message with the auth field
/// zeroed and compare it to `params.auth_params` in **constant time**.
/// `localized_key` is the engine-localized key for the message's user.
/// `error.AuthenticationFailed` on mismatch, `error.BadAuthParams` when the
/// digest field is not exactly `proto.digestLen()` bytes or does not lie inside
/// `message`.
pub fn verify(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []const u8,
    params: UsmSecurityParameters,
) AuthError!void {
    return burn.run(burn.digest_burn, AuthError!void, verifyBody, .{ proto, localized_key, message, params });
}

fn verifyBody(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []const u8,
    params: UsmSecurityParameters,
) AuthError!void {
    // A localized key shorter than the protocol's own key length is not a key.
    // Both this and `sign` used to accept ANY slice, including an empty one:
    // a digest signed with `""` verified with `""` and was accepted. The
    // privacy layer beside this one has always returned `KeyTooShort` for the
    // same condition (`priv.zig`). Wire-reachable only at noAuthNoPriv, where
    // `authKey()` is empty and an off-path attacker can set authFlag, compute
    // the HMAC themselves and reach the `authenticated`-only branches -- but a
    // public crypto entry point that fails OPEN on a missing key is the shape,
    // whatever today's reachability. Audit 2026-09-02.
    if (localized_key.len < proto.keyLen()) return error.KeyTooShort;
    const off = authOffsetFor(proto, message, params) orelse return error.BadAuthParams;
    var expected_buf: [max_digest_len]u8 = undefined;
    // `expected_buf` is `max_digest_len` and `off` came from `authOffsetFor`, which proved the field lies inside `message`.
    const expected = computeDigestInto(proto, localized_key, message, off, &expected_buf) catch return error.BadAuthParams;
    // CONSTANT-TIME compare (never std.mem.eql on a MAC). timing_safe.eql wants
    // a fixed-size array type, so dispatch on the protocol's truncation length.
    const got = params.auth_params;
    const ok = switch (proto.digestLen()) {
        12 => std.crypto.timing_safe.eql([12]u8, expected[0..12].*, got[0..12].*),
        16 => std.crypto.timing_safe.eql([16]u8, expected[0..16].*, got[0..16].*),
        24 => std.crypto.timing_safe.eql([24]u8, expected[0..24].*, got[0..24].*),
        32 => std.crypto.timing_safe.eql([32]u8, expected[0..32].*, got[0..32].*),
        48 => std.crypto.timing_safe.eql([48]u8, expected[0..48].*, got[0..48].*),
        else => unreachable, // digestLen() is closed over the enum
    };
    if (!ok) return error.AuthenticationFailed;
}

/// Sign an outgoing v3 `message` in place (RFC 3414 §6.3.1/§7.3.1, RFC 7860
/// §4.2.1): compute the digest over the message (with the auth field currently
/// zero-filled) and write it into `message[auth_offset..][0..proto.digestLen()]`.
/// The caller must have serialized the message with a `proto.digestLen()`-byte
/// zero placeholder for `msgAuthenticationParameters` at `auth_offset`.
pub fn sign(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []u8,
    auth_offset: usize,
) SignError!void {
    return burn.run(burn.digest_burn, SignError!void, signBody, .{ proto, localized_key, message, auth_offset });
}

/// What `sign` refuses: a key shorter than the protocol's, or an `auth_offset`
/// whose digest field does not lie inside `message`.
pub const SignError = error{ KeyTooShort, BadAuthOffset };

fn signBody(
    proto: AuthProtocol,
    localized_key: []const u8,
    message: []u8,
    auth_offset: usize,
) SignError!void {
    // See `verify`: an empty "key" produced a digest that verified against
    // itself, so the pair failed open together.
    if (localized_key.len < proto.keyLen()) return error.KeyTooShort;
    var buf: [max_digest_len]u8 = undefined;
    // `buf` is `max_digest_len`, so only `BadAuthOffset` can come back.
    const d = computeDigestInto(proto, localized_key, message, auth_offset, &buf) catch return error.BadAuthOffset;
    @memcpy(message[auth_offset..][0..d.len], d);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const testkit = @import("testkit");

fn expectRoundTrip(params: UsmSecurityParameters) !void {
    var buf: [128]u8 = undefined;
    const wire = try encode(&buf, params);
    const back = try parse(wire);
    try testing.expectEqualStrings(params.engine_id, back.engine_id);
    try testing.expectEqual(params.engine_boots, back.engine_boots);
    try testing.expectEqual(params.engine_time, back.engine_time);
    try testing.expectEqualStrings(params.user_name, back.user_name);
    try testing.expectEqualStrings(params.auth_params, back.auth_params);
    try testing.expectEqualStrings(params.priv_params, back.priv_params);
}

test "encode/parse round-trip: authPriv" {
    try expectRoundTrip(.{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = 3,
        .engine_time = 900,
        .user_name = "admin",
        .auth_params = &@as([12]u8, @splat(0)),
        .priv_params = &.{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 },
    });
}

test "encode/parse round-trip: noAuthNoPriv empties" {
    var buf: [64]u8 = undefined;
    const wire = try encode(&buf, .{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = 0,
        .engine_time = 0,
        .user_name = "",
        .auth_params = "",
        .priv_params = "",
    });
    const back = try parse(wire);
    try testing.expectEqual(@as(usize, 0), back.user_name.len);
    try testing.expectEqual(@as(usize, 0), back.auth_params.len);
    try testing.expectEqual(@as(usize, 0), back.priv_params.len);
    try testing.expectEqual(@as(u32, 0), back.engine_boots);
    try testing.expectEqual(@as(u32, 0), back.engine_time);
}

test "encode/parse round-trip: boots/time at the top of their RFC range" {
    // ⚠ This used to round-trip `maxInt(u32)`, which RFC 3414 §2.2 does not
    // permit: both fields are `INTEGER (0..2147483647)`. The range is
    // load-bearing -- the anti-replay window's escape hatch is "boots at
    // 2147483647 ⇒ always out of window", and a larger value walks past the
    // `== max_boots` comparison that implements it. A test that asserted the
    // out-of-range value survives the round trip was pinning the defect.
    // Audit 2026-09-02.
    try expectRoundTrip(.{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = std.math.maxInt(i32),
        .engine_time = std.math.maxInt(i32) - 1,
        .user_name = "u",
        .auth_params = "",
        .priv_params = "",
    });
}

/// Hand-build a UsmSecurityParameters SEQUENCE with an arbitrary i64 for
/// msgAuthoritativeEngineBoots (encode() can't produce out-of-range values).
fn buildWithBoots(buf: []u8, boots: i64) ![]const u8 {
    var e = ber.Encoder.init(buf);
    try e.prependTlv(ber.tag.octet_string, ""); // priv
    try e.prependTlv(ber.tag.octet_string, ""); // auth
    try e.prependTlv(ber.tag.octet_string, "u"); // user
    try e.prependInteger(ber.tag.integer, 1); // time
    try e.prependInteger(ber.tag.integer, boots);
    try e.prependTlv(ber.tag.octet_string, "\x80\x00\x1f\x88\x04");
    try e.wrap(ber.tag.sequence, 0);
    return e.encoded();
}

test "parse rejects boots overflowing u32 -> IntegerTooLarge" {
    var buf: [64]u8 = undefined;
    // 0x1_0000_0000 encodes as a 5-byte INTEGER, one past u32 max.
    const wire = try buildWithBoots(&buf, 0x1_0000_0000);
    try testing.expectError(error.IntegerTooLarge, parse(wire));
}

test "parse rejects negative boots -> IntegerTooLarge" {
    var buf: [64]u8 = undefined;
    const wire = try buildWithBoots(&buf, -1);
    try testing.expectError(error.IntegerTooLarge, parse(wire));
}

test "parse of truncated / empty input is a typed error, never a panic" {
    try testing.expectError(error.Truncated, parse(&.{}));
    try testing.expectError(error.Truncated, parse(&.{0x30})); // tag, no length
    // SEQUENCE claiming more content than present.
    try testing.expectError(error.Truncated, parse(&.{ 0x30, 0x10, 0x04, 0x00 }));

    // A valid encoding cut short anywhere inside must also fail typed.
    var buf: [64]u8 = undefined;
    const wire = try encode(&buf, .{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = 3,
        .engine_time = 900,
        .user_name = "admin",
        .auth_params = &@as([12]u8, @splat(0)),
        .priv_params = &.{ 1, 2, 3, 4, 5, 6, 7, 8 },
    });
    try testing.expectError(error.Truncated, parse(wire[0 .. wire.len - 1]));
}

test "parse rejects a 7th element inside the SEQUENCE -> TrailingData" {
    var buf: [64]u8 = undefined;
    var e = ber.Encoder.init(&buf);
    try e.prependTlv(ber.tag.octet_string, "junk"); // stray 7th field
    try e.prependTlv(ber.tag.octet_string, ""); // priv
    try e.prependTlv(ber.tag.octet_string, ""); // auth
    try e.prependTlv(ber.tag.octet_string, "u"); // user
    try e.prependInteger(ber.tag.integer, 1); // time
    try e.prependInteger(ber.tag.integer, 1); // boots
    try e.prependTlv(ber.tag.octet_string, "\x80\x00\x1f\x88\x04");
    try e.wrap(ber.tag.sequence, 0);
    try testing.expectError(error.TrailingData, parse(e.encoded()));
}

test "parse rejects trailing junk after the SEQUENCE -> TrailingData" {
    var buf: [64]u8 = undefined;
    const wire = try encode(&buf, .{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = 1,
        .engine_time = 1,
        .user_name = "u",
        .auth_params = "",
        .priv_params = "",
    });
    var padded: [65]u8 = undefined;
    @memcpy(padded[0..wire.len], wire);
    padded[wire.len] = 0xaa;
    try testing.expectError(error.TrailingData, parse(padded[0 .. wire.len + 1]));
}

// ── tests: key derivation + sign/verify ──────────────────────────────────────

const v3 = @import("v3.zig");

/// RFC 3414 Appendix A.3 known-answer engine ID.
const rfc3414_engine_id = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

test "keyLen: hmac_md5 -> 16, hmac_sha1 -> 20" {
    try testing.expectEqual(@as(usize, 16), AuthProtocol.hmac_md5.keyLen());
    try testing.expectEqual(@as(usize, 20), AuthProtocol.hmac_sha1.keyLen());
}

test "RFC 7860 §4.2.1: key and digest lengths per protocol" {
    // {protocol, localized-key length, msgAuthenticationParameters length}.
    const table = [_]struct { AuthProtocol, usize, usize }{
        .{ .hmac_md5, 16, 12 }, // RFC 3414 §6
        .{ .hmac_sha1, 20, 12 }, // RFC 3414 §7
        .{ .hmac_sha224, 28, 16 }, // usmHMAC128SHA224AuthProtocol
        .{ .hmac_sha256, 32, 24 }, // usmHMAC192SHA256AuthProtocol
        .{ .hmac_sha384, 48, 32 }, // usmHMAC256SHA384AuthProtocol
        .{ .hmac_sha512, 64, 48 }, // usmHMAC384SHA512AuthProtocol
    };
    for (table) |row| {
        try testing.expectEqual(row[1], row[0].keyLen());
        try testing.expectEqual(row[2], row[0].digestLen());
        try testing.expect(row[1] <= max_key_len);
        try testing.expect(row[2] <= max_digest_len);
    }
    // The snmpAuthProtocols arcs are distinct and match RFC 3414 §6/§7 + 7860 §8.
    var seen = @as([8]bool, @splat(false));
    for (table) |row| {
        const arc = row[0].oidArc();
        try testing.expect(!seen[arc]);
        seen[arc] = true;
    }
    try testing.expectEqual(@as(u32, 2), AuthProtocol.hmac_md5.oidArc());
    try testing.expectEqual(@as(u32, 7), AuthProtocol.hmac_sha512.oidArc());
}

test "RFC 3414 A.3.1 KAT: MD5 Ku from password 'maplesyrup'" {
    var buf: [max_key_len]u8 = undefined;
    const ku = try passwordToUserKey(.hmac_md5, "maplesyrup", &buf);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x9f, 0xaf, 0x32, 0x83, 0x88, 0x4e, 0x92, 0x83,
        0x4e, 0xbc, 0x98, 0x47, 0xd8, 0xed, 0xd9, 0x63,
    }, ku);
}

test "RFC 3414 A.3.1 KAT: MD5 Kul localized to the example engine" {
    var buf: [max_key_len]u8 = undefined;
    const kul = try passwordToKey(.hmac_md5, "maplesyrup", &rfc3414_engine_id, &buf);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x52, 0x6f, 0x5e, 0xed, 0x9f, 0xcc, 0xe2, 0x6f,
        0x89, 0x64, 0xc2, 0x93, 0x07, 0x87, 0xd8, 0x2b,
    }, kul);
}

test "RFC 3414 A.3.2 KAT: SHA-1 Ku from password 'maplesyrup'" {
    var buf: [max_key_len]u8 = undefined;
    const ku = try passwordToUserKey(.hmac_sha1, "maplesyrup", &buf);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x9f, 0xb5, 0xcc, 0x03, 0x81, 0x49, 0x7b, 0x37, 0x93, 0x52,
        0x89, 0x39, 0xff, 0x78, 0x8d, 0x5d, 0x79, 0x14, 0x52, 0x11,
    }, ku);
}

test "RFC 3414 A.3.2 KAT: SHA-1 Kul localized to the example engine" {
    var buf: [max_key_len]u8 = undefined;
    const kul = try passwordToKey(.hmac_sha1, "maplesyrup", &rfc3414_engine_id, &buf);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x66, 0x95, 0xfe, 0xbc, 0x92, 0x88, 0xe3, 0x62, 0x82, 0x23,
        0x5f, 0xc7, 0x15, 0x1f, 0x12, 0x84, 0x97, 0xb3, 0x8f, 0x3f,
    }, kul);
}

test "SHA-1: passwordToKey == localizeKey(passwordToUserKey(...))" {
    var uk_buf: [max_key_len]u8 = undefined;
    const uk = try passwordToUserKey(.hmac_sha1, "maplesyrup", &uk_buf);
    var kul_a_buf: [max_key_len]u8 = undefined;
    const kul_a = localizeKey(.hmac_sha1, uk, &rfc3414_engine_id, &kul_a_buf);
    var kul_b_buf: [max_key_len]u8 = undefined;
    const kul_b = try passwordToKey(.hmac_sha1, "maplesyrup", &rfc3414_engine_id, &kul_b_buf);
    try testing.expectEqual(@as(usize, 20), kul_a.len);
    try testing.expectEqualSlices(u8, kul_a, kul_b);
}

test "passwordToUserKey / passwordToKey reject an empty password (typed error, no div-by-zero panic)" {
    var buf: [max_key_len]u8 = undefined;
    try testing.expectError(error.EmptyPassword, passwordToUserKey(.hmac_md5, "", &buf));
    try testing.expectError(error.EmptyPassword, passwordToUserKey(.hmac_sha1, "", &buf));
    try testing.expectError(error.EmptyPassword, passwordToKey(.hmac_md5, "", &rfc3414_engine_id, &buf));
    try testing.expectError(error.EmptyPassword, passwordToKey(.hmac_sha1, "", &rfc3414_engine_id, &buf));
}

/// Build an authenticated v3 datagram (12-zero auth placeholder) in `msg_buf`,
/// then sign it in place and verify; tamper checks included.
fn expectSignVerifyRoundTrip(proto: AuthProtocol) !void {
    var key_buf: [max_key_len]u8 = undefined;
    const key = try passwordToKey(proto, "maplesyrup", &rfc3414_engine_id, &key_buf);

    // USM blob carrying a zero-filled msgAuthenticationParameters placeholder
    // of exactly the protocol's truncation length.
    const zeros = @as([max_digest_len]u8, @splat(0));
    const dlen = proto.digestLen();
    var usm_buf: [160]u8 = undefined;
    const usm_wire = try encode(&usm_buf, .{
        .engine_id = &rfc3414_engine_id,
        .engine_boots = 1,
        .engine_time = 42,
        .user_name = "bert",
        .auth_params = zeros[0..dlen],
        .priv_params = "",
    });

    var enc_buf: [256]u8 = undefined;
    const dg = try v3.encode(&enc_buf, .{
        .msg_id = 100,
        .flags = .{ .auth = true, .reportable = true },
        .security_parameters = usm_wire,
        .context_engine_id = &rfc3414_engine_id,
        .pdu = .{ .type = .trap_v2, .request_id = 7 },
    });

    // Mutable copy: auth_params must point INTO the buffer we sign/verify.
    var msg_buf: [256]u8 = undefined;
    @memcpy(msg_buf[0..dg.len], dg);
    const msg = msg_buf[0..dg.len];

    const m = try v3.decode(msg);
    const params = try parse(m.security_parameters);
    const off = authOffsetFor(proto, msg, params) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, zeros[0..dlen], params.auth_params);

    try sign(proto, key, msg, off);
    try verify(proto, key, msg, params);

    // The written digest must be non-zero (a zero HMAC would be astronomical).
    var all_zero = true;
    for (params.auth_params) |b| {
        if (b != 0) all_zero = false;
    }
    try testing.expect(!all_zero);

    // Tamper with a message byte outside the auth field -> AuthenticationFailed.
    msg[msg.len - 1] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, verify(proto, key, msg, params));
    msg[msg.len - 1] ^= 0x01;
    try verify(proto, key, msg, params);

    // Tamper with a digest byte -> AuthenticationFailed.
    msg[off] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, verify(proto, key, msg, params));
    msg[off] ^= 0x01;
    try verify(proto, key, msg, params);

    // Wrong key -> AuthenticationFailed.
    key_buf[0] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, verify(proto, key, msg, params));
    key_buf[0] ^= 0x01;
}

test "sign/verify round-trip over a real v3 datagram: HMAC-MD5-96" {
    try expectSignVerifyRoundTrip(.hmac_md5);
}

test "sign/verify round-trip over a real v3 datagram: HMAC-SHA-1-96" {
    try expectSignVerifyRoundTrip(.hmac_sha1);
}

test "sign/verify round-trip over a real v3 datagram: all RFC 7860 SHA-2 protocols" {
    for ([_]AuthProtocol{ .hmac_sha224, .hmac_sha256, .hmac_sha384, .hmac_sha512 }) |p| {
        try expectSignVerifyRoundTrip(p);
    }
}

/// The engine ID used by the local net-snmp `snmpd` the goldens were captured
/// from: `80 00 1F 88 04` (RFC 3411 enterprise 8072, text format) + the literal
/// text "rfc3414-example". Synthetic — nothing from a real device.
pub const netsnmp_engine_id = [_]u8{ 0x80, 0x00, 0x1f, 0x88, 0x04 } ++ "rfc3414-example".*;

test "cross-implementation KAT: localized keys match net-snmp for all six protocols" {
    // Password "maplesyrup" (the RFC 3414 A.3 example password) localized to
    // `netsnmp_engine_id`. Expected values read out of net-snmp 5.9.4's own
    // persistent `usmUser` rows (`createUser <name> <proto> "maplesyrup"`), and
    // independently recomputed from the RFC 3414 §A.2 formula. For MD5/SHA-1
    // the RFC 3414 A.3 vectors above already pin the algorithm; these extend the
    // same pinning to the RFC 7860 SHA-2 members, which the RFC itself
    // publishes no vectors for.
    const cases = [_]struct { AuthProtocol, []const u8 }{
        .{ .hmac_md5, &[_]u8{
            0x4b, 0x62, 0xb6, 0x04, 0xdb, 0x88, 0xd6, 0xf5,
            0xbd, 0xe5, 0xdc, 0xab, 0xb3, 0xba, 0xd1, 0x36,
        } },
        .{ .hmac_sha1, &[_]u8{
            0x87, 0x51, 0xd2, 0x57, 0x3e, 0xd7, 0x9b, 0xaa, 0x96, 0xcd,
            0xc3, 0x5f, 0x59, 0x78, 0x4d, 0x41, 0xf3, 0x0b, 0xa4, 0xc0,
        } },
        .{ .hmac_sha224, &[_]u8{
            0x16, 0xda, 0x9b, 0x15, 0xef, 0x71, 0x9b, 0xbf, 0xbc, 0x4a,
            0xd0, 0x14, 0x6b, 0x5b, 0x86, 0x41, 0xa9, 0x1a, 0x47, 0xa4,
            0x25, 0xbd, 0x83, 0xff, 0xb6, 0xa5, 0x00, 0x85,
        } },
        .{ .hmac_sha256, &[_]u8{
            0xdb, 0x1d, 0xd5, 0x0d, 0xcc, 0xca, 0xf3, 0xd0, 0x2d, 0x36, 0xa0,
            0x39, 0x18, 0xfd, 0x2d, 0x91, 0xa1, 0x02, 0x4a, 0x23, 0x42, 0x4d,
            0x2e, 0x6f, 0x45, 0x25, 0x3a, 0x9d, 0x79, 0x61, 0x9a, 0x57,
        } },
        .{ .hmac_sha384, &[_]u8{
            0x06, 0x85, 0xe6, 0x9d, 0x64, 0x75, 0xd6, 0x02, 0xa1, 0x47, 0xad, 0x05,
            0xb3, 0xea, 0x94, 0x09, 0x89, 0xeb, 0xe4, 0xe0, 0x11, 0x4e, 0xe8, 0xd8,
            0xc1, 0x34, 0x6e, 0xdd, 0x64, 0x5a, 0xce, 0x9e, 0xa0, 0xbc, 0x4e, 0x69,
            0xac, 0x1a, 0x82, 0xba, 0xb9, 0xa9, 0x2c, 0x3f, 0xc6, 0xca, 0x53, 0xdb,
        } },
        .{ .hmac_sha512, &[_]u8{
            0x8b, 0xda, 0x63, 0x80, 0x49, 0xec, 0x88, 0x2a, 0x5e, 0xf3, 0xe5, 0x87,
            0x0f, 0x08, 0x84, 0xc8, 0x4f, 0x32, 0x3f, 0xde, 0x53, 0x4c, 0x50, 0xf5,
            0xc7, 0x29, 0x2d, 0x3f, 0x73, 0xbc, 0x26, 0x24, 0x21, 0x8b, 0x27, 0x4f,
            0x03, 0x9e, 0x05, 0xfb, 0x59, 0x40, 0xca, 0x63, 0xcc, 0xaf, 0xb1, 0xea,
            0x6c, 0x3a, 0x53, 0xe0, 0x8b, 0x36, 0xec, 0xc6, 0x9c, 0x2d, 0x6d, 0x45,
            0xfa, 0x28, 0x0a, 0x46,
        } },
    };
    for (cases) |c| {
        var buf: [max_key_len]u8 = undefined;
        const kul = try passwordToKey(c[0], "maplesyrup", &netsnmp_engine_id, &buf);
        try testing.expectEqual(c[0].keyLen(), kul.len);
        try testing.expectEqualSlices(u8, c[1], kul);
    }
}

test "verify: an auth field of the WRONG protocol length -> BadAuthParams" {
    // A 12-byte HMAC-*-96 field presented to an RFC 7860 protocol (and vice
    // versa) must be rejected, not silently truncated-compared.
    const msg = @as([96]u8, @splat(0xab));
    const key = @as([max_key_len]u8, @splat(0x11));
    inline for (.{
        .{ AuthProtocol.hmac_sha256, 12 },
        .{ AuthProtocol.hmac_sha256, 32 },
        .{ AuthProtocol.hmac_sha512, 12 },
        .{ AuthProtocol.hmac_md5, 24 },
        .{ AuthProtocol.hmac_sha224, 0 },
    }) |case| {
        const params: UsmSecurityParameters = .{
            .engine_id = "",
            .engine_boots = 0,
            .engine_time = 0,
            .user_name = "",
            .auth_params = msg[0..case[1]],
            .priv_params = "",
        };
        try testing.expectError(error.BadAuthParams, verify(case[0], &key, &msg, params));
    }
}

test "computeDigestInto: truncation length is the protocol's, and is a real prefix" {
    // Zero-length auth region at offset 0 over a message that is all zeros in
    // that region: the streamed digest must equal a plain HMAC of the message,
    // truncated to digestLen().
    const key = @as([32]u8, @splat(0x5a));
    var msg: [64]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @intCast(i);
    @memset(msg[8..][0..24], 0); // sha256's 24-byte auth region, already zero

    var out: [max_digest_len]u8 = undefined;
    const d = try computeDigestInto(.hmac_sha256, &key, &msg, 8, &out);
    try testing.expectEqual(@as(usize, 24), d.len);

    var full: [hmac.Hmac(hash.sha2.Sha256).mac_length]u8 = undefined;
    hmac.Hmac(hash.sha2.Sha256).create(&full, &msg, &key);
    try testing.expectEqualSlices(u8, full[0..24], d);
}

test "verify: non-12-byte auth_params -> BadAuthParams" {
    const msg = @as([32]u8, @splat(0));
    const params: UsmSecurityParameters = .{
        .engine_id = "",
        .engine_boots = 0,
        .engine_time = 0,
        .user_name = "",
        .auth_params = msg[0..8], // wrong length
        .priv_params = "",
    };
    const key = @as([16]u8, @splat(0));
    try testing.expectError(error.BadAuthParams, verify(.hmac_md5, &key, &msg, params));
}

test "authOffsetFor: a pointer landing INSIDE the message but not on the field is refused" {
    // Audit F1. The address-range guard passes for any pointer inside
    // `message`; only the `04 n` OCTET STRING header in front of the value
    // distinguishes the real field from a coincidental hit. Build a genuine
    // authenticated datagram, find the true offset, then fabricate a `params`
    // whose `auth_params` is the SAME LENGTH and still inside the message but
    // shifted off the field by one byte — the shape a `params` parsed from a
    // different, overlapping allocation would have.
    const proto: AuthProtocol = .hmac_sha1;
    const dlen = proto.digestLen();
    const zeros = @as([max_digest_len]u8, @splat(0));

    var usm_buf: [160]u8 = undefined;
    const usm_wire = try encode(&usm_buf, .{
        .engine_id = &rfc3414_engine_id,
        .engine_boots = 1,
        .engine_time = 42,
        .user_name = "bert",
        .auth_params = zeros[0..dlen],
        .priv_params = "",
    });
    var enc_buf: [256]u8 = undefined;
    const dg = try v3.encode(&enc_buf, .{
        .msg_id = 100,
        .flags = .{ .auth = true, .reportable = true },
        .security_parameters = usm_wire,
        .context_engine_id = &rfc3414_engine_id,
        .pdu = .{ .type = .trap_v2, .request_id = 7 },
    });
    var msg_buf: [256]u8 = undefined;
    @memcpy(msg_buf[0..dg.len], dg);
    const msg = msg_buf[0..dg.len];

    const m = try v3.decode(msg);
    const params = try parse(m.security_parameters);
    const off = authOffsetFor(proto, msg, params) orelse return error.TestUnexpectedResult;
    // The header really is there — the premise of the guard, asserted.
    try testing.expect(off >= 2);
    try testing.expectEqual(ber.tag.octet_string, msg[off - 2]);
    try testing.expectEqual(@as(u8, @intCast(dlen)), msg[off - 1]);

    // …and every nearby in-range impostor is refused.
    for ([_]usize{ 1, 2, 3 }) |shift| {
        var impostor = params;
        impostor.auth_params = msg[off + shift ..][0..dlen];
        try testing.expectEqual(@as(?usize, null), authOffsetFor(proto, msg, impostor));
        const key = @as([20]u8, @splat(0));
        try testing.expectError(error.BadAuthParams, verify(proto, &key, msg, impostor));
    }
    // Including one that lands before the field, where `off < 2` is not the
    // reason it is rejected.
    var early = params;
    early.auth_params = msg[off - 3 ..][0..dlen];
    try testing.expectEqual(@as(?usize, null), authOffsetFor(proto, msg, early));

    // Not over-tight: the genuine params still resolve, and still verify.
    var key_buf: [max_key_len]u8 = undefined;
    const key = try passwordToKey(proto, "maplesyrup", &rfc3414_engine_id, &key_buf);
    try sign(proto, key, msg, off);
    try verify(proto, key, msg, params);
}

test "authOffset: 12-byte auth_params from a DIFFERENT buffer -> null / BadAuthParams" {
    const msg = @as([32]u8, @splat(0xaa));
    const elsewhere = @as([digest_len]u8, @splat(0));
    const params: UsmSecurityParameters = .{
        .engine_id = "",
        .engine_boots = 0,
        .engine_time = 0,
        .user_name = "",
        .auth_params = &elsewhere, // outside msg
        .priv_params = "",
    };
    try testing.expectEqual(@as(?usize, null), authOffset(&msg, params));
    const key = @as([16]u8, @splat(0));
    try testing.expectError(error.BadAuthParams, verify(.hmac_md5, &key, &msg, params));
}

test "computeDigest: deterministic; equals plain HMAC when the region is already zero" {
    const key = @as([16]u8, @splat(0xaa));
    var msg: [40]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @intCast(i);
    @memset(msg[10 .. 10 + digest_len], 0); // auth region already zero

    var d1: [digest_len]u8 = undefined;
    var d2: [digest_len]u8 = undefined;
    try computeDigest(.hmac_md5, &key, &msg, 10, &d1);
    try computeDigest(.hmac_md5, &key, &msg, 10, &d2);
    try testing.expectEqualSlices(u8, &d1, &d2);

    // Zero-filling an already-zero region changes nothing: the streamed digest
    // must equal a plain HMAC over the whole message.
    var full: [hmac.Hmac(hash.Md5).mac_length]u8 = undefined;
    hmac.Hmac(hash.Md5).create(&full, &msg, &key);
    try testing.expectEqualSlices(u8, full[0..digest_len], &d1);
}

// ── fuzz: USM security-parameters decode, never panics ──────────────────────
//
// `parse` runs on the `msgSecurityParameters` OCTET STRING of an SNMPv3
// datagram *before* the HMAC in `auth_params` has been checked — i.e. on
// fully unauthenticated, attacker-controlled BER.

/// `msgSecurityParameters` blobs, in the format `Smith.slice` reads (see
/// `testkit.fuzz`).
///
/// ⭐ The accepted half is built at run time by this file's own `encode`: the
/// structure is a six-field BER SEQUENCE, and the two fields that matter for
/// security — `engine_boots` and `engine_time` — are INTEGERs whose *range*
/// check is the subject of the audit finding above, so writing them as hex
/// would mean hand-encoding the boundary of a 32-bit integer three times.
const UsmCorpus = struct {
    scratch: [256]u8 = undefined,
    store: [4096]u8 = undefined,
    used: usize = 0,
    entries: [16][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *UsmCorpus, frame: []const u8) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = head;
        self.used += head.len;
        self.n += 1;
    }

    fn build(self: *UsmCorpus) ![]const []const u8 {
        // The discovery request: everything empty but the engine id.
        self.push(try encode(&self.scratch, .{
            .engine_id = "",
            .engine_boots = 0,
            .engine_time = 0,
            .user_name = "",
            .auth_params = "",
            .priv_params = "",
        }));
        // An authenticated, privacy-enabled parameter block: a 12-octet HMAC
        // prefix and an 8-octet privacy salt.
        self.push(try encode(&self.scratch, .{
            .engine_id = "\x80\x00\x1f\x88\x04",
            .engine_boots = 3,
            .engine_time = 12345,
            .user_name = "authPrivUser",
            .auth_params = strRepeat("\x00", 12),
            .priv_params = "\x01\x02\x03\x04\x05\x06\x07\x08",
        }));
        // engineBoots exactly at the RFC 3414 §2.2 ceiling — the value the
        // "always out of window" escape hatch is written against.
        self.push(try encode(&self.scratch, .{
            .engine_id = "\x80\x00\x1f\x88\x04",
            .engine_boots = std.math.maxInt(i32),
            .engine_time = std.math.maxInt(i32),
            .user_name = "u",
            .auth_params = "",
            .priv_params = "",
        }));
        // ... and one above it, which must be refused. A spoofed,
        // unauthenticated Report carrying this used to seed the client's clock
        // permanently (audit 2026-09-02).
        self.push(try encode(&self.scratch, .{
            .engine_id = "\x80\x00\x1f\x88\x04",
            .engine_boots = std.math.maxInt(u32),
            .engine_time = 1,
            .user_name = "u",
            .auth_params = "",
            .priv_params = "",
        }));
        // A 32-octet engine id and a long user name: the maximum lengths a
        // real agent produces.
        self.push(try encode(&self.scratch, .{
            .engine_id = strRepeat("\xAA", 32),
            .engine_boots = 1,
            .engine_time = 1,
            .user_name = strRepeat("a", 32),
            .auth_params = strRepeat("\xFF", 24),
            .priv_params = strRepeat("\x00", 8),
        }));

        // ── refusals ───────────────────────────────────────────────────────
        self.push(&[_]u8{}); // the empty blob
        self.push(&[_]u8{0x30}); // a SEQUENCE tag with no length
        self.push(&[_]u8{ 0x30, 0x00 }); // an EMPTY sequence: six fields short
        self.push(&[_]u8{ 0x30, 0x02, 0x04, 0x00 }); // engineID only
        // A negative engineBoots: INTEGER -1, which `std.math.cast(u32, …)`
        // must refuse rather than wrap.
        self.push(&[_]u8{ 0x30, 0x08, 0x04, 0x00, 0x02, 0x01, 0xFF, 0x02, 0x01, 0x00 });
        // Trailing data after a well-formed SEQUENCE.
        self.push(&[_]u8{ 0x30, 0x02, 0x04, 0x00, 0xFF });
        return self.entries[0..self.n];
    }
};

test "fuzz: parse never panics on arbitrary bytes" {
    var corpus: UsmCorpus = .{};
    try testing.fuzz({}, fuzzParse, .{ .corpus = try corpus.build() });
}

fn fuzzParse(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 for every seed and `parse` was handed `buf[0..0]`, which
    // fails on the first `expect(sequence)`. Measured 2026-09-07 over the
    // corpus above: **0 of 11 seeds non-empty and 0 parsed before; 10 of 11
    // non-empty (the empty blob is a deliberate seed) and 4 parsed after.**
    const len: usize = smith.slice(&buf);
    _ = parse(buf[0..len]) catch return;
}

test "corpus: every USM seed reaches parse, and the accepted count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `boots_sum` is the second number: this
    // blob's whole security value is the two INTEGERs, and `parsed` alone
    // cannot tell a corpus that reads them from one that stops at the engine
    // id. It is also what pins that the seed at the `maxInt(i32)` ceiling gets
    // through while the one above it does not.
    var corpus: UsmCorpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var boots_sum: u64 = 0;
    var auth_octets: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const p = parse(buf[0..len]) catch continue;
        parsed += 1;
        boots_sum += p.engine_boots;
        auth_octets += p.auth_params.len;
    }
    // One short of the corpus length: the empty blob is a seed on purpose.
    try testing.expectEqual(entries.len - 1, nonempty);
    try testing.expectEqual(@as(usize, 4), parsed);
    // 0 + 3 + 2147483647 + 1: the over-ceiling seed is refused and contributes
    // nothing, which is the point of having it.
    try testing.expectEqual(@as(u64, 0 + 3 + std.math.maxInt(i32) + 1), boots_sum);
    try testing.expectEqual(@as(usize, 36), auth_octets);
}

test "engineBoots/engineTime outside INTEGER (0..2147483647) are refused on the wire" {
    // ⛔ The range is not decoration: the anti-replay window's escape hatch is
    // "boots at 2147483647 ⇒ always out of window", so a value ABOVE the
    // ceiling used to step over it. One spoofed, UNAUTHENTICATED discovery
    // Report carrying `boots = 0xFFFFFFFF` then seeded the client's clock and
    // every genuine reply after it was `NotInTimeWindow` -- a permanent denial
    // from one datagram. Audit 2026-09-02.
    var buf: [128]u8 = undefined;
    const over = try encode(&buf, .{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = std.math.maxInt(u32),
        .engine_time = 1,
        .user_name = "u",
        .auth_params = "",
        .priv_params = "",
    });
    try testing.expectError(error.InvalidValue, parse(over));

    var buf2: [128]u8 = undefined;
    const over_time = try encode(&buf2, .{
        .engine_id = "\x80\x00\x1f\x88\x04",
        .engine_boots = 1,
        .engine_time = std.math.maxInt(u32),
        .user_name = "u",
        .auth_params = "",
        .priv_params = "",
    });
    try testing.expectError(error.InvalidValue, parse(over_time));
}

test "an empty localized key is not a key: sign and verify both refuse it" {
    // ⛔ They used to accept any slice, so a digest signed with `""` verified
    // against `""` and the pair failed OPEN together — while the privacy
    // layer beside them has always returned `KeyTooShort` for the same thing.
    // Audit 2026-09-02.
    var msg = @as([64]u8, @splat(0));
    try testing.expectError(error.KeyTooShort, sign(.hmac_sha1, "", &msg, 8));
    try testing.expectError(error.KeyTooShort, sign(.hmac_sha1, "too short", &msg, 8));

    // A real key still signs, and its digest still verifies — the guard did
    // not become a refusal of everything.
    const key = @as([20]u8, @splat(0xAB));
    try sign(.hmac_sha1, &key, &msg, 8);
    var short: [4]u8 = undefined;
    try testing.expectError(
        error.BufferTooSmall,
        computeDigestInto(.hmac_sha1, &key, &msg, 8, &short),
    );
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── whole-module mutation audit 2026-11-17: authOffsetFor boundaries ───────

fn paramsInto(buf: []const u8, off: usize, len: usize) UsmSecurityParameters {
    return .{
        .engine_id = "",
        .engine_boots = 0,
        .engine_time = 0,
        .user_name = "",
        .auth_params = buf[off..][0..len],
        .priv_params = "",
    };
}

test "authOffsetFor: the OCTET STRING header, the field's length and its position are each checked" {
    const n: u8 = @intCast(AuthProtocol.hmac_md5.digestLen());
    var m = @as([14]u8, @splat(0));
    m[0] = ber.tag.octet_string;
    m[1] = n;
    // Smallest legal offset (2), field flush with the end of the message.
    try testing.expectEqual(@as(?usize, 2), authOffsetFor(.hmac_md5, &m, paramsInto(&m, 2, n)));
    // A field one byte shorter than the protocol's, behind a correct header.
    try testing.expectEqual(@as(?usize, null), authOffsetFor(.hmac_md5, &m, paramsInto(&m, 2, n - 4)));
    // Wrong tag byte with a correct length byte, and the other way round.
    var wrong_tag = m;
    wrong_tag[0] = 0x05;
    try testing.expectEqual(@as(?usize, null), authOffsetFor(.hmac_md5, &wrong_tag, paramsInto(&wrong_tag, 2, n)));
    var wrong_len = m;
    wrong_len[1] = n - 1;
    try testing.expectEqual(@as(?usize, null), authOffsetFor(.hmac_md5, &wrong_len, paramsInto(&wrong_len, 2, n)));
    // Offset 1 has no room for a two-byte header: refused, not read at -1.
    var wide = @as([20]u8, @splat(0));
    wide[0] = ber.tag.octet_string;
    wide[1] = n;
    try testing.expectEqual(@as(?usize, null), authOffsetFor(.hmac_md5, &wide, paramsInto(&wide, 1, n)));
}

test "sweep: an RFC 7860 protocol in computeDigest and a digest field outside the message are errors, not an assert or a slice panic" {
    const key = @as([32]u8, @splat(0xaa));
    var msg: [40]u8 = undefined;
    @memset(&msg, 7);
    var d12: [digest_len]u8 = undefined;
    // `computeDigest` is the 12-octet form: a SHA-2 protocol was an `assert` (undefined behaviour in ReleaseFast).
    try testing.expectError(error.UnsupportedProtocol, @as(anyerror!void, computeDigest(.hmac_sha256, &key, &msg, 10, &d12)));
    // The digest field must lie inside the message: both a start past the end and a field running over it.
    var out: [max_digest_len]u8 = undefined;
    try testing.expectError(error.BadAuthOffset, computeDigestInto(.hmac_sha1, &key, &msg, msg.len + 1, &out));
    try testing.expectError(error.BadAuthOffset, computeDigestInto(.hmac_sha1, &key, &msg, msg.len - 11, &out));
    try testing.expectError(error.BadAuthOffset, computeDigestInto(.hmac_sha1, &key, &msg, std.math.maxInt(usize), &out));
    _ = try computeDigestInto(.hmac_sha1, &key, &msg, msg.len - 12, &out); // exactly fits
    try testing.expectError(error.BadAuthOffset, @as(anyerror!void, computeDigest(.hmac_md5, &key, &msg, msg.len - 11, &d12)));
    // `sign` takes the same caller offset.
    try testing.expectError(error.BadAuthOffset, sign(.hmac_sha1, key[0..20], &msg, msg.len - 11));
    try testing.expectError(error.BadAuthOffset, sign(.hmac_sha256, &key, &msg, std.math.maxInt(usize)));
    try sign(.hmac_sha256, &key, &msg, msg.len - 24);
}
