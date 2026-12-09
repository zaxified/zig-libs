// SPDX-License-Identifier: MIT

//! pickle.zig — the sealed (encrypted, authenticated) form of the `Account`
//! and `Session` codecs: the plain `toBytes` layout wrapped in
//! ChaCha20-Poly1305 (RFC 8439, the sibling `chachapoly` module) under a
//! caller-supplied 32-byte key. The shape is `megolm`'s sealed pickle.
//!
//! Why: `toBytes` is plaintext secret material (identity and one-time keys,
//! root and chain keys), and a client persists both objects to disk.
//! vodozemac encrypts every pickle (`AccountPickle::encrypt(&[u8; 32])`) and
//! libolm requires a pickle key; this is the same service. The bytes are
//! this module's own and are NOT readable by either library.
//!
//! ## Layout
//!
//! ```
//! "OLPK" ‖ version(1) = 0x01 ‖ kind(1) ‖ nonce(12) ‖ ChaCha20-Poly1305(plain) ‖ tag(16)
//!   kind 0x81 = Account, 0x82 = Session
//!   key = the caller's 32-byte pickle key, AD = the 6-byte header
//!   plain = exactly `Account.toBytes` / `Session.toBytes`
//! ```
//!
//! The header goes into the AEAD's associated data, so an account pickle is
//! never opened as a session one (and vice versa) even under the same key.
//! The nonce is drawn fresh per seal from `entropy` (random 96-bit nonces:
//! keep one key well below 2^32 seals; rotate it long before).
//!
//! ## Opening is fail-closed
//!
//! Checks in order: length ≥ header (`Truncated`), magic (`BadMagic`),
//! version (`UnsupportedVersion`), kind (`WrongKind`), length ≥ the whole
//! overhead (`Truncated`), then the tag (`AuthenticationFailed`) before a
//! byte of the plaintext is used; the plain decoder's own strict checks run
//! after that. A restored `Session` is a snapshot: resuming an old copy
//! rewinds the ratchet (see `megolm`'s pickle notes, same hazard).

const std = @import("std");
const entropy = @import("entropy");
const chachapoly = @import("chachapoly");

const Aead = chachapoly.ChaCha20Poly1305;

pub const magic = "OLPK".*;
pub const version: u8 = 0x01;

pub const Kind = enum(u8) {
    account = 0x81,
    session = 0x82,
};

pub const key_length = Aead.key_length;
pub const PickleKey = [key_length]u8;

pub const header_len = magic.len + 2;
/// Where the plaintext (and then the ciphertext) sits in a sealed pickle.
pub const body_offset = header_len + Aead.nonce_length;
/// Bytes a sealed pickle adds to the plain one.
pub const overhead = body_offset + Aead.tag_length;

pub const OpenError = error{
    /// Shorter than the header, or than header + nonce + tag.
    Truncated,
    BadMagic,
    UnsupportedVersion,
    /// A valid header for the other object type.
    WrongKind,
    /// Tag mismatch: a wrong key, or any byte altered.
    AuthenticationFailed,
};

/// The plaintext length a sealed pickle of `kind` carries, after the frame
/// checks (everything but the tag).
pub fn plainLength(bytes: []const u8, kind: Kind) OpenError!usize {
    if (bytes.len < header_len) return error.Truncated;
    if (!std.mem.eql(u8, bytes[0..magic.len], &magic)) return error.BadMagic;
    if (bytes[magic.len] != version) return error.UnsupportedVersion;
    if (bytes[magic.len + 1] != @backingInt(kind)) return error.WrongKind;
    if (bytes.len < overhead) return error.Truncated;
    return bytes.len - overhead;
}

/// Seals in place: `out` is `overhead + n` bytes whose plaintext the caller
/// already wrote at `out[body_offset..][0..n]`; writes the header, a fresh
/// nonce, the ciphertext over the plaintext, and the tag.
pub fn sealInPlace(io: std.Io, key: *const PickleKey, kind: Kind, out: []u8) void {
    if (out.len < overhead) @panic("olm pickle.sealInPlace: out shorter than the overhead");
    const n = out.len - overhead;
    const header = out[0..header_len];
    header[0..magic.len].* = magic;
    header[magic.len] = version;
    header[magic.len + 1] = @backingInt(kind);
    const nonce = out[header_len..][0..Aead.nonce_length];
    entropy.fill(io, nonce);
    const body = out[body_offset..][0..n];
    const tag = out[body_offset + n ..][0..Aead.tag_length];
    Aead.encryptInto(body, tag, body, header, nonce.*, key);
}

/// Verifies and decrypts a sealed pickle of `kind` into `plain`, which must
/// be exactly `plainLength(bytes, kind)` long. On any error `plain` holds
/// nothing derived from `bytes` (the AEAD zeroes it on a tag mismatch).
pub fn open(bytes: []const u8, key: *const PickleKey, kind: Kind, plain: []u8) OpenError!void {
    const n = try plainLength(bytes, kind);
    if (plain.len != n) @panic("olm pickle.open: plain.len != plainLength(bytes, kind)");
    const header = bytes[0..header_len];
    const nonce = bytes[header_len..][0..Aead.nonce_length];
    const ct = bytes[body_offset..][0..n];
    const tag = bytes[body_offset + n ..][0..Aead.tag_length];
    Aead.decryptInto(plain, ct, tag.*, header, nonce.*, key) catch return error.AuthenticationFailed;
}

test "overhead is header + nonce + tag" {
    try std.testing.expectEqual(@as(usize, 6 + 12 + 16), overhead);
    try std.testing.expectEqual(@as(usize, 18), body_offset);
}
