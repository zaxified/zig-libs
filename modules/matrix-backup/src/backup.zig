// SPDX-License-Identifier: MIT

//! Server-side key backup, `m.megolm_backup.v1.curve25519-aes-sha2`: each room
//! key is encrypted to a public key and stored on the homeserver; the private
//! key is the user's recovery key, or a secret in secret storage.
//!
//! ⚠ **The content is not authenticated.** Anyone with the public key can make a
//! backup entry, the server included, and the format's MAC covers nothing (it
//! is computed over an empty string, a libolm defect that became the format).
//! Treat a restored room key as of unknown origin.

const std = @import("std");
const aescbc = @import("aescbc");
const entropy = @import("entropy");
const matrix_json = @import("matrix-json");
const burn = @import("burn.zig");
const util = @import("util.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const X25519 = std.crypto.dh.X25519;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const Aes256 = std.crypto.core.aes.Aes256;

/// `algorithm` of the backup version (`/room_keys/version`).
pub const algorithm = "m.megolm_backup.v1.curve25519-aes-sha2";

const mac_length = 8;

pub const OpenError = Allocator.Error || error{
    /// Not a `session_data` object of this algorithm.
    Malformed,
    /// The ephemeral key is a small-order point.
    NonContributoryKey,
    /// Encrypted to another key, or damaged.
    DecryptionFailed,
};

/// The private half of a backup.
pub const DecryptionKey = struct {
    secret: [32]u8,
    public: [32]u8,

    pub fn generate(io: std.Io, out: *DecryptionKey) void {
        entropy.fill(io, &out.secret);
        derivePublic(out);
    }

    /// From the bytes of a recovery key or of the secret `m.megolm_backup.v1`.
    pub fn init(out: *DecryptionKey, secret: *const [32]u8) void {
        @memcpy(&out.secret, secret);
        derivePublic(out);
    }

    fn derivePublic(self: *DecryptionKey) void {
        burn.run(burn.secret_burn, void, publicBody, .{self});
    }

    fn publicBody(self: *DecryptionKey) void {
        self.public = X25519.recoverPublicKey(self.secret);
    }

    pub fn deinit(self: *DecryptionKey) void {
        std.crypto.secureZero(u8, &self.secret);
    }

    /// Whether this is the key of the backup whose `auth_data` this is. A match
    /// also makes the backup safe to write to: the server cannot have put in a
    /// key of its own. Without a match, or a signature on `auth_data` by a
    /// verified device or master key, upload no room keys to it.
    pub fn matches(self: *const DecryptionKey, auth_data: Value) bool {
        const key = publicKey(auth_data) orelse return false;
        return std.mem.eql(u8, &key, &self.public);
    }

    /// The room key in the `session_data` of one backed-up session, JSON text.
    /// The caller wipes and frees it.
    ///
    /// ⚠ Let the server see no difference between an entry that opens and one
    /// that does not (a retry, a report, a deletion). It can change the
    /// ciphertext at will, and the answers to enough changed copies would
    /// tell it the room key (a padding oracle the format cannot avoid).
    pub fn open(self: *const DecryptionKey, gpa: Allocator, session_data: Value) OpenError![]u8 {
        const ephemeral = util.fixedBytes(32, session_data, "ephemeral") orelse return error.Malformed;
        const mac = util.fixedBytes(mac_length, session_data, "mac") orelse return error.Malformed;
        const text = util.string(session_data, "ciphertext") orelse return error.Malformed;
        const ciphertext = try util.decodeBase64Alloc(gpa, text) orelse return error.Malformed;
        defer gpa.free(ciphertext);

        const padded = try gpa.alloc(u8, ciphertext.len);
        defer util.wipeFree(gpa, padded);
        const length = try burn.run(burn.secret_burn, OpenError!usize, openBody, .{ self, &ephemeral, &mac, ciphertext, padded });
        // Not `realloc`: it may move the bytes and leave the old ones behind.
        return gpa.dupe(u8, padded[0..length]);
    }

    fn openBody(self: *const DecryptionKey, ephemeral: *const [32]u8, mac: *const [mac_length]u8, ciphertext: []const u8, padded: []u8) OpenError!usize {
        var keys: Keys = undefined;
        defer keys.wipe();
        try keys.derive(&self.secret, ephemeral);
        var want: [mac_length]u8 = undefined;
        keys.emptyMac(&want);
        if (!util.public(bool, std.crypto.timing_safe.eql([mac_length]u8, want, mac.*))) return error.DecryptionFailed;
        _ = aescbc.decrypt(Aes256, keys.aes(), keys.iv().*, ciphertext, padded) catch return error.DecryptionFailed;
        return util.public(usize, aescbc.unpadPkcs7(padded) catch return error.DecryptionFailed);
    }
};

/// `public_key` of a backup version's `auth_data`, or null if there is none.
pub fn publicKey(auth_data: Value) ?[32]u8 {
    return util.fixedBytes(32, auth_data, "public_key");
}

/// The `auth_data` of a new backup version, without signatures (add the
/// device's with `matrix-json`'s `sign`).
pub fn authData(arena: Allocator, public_key: *const [32]u8) Allocator.Error!Value {
    return util.stringObject(arena, &.{
        .{ "public_key", try arena.dupe(u8, &matrix_json.signing.encodeBase64(32, public_key)) },
    });
}

/// The `session_data` object for one room key: `plaintext` (JSON text)
/// encrypted to the backup's public key. Allocated from `arena`.
pub fn seal(arena: Allocator, io: std.Io, backup_public: *const [32]u8, plaintext: []const u8) (Allocator.Error || error{NonContributoryKey})!Value {
    const buf = try arena.alloc(u8, aescbc.paddedLenPkcs7(plaintext.len));
    _ = aescbc.padPkcs7(plaintext, buf) catch unreachable;
    var mac: [mac_length]u8 = undefined;
    var ephemeral: [32]u8 = undefined;
    burn.run(burn.secret_burn, error{NonContributoryKey}!void, sealBody, .{ io, backup_public, buf, &ephemeral, &mac }) catch |err| {
        util.wipeFree(arena, buf); // still the plaintext
        return err;
    };
    for ([_][]const u8{ &ephemeral, buf, &mac }) |sent| util.publish(sent);
    return util.stringObject(arena, &.{
        .{ "ephemeral", try arena.dupe(u8, &matrix_json.signing.encodeBase64(32, &ephemeral)) },
        .{ "ciphertext", try util.encodeBase64Alloc(arena, buf) },
        .{ "mac", try arena.dupe(u8, &matrix_json.signing.encodeBase64(mac_length, &mac)) },
    });
}

fn sealBody(io: std.Io, backup_public: *const [32]u8, buf: []u8, ephemeral: *[32]u8, mac: *[mac_length]u8) error{NonContributoryKey}!void {
    var secret: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    entropy.fill(io, &secret);
    ephemeral.* = X25519.recoverPublicKey(secret);
    var keys: Keys = undefined;
    defer keys.wipe();
    try keys.derive(&secret, backup_public);
    keys.emptyMac(mac);
    _ = aescbc.encrypt(Aes256, keys.aes(), keys.iv().*, buf, buf) catch unreachable;
}

/// AES key, MAC key, IV.
const Keys = struct {
    okm: [32 + 32 + 16]u8,

    fn derive(self: *Keys, secret: *const [32]u8, public: *const [32]u8) error{NonContributoryKey}!void {
        @memset(&self.okm, 0);
        var shared = X25519.scalarmult(secret.*, public.*) catch return error.NonContributoryKey;
        defer std.crypto.secureZero(u8, &shared);
        var prk = HkdfSha256.extract("", &shared);
        defer std.crypto.secureZero(u8, &prk);
        HkdfSha256.expand(&self.okm, "", prk);
    }

    fn aes(self: *const Keys) *const [32]u8 {
        return self.okm[0..32];
    }
    fn iv(self: *const Keys) *const [16]u8 {
        return self.okm[64..];
    }

    fn emptyMac(self: *const Keys, out: *[mac_length]u8) void {
        var full: [32]u8 = undefined;
        HmacSha256.create(&full, "", self.okm[32..64]);
        out.* = full[0..mac_length].*;
    }

    fn wipe(self: *Keys) void {
        std.crypto.secureZero(u8, &self.okm);
    }
};
