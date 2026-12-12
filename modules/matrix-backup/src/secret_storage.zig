// SPDX-License-Identifier: MIT

//! Secret storage, `m.secret_storage.v1.aes-hmac-sha2`: the user's signing keys
//! and the backup key, encrypted under one key and kept in account data.
//!
//! `description` here is the content of `m.secret_storage.key.<key ID>`;
//! `encrypted` is the object under `encrypted.<key ID>` of the secret's own
//! account data, whose event type is the secret's `name`.

const std = @import("std");
const entropy = @import("entropy");
const matrix_json = @import("matrix-json");
const burn = @import("burn.zig");
const recovery_key = @import("recovery_key.zig");
const util = @import("util.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const CtrHmac = util.CtrHmac;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

pub const algorithm = "m.secret_storage.v1.aes-hmac-sha2";
/// The one way of making the key from a passphrase.
pub const passphrase_algorithm = "m.pbkdf2";

/// What matrix-rust-sdk uses for a new key.
pub const default_iterations = 500_000;

pub const DescriptionError = error{
    /// A member is missing or is not what it should be.
    Malformed,
    UnsupportedAlgorithm,
};

/// How a key is made from a passphrase: `passphrase` of a key description.
pub const Passphrase = struct {
    /// Its bytes are the salt; it is not decoded.
    salt: []const u8,
    iterations: u32 = default_iterations,

    /// Null when the key was not made from a passphrase. The salt points into
    /// `description`.
    pub fn fromDescription(description: Value) DescriptionError!?Passphrase {
        if (description != .object) return error.Malformed;
        const info = description.object.get("passphrase") orelse return null;
        const name = util.string(info, "algorithm") orelse return error.Malformed;
        if (!std.mem.eql(u8, name, passphrase_algorithm)) return error.UnsupportedAlgorithm;
        if (info.object.get("bits")) |bits| {
            if (bits != .integer) return error.Malformed;
            if (bits.integer != 256) return error.UnsupportedAlgorithm;
        }
        const iterations = info.object.get("iterations") orelse return error.Malformed;
        if (iterations != .integer or iterations.integer < 1) return error.Malformed;
        return .{
            .salt = util.string(info, "salt") orelse return error.Malformed,
            // Saturates, and then exceeds any sensible limit.
            .iterations = std.math.lossyCast(u32, iterations.integer),
        };
    }

    /// The `passphrase` member for a new description.
    pub fn toValue(self: Passphrase, arena: Allocator) Allocator.Error!Value {
        var info = try util.stringObject(arena, &.{
            .{ "algorithm", passphrase_algorithm },
            .{ "salt", try arena.dupe(u8, self.salt) },
        });
        try info.object.put(arena, "iterations", .{ .integer = self.iterations });
        return info;
    }
};

pub const Limits = struct {
    /// The server names the number of iterations; more than this is refused,
    /// or it could keep the device busy for hours.
    max_iterations: u32 = 10_000_000,
};

pub const Check = enum {
    /// The description's MAC is this key's.
    confirmed,
    /// The description has nothing to check against, and the specification says
    /// to take the key as right. Use it to open secrets, whose own MAC will
    /// tell; encrypt nothing with it: a server may have left the MAC out
    /// and put in an iteration count that makes the passphrase easy to guess.
    unconfirmed,
};

pub const UnlockError = DescriptionError || error{
    /// The text is neither the recovery key nor the passphrase.
    WrongKey,
    TooManyIterations,
};

pub const OpenError = Allocator.Error || error{
    /// Not an encrypted secret of this algorithm.
    Malformed,
    /// Encrypted under another key or another name, or changed.
    AuthenticationFailed,
};

/// A secret storage key.
pub const Key = struct {
    bytes: [32]u8,

    pub fn generate(io: std.Io, out: *Key) void {
        entropy.fill(io, &out.bytes);
    }

    /// PBKDF2 with HMAC-SHA-512, in the calling thread: the default count takes
    /// a noticeable part of a second. Panics when `info.iterations` is zero. An
    /// `info` from a server goes through `unlock`, which limits the count.
    pub fn fromPassphrase(passphrase: []const u8, info: *const Passphrase, out: *Key) void {
        if (info.iterations == 0) @panic("matrix-backup: a passphrase needs at least one iteration");
        burn.run(burn.secret_burn, void, passphraseBody, .{ passphrase, info, out });
    }

    fn passphraseBody(passphrase: []const u8, info: *const Passphrase, out: *Key) void {
        std.crypto.pwhash.pbkdf2(&out.bytes, passphrase, info.salt, info.iterations, HmacSha512) catch unreachable;
    }

    /// What the user typed, against the description: a recovery key, or the
    /// passphrase if the key was made from one. `out` is zero on an error.
    pub fn unlock(description: Value, input: []const u8, limits: Limits, out: *Key) UnlockError!Check {
        errdefer out.deinit();
        if (recovery_key.decode(input, &out.bytes)) |_| {
            if (out.check(description)) |verdict| return verdict else |err| if (err != error.WrongKey) return err;
        } else |_| {}
        const info = try Passphrase.fromDescription(description) orelse return error.WrongKey;
        if (info.iterations > limits.max_iterations) return error.TooManyIterations;
        fromPassphrase(input, &info, out);
        return out.check(description);
    }

    pub fn deinit(self: *Key) void {
        std.crypto.secureZero(u8, &self.bytes);
    }

    /// The description of this key; the caller adds `name` and `passphrase` as
    /// they apply.
    pub fn describe(self: *const Key, arena: Allocator, io: std.Io) Allocator.Error!Value {
        const iv = util.randomIv(io);
        var mac: [32]u8 = undefined;
        self.checkMac(&iv, &mac);
        util.publish(&mac);
        return util.stringObject(arena, &.{
            .{ "algorithm", algorithm },
            .{ "iv", try arena.dupe(u8, &matrix_json.signing.encodeBase64(16, &iv)) },
            .{ "mac", try arena.dupe(u8, &matrix_json.signing.encodeBase64(32, &mac)) },
        });
    }

    /// Whether this is the key described.
    pub fn check(self: *const Key, description: Value) (DescriptionError || error{WrongKey})!Check {
        const name = util.string(description, "algorithm") orelse return error.Malformed;
        if (!std.mem.eql(u8, name, algorithm)) return error.UnsupportedAlgorithm;
        if (!description.object.contains("iv") or !description.object.contains("mac")) return .unconfirmed;
        const iv = util.fixedBytes(16, description, "iv") orelse return error.Malformed;
        const mac = util.fixedBytes(32, description, "mac") orelse return error.Malformed;
        var want: [32]u8 = undefined;
        self.checkMac(&iv, &want);
        if (!util.public(bool, std.crypto.timing_safe.eql([32]u8, want, mac))) return error.WrongKey;
        return .confirmed;
    }

    /// The MAC of 32 encrypted zeros.
    fn checkMac(self: *const Key, iv: *const [16]u8, out: *[32]u8) void {
        var keys: CtrHmac = undefined;
        defer keys.wipe();
        self.derive("", &keys);
        var zeros: [32]u8 = @splat(0);
        keys.xor(iv, &zeros, &zeros);
        keys.tag(&zeros, out);
    }

    /// `secret` encrypted for the account data event `name`, such as
    /// `m.cross_signing.master`. Allocated from `arena`.
    pub fn seal(self: *const Key, arena: Allocator, io: std.Io, name: []const u8, secret: []const u8) Allocator.Error!Value {
        const iv = util.randomIv(io);
        const ciphertext = try arena.alloc(u8, secret.len);
        var keys: CtrHmac = undefined;
        defer keys.wipe();
        self.derive(name, &keys);
        keys.xor(&iv, secret, ciphertext);
        var mac: [32]u8 = undefined;
        keys.tag(ciphertext, &mac);
        for ([_][]const u8{ ciphertext, &mac }) |sent| util.publish(sent);
        return util.stringObject(arena, &.{
            .{ "iv", try arena.dupe(u8, &matrix_json.signing.encodeBase64(16, &iv)) },
            .{ "ciphertext", try util.encodeBase64Alloc(arena, ciphertext) },
            .{ "mac", try arena.dupe(u8, &matrix_json.signing.encodeBase64(32, &mac)) },
        });
    }

    /// The secret stored under `name`. The caller wipes and frees it.
    ///
    /// ⚠ The format's MAC does not cover the IV: a server that changes it makes
    /// this return garbage of the right length instead of an error. Compare the
    /// public half of the secret with the published key before using it.
    pub fn open(self: *const Key, gpa: Allocator, name: []const u8, encrypted: Value) OpenError![]u8 {
        const iv = util.fixedBytes(16, encrypted, "iv") orelse return error.Malformed;
        const mac = util.fixedBytes(32, encrypted, "mac") orelse return error.Malformed;
        const text = util.string(encrypted, "ciphertext") orelse return error.Malformed;
        const out = try util.decodeBase64Alloc(gpa, text) orelse return error.Malformed;
        errdefer gpa.free(out);
        var keys: CtrHmac = undefined;
        defer keys.wipe();
        self.derive(name, &keys);
        if (!keys.tagMatches(out, &mac)) return error.AuthenticationFailed;
        keys.xor(&iv, out, out);
        return out;
    }

    fn derive(self: *const Key, name: []const u8, out: *CtrHmac) void {
        burn.run(burn.secret_burn, void, deriveBody, .{ self, name, out });
    }

    fn deriveBody(self: *const Key, name: []const u8, out: *CtrHmac) void {
        // The specification's salt of 32 zero bytes is the same as none.
        var prk = HkdfSha256.extract("", &self.bytes);
        defer std.crypto.secureZero(u8, &prk);
        var okm: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &okm);
        HkdfSha256.expand(&okm, name, prk);
        out.* = .{ .aes = okm[0..32].*, .mac = okm[32..].* };
    }
};
