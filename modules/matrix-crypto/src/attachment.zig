// SPDX-License-Identifier: MIT

//! Files for encrypted rooms (Matrix specification, "Sending encrypted
//! attachments"): the file goes to the media repository encrypted under a key
//! of its own, and the key goes into the event.
//!
//! Needs no `Machine`. `File` is the secret: put `File.content` only into an
//! event that `Machine.encrypt` encrypts.

const std = @import("std");
const aes192 = @import("aes192");
const aesct = @import("aesct");
const b64ct = @import("b64ct");
const matrix_json = @import("matrix-json");
const sha2 = @import("sha2");
const burn = @import("burn.zig");
const json = @import("json.zig");
const public = @import("public.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Aes = aesct.Aes256;
const KeyText = b64ct.Codec(.url_safe, false);

const algorithm = "A256CTR";
const key_type = "oct";
const key_uses = [_][]const u8{ "encrypt", "decrypt" };

/// What opens one encrypted file.
pub const File = struct {
    key: [32]u8,
    /// The first counter block.
    iv: [16]u8,
    /// Of the encrypted file.
    sha256: [32]u8,

    pub fn wipe(f: *File) void {
        std.crypto.secureZero(u8, &f.key);
    }

    /// The `EncryptedFile` object for an event (`file`, `thumbnail_file`), with
    /// `url` as the server gave it. Holds the key as text, in `arena`.
    pub fn content(f: *const File, arena: Allocator, url: []const u8) Allocator.Error!Value {
        return burn.run(burn.attachment_burn, Allocator.Error!Value, contentBody, .{ f, arena, url });
    }

    fn contentBody(f: *const File, arena: Allocator, url: []const u8) Allocator.Error!Value {
        const k = try KeyText.encodeAlloc(arena, &f.key);
        return json.build(arena, .{
            .url = url,
            .v = "v2",
            .key = .{ .kty = key_type, .key_ops = try json.strings(arena, &key_uses), .alg = algorithm, .k = k, .ext = true },
            .iv = try json.base64(arena, f.iv.len, &f.iv),
            .hashes = .{ .sha256 = try json.base64(arena, f.sha256.len, &f.sha256) },
        });
    }

    pub const ParseError = error{
        /// A member is missing or is not what the specification says.
        MalformedFile,
        /// Encrypted in a way that is not "v2", or without the hash we know.
        UnsupportedFile,
    };

    /// Of an `EncryptedFile` object in a decrypted event. Its `url` is left to
    /// the caller.
    pub fn parse(out: *File, v: Value) ParseError!void {
        return burn.run(burn.attachment_burn, ParseError!void, parseBody, .{ out, &v });
    }

    fn parseBody(out: *File, event: *const Value) ParseError!void {
        const v = event.*;
        if (!std.mem.eql(u8, json.string(v, "v") orelse return error.MalformedFile, "v2")) return error.UnsupportedFile;
        const key = json.object(v, "key") orelse return error.MalformedFile;
        if (!std.mem.eql(u8, json.string(key, "kty") orelse "", key_type)) return error.MalformedFile;
        if (!std.mem.eql(u8, json.string(key, "alg") orelse "", algorithm)) return error.MalformedFile;
        for (key_uses) |use| if (!json.lists(key, "key_ops", use)) return error.MalformedFile;
        const extractable = json.get(key, "ext") orelse return error.MalformedFile;
        if (extractable != .bool or !extractable.bool) return error.MalformedFile;
        const hashes = json.object(v, "hashes") orelse return error.MalformedFile;
        if (json.get(hashes, "sha256") == null) return error.UnsupportedFile;
        out.sha256 = json.key(hashes, "sha256") orelse return error.MalformedFile;
        out.iv = matrix_json.signing.decodeBase64(16, json.string(v, "iv") orelse "") orelse return error.MalformedFile;
        var text = json.string(key, "k") orelse return error.MalformedFile;
        const length = comptime KeyText.encodedLen(32);
        if (text.len == length + 1 and text[length] == '=') text = text[0..length]; // like the rest
        if (text.len != length) return error.MalformedFile;
        _ = KeyText.decode(&out.key, text) catch return error.MalformedFile;
    }
};

/// The key stream of one file, over pieces of any length.
const Cipher = struct {
    aes: Aes.EncryptCtx,
    counter: [16]u8,
    /// Key stream of the block that the last piece ended in.
    rest: [16]u8,
    /// How much of `rest` is used; 16: all.
    used: usize,

    fn init(c: *Cipher, key: *const [32]u8, iv: *const [16]u8) void {
        Aes.initEncInto(&c.aes, key);
        c.counter = iv.*;
        c.used = c.rest.len;
    }

    fn xor(c: *Cipher, dst: []u8, src: []const u8) void {
        const first = @min(src.len, c.rest.len - c.used);
        for (dst[0..first], src[0..first], c.rest[c.used..][0..first]) |*d, s, k| d.* = s ^ k;
        c.used += first;
        const whole = (src.len - first) / 16 * 16;
        aes192.ctrXor(Aes.EncryptCtx, c.aes, dst[first..][0..whole], src[first..][0..whole], &c.counter);
        const last = src[first + whole ..];
        if (last.len == 0) return;
        c.rest = @splat(0);
        aes192.ctrXor(Aes.EncryptCtx, c.aes, &c.rest, &c.rest, &c.counter);
        for (dst[first + whole ..][0..last.len], last, c.rest[0..last.len]) |*d, s, k| d.* = s ^ k;
        c.used = last.len;
    }
};

/// Encrypts a file piece by piece.
pub const Encryptor = struct {
    cipher: Cipher,
    sha: sha2.Sha256,
    file: File,

    /// Draws a key for one file. Nothing of `e` is set when that fails.
    pub fn init(e: *Encryptor, io: std.Io) std.Io.RandomSecureError!void {
        var drawn: [32 + 8]u8 = undefined;
        defer std.crypto.secureZero(u8, &drawn);
        try io.randomSecure(&drawn);
        e.* = .{
            .cipher = undefined,
            .sha = .init(.{}),
            .file = .{ .key = drawn[0..32].*, .iv = drawn[32..].* ++ @as([8]u8, @splat(0)), .sha256 = undefined },
        };
        burn.run(burn.attachment_burn, void, Cipher.init, .{ &e.cipher, &e.file.key, &e.file.iv });
    }

    /// The next piece of the file, encrypted. `dst` is as long as `src`, and may
    /// be `src`.
    pub fn update(e: *Encryptor, dst: []u8, src: []const u8) void {
        if (dst.len != src.len) @panic("matrix-crypto: Encryptor.update: dst and src differ in length");
        burn.run(burn.attachment_burn, void, Cipher.xor, .{ &e.cipher, dst, src });
        public.bytes(dst);
        e.sha.update(dst);
    }

    /// What opens the file. `e` is over.
    pub fn finish(e: *Encryptor, out: *File) void {
        burn.run(burn.attachment_burn, void, finishBody, .{ e, out });
    }

    fn finishBody(e: *Encryptor, out: *File) void {
        e.sha.final(&e.file.sha256);
        out.* = e.file;
        e.wipe();
    }

    /// Instead of `finish`, when the file is given up.
    pub fn wipe(e: *Encryptor) void {
        std.crypto.secureZero(u8, std.mem.asBytes(e));
    }
};

/// Decrypts a file piece by piece.
///
/// Nobody vouches for what comes out before `finish` has: the server can change
/// each bit of it. Keep it where nothing reads it until then (a temporary
/// file), or use `decrypt`.
pub const Decryptor = struct {
    cipher: Cipher,
    sha: sha2.Sha256,
    want: [32]u8,

    pub fn init(d: *Decryptor, file: *const File) void {
        d.sha = .init(.{});
        d.want = file.sha256;
        burn.run(burn.attachment_burn, void, Cipher.init, .{ &d.cipher, &file.key, &file.iv });
    }

    /// The next piece of the encrypted file, decrypted. `dst` is as long as
    /// `src`, and may be `src`.
    pub fn update(d: *Decryptor, dst: []u8, src: []const u8) void {
        if (dst.len != src.len) @panic("matrix-crypto: Decryptor.update: dst and src differ in length");
        d.sha.update(src);
        burn.run(burn.attachment_burn, void, Cipher.xor, .{ &d.cipher, dst, src });
    }

    /// `error.WrongHash`: this is not the file that was sent; throw away what
    /// came out. `d` is over either way.
    pub fn finish(d: *Decryptor) error{WrongHash}!void {
        defer d.wipe();
        if (!std.crypto.timing_safe.eql([32]u8, d.sha.finalResult(), d.want)) return error.WrongHash;
    }

    /// Instead of `finish`, when the file is given up.
    pub fn wipe(d: *Decryptor) void {
        std.crypto.secureZero(u8, std.mem.asBytes(d));
    }
};

/// Encrypts a whole file in its place.
pub fn encrypt(out: *File, io: std.Io, data: []u8) std.Io.RandomSecureError!void {
    var e: Encryptor = undefined;
    try e.init(io);
    e.update(data, data);
    e.finish(out);
}

/// Decrypts a whole file in its place, after it was checked: with
/// `error.WrongHash` nothing is changed.
pub fn decrypt(file: *const File, data: []u8) error{WrongHash}!void {
    var hash: [32]u8 = undefined;
    sha2.Sha256.hash(data, &hash, .{});
    if (!std.crypto.timing_safe.eql([32]u8, hash, file.sha256)) return error.WrongHash;
    var c: Cipher = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&c));
    burn.run(burn.attachment_burn, void, Cipher.init, .{ &c, &file.key, &file.iv });
    burn.run(burn.attachment_burn, void, Cipher.xor, .{ &c, data, data });
}
