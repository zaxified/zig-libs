// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`, CONVENTIONS.md §2.1.1) of every
//! entry point that touches a key, a passphrase or what is made from them.
//! ReleaseFast only (`skipUnlessOptimized`).

const std = @import("std");
const testing = std.testing;
const sp = @import("testkit").stackprobe;
const backup = @import("backup.zig");
const key_export = @import("key_export.zig");
const pbkdf2 = @import("pbkdf2.zig");
const recovery_key = @import("recovery_key.zig");
const secret_storage = @import("secret_storage.zig");
const util = @import("util.zig");

const P = sp.Probe(.{ .window = 128 * 1024 });
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

// Statics: what the test itself keeps on its frame would be found as residue.
var key: secret_storage.Key = undefined;
var work: secret_storage.Key = undefined;
var text: [recovery_key.text_length]u8 = undefined;
var prk: [32]u8 = undefined;
var okm: [64]u8 = undefined;
var check_okm: [64]u8 = undefined;
const passphrase = "a passphrase of some forty characters ...";
const info: secret_storage.Passphrase = .{ .salt = "salt", .iterations = 2 };
var backup_key: backup.DecryptionKey = undefined;
var backup_work: backup.DecryptionKey = undefined;
var shared: [32]u8 = undefined;
var backup_prk: [32]u8 = undefined;
var backup_okm: [80]u8 = undefined;
var export_okm: [64]u8 = undefined;
var pbkdf2_dk: [64]u8 = undefined;
var pbkdf2_pad: [128]u8 = undefined;
var description: std.json.Value = undefined;
var encrypted: std.json.Value = undefined;
var session_data: std.json.Value = undefined;
var file: []u8 = undefined;
const plain = "the plaintext of a room key, long enough";
var arena_buf: [16384]u8 = undefined;

fn scratch() std.heap.FixedBufferAllocator {
    return .init(&arena_buf);
}
fn callEncode() void {
    recovery_key.encode(&key.bytes, &text);
}
fn callDecode() void {
    recovery_key.decode(&text, &work.bytes) catch unreachable;
}
fn callPassphrase() void {
    secret_storage.Key.fromPassphrase(passphrase, &info, &work);
}
fn callUnlock() void {
    _ = secret_storage.Key.unlock(description, &text, .{}, &work) catch unreachable;
}
fn callDescribe() void {
    var fba = scratch();
    _ = key.describe(fba.allocator(), testing.io) catch unreachable;
}
fn callStorageSeal() void {
    var fba = scratch();
    _ = key.seal(fba.allocator(), testing.io, "name", plain) catch unreachable;
}
fn callStorageOpen() void {
    var fba = scratch();
    _ = key.open(fba.allocator(), "name", encrypted) catch unreachable;
}
fn callBackupInit() void {
    backup_work.init(&key.bytes);
}
fn callBackupOpen() void {
    var fba = scratch();
    _ = backup_key.open(fba.allocator(), session_data) catch unreachable;
}
fn callBackupSeal() void {
    var fba = scratch();
    _ = backup.seal(fba.allocator(), testing.io, &backup_key.public, plain) catch unreachable;
}
fn callPbkdf2() void {
    pbkdf2.pbkdf2(&pbkdf2_dk, passphrase, "salt", 2) catch unreachable;
}
fn callExportOpen() void {
    var fba = scratch();
    _ = key_export.open(fba.allocator(), passphrase, file, .{}) catch unreachable;
}

test "STACKPROBE: no secret left under any entry point" {
    try sp.skipUnlessOptimized();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    secret_storage.Key.fromPassphrase(passphrase, &info, &key);
    callEncode();
    prk = HkdfSha256.extract("", &key.bytes);
    HkdfSha256.expand(&okm, "name", prk);
    HkdfSha256.expand(&check_okm, "", prk);
    description = try key.describe(a, testing.io);
    encrypted = try key.seal(a, testing.io, "name", plain);
    backup_key.init(&key.bytes);
    session_data = try backup.seal(a, testing.io, &backup_key.public, plain);
    const ephemeral = util.fixedBytes(32, session_data, "ephemeral").?;
    shared = try std.crypto.dh.X25519.scalarmult(key.bytes, ephemeral);
    backup_prk = HkdfSha256.extract("", &shared);
    HkdfSha256.expand(&backup_okm, "", backup_prk);
    file = try key_export.seal(a, testing.io, passphrase, 2, plain);
    const salt = blk: {
        var body: [24]u8 = undefined;
        @memcpy(&body, file[36..60]);
        var raw: [18]u8 = undefined;
        try std.base64.standard.Decoder.decode(&raw, &body);
        break :blk raw[1..17].*;
    };
    try std.crypto.pwhash.pbkdf2(&export_okm, passphrase, &salt, 2, HmacSha512);

    _ = try P.run("recovery_key.encode", callEncode, .{}, &.{ &key.bytes, &text }, .{});
    _ = try P.run("recovery_key.decode", callDecode, .{}, &.{ &key.bytes, &text }, .{});
    _ = try P.run("Key.fromPassphrase", callPassphrase, .{}, &.{ &key.bytes, passphrase }, .{});
    _ = try P.run("Key.unlock", callUnlock, .{}, &.{ &key.bytes, &text, &prk, &check_okm }, .{ .residue = false });
    _ = try P.run("Key.describe", callDescribe, .{}, &.{ &key.bytes, &prk, &check_okm }, .{ .residue = false });
    _ = try P.run("Key.seal", callStorageSeal, .{}, &.{ &key.bytes, &prk, &okm, plain }, .{ .residue = false });
    _ = try P.run("Key.open", callStorageOpen, .{}, &.{ &key.bytes, &prk, &okm, plain }, .{ .residue = false });
    _ = try P.run("DecryptionKey.init", callBackupInit, .{}, &.{&key.bytes}, .{});
    _ = try P.run("DecryptionKey.open", callBackupOpen, .{}, &.{ &key.bytes, &shared, &backup_prk, &backup_okm, plain }, .{ .residue = false });
    _ = try P.run("backup.seal", callBackupSeal, .{}, &.{plain}, .{ .residue = false });
    // `pbkdf2` alone, without the burn wrapper of its callers: it wipes the keyed pad and the block it accumulates. (Copies of
    // the SHA-512 states that std's compression leaves below are the burn's to scrub, so they are no needles here.)
    pbkdf2_pad = HmacSha512.init(passphrase).o_key_pad;
    _ = try P.run("pbkdf2.pbkdf2", callPbkdf2, .{}, &.{ passphrase, &pbkdf2_pad, &pbkdf2_dk }, .{ .residue = false });
    _ = try P.run("key_export.open", callExportOpen, .{}, &.{ passphrase, &export_okm, plain }, .{ .residue = false });
}
