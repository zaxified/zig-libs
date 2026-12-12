// SPDX-License-Identifier: MIT

//! ctgrind_harness — constant-time evidence for matrix-backup, driven by
//! `scripts/checks/ctgrind.sh`; run by hand as `xeddsa`'s harness documents.
//!
//! - **`recovery`** — a key to its text and back, key and text tainted.
//! - **`storage`** — `Key.describe`, `check`, `seal` and `open`, key and secret
//!   tainted.
//! - **`passphrase`** — `Key.unlock` by passphrase and `key_export` both ways,
//!   passphrase and sessions tainted.
//! - **`backup`** — `DecryptionKey.init`, `seal` and `open`, private key and room
//!   key tainted.
//!
//! The module declares public what is stored on the server, the verdicts, and
//! the length of an opened room key.

const std = @import("std");
const builtin = @import("builtin");
const root = @import("root.zig");
const secret_storage = root.secret_storage;

const memcheck = std.valgrind.memcheck;

fn deterministic32(comptime label: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("ctgrind-" ++ label, &out, .{});
    return out;
}

/// Marks `bytes` undefined when `taint`, then forces a load and a store of every
/// byte, so that no defined copy from before can reach the code under test.
fn secret(taint: bool, bytes: []u8) void {
    if (taint) memcheck.makeMemUndefined(bytes);
    for (bytes) |*b| {
        const v: *volatile u8 = b;
        v.* = v.*;
    }
}

/// The result, still tainted: the witness that the taint got through, and the
/// value the expected table pins.
fn show(comptime name: []const u8, bytes: []const u8) void {
    std.debug.print(name ++ "={x}\n", .{bytes});
}

const Target = enum { recovery, storage, passphrase, backup };

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next();
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse return error.UnknownTarget;
    const taint = std.mem.eql(u8, it.next() orelse return error.MissingTaint, "yes");
    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});

    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    var buf: [32768]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&buf);
    const gpa = fixed.allocator();
    var key: secret_storage.Key = .{ .bytes = deterministic32("backup-key") };
    var plain = "the plaintext: a secret, or the JSON of a room key".*;
    secret(taint, &plain);

    switch (target) {
        .recovery => {
            secret(taint, &key.bytes);
            var text: [root.recovery_key.text_length]u8 = undefined;
            root.recovery_key.encode(&key.bytes, &text);
            try root.recovery_key.decode(&text, &key.bytes);
            show("key", &key.bytes);
        },
        .storage => {
            secret(taint, &key.bytes);
            if (try key.check(try key.describe(gpa, io)) != .confirmed) return error.NotConfirmed;
            show("plain", try key.open(gpa, "name", try key.seal(gpa, io, "name", &plain)));
        },
        .passphrase => {
            var word = "a passphrase somebody thought of".*;
            const info: secret_storage.Passphrase = .{ .salt = "salt", .iterations = 2 };
            secret_storage.Key.fromPassphrase(&word, &info, &key);
            var description = try key.describe(gpa, io);
            try description.object.put(gpa, "passphrase", try info.toValue(gpa));
            secret(taint, &word);
            if (try secret_storage.Key.unlock(description, &word, .{}, &key) != .confirmed) return error.NotConfirmed;
            const file = try root.key_export.seal(gpa, io, &word, 2, &plain);
            show("plain", try root.key_export.open(gpa, &word, file, .{}));
        },
        .backup => {
            const public = std.crypto.dh.X25519.recoverPublicKey(key.bytes);
            secret(taint, &key.bytes);
            var backup_key: root.backup.DecryptionKey = undefined;
            backup_key.init(&key.bytes);
            const data = try root.backup.seal(gpa, io, &public, &plain);
            show("plain", try backup_key.open(gpa, data));
        },
    }
}
