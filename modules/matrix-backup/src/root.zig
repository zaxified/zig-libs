// SPDX-License-Identifier: MIT

//! matrix-backup — how a Matrix user's encryption keys survive the loss of a
//! device:
//!
//!   - `secret_storage.zig` — the account's signing keys and the backup key,
//!     encrypted under one key in account data.
//!   - `backup.zig` — room keys encrypted to a public key on the homeserver.
//!   - `key_export.zig` — room keys in a file under a passphrase.
//!   - `recovery_key.zig` — a key as text to write down.
//!
//! Fetching and storing (`/account_data`, `/room_keys`) and the JSON of a room
//! key are the caller's.

const std = @import("std");

pub const meta = .{
    .doc = "Matrix key backup and recovery: secret storage (m.secret_storage.v1.aes-hmac-sha2, passphrase or recovery key), server-side room key backup (m.megolm_backup.v1.curve25519-aes-sha2) and the room key export file.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "matrix-sdk-crypto (secret_storage.rs, backups/keys, file_encryption/key_export.rs), vodozemac 0.12 (pk_encryption.rs); Matrix specification v1.19",
    // matrix-json: base64 of fixed sizes; aescbc, aesct: the ciphers; bech32:
    // constant-time base58; entropy: keys, salts, IVs.
    .deps = .{ "matrix-json", "aescbc", "aesct", "bech32", "entropy" },
};

pub const secret_storage = @import("secret_storage.zig");
pub const backup = @import("backup.zig");
pub const key_export = @import("key_export.zig");
pub const recovery_key = @import("recovery_key.zig");

test {
    _ = @import("pbkdf2.zig");
    _ = @import("backup_test.zig");
    _ = @import("sdk_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
}
