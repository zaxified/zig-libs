// SPDX-License-Identifier: MIT

//! matrix-crypto — end-to-end encryption for a Matrix client, as a state
//! machine that does no I/O: `Machine` takes what `/sync` and the other
//! requests returned and says what to send.
//!
//! Everything it knows is in the caller's `Store`, written in one step before
//! anything that depends on it leaves the machine.

const std = @import("std");

pub const meta = .{
    .doc = "End-to-end encryption state machine for a Matrix client (sans-IO): device and one-time keys, device lists and cross-signing identities, Olm sessions, room keys, encrypted messages, verification by emoji or QR code, the backup and export of room keys, and encrypted files, over a caller-supplied transactional store.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    .concurrency = .single_owner,
    .model_after = "matrix-sdk-crypto 0.20 (OlmMachine); Matrix specification v1.19",
    // matrix-json: signed and canonical JSON, identifiers; matrix-sas: the
    // calculations of a verification; matrix-backup: the encryption of the backup and of
    // key files; olm: sessions between devices; megolm: the keys of rooms;
    // aesct, aes192 (AES-256-CTR), sha2: attachments; chachapoly: `SealedStore`;
    // b64ct: secrets as text; wipealloc: the memory of a step.
    .deps = .{ "matrix-json", "matrix-sas", "matrix-backup", "olm", "megolm", "aesct", "aes192", "sha2", "chachapoly", "b64ct", "wipealloc", "keyedhash" },
};

pub const attachment = @import("attachment.zig");
pub const machine = @import("machine.zig");
pub const request = @import("request.zig");
pub const store = @import("store.zig");

pub const Machine = machine.Machine;
pub const Owner = machine.Owner;
pub const SyncChanges = machine.SyncChanges;
pub const Completed = machine.Completed;
pub const Refused = machine.Refused;
pub const Device = machine.Device;
pub const Identity = machine.Identity;
pub const LocalTrust = machine.LocalTrust;
pub const Trust = machine.Trust;
pub const SyncResult = machine.SyncResult;
pub const ToDevice = machine.ToDevice;
pub const RoomKeyInfo = machine.RoomKeyInfo;
pub const KeyRequest = machine.KeyRequest;
pub const Withheld = machine.Withheld;
pub const CrossSigningKeys = machine.CrossSigningKeys;
pub const CrossSigningStatus = machine.CrossSigningStatus;
pub const RoomSettings = machine.RoomSettings;
pub const Prepared = machine.Prepared;
pub const Blocked = machine.Blocked;
pub const LeftOut = machine.LeftOut;
pub const Verification = machine.Verification;
pub const VerificationMethods = machine.VerificationMethods;
pub const BackupStatus = machine.BackupStatus;
pub const BackupPart = machine.BackupPart;
pub const Imported = machine.Imported;
pub const KeyBundle = machine.KeyBundle;
pub const SharedKeyBundle = machine.SharedKeyBundle;
pub const WaitingKeyBundle = machine.WaitingKeyBundle;
pub const Request = request.Request;
pub const RequestId = request.RequestId;
pub const Store = store.Store;
pub const MemoryStore = store.MemoryStore;
pub const SealedStore = @import("sealed_store.zig").SealedStore;

test {
    _ = @import("record.zig");
    _ = @import("txn.zig");
    _ = store;
    _ = request;
    _ = @import("account_test.zig");
    _ = @import("users_test.zig");
    _ = @import("olm_test.zig");
    _ = @import("room_test.zig");
    _ = @import("share_test.zig");
    _ = @import("cross_signing_test.zig");
    _ = @import("gossip_test.zig");
    _ = @import("review_test.zig");
    _ = @import("bounds_test.zig");
    _ = @import("verification_test.zig");
    _ = @import("verification_code_test.zig");
    _ = @import("verification_room_test.zig");
    _ = @import("backup_test.zig");
    _ = @import("attachment_test.zig");
    _ = @import("key_bundle_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("sealed_store_test.zig");
    _ = @import("fuzz_test.zig");
}
