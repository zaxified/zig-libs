// SPDX-License-Identifier: MIT

//! A user sets up recovery with a passphrase, loses the device and gets the
//! room keys back on a new one. Prints as one JSON object what the server would
//! store (and what it must never see), which `tools/sdk`'s `check` opens with
//! matrix-sdk-crypto. Built against the PUBLISHED module only.

const std = @import("std");
const matrix_backup = @import("matrix-backup");
const secret_storage = matrix_backup.secret_storage;
const backup = matrix_backup.backup;

const room_key =
    \\{"algorithm":"m.megolm.v1.aes-sha2","room_id":"!DovneieKSTkdHKpIXy:morpheus.localhost","sender_key":"DeHIg4gwhClxzFYcmNntPNF9YtsdZbmMy8+3kzCMXHA","session_id":"gM8i47Xhu0q52xLfgUXzanCMpLinoyVyH7R58cBuVBU","session_key":"AQAAAABvWMNZjKFtebYIePKieQguozuoLgzeY6wKcyJjLJcJtQgy1dPqTBD12U+XrYLrRHnlKmxoozlhFqJl456+9hlHCL+yq+6ScFuBHtJepnY1l2bdLb4T0JMDkNsNErkiLiLnD6yp3JDSjIhkdHxmup/huygrmroq6/L5TaThEoqvW4DPIuO14btKudsS34FF82pwjKS4p6Mlch+0efHAblQV","sender_claimed_keys":{},"forwarding_curve25519_key_chain":[]}
;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (gpa_state.deinit() == .leak) @panic("leak");
    const gpa = gpa_state.allocator();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const passphrase = "correct horse battery staple";

    // The old device: a key from the passphrase, described in account data.
    var key: secret_storage.Key = undefined;
    defer key.deinit();
    const info: secret_storage.Passphrase = .{ .salt = "a random string per key" };
    secret_storage.Key.fromPassphrase(passphrase, &info, &key);
    var description = try key.describe(arena, io);
    try description.object.put(arena, "passphrase", try info.toValue(arena));
    // For the user to write down, should the passphrase be forgotten.
    var recovery_text: [matrix_backup.recovery_key.text_length]u8 = undefined;
    matrix_backup.recovery_key.encode(&key.bytes, &recovery_text);

    // A backup whose private key goes into secret storage, base64 as every secret.
    var backup_key: backup.DecryptionKey = undefined;
    defer backup_key.deinit();
    backup.DecryptionKey.generate(io, &backup_key);
    var secret: [43]u8 = undefined;
    _ = std.base64.standard_no_pad.Encoder.encode(&secret, &backup_key.secret);
    const secret_name = "m.megolm_backup.v1";
    const encrypted = try key.seal(arena, io, secret_name, &secret);
    const auth_data = try backup.authData(arena, &backup_key.public);
    const session_data = try backup.seal(arena, io, &backup_key.public, room_key);

    // The same room key in a file, for a user who wants no server in it.
    const file = try matrix_backup.key_export.seal(gpa, io, passphrase, matrix_backup.key_export.default_rounds, "[" ++ room_key ++ "]");
    defer gpa.free(file);

    // The new device has the passphrase and what the server stores.
    var unlocked: secret_storage.Key = undefined;
    defer unlocked.deinit();
    if (try secret_storage.Key.unlock(description, passphrase, .{}, &unlocked) != .confirmed) return error.NotChecked;
    const stored = try unlocked.open(gpa, secret_name, encrypted);
    defer gpa.free(stored);
    var bytes: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &bytes);
    if (try std.base64.standard_no_pad.Decoder.calcSizeForSlice(stored) != bytes.len) return error.NotABackupKey;
    try std.base64.standard_no_pad.Decoder.decode(&bytes, stored);
    var restored: backup.DecryptionKey = undefined;
    defer restored.deinit();
    restored.init(&bytes);
    if (!restored.matches(auth_data)) return error.AnotherBackup;
    const got = try restored.open(gpa, session_data);
    defer gpa.free(got);
    if (!std.mem.eql(u8, got, room_key)) return error.WrongRoomKey;

    var out_buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    try std.json.Stringify.value(.{
        .description = description,
        .secret_name = secret_name,
        .encrypted = encrypted,
        .auth_data = auth_data,
        .session_data = session_data,
        .@"export" = file,
        // Never sent anywhere; here for the check.
        .passphrase = passphrase,
        .recovery_key = recovery_text,
        .secret = secret,
        .room_key = room_key,
    }, .{ .whitespace = .indent_2 }, &out.interface);
    try out.interface.writeAll("\n");
    try out.interface.flush();
}
