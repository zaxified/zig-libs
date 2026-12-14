//! The backup of room keys, and the recovery key that opens it: how a new
//! device, or the next one after a lost one, can read what was written before.

const std = @import("std");
const matrix_backup = @import("matrix-backup");
const matrix_client = @import("matrix-client");
const matrix_crypto = @import("matrix-crypto");
const matrix_json = @import("matrix-json");
const application = @import("app.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const App = application.App;
const json = application.json;
const member = application.member;
const text = application.text;

const backup_secret = "m.megolm_backup.v1";
/// Account data names of the private cross-signing keys, by their field in `CrossSigningKeys`.
const identity_secrets = .{
    .master = "m.cross_signing.master",
    .self_signing = "m.cross_signing.self_signing",
    .user_signing = "m.cross_signing.user_signing",
};

/// Writes to the backup on the server, if there is one that is our user's.
pub fn findBackup(app: *App, a: Allocator) !void {
    if (try app.machine.backup(a)) |b| if (b.readable) return;
    const info = try app.get(a, "/_matrix/client/v3/room_keys/version") orelse return;
    app.machine.useBackup(app.io, info, null) catch |err| switch (err) {
        // Another device may still send its key after the verification; until
        // then only the recovery key can open it.
        error.UntrustedBackup, error.UnsupportedBackup => return,
        else => return err,
    };
    try app.flushQuietly(a);
}

/// Looks for a room key in the backup, once. True: there is a new one.
pub fn fromBackup(app: *App, a: Allocator, room: []const u8, session: []const u8) !bool {
    const b = try app.machine.backup(a) orelse return false;
    if (!b.readable or !try app.lookUpOnce(a, room, session)) return false;
    const what: matrix_crypto.BackupPart = .{ .session = .{ .room = room, .id = session } };
    const answer = app.get(a, try matrix_crypto.request.backupPath(a, b.version, what)) catch |err| switch (err) {
        error.Refused, error.Offline => return false,
        else => return err,
    } orelse return false;
    const got = app.machine.importBackup(a, app.io, what, answer) catch |err| switch (err) {
        error.MalformedResponse => return false,
        else => return err,
    };
    return got.keys.len != 0;
}

fn accountData(app: *App, a: Allocator, name: []const u8) !?Value {
    return app.call(a, matrix_client.api.accountData(app.gpa, app.user, name)) catch |err| {
        if (err == error.Refused and app.refusal.status == 404) return null;
        return err;
    };
}

fn setAccountData(app: *App, a: Allocator, name: []const u8, content: Value) !void {
    _ = try app.call(a, matrix_client.api.setAccountData(app.gpa, app.user, name, content));
}

/// `value` under its name, encrypted with the recovery key `id`.
fn keep(app: *App, a: Allocator, key: *const matrix_backup.secret_storage.Key, id: []const u8, name: []const u8, value: []const u8) !void {
    var by_key: std.json.ObjectMap = .empty;
    try by_key.put(a, id, try key.seal(a, app.io, name, value));
    var content: std.json.ObjectMap = .empty;
    try content.put(a, "encrypted", .{ .object = by_key });
    try setAccountData(app, a, name, .{ .object = content });
}

/// `anew`: although there is a backup that this device cannot read.
pub fn createBackup(app: *App, a: Allocator, anew: bool) !void {
    if (try accountData(app, a, "m.secret_storage.default_key")) |d| if (text(d, "key") != null)
        return app.say("Your account has a recovery key already. Use it here with /recover.", .{});
    if (!(try app.machine.crossSigningStatus()).complete())
        return app.say("This device does not have the keys of your account yet: /verify it with another device of yours.", .{});

    const usable = if (try app.machine.backup(a)) |b| b.readable else false;
    if (!usable) {
        if (!anew and try app.get(a, "/_matrix/client/v3/room_keys/version") != null)
            return app.say("Your account has a backup, and this device does not have its key: /verify it with another device of yours. \"/backup new\" starts another one, and the old keys stay behind.", .{});
        try app.machine.createBackup(app.io);
        try app.flush(a);
        if (try app.machine.backup(a) == null) return error.BackupNotMade;
    }

    var key: matrix_backup.secret_storage.Key = undefined;
    matrix_backup.secret_storage.Key.generate(app.io, &key);
    defer key.deinit();
    var id_bytes: [16]u8 = undefined;
    app.io.random(&id_bytes);
    const id = std.fmt.bytesToHex(id_bytes, .lower);

    try setAccountData(app, a, try a.print("m.secret_storage.key.{s}", .{&id}), try key.describe(a, app.io));
    var private: matrix_crypto.CrossSigningKeys = undefined;
    try app.machine.exportCrossSigning(&private);
    defer private.wipe();
    inline for (@typeInfo(@TypeOf(identity_secrets)).@"struct".field_names) |field| {
        const encoded = try a.create([43]u8); // `a` wipes it
        encoded.* = matrix_json.signing.encodeBase64(32, &@field(private, field).?);
        try keep(app, a, &key, &id, @field(identity_secrets, field), encoded);
    }
    try keep(app, a, &key, &id, backup_secret, (try app.machine.secret(a, backup_secret)).?);
    // Last: from here on every client looks for the secrets under this key.
    try setAccountData(app, a, "m.secret_storage.default_key", try json(a, .{ .key = &id }));

    var words: [matrix_backup.recovery_key.text_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &words);
    matrix_backup.recovery_key.encode(&key.bytes, &words);
    try app.say("The keys of your messages are kept on the server now, encrypted. Write down the recovery key; nobody can give you another copy:", .{});
    try app.screen.print("    {s}", .{&words});
}

/// What the user typed opens the secrets on the server: the keys of the account
/// make this device a verified one, the key of the backup opens old messages.
pub fn recover(app: *App, a: Allocator, typed: []const u8) !void {
    const default = try accountData(app, a, "m.secret_storage.default_key") orelse Value.null;
    const id = text(default, "key") orelse return app.say("Your account has no recovery key. /backup makes one.", .{});
    const description = try accountData(app, a, try a.print("m.secret_storage.key.{s}", .{id})) orelse return error.NoSuchKey;
    var key: matrix_backup.secret_storage.Key = undefined;
    // `.unconfirmed` (a description without a check) is no less safe: every
    // secret has a MAC of its own.
    _ = matrix_backup.secret_storage.Key.unlock(description, std.mem.trim(u8, typed, " "), .{}, &key) catch |err| switch (err) {
        error.WrongKey => return app.say("That is not the recovery key of your account.", .{}),
        else => return err,
    };
    defer key.deinit();

    var private: matrix_crypto.CrossSigningKeys = .{};
    defer private.wipe();
    inline for (@typeInfo(@TypeOf(identity_secrets)).@"struct".field_names) |field|
        @field(private, field) = try open(app, a, &key, id, @field(identity_secrets, field));
    if (private.master != null or private.self_signing != null or private.user_signing != null) {
        // Checked against the public keys the server shows.
        try app.machine.importCrossSigning(app.io, &private);
        try app.flush(a);
        try app.say("This device is verified now.", .{});
    }

    var secret = try open(app, a, &key, id, backup_secret) orelse return app.say("There is no key of a backup on the server.", .{});
    defer std.crypto.secureZero(u8, &secret);
    const info = try app.get(a, "/_matrix/client/v3/room_keys/version") orelse return app.say("There is no backup on the server.", .{});
    try app.machine.useBackup(app.io, info, &secret);
    try app.flush(a);
    try app.backupOpened(a);
    try app.say("The backup is open: old messages can be read.", .{});
}

/// A secret of 32 bytes, null if the server has none of that name under this key.
fn open(app: *App, a: Allocator, key: *const matrix_backup.secret_storage.Key, id: []const u8, name: []const u8) !?[32]u8 {
    const content = try accountData(app, a, name) orelse return null;
    const encrypted = member(member(content, "encrypted"), id);
    if (encrypted == .null) return null;
    const plain = try key.open(a, name, encrypted);
    return matrix_json.signing.decodeBase64(32, std.mem.trimEnd(u8, plain, "=")) orelse error.MalformedSecret;
}
