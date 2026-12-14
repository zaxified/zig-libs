// SPDX-License-Identifier: MIT

//! The backup of room keys on the server: which version of it is our user's,
//! what still has to go there, and what comes back.

const std = @import("std");
const matrix_backup = @import("matrix-backup");
const matrix_json = @import("matrix-json");
const account = @import("account.zig");
const cross_signing = @import("cross_signing.zig");
const gossip = @import("gossip.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const public = @import("public.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const room_key = @import("room_key.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const DecryptionKey = matrix_backup.backup.DecryptionKey;
const Machine = machine.Machine;
const Txn = txn.Txn;
const Value = std.json.Value;

/// Keys in one request.
pub const max_per_request = 100;
/// A key in a backup is about 700 bytes of JSON. The server can write entries of
/// its own, and reading JSON takes many times its length.
pub const max_ciphertext_length = 16 * 1024;
const max_version_length = 255;

/// Table `meta`: the backup in use, and a new one the server does not have yet.
const in_use = "backup";
const waiting = "backup_new";

const Record = struct {
    pub const version = 1;
    /// `version` of the server.
    name: []const u8,
    public_key: [32]u8,
};

const New = struct {
    pub const version = 1;
    secret: [32]u8,
};

/// The backup room keys go to.
pub const Status = struct {
    version: []const u8,
    public_key: [32]u8,
    /// The private key is here: `importBackup` can read it, and our other devices
    /// get the key when they ask. Without it the backup can only be written.
    readable: bool,
    /// Room keys that are not in it yet; `outgoing` has them, a hundred at a time.
    waiting: usize,
};

pub fn status(t: *Txn, arena: Allocator) txn.Error!?Status {
    const r = try t.get(Record, .meta, in_use) orelse return null;
    return .{
        .version = try arena.dupe(u8, r.name),
        .public_key = r.public_key,
        .readable = try privateKey(t, &r.public_key) != null,
        .waiting = (try t.scan(.backup, "")).len,
    };
}

pub fn create(t: *Txn, io: std.Io) (txn.Error || std.Io.RandomSecureError)!void {
    const new = try t.arena().create(New);
    try io.randomSecure(&new.secret);
    try t.put(.meta, waiting, new.*);
}

/// `POST /room_keys/version`, as long as a new backup waits for it.
pub fn outgoing(arena: Allocator, io: std.Io, m: *Machine) txn.Error!?request.Request {
    var t: Txn = undefined;
    t.begin(m);
    defer t.end();
    const a = t.arena();
    const new = try t.get(New, .meta, waiting) orelse return null;
    const key = try derived(a, &new.secret);
    var auth_data = try matrix_backup.backup.authData(a, &key.public);
    try account.sign(a, m, &auth_data);
    try cross_signing.signWithMaster(&t, &auth_data);
    if (m.backup_creation == null) m.backup_creation = machine.newId(io);
    return request.backupVersion(m.backup_creation.?, try json.clone(arena, try json.build(a, .{
        .algorithm = matrix_backup.backup.algorithm,
        .auth_data = auth_data,
    })));
}

/// The server has made the new backup.
pub fn created(t: *Txn, io: std.Io, response: Value) (txn.Error || error{MalformedResponse})!void {
    const version = json.string(response, "version") orelse return error.MalformedResponse;
    if (version.len == 0 or version.len > max_version_length) return error.MalformedResponse;
    const new = try t.get(New, .meta, waiting) orelse return;
    const key = try derived(t.arena(), &new.secret);
    try keep(t, io, key);
    try start(t, version, &key.public);
    try t.delete(.meta, waiting);
}

pub fn refused(t: *Txn) Allocator.Error!void {
    try t.delete(.meta, waiting);
}

pub const UseError = txn.Error || error{
    /// Not what `GET /room_keys/version` answers, or a kind of backup that is not known here.
    UnsupportedBackup,
    /// Neither the private key nor a signature says that this backup is our user's:
    /// whoever made it could read every room key. Get the key from the user, from
    /// secret storage or from another device (`requestMissingSecrets`).
    UntrustedBackup,
    /// `key` is not the private key of this backup.
    WrongKey,
};

/// Write to the backup `info` from here on, if it is our user's.
pub fn use(t: *Txn, io: std.Io, info: Value, secret: ?*const [32]u8) UseError!void {
    const a = t.arena();
    const version = json.string(info, "version") orelse return error.UnsupportedBackup;
    const algorithm = json.string(info, "algorithm") orelse return error.UnsupportedBackup;
    const auth_data = json.object(info, "auth_data") orelse return error.UnsupportedBackup;
    if (version.len == 0 or version.len > max_version_length) return error.UnsupportedBackup;
    if (!std.mem.eql(u8, algorithm, matrix_backup.backup.algorithm)) return error.UnsupportedBackup;
    const key = matrix_backup.backup.publicKey(auth_data) orelse return error.UnsupportedBackup;
    _ = matrix_backup.backup.seal(a, io, &key, "") catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.NonContributoryKey => error.UnsupportedBackup, // everybody has its private key
    };
    if (secret) |s| {
        const given = try derived(a, s);
        if (!std.mem.eql(u8, &given.public, &key)) return error.WrongKey;
        try keep(t, io, given);
    } else if (try privateKey(t, &key) == null and !try signedByUs(t, auth_data)) return error.UntrustedBackup;
    if (try t.get(Record, .meta, in_use)) |now| if (std.mem.eql(u8, now.name, version) and std.mem.eql(u8, &now.public_key, &key)) return;
    try start(t, version, &key);
}

/// Every key has to go to this backup.
fn start(t: *Txn, version: []const u8, key: *const [32]u8) txn.Error!void {
    try t.put(.meta, in_use, Record{ .name = version, .public_key = key.* });
    t.backs_up = true;
    for (try t.scan(.inbound, "")) |e| try mark(t, try store.part(e.key, 0), try store.part(e.key, 1));
}

/// No key goes to a backup any more. The private key stays.
pub fn stop(t: *Txn) txn.Error!void {
    try t.delete(.meta, in_use);
    t.backs_up = false;
    for (try t.scan(.backup, "")) |e| try t.delete(.backup, e.key);
}

fn mark(t: *Txn, room: []const u8, session_id: []const u8) Allocator.Error!void {
    try todo.mark(t, .backup, try t.key(&.{ room, session_id }), false);
}

/// The key of this session is new, or better than it was.
pub fn changed(t: *Txn, room: []const u8, session_id: []const u8) txn.Error!void {
    if (t.backs_up == null) t.backs_up = try t.getBytes(.meta, in_use) != null;
    if (t.backs_up.?) try mark(t, room, session_id);
}

// ---- the private key ----

/// In memory of the step, which is wiped.
fn derived(a: Allocator, secret: *const [32]u8) Allocator.Error!*const DecryptionKey {
    const key = try a.create(DecryptionKey);
    key.init(secret);
    public.bytes(&key.public);
    return key;
}

fn keep(t: *Txn, io: std.Io, key: *const DecryptionKey) txn.Error!void {
    gossip.setSecret(t, io, gossip.backup_secret, try gossip.encodeKey(t.arena(), &key.secret)) catch |err| return switch (err) {
        error.InvalidSecret => unreachable,
        else => |e| e,
    };
}

/// The private half of `key` if it is here. What another device sent counts only
/// if it fits.
fn privateKey(t: *Txn, key: *const [32]u8) txn.Error!?*const DecryptionKey {
    return fitting(t, try t.getBytes(.secrets, gossip.backup_secret) orelse return null, key);
}

fn fitting(t: *Txn, text: []const u8, key: *const [32]u8) txn.Error!?*const DecryptionKey {
    const k = try derived(t.arena(), try gossip.decodeKey(t.arena(), text) orelse return null);
    return if (std.mem.eql(u8, &k.public, key)) k else null;
}

/// Whether `text`, which another device gave as the private key, is one, and that of
/// the backup in use if there is one.
pub fn opens(t: *Txn, text: []const u8) txn.Error!bool {
    const r = try t.get(Record, .meta, in_use) orelse return try gossip.decodeKey(t.arena(), text) != null;
    return try fitting(t, text, &r.public_key) != null;
}

/// Whether the private key has to be asked for: there is none, or not that of the
/// backup in use.
pub fn keyMissing(t: *Txn) txn.Error!bool {
    const r = try t.get(Record, .meta, in_use) orelse return try t.getBytes(.secrets, gossip.backup_secret) == null;
    return try privateKey(t, &r.public_key) == null;
}

/// By this device, by our verified identity, or by a verified device of our user.
fn signedByUs(t: *Txn, auth_data: Value) txn.Error!bool {
    const a = t.arena();
    const m = t.m;
    if (try identity.signedBy(a, auth_data, m.user_id, try account.keyId(a, "ed25519", m.device_id), &m.account.ed25519Key())) return true;
    if (try users.ownIdentity(t)) |own| if (own.own_verified and
        try identity.signedBy(a, auth_data, m.user_id, &identity.crossSigningKeyId(&own.master_key), &own.master_key)) return true;
    const signatures = json.get(json.get(auth_data, "signatures") orelse .null, m.user_id) orelse return false;
    for (try t.scan(.devices, try t.key(&.{m.user_id}))) |e| {
        const id = try account.keyId(a, "ed25519", try store.part(e.key, 1));
        if (json.get(signatures, id) == null) continue;
        const r = try record.decode(identity.DeviceRecord, a, e.value);
        if (r.trust == .blacklisted or try users.trustOf(t, m.user_id, &r, .anything) != .verified) continue;
        if (try identity.signedBy(a, auth_data, m.user_id, id, &r.ed25519)) return true;
    }
    return false;
}

// ---- there ----

/// `PUT /room_keys/keys` for some keys that are not there yet; the next ones when
/// the server has taken these.
pub fn upload(arena: Allocator, io: std.Io, m: *Machine) txn.Error!?request.Request {
    var t: Txn = undefined;
    t.begin(m);
    defer t.end();
    const stored = try t.get(Record, .meta, in_use) orelse return null;
    const version = try arena.dupe(u8, stored.name);
    const key = stored.public_key;
    const p = try todo.first(arena, io, m, .backup, max_per_request) orelse return null;
    var rooms: std.json.ObjectMap = .empty;
    for (p.items) |i| {
        defer t.nextEvent();
        const a = t.arena();
        const room = try store.part(i.key, 0);
        const session_id = try store.part(i.key, 1);
        const it = try room_key.exported(&t, room, session_id) orelse return error.CorruptStore;
        const sealed = matrix_backup.backup.seal(a, io, &key, try json.text(a, it.content)) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.NonContributoryKey => error.CorruptStore, // `use` takes none
        };
        const entry = try rooms.getOrPut(arena, room);
        if (!entry.found_existing) {
            entry.key_ptr.* = try arena.dupe(u8, room);
            entry.value_ptr.* = try json.build(arena, .{ .sessions = json.emptyObject() });
        }
        try entry.value_ptr.object.getPtr("sessions").?.object.put(arena, try arena.dupe(u8, session_id), try json.clone(arena, try json.build(a, .{
            .first_message_index = it.first_index,
            .forwarded_count = @as(u8, @intFromBool(!it.source.namesSender())),
            // The server would keep a verified key before one that opens more.
            .is_verified = false,
            .session_data = sealed,
        })));
    }
    return try request.backupKeys(arena, p.id, version, try json.build(arena, .{ .rooms = Value{ .object = rooms } }));
}

/// The server has the keys of `p`.
pub fn uploaded(t: *Txn, now_ms: i64, p: *const todo.Pending, response: Value) (txn.Error || error{MalformedResponse})!void {
    if (json.string(response, "etag") == null or json.integer(response, "count") == null) return error.MalformedResponse;
    for (p.items) |i| try todo.answered(t, now_ms, .backup, i, true);
}

/// The server does not take the keys of `p`: the backup is gone, or another one
/// took its place. Nothing, if it was not for the one in use.
pub fn uploadRefused(t: *Txn, p: *const todo.Pending) txn.Error!void {
    for (p.items) |i| if (try t.get(todo.Todo, .backup, i.key)) |now| if (now.since == i.since) return stop(t);
}

// ---- and back ----

/// What to ask the server for.
pub const Part = union(enum) {
    all,
    room: []const u8,
    /// One session, for an event that has no key here.
    session: struct { room: []const u8, id: []const u8 },
};

pub const ImportError = txn.Error || error{
    /// No backup is in use.
    NoBackup,
    /// The private key of the backup is not here.
    MissingPrivateKey,
    /// Not what `GET /room_keys/keys` answers; nothing was taken.
    MalformedResponse,
};

/// What became of the keys in a backup or a file.
pub const Imported = struct {
    /// Those that are new or better than what was here: events of these sessions can be
    /// tried again.
    keys: []const room_key.Info,
    /// The others that could be read.
    known: usize,
    /// Damaged, encrypted to another key, of another kind, or not what they are said to be.
    refused: usize,

    pub const Builder = struct {
        arena: Allocator,
        io: std.Io,
        keys: std.ArrayList(room_key.Info) = .empty,
        known: usize = 0,
        refused: usize = 0,

        /// Null: one that is no good.
        pub fn add(b: *Builder, t: *Txn, info: ?room_key.Info) txn.Error!void {
            const i = info orelse {
                b.refused += 1;
                return;
            };
            if (!i.new) {
                b.known += 1;
                return;
            }
            try b.keys.append(b.arena, i);
            try gossip.arrived(t, b.io, &i);
        }

        pub fn done(b: *const Builder) Imported {
            return .{ .keys = b.keys.items, .known = b.known, .refused = b.refused };
        }
    };
};

pub fn import(t: *Txn, arena: Allocator, io: std.Io, what: Part, response: Value) ImportError!Imported {
    const r = try t.get(Record, .meta, in_use) orelse return error.NoBackup;
    const key = try t.kept.allocator().create(DecryptionKey);
    key.* = (try privateKey(t, &r.public_key) orelse return error.MissingPrivateKey).*;
    var out: Imported.Builder = .{ .arena = arena, .io = io };
    switch (what) {
        .all => {
            const rooms = json.object(response, "rooms") orelse return error.MalformedResponse;
            for (rooms.object.keys(), rooms.object.values()) |room, v| try importRoom(t, &out, key, room, v);
        },
        .room => |room| try importRoom(t, &out, key, room, response),
        .session => |s| {
            if (json.object(response, "session_data") == null) return error.MalformedResponse;
            try importOne(t, &out, key, s.room, s.id, response);
        },
    }
    return out.done();
}

fn importRoom(t: *Txn, out: *Imported.Builder, key: *const DecryptionKey, room: []const u8, v: Value) ImportError!void {
    const sessions = json.object(v, "sessions") orelse return error.MalformedResponse;
    for (sessions.object.keys(), sessions.object.values()) |id, entry| try importOne(t, out, key, room, id, entry);
}

fn importOne(t: *Txn, out: *Imported.Builder, key: *const DecryptionKey, room: []const u8, id: []const u8, entry: Value) txn.Error!void {
    defer t.nextEvent();
    const content = try opened(t, key, entry) orelse return out.add(t, null);
    // What came from there does not have to go there, unless there was a better one here.
    const name = try t.key(&.{ room, id });
    const waits = try t.getBytes(.backup, name) != null;
    const info = try room_key.receiveExported(t, out.arena, room, id, content, .backup, "");
    if (!waits) try t.delete(.backup, name);
    try out.add(t, info);
}

fn opened(t: *Txn, key: *const DecryptionKey, entry: Value) Allocator.Error!?Value {
    const a = t.arena();
    const data = json.object(entry, "session_data") orelse return null;
    if ((json.string(data, "ciphertext") orelse return null).len > max_ciphertext_length) return null;
    const text = key.open(a, data) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
    return matrix_json.parse(a, public.text(&t.state, text), .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}
