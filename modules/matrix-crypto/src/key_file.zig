// SPDX-License-Identifier: MIT

//! Room keys in a file under a passphrase, as clients exchange them (Matrix
//! specification, "Key exports").

const std = @import("std");
const keyedhash = @import("keyedhash");
const matrix_backup = @import("matrix-backup");
const matrix_json = @import("matrix-json");
const backup = @import("backup.zig");
const json = @import("json.zig");
const public = @import("public.zig");
const room_key = @import("room_key.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");

const Allocator = std.mem.Allocator;
const Txn = txn.Txn;
const key_export = matrix_backup.key_export;

pub const ExportOptions = struct {
    /// The keys of this room only.
    room: ?[]const u8 = null,
    /// Of PBKDF2, which runs in the calling thread. Not zero.
    rounds: u32 = key_export.default_rounds,
};

pub fn write(t: *Txn, arena: Allocator, io: std.Io, passphrase: []const u8, options: ExportOptions) txn.Error![]const u8 {
    const kept = t.kept.allocator();
    var sessions: keyedhash.StringArrayMap(void) = .empty;
    for (try t.scan(.inbound, if (options.room) |r| try t.key(&.{r}) else "")) |e| {
        const name = try t.key(&.{ try store.part(e.key, 0), try store.part(e.key, 1) });
        const entry = try sessions.getOrPut(kept, name);
        if (!entry.found_existing) entry.key_ptr.* = try kept.dupe(u8, name);
    }
    t.nextEvent();
    var text: std.ArrayList(u8) = .empty;
    try text.append(kept, '[');
    for (sessions.keys(), 0..) |name, i| {
        defer t.nextEvent();
        const a = t.arena();
        const room = try store.part(name, 0);
        const id = try store.part(name, 1);
        var v = (try room_key.exported(t, room, id) orelse return error.CorruptStore).content;
        try v.object.put(a, "room_id", .{ .string = room });
        try v.object.put(a, "session_id", .{ .string = id });
        if (i != 0) try text.append(kept, ',');
        try text.appendSlice(kept, try json.text(a, v));
    }
    try text.append(kept, ']');
    return key_export.seal(arena, io, passphrase, options.rounds, text.items);
}

pub const ReadLimits = key_export.Limits;

/// `error.Malformed` is also a file whose content is no list of keys.
pub const ReadError = txn.Error || key_export.OpenError;

pub fn read(t: *Txn, arena: Allocator, io: std.Io, passphrase: []const u8, text: []const u8, limits: ReadLimits) ReadError!backup.Imported {
    const kept = t.kept.allocator();
    const plain = public.text(&t.kept, try key_export.open(kept, passphrase, text, limits));
    const all = matrix_json.parse(kept, plain, .{}) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Malformed,
    };
    if (all != .array) return error.Malformed;
    var out: backup.Imported.Builder = .{ .arena = arena, .io = io };
    for (all.array.items) |v| {
        defer t.nextEvent();
        try out.add(t, try one(t, arena, v));
    }
    return out.done();
}

fn one(t: *Txn, arena: Allocator, v: json.Value) txn.Error!?room_key.Info {
    const room = json.string(v, "room_id") orelse return null;
    const id = json.string(v, "session_id") orelse return null;
    return room_key.receiveExported(t, arena, room, id, v, .imported, "");
}
