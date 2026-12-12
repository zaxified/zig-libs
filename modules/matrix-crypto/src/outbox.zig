// SPDX-License-Identifier: MIT

//! To-device requests that are not known to have reached the server. They are
//! in the store, encrypted, before they are handed out, and go out with the
//! same id until the server takes them, so a repetition reaches nobody twice.

const std = @import("std");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const txn = @import("txn.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;

const Record = struct {
    pub const version = 1;
    event_type: []const u8,
    /// user → device → content, JSON.
    messages: []const u8,
    share: ?Share,
};

/// The session whose key, or whose withholding, a request carries.
pub const Share = struct { room: []const u8, session_id: []const u8 };

pub const Sent = struct { messages: Value, share: ?Share };

/// The id sorts after every earlier one.
pub fn add(t: *Txn, io: std.Io, event_type: []const u8, messages: Value, share: ?Share) Allocator.Error!request.RequestId {
    var bytes: [16]u8 = undefined;
    std.mem.writeInt(u48, bytes[0..6], @intCast(t.m.generation + 1), .big);
    std.mem.writeInt(u32, bytes[6..10], t.queued, .big);
    t.queued += 1; // each one takes memory: 2^32 do not fit
    io.random(bytes[10..]);
    const id = std.fmt.bytesToHex(bytes, .lower);
    try t.put(.outbox, &id, Record{ .event_type = event_type, .messages = try json.text(t.arena(), messages), .share = share });
    return id;
}

/// One message to one device.
pub fn addOne(t: *Txn, io: std.Io, event_type: []const u8, user: []const u8, device: []const u8, content: Value) Allocator.Error!request.RequestId {
    var messages: std.json.ObjectMap = .empty;
    try json.putNested(t.arena(), &messages, user, device, content);
    return add(t, io, event_type, .{ .object = messages }, null);
}

pub fn collect(arena: Allocator, m: *machine.Machine, out: *std.ArrayList(request.Request)) txn.Error!void {
    const page = 64;
    var after: ?[]const u8 = null;
    while (true) {
        const entries = try m.store.scan(arena, .outbox, "", after, page);
        for (entries) |e| {
            if (e.key.len != @sizeOf(request.RequestId)) return error.CorruptStore;
            const r = try record.decode(Record, arena, e.value);
            try out.append(arena, try request.toDevice(arena, e.key[0..32].*, r.event_type, try identity.parseStored(arena, r.messages)));
        }
        if (entries.len < page) return;
        after = entries[entries.len - 1].key;
    }
}

/// Take `id` out; null if it is not in.
pub fn remove(t: *Txn, id: *const request.RequestId) txn.Error!?Sent {
    const r = try t.get(Record, .outbox, id) orelse return null;
    try t.delete(.outbox, id);
    return .{ .messages = try identity.parseStored(t.arena(), r.messages), .share = r.share };
}
