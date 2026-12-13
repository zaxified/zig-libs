// SPDX-License-Identifier: MIT

//! To-device messages, messages for a room and signatures that are not known to
//! have reached the server. They are in the store, the messages encrypted, before they are handed
//! out, and go out with the same id until the server takes them, so a repetition
//! reaches nobody twice.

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
    kind: Kind,
    /// Empty for signatures.
    event_type: []const u8,
    /// user → device → content; for signatures, user → key → signed object; for a
    /// room the content. JSON.
    body: []const u8,
    share: ?Share = null,
    /// Empty but for a message in a room.
    room: []const u8 = "",
    /// The event the server has shown for it before it answered.
    shown_as: []const u8 = "",
};

pub const Kind = enum(u8) { to_device = 0, signatures = 1, room_message = 2 };

/// The session whose key, or whose withholding, a request carries.
pub const Share = struct { room: []const u8, session_id: []const u8 };

pub const Sent = struct { kind: Kind, event_type: []const u8, body: Value, share: ?Share, room: []const u8, shown_as: []const u8 };

pub fn add(t: *Txn, io: std.Io, event_type: []const u8, messages: Value, share: ?Share) Allocator.Error!request.RequestId {
    return put(t, io, .{ .kind = .to_device, .event_type = event_type, .body = try json.text(t.arena(), messages), .share = share });
}

/// `signed`: user → device id or public key → the object with our signature.
pub fn addSignatures(t: *Txn, io: std.Io, signed: Value) Allocator.Error!void {
    _ = try put(t, io, .{ .kind = .signatures, .event_type = "", .body = try json.text(t.arena(), signed) });
}

/// A message for everybody in `room`. The caller encrypts it if the room is encrypted.
pub fn addRoom(t: *Txn, io: std.Io, room: []const u8, event_type: []const u8, content: Value) Allocator.Error!request.RequestId {
    return put(t, io, .{ .kind = .room_message, .event_type = event_type, .body = try json.text(t.arena(), content), .room = room });
}

/// The request for a verification with `user`, which waits to be sent to `room`. It is
/// found by these two, so that nobody has to look through everything that waits.
pub fn addVerificationRequest(t: *Txn, io: std.Io, room: []const u8, user: []const u8, content: Value) Allocator.Error!request.RequestId {
    const id = try addRoom(t, io, room, "m.room.message", content);
    try t.putBytes(.meta, try requestKey(t, room, user), &id);
    return id;
}

/// The content of that request, null if none waits that the server has not shown yet.
pub fn waitingRequest(t: *Txn, room: []const u8, user: []const u8) txn.Error!?Value {
    const id = try t.getBytes(.meta, try requestKey(t, room, user)) orelse return null;
    const r = try t.get(Record, .outbox, id) orelse return error.CorruptStore;
    return try identity.parseStored(t.arena(), r.body);
}

/// The server has shown what `waitingRequest` gave as `event_id`.
pub fn shownAs(t: *Txn, room: []const u8, user: []const u8, event_id: []const u8) txn.Error!void {
    const key = try requestKey(t, room, user);
    const id = try t.getBytes(.meta, key) orelse return error.CorruptStore;
    var r = try t.get(Record, .outbox, id) orelse return error.CorruptStore;
    r.shown_as = event_id;
    try t.put(.outbox, id, r);
    try t.delete(.meta, key);
}

/// How many messages that end a verification wait. `verification.zig` keeps it right.
pub fn waitingCancels(t: *Txn) txn.Error!usize {
    if (t.waiting_cancels) |n| return n;
    var n: usize = 0;
    for (try t.scan(.outbox, "")) |e| {
        if (std.mem.eql(u8, (try record.decode(Record, t.arena(), e.value)).event_type, "m.key.verification.cancel")) n += 1;
    }
    t.waiting_cancels = n;
    return n;
}

fn requestKey(t: *Txn, room: []const u8, user: []const u8) Allocator.Error![]const u8 {
    return t.key(&.{ "verification request", room, user });
}

/// The id sorts after every earlier one.
fn put(t: *Txn, io: std.Io, r: Record) Allocator.Error!request.RequestId {
    var bytes: [16]u8 = undefined;
    std.mem.writeInt(u48, bytes[0..6], @intCast(t.m.generation + 1), .big);
    std.mem.writeInt(u32, bytes[6..10], t.queued, .big);
    t.queued += 1; // each one takes memory: 2^32 do not fit
    io.random(bytes[10..]);
    const id = std.fmt.bytesToHex(bytes, .lower);
    try t.put(.outbox, &id, r);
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
            const id = e.key[0..32].*;
            const body = try identity.parseStored(arena, r.body);
            try out.append(arena, switch (r.kind) {
                .to_device => try request.toDevice(arena, id, r.event_type, body),
                .signatures => request.signaturesUpload(id, body),
                .room_message => try request.roomMessage(arena, id, r.room, r.event_type, body),
            });
        }
        if (entries.len < page) return;
        after = entries[entries.len - 1].key;
    }
}

/// Take `id` out; null if it is not in.
pub fn remove(t: *Txn, id: *const request.RequestId) txn.Error!?Sent {
    const r = try t.get(Record, .outbox, id) orelse return null;
    try t.delete(.outbox, id);
    const body = try identity.parseStored(t.arena(), r.body);
    if (r.kind == .room_message) if (json.string(body, "to")) |user| {
        const key = try requestKey(t, r.room, user);
        if (try t.getBytes(.meta, key)) |last| if (std.mem.eql(u8, last, id)) try t.delete(.meta, key);
    };
    return .{ .kind = r.kind, .event_type = r.event_type, .body = body, .share = r.share, .room = r.room, .shown_as = r.shown_as };
}
