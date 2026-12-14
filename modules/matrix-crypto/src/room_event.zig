// SPDX-License-Identifier: MIT

//! Encrypted room events.

const std = @import("std");
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const account = @import("account.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const public = @import("public.zig");
const record = @import("record.zig");
const room_key = @import("room_key.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const Trust = identity.Trust;

/// The specification's limit for a whole event.
pub const max_ciphertext_length = 65536;

pub const DecryptOptions = struct {
    /// What has to be known of the sender for the text to be returned.
    require: Require = .anything,

    pub const Require = enum {
        /// `Decrypted.trust` says what is known; the caller shows it.
        anything,
        /// A device its owner signed: at least `unverified_user`. The owner's
        /// identity may be another one than the user accepted
        /// (`Identity.pin_violation`).
        cross_signed,
    };
};

pub const DecryptError = txn.Error || error{
    /// Not an encrypted room event, or the text in it is not an event.
    MalformedEvent,
    UnsupportedAlgorithm,
    TooLarge,
    /// No key for the session. `Machine.withheld` may say why.
    MissingRoomKey,
    /// The key that is here starts after this message.
    UnknownMessageIndex,
    /// Not made with the session's keys.
    InvalidMessage,
    /// The text says it was written for another room.
    MismatchedRoom,
    /// The session belongs to another user than the event's `sender`.
    MismatchedSender,
    /// Another event had this place in the session: one of the two is a copy.
    Replayed,
    /// `DecryptOptions.require` is not met.
    SenderNotTrusted,
};

pub const Decrypted = struct {
    /// `type` and `content` as the sender wrote them, with the event's own
    /// `sender`, `event_id`, `origin_server_ts`, `room_id` and `unsigned`,
    /// which the server can change. Also `m.relates_to` can be the server's:
    /// the sender may leave it outside the encrypted part.
    event: Value,
    trust: Trust,
    /// The device that gave us the key first: that of the sender, or another one
    /// of the same user. Null if it is not known.
    sender_device: ?[]const u8,
    session_id: []const u8,
    message_index: u32,
    source: room_key.Source,
    /// `.bundle`: who passed the key on when they invited us. Only that user says that
    /// `sender` wrote this: show it (specification, "Receiving a key bundle event").
    given_by: ?[]const u8,
};

/// 16 bytes that stand for the event a message index was used for.
fn eventMark(event_id: []const u8, timestamp: i64) [16]u8 {
    var h: std.crypto.hash.sha2.Sha256 = .init(.{});
    var time: [8]u8 = undefined;
    std.mem.writeInt(i64, &time, timestamp, .little);
    h.update(&time);
    h.update(event_id);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out[0..16].*;
}

/// An encrypted event of a room, not decrypted.
const Encrypted = struct {
    sender: []const u8,
    event_id: []const u8,
    timestamp: i64,
    /// The content.
    content: Value,
    session_id: []const u8,
    message: megolm.Message,
};

fn parse(a: Allocator, room: []const u8, event: Value) DecryptError!Encrypted {
    const content = json.object(event, "content") orelse return error.MalformedEvent;
    const algorithm = json.string(content, "algorithm") orelse return error.MalformedEvent;
    if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1)) return error.UnsupportedAlgorithm;
    const text = json.string(content, "ciphertext") orelse return error.MalformedEvent;
    if (text.len > max_ciphertext_length) return error.TooLarge;
    const out: Encrypted = .{
        .sender = json.string(event, "sender") orelse return error.MalformedEvent,
        .event_id = json.string(event, "event_id") orelse return error.MalformedEvent,
        .timestamp = json.integer(event, "origin_server_ts") orelse return error.MalformedEvent,
        .content = content,
        .session_id = json.string(content, "session_id") orelse return error.MalformedEvent,
        .message = megolm.Message.fromBase64(a, text) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidMessage,
        },
    };
    if (!room_key.validNames(room, out.session_id)) return error.MalformedEvent;
    return out;
}

/// The message that `event` is, if there is no key for it.
pub const Missing = struct { session_id: []const u8, index: u32 };

pub fn missing(t: *Txn, room: []const u8, event: Value) DecryptError!?Missing {
    const e = try parse(t.arena(), room, event);
    _ = candidates(t, room, e.session_id, e.sender, e.message.message_index) catch |err| return switch (err) {
        error.MissingRoomKey, error.UnknownMessageIndex, error.MismatchedSender => .{ .session_id = e.session_id, .index = e.message.message_index },
        else => |x| x,
    };
    return null;
}

const Candidate = struct { key: []const u8, record: room_key.Record, session: *megolm.InboundGroupSession };

pub fn decrypt(t: *Txn, arena: Allocator, room: []const u8, event: Value, options: DecryptOptions) DecryptError!Decrypted {
    const a = t.arena();
    const e = try parse(a, room, event);
    const sender, const session_id, const message = .{ e.sender, e.session_id, &e.message };
    const usable = try candidates(t, room, session_id, sender, message.message_index);
    var found: Candidate = undefined;
    const plaintext = public.text(&t.state, for (usable) |c| {
        // Who gave us a bundle may have invented the key.
        const opened = c.session.decrypt(a, message) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        found = c;
        break opened.plaintext;
    } else return error.InvalidMessage);
    const payload = matrix_json.parse(a, plaintext, .{}) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.MalformedEvent,
    };
    const inner_type = json.string(payload, "type") orelse return error.MalformedEvent;
    const inner_content = json.object(payload, "content") orelse return error.MalformedEvent;
    const inner_room = json.string(payload, "room_id") orelse return error.MalformedEvent;
    if (!std.mem.eql(u8, inner_room, room)) return error.MismatchedRoom;

    try raiseTrust(t, sender, &found);
    if (options.require == .cross_signed and @backingInt(found.record.trust) < @backingInt(Trust.unverified_user)) return error.SenderNotTrusted;

    const from: room_key.From = try .of(found.key);
    var index: [4]u8 = undefined;
    std.mem.writeInt(u32, &index, message.message_index, .big);
    const mark = eventMark(e.event_id, e.timestamp);
    // A key that names nobody opens the message whoever the server says it is
    // from, so nobody else may have had this place.
    if (!found.record.source.namesSender()) for (try t.scan(.replays, try t.key(&.{ room, session_id, &index }))) |used|
        if (!std.mem.eql(u8, try store.part(used.key, 3), sender)) return error.Replayed;
    const place = try t.key(&.{ room, session_id, &index, sender });
    if (try t.getBytes(.replays, place)) |used| {
        if (!std.mem.eql(u8, used, &mark)) return error.Replayed;
    } else try t.putBytes(.replays, place, try a.dupe(u8, &mark));

    var out = try json.build(a, .{
        .type = inner_type,
        .content = inner_content,
        .sender = sender,
        .event_id = e.event_id,
        .origin_server_ts = e.timestamp,
        .room_id = room,
        .unsigned = json.get(event, "unsigned"),
    });
    // Relations are outside the encrypted part, where the server can read them.
    if (json.get(e.content, "m.relates_to")) |relation| if (!inner_content.object.contains("m.relates_to"))
        try out.object.getPtr("content").?.object.put(a, "m.relates_to", relation);
    return .{
        .event = try json.clone(arena, out),
        .trust = found.record.trust,
        .sender_device = if (found.record.sender_device) |d| try arena.dupe(u8, d) else null,
        .session_id = try arena.dupe(u8, session_id),
        .message_index = message.message_index,
        .source = found.record.source,
        .given_by = if (from.giver.len != 0) try arena.dupe(u8, from.giver) else null,
    };
}

/// The keys to open message `index` of `sender` with, the best first: the one `sender`
/// gave us, one that names nobody, those out of bundles.
fn candidates(t: *Txn, room: []const u8, session_id: []const u8, sender: []const u8, index: u32) DecryptError![]const Candidate {
    const all = try t.scan(.inbound, try t.key(&.{ room, session_id }));
    if (all.len == 0) return error.MissingRoomKey;
    var out: std.ArrayList(Candidate) = .empty;
    var late = false;
    for ([_]Whose{ .senders, .nobodys, .givers }) |which| for (all) |e| {
        const from: room_key.From = try .of(e.key);
        const whose: Whose = if (from.giver.len != 0) .givers else if (from.sender.len == 0) .nobodys else .senders;
        if (whose != which or (whose == .senders and !std.mem.eql(u8, from.sender, sender))) continue;
        const r = try record.decode(room_key.Record, t.arena(), e.value);
        const session = try r.load(t);
        if (session.firstKnownIndex() <= index) try out.append(t.arena(), .{ .key = e.key, .record = r, .session = session }) else late = true;
    };
    if (out.items.len != 0) return out.items;
    return if (late) error.UnknownMessageIndex else error.MismatchedSender;
}

const Whose = enum { senders, nobodys, givers };

/// The device may be known now, or signed, or its owner verified.
fn raiseTrust(t: *Txn, sender: []const u8, c: *Candidate) txn.Error!void {
    if (c.record.source != .sender or c.record.trust == .verified) return;
    const d = try users.deviceByKeys(t, sender, &c.record.sender_key, &(c.record.sender_ed25519 orelse return)) orelse return;
    const trust = try users.trustOf(t, sender, &d.record, .cross_signing);
    if (@backingInt(trust) <= @backingInt(c.record.trust)) return;
    c.record.trust = trust;
    c.record.sender_device = d.name;
    try t.put(.inbound, c.key, c.record);
}
