// SPDX-License-Identifier: MIT

//! The keys rooms are read with. A record is kept for a session and the user
//! who gave us the key over Olm, so nobody can take the place of the real
//! sender by passing on a copy of the key first: such a copy only ever opens
//! messages of whoever passed it on.
//!
//! Table `inbound`: `room, session, sender`; `room, session, ""` for a key that
//! names no sender; `room, session, "", giver` for one out of the bundle of another
//! user. Each giver has a place of their own: a wrong key is in nobody's way there.

const std = @import("std");
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const account = @import("account.zig");
const backup = @import("backup.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const record = @import("record.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const Trust = identity.Trust;

/// How a room key got here.
pub const Source = enum(u8) {
    /// Made by this device.
    own = 0,
    /// `m.room_key` from the device that made it.
    sender = 1,
    /// `m.forwarded_room_key` from another device of ours.
    forwarded = 2,
    /// The key backup on the server.
    backup = 3,
    /// A key export.
    imported = 4,
    /// The bundle of a member who invited us: we have only that user's word.
    bundle = 5,

    /// Whether the giver of the key is the user whose messages it opens.
    pub fn namesSender(s: Source) bool {
        return s == .own or s == .sender;
    }

    /// Whose word comes first when several keys are here.
    fn rank(s: Source) u8 {
        return switch (s) {
            .own, .sender => 2,
            .forwarded, .backup, .imported => 1,
            .bundle => 0,
        };
    }
};

pub const Record = struct {
    pub const version = 1;
    /// Private: `megolm.InboundGroupSession`.
    pickle: []const u8,
    source: Source,
    /// The device that made it: proven by Olm for `sender`, claimed otherwise.
    sender_key: [32]u8,
    sender_ed25519: ?[32]u8,
    sender_device: ?[]const u8,
    /// As high as it ever was: what was once known does not become less true
    /// when the device goes away.
    trust: Trust,
    /// Its maker allows passing it on to people invited later.
    shared_history: bool,

    pub fn load(r: *const Record, t: *Txn) txn.Error!*megolm.InboundGroupSession {
        const s = try t.arena().create(megolm.InboundGroupSession);
        megolm.InboundGroupSession.fromPickle(r.pickle, s) catch return error.CorruptStore;
        return s;
    }
};

pub fn pickled(arena: Allocator, s: *const megolm.InboundGroupSession) Allocator.Error![]const u8 {
    const out = try arena.create([megolm.pickle.inbound_len]u8);
    s.pickle(out);
    return out;
}

/// A session as the caller sees it.
pub const Info = struct {
    room: []const u8,
    session_id: []const u8,
    /// Null when nobody can say whose it is (backup, export, forwarded, bundle).
    sender: ?[]const u8,
    /// `.bundle`: the user who passed it on.
    given_by: ?[]const u8,
    /// The first message it opens.
    first_index: u32,
    trust: Trust,
    source: Source,
    /// False: an equal or better key was here already.
    new: bool,
};

pub const max_session_id_length = 255;

/// Rooms and sessions have names of the server's making.
pub fn validNames(room: []const u8, session_id: []const u8) bool {
    _ = matrix_json.RoomId.parse(room) catch return false;
    return session_id.len != 0 and session_id.len <= max_session_id_length;
}

/// The content of an `m.room_key` that came over Olm from `sender_key`. Null if
/// it is not one.
pub fn receive(
    t: *Txn,
    arena: Allocator,
    sender: []const u8,
    sender_key: *const [32]u8,
    sender_ed25519: *const [32]u8,
    device: ?*const users.Found,
    content: Value,
) txn.Error!?Info {
    const a = t.arena();
    const room = json.string(content, "room_id") orelse return null;
    const session_id = json.string(content, "session_id") orelse return null;
    const text = json.string(content, "session_key") orelse return null;
    if (!validNames(room, session_id)) return null;
    const key = try a.create(megolm.SessionKey);
    megolm.SessionKey.fromBase64(a, text, key) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
    const session = try a.create(megolm.InboundGroupSession);
    megolm.InboundGroupSession.fromSessionKey(key, session) catch return null;
    // The session is its signing key; a name that says otherwise would let one
    // key stand in for another.
    if (!std.mem.eql(u8, session_id, try session.sessionId(a))) return null;
    return try add(t, arena, room, session_id, .{ .sender = sender }, session, .{
        .pickle = undefined,
        .source = .sender,
        .sender_key = sender_key.*,
        .sender_ed25519 = sender_ed25519.*,
        .sender_device = if (device) |d| d.name else null,
        .trust = try users.trustOf(t, sender, if (device) |d| &d.record else null, .cross_signing),
        .shared_history = sharedHistory(content),
    });
}

/// The name in the specification, the one before it, and the one that
/// matrix-sdk-crypto 0.17 to 0.19 writes.
const shared_history_names = [_][]const u8{ "shared_history", "org.matrix.msc3061.shared_history", "m.shared_history" };

fn sharedHistory(content: Value) bool {
    for (shared_history_names) |name| if (json.get(content, name)) |v| return v == .bool and v.bool;
    return false;
}

/// The content of an `m.forwarded_room_key` we believe the giver of: what it says
/// about the maker of the key is still only a claim. Null if it is not one.
pub fn receiveForwarded(t: *Txn, arena: Allocator, content: Value) txn.Error!?Info {
    const room = json.string(content, "room_id") orelse return null;
    const session_id = json.string(content, "session_id") orelse return null;
    const text = json.string(content, "session_key") orelse return null;
    if (!validNames(room, session_id)) return null;
    const sender_key = json.key(content, "sender_key") orelse return null;
    const sender_ed25519 = json.key(content, "sender_claimed_ed25519_key") orelse return null;
    return addExported(t, arena, room, session_id, text, .{}, .{
        .pickle = undefined,
        .source = .forwarded,
        .sender_key = sender_key,
        .sender_ed25519 = sender_ed25519,
        .sender_device = null,
        .trust = .unknown_device,
        .shared_history = sharedHistory(content),
    });
}

/// A session from the backup, a key file or, with `giver`, that user's bundle: what
/// `exported` makes. All of it is a claim.
pub fn receiveExported(t: *Txn, arena: Allocator, room: []const u8, session_id: []const u8, content: Value, source: Source, giver: []const u8) txn.Error!?Info {
    const algorithm = json.string(content, "algorithm") orelse return null;
    if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1) or !validNames(room, session_id)) return null;
    const text = json.string(content, "session_key") orelse return null;
    const sender_key = json.key(content, "sender_key") orelse return null;
    const claimed = json.object(content, "sender_claimed_keys") orelse json.emptyObject();
    const sender_ed25519 = json.key(claimed, "ed25519");
    if (sender_ed25519 == null and json.get(claimed, "ed25519") != null) return null;
    return addExported(t, arena, room, session_id, text, .{ .giver = giver }, .{
        .pickle = undefined,
        .source = source,
        .sender_key = sender_key,
        .sender_ed25519 = sender_ed25519,
        .sender_device = null,
        .trust = .unknown_device,
        // Only such keys may be in a bundle, where nothing says so.
        .shared_history = source == .bundle or sharedHistory(content),
    });
}

/// Null when `text` is not the key of `session_id`.
fn addExported(t: *Txn, arena: Allocator, room: []const u8, session_id: []const u8, text: []const u8, from: From, r: Record) txn.Error!?Info {
    const a = t.arena();
    const key = try a.create(megolm.ExportedSessionKey);
    megolm.ExportedSessionKey.fromBase64(a, text, key) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
    const session = try a.create(megolm.InboundGroupSession);
    megolm.InboundGroupSession.fromExportedKey(key, session) catch return null;
    if (!std.mem.eql(u8, session_id, try session.sessionId(a))) return null;
    if (try here(t, arena, room, session_id, session, &r)) |known| return known;
    return try add(t, arena, room, session_id, from, session, r);
}

/// What is here of the device that `claim` names, mostly from itself, if `session` opens
/// nothing more. A whole backup comes back when one key is missing.
fn here(t: *Txn, arena: Allocator, room: []const u8, session_id: []const u8, session: *megolm.InboundGroupSession, claim: *const Record) txn.Error!?Info {
    for (try t.scan(.inbound, try t.key(&.{ room, session_id }))) |e| {
        const r = try record.decode(Record, t.arena(), e.value);
        // Others can pass on a key as if it was theirs: that one is not in the way.
        if (!std.mem.eql(u8, &r.sender_key, &claim.sender_key)) continue;
        const ours = try r.load(t);
        // … and the giver of a bundle can have invented one.
        if (session.firstKnownIndex() < ours.firstKnownIndex() or !try connected(t, session, ours)) continue;
        return try infoOf(arena, room, session_id, try From.of(e.key), &r, ours.firstKnownIndex(), false);
    }
    return null;
}

const Chosen = struct {
    record: Record,
    session: *megolm.InboundGroupSession,
    /// What is said with it, if nobody who gave us the key as their own denies it: a
    /// member can pass on a key like that and say the opposite of its maker.
    shared_history: bool,
};

/// Of the keys under one name the one to pass on: the word of the sender before a
/// claim, then the surest, then the oldest.
fn choose(t: *Txn, records: []const store.Store.Entry, with_ed25519: bool) txn.Error!?Chosen {
    var best: ?Chosen = null;
    var shared = true;
    for (records) |e| {
        const r = try record.decode(Record, t.arena(), e.value);
        if (r.source.namesSender()) shared = shared and r.shared_history;
        if (with_ed25519 and r.sender_ed25519 == null) continue;
        const s = try r.load(t);
        if (best) |b| {
            if (b.record.source.rank() != r.source.rank()) {
                if (b.record.source.rank() > r.source.rank()) continue;
            } else if (b.record.trust != r.trust) {
                if (@backingInt(b.record.trust) > @backingInt(r.trust)) continue;
            } else if (b.session.firstKnownIndex() <= s.firstKnownIndex()) continue;
        }
        best = .{ .record = r, .session = s, .shared_history = undefined };
    }
    if (best) |*b| b.shared_history = shared and b.record.shared_history;
    return best;
}

fn fromFirst(a: Allocator, session: *megolm.InboundGroupSession) Allocator.Error![]const u8 {
    const key = try a.create(megolm.ExportedSessionKey);
    if (!session.exportAt(session.firstKnownIndex(), key)) unreachable;
    return key.toBase64(a);
}

/// `m.forwarded_room_key` for the session, from its first known message on; null if
/// there is no key, or nothing known of who made it.
pub fn forward(t: *Txn, room: []const u8, session_id: []const u8) txn.Error!?Value {
    const a = t.arena();
    const it = try choose(t, try t.scan(.inbound, try t.key(&.{ room, session_id })), true) orelse return null;
    return try json.build(a, .{
        .algorithm = account.algorithms.megolm_v1,
        .room_id = room,
        .session_id = session_id,
        .session_key = try fromFirst(a, it.session),
        .sender_key = try json.base64(a, 32, &it.record.sender_key),
        .sender_claimed_ed25519_key = try json.base64(a, 32, &it.record.sender_ed25519.?),
        .forwarding_curve25519_key_chain = Value{ .array = .init(a) },
        .shared_history = it.shared_history,
    });
}

pub const Exported = struct {
    content: Value,
    first_index: u32,
    source: Source,
    shared_history: bool,
    /// The device that made the session, as far as we know.
    sender_key: [32]u8,
};

/// The session for the backup or a key file, null if there is no key. One is all
/// that is kept there, so it has the first message that any key of the same ratchet opens.
pub fn exported(t: *Txn, room: []const u8, session_id: []const u8) txn.Error!?Exported {
    const a = t.arena();
    const records = try t.scan(.inbound, try t.key(&.{ room, session_id }));
    const it = try choose(t, records, false) orelse return null;
    var session = it.session;
    var shared = it.shared_history;
    for (records) |e| {
        const r = try record.decode(Record, a, e.value);
        const s = try r.load(t);
        if (s.firstKnownIndex() >= session.firstKnownIndex() or !try connected(t, s, it.session)) continue;
        session = s;
        shared = shared and r.shared_history;
    }
    return .{
        .content = try json.build(a, .{
            .algorithm = account.algorithms.megolm_v1,
            .session_key = try fromFirst(a, session),
            .sender_key = try json.base64(a, 32, &it.record.sender_key),
            .sender_claimed_keys = .{ .ed25519 = if (it.record.sender_ed25519) |*k| @as(?[]const u8, try json.base64(a, 32, k)) else null },
            .forwarding_curve25519_key_chain = Value{ .array = .init(a) },
            .shared_history = shared,
        }),
        .first_index = session.firstKnownIndex(),
        .source = it.record.source,
        .shared_history = shared,
        .sender_key = it.record.sender_key,
    };
}

/// Whose a key is: of its sender, or of the giver of a bundle, or of nobody we could name.
pub const From = struct {
    sender: []const u8 = "",
    giver: []const u8 = "",

    fn key(f: From, t: *Txn, room: []const u8, session_id: []const u8) Allocator.Error![]u8 {
        return if (f.giver.len == 0) t.key(&.{ room, session_id, f.sender }) else t.key(&.{ room, session_id, "", f.giver });
    }

    /// Of a key in the table.
    pub fn of(key_: []const u8) error{CorruptStore}!From {
        return .{ .sender = try store.part(key_, 2), .giver = store.part(key_, 3) catch "" };
    }
};

/// Keep `session` unless a key at least as good is here from the same.
pub fn add(t: *Txn, arena: Allocator, room: []const u8, session_id: []const u8, from: From, session: *megolm.InboundGroupSession, new: Record) txn.Error!Info {
    const a = t.arena();
    const k = try from.key(t, room, session_id);
    var r = new;
    r.pickle = try pickled(a, session);
    var first = session.firstKnownIndex();
    var better = true;
    if (try t.get(Record, .inbound, k)) |old| {
        const old_session = try old.load(t);
        const lower = first < old_session.firstKnownIndex();
        if (!lower) {
            r.pickle = old.pickle;
            first = old_session.firstKnownIndex();
        }
        // Without a sender the rest of the record is a claim: only the key counts.
        if ((from.sender.len == 0 or std.mem.eql(u8, &old.sender_key, &new.sender_key)) and try connected(t, session, old_session)) {
            r.trust = @fromBackingInt(@max(@backingInt(old.trust), @backingInt(new.trust)));
            r.shared_history = old.shared_history and new.shared_history;
            r.sender_device = new.sender_device orelse old.sender_device;
            better = lower or r.trust != old.trust;
        } else {
            // Two different keys under one name: the first one stays.
            r = old;
            first = old_session.firstKnownIndex();
            better = false;
        }
    }
    if (better) {
        try t.put(.inbound, k, r);
        for (try t.scan(.withheld, try t.key(&.{ room, session_id }))) |e| try t.delete(.withheld, e.key);
        try backup.changed(t, room, session_id);
    }
    return try infoOf(arena, room, session_id, from, &r, first, better);
}

fn infoOf(arena: Allocator, room: []const u8, session_id: []const u8, from: From, r: *const Record, first: u32, new: bool) Allocator.Error!Info {
    return .{
        .room = try arena.dupe(u8, room),
        .session_id = try arena.dupe(u8, session_id),
        .sender = if (r.source.namesSender()) try arena.dupe(u8, from.sender) else null,
        .given_by = if (from.giver.len != 0) try arena.dupe(u8, from.giver) else null,
        .first_index = first,
        .trust = r.trust,
        .source = r.source,
        .new = new,
    };
}

/// Whether both are the same ratchet, at the same or another place.
fn connected(t: *Txn, x: *megolm.InboundGroupSession, y: *megolm.InboundGroupSession) Allocator.Error!bool {
    const at = @max(x.firstKnownIndex(), y.firstKnownIndex());
    const keys = try t.arena().alloc(megolm.ExportedSessionKey, 2);
    const bytes = try t.arena().alloc([megolm.session_key.export_len]u8, 2);
    for ([_]*megolm.InboundGroupSession{ x, y }, keys, bytes) |s, *k, *b| {
        if (!s.exportAt(at, k)) unreachable; // neither starts later
        k.encode(b);
    }
    return std.crypto.timing_safe.eql([megolm.session_key.export_len]u8, bytes[0], bytes[1]);
}

/// Why somebody did not send a room key.
pub const Withheld = struct {
    sender: []const u8,
    /// `m.blacklisted`, `m.unverified`, `m.unauthorised`, `m.unavailable`, …
    code: []const u8,
};

/// Table `withheld`: `room, session, sender`; `room, session, giver, sender key` for what
/// a bundle says, with the key of the device that made the session.
const WithheldRecord = struct {
    pub const version = 1;
    code: []const u8,
};

const max_code_length = 64;
/// Its maker does not let people who come later have it.
const history_not_shared = "m.history_not_shared";

fn withheldContent(t: *Txn, room: []const u8, session_id: []const u8, sender_key: *const [32]u8) Allocator.Error!Value {
    return json.build(t.arena(), .{
        .algorithm = account.algorithms.megolm_v1,
        .code = history_not_shared,
        .reason = "The sender has not allowed sharing this message with people who join later",
        .room_id = room,
        .session_id = session_id,
        .sender_key = try json.base64(t.arena(), 32, sender_key),
        .from_device = t.m.device_id,
    });
}

/// One entry of the `withheld` of a bundle for `room`. False if it is not one.
pub fn withheldInBundle(t: *Txn, giver: []const u8, room: []const u8, v: Value) txn.Error!bool {
    const algorithm = json.string(v, "algorithm") orelse return false;
    const code = json.string(v, "code") orelse return false;
    const session_id = json.string(v, "session_id") orelse return false;
    const sender_key = json.key(v, "sender_key") orelse return false;
    if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1) or !std.mem.eql(u8, json.string(v, "room_id") orelse "", room) or
        code.len > max_code_length or !validNames(room, session_id)) return false;
    // It says why a key is missing.
    if ((try t.scan(.inbound, try t.key(&.{ room, session_id }))).len == 0)
        try t.put(.withheld, try t.key(&.{ room, session_id, giver, &sender_key }), WithheldRecord{ .code = code });
    return true;
}

/// What a bundle for somebody new has of one session.
pub const ForBundle = union(enum) { key: Value, withheld: Value };

/// Null if there is nothing to say about the session.
pub fn forBundle(t: *Txn, room: []const u8, session_id: []const u8) txn.Error!?ForBundle {
    if (try exported(t, room, session_id)) |e| {
        if (!e.shared_history) return .{ .withheld = try withheldContent(t, room, session_id, &e.sender_key) };
        var v = e.content;
        for ([_][]const u8{ "forwarding_curve25519_key_chain", "shared_history" }) |name| _ = v.object.orderedRemove(name);
        try v.object.put(t.arena(), "room_id", .{ .string = room });
        try v.object.put(t.arena(), "session_id", .{ .string = session_id });
        return .{ .key = v };
    }
    // Somebody who invited us did not have it either.
    for (try t.scan(.withheld, try t.key(&.{ room, session_id }))) |e| {
        const sender_key = store.part(e.key, 3) catch continue; // not out of a bundle
        if (sender_key.len != 32) return error.CorruptStore;
        if (!std.mem.eql(u8, (try record.decode(WithheldRecord, t.arena(), e.value)).code, history_not_shared)) continue;
        return .{ .withheld = try withheldContent(t, room, session_id, sender_key[0..32]) };
    }
    return null;
}

/// `m.room_key.withheld`, which is never encrypted: it explains a missing key,
/// and nothing is decided by it.
pub fn withheld(t: *Txn, sender: []const u8, content: Value) txn.Error!void {
    const algorithm = json.string(content, "algorithm") orelse return;
    const code = json.string(content, "code") orelse return;
    const room = json.string(content, "room_id") orelse return;
    const session_id = json.string(content, "session_id") orelse return;
    if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1) or code.len > max_code_length or !validNames(room, session_id)) return;
    if (!try users.isTracked(t, sender)) return;
    try t.put(.withheld, try t.key(&.{ room, session_id, sender }), WithheldRecord{ .code = code });
}

pub fn whyWithheld(t: *Txn, arena: Allocator, room: []const u8, session_id: []const u8) txn.Error![]const Withheld {
    const entries = try t.scan(.withheld, try t.key(&.{ room, session_id }));
    const out = try arena.alloc(Withheld, entries.len);
    for (out, entries) |*w, e| w.* = .{
        .sender = try arena.dupe(u8, try store.part(e.key, 2)),
        .code = try arena.dupe(u8, (try record.decode(WithheldRecord, t.arena(), e.value)).code),
    };
    return out;
}
