// SPDX-License-Identifier: MIT

//! The keys rooms are read with. A record is kept for a session and the user
//! who gave us the key over Olm, so nobody can take the place of the real
//! sender by passing on a copy of the key first: such a copy only ever opens
//! messages of whoever passed it on.

const std = @import("std");
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const account = @import("account.zig");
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

    /// Whether the giver of the key is the user whose messages it opens.
    pub fn namesSender(s: Source) bool {
        return s == .own or s == .sender;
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
    /// Null when nobody can say whose it is (backup, export, forwarded).
    sender: ?[]const u8,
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
    return try add(t, arena, room, session_id, sender, session, .{
        .pickle = undefined,
        .source = .sender,
        .sender_key = sender_key.*,
        .sender_ed25519 = sender_ed25519.*,
        .sender_device = if (device) |d| d.name else null,
        .trust = try users.trustOf(t, sender, if (device) |d| &d.record else null, .cross_signing),
        .shared_history = sharedHistory(content),
    });
}

fn sharedHistory(content: Value) bool {
    const v = json.get(content, "shared_history") orelse json.get(content, "org.matrix.msc3061.shared_history") orelse return false;
    return v == .bool and v.bool;
}

/// The content of an `m.forwarded_room_key` we believe the giver of: what it says
/// about the maker of the key is still only a claim. Null if it is not one.
pub fn receiveForwarded(t: *Txn, arena: Allocator, content: Value) txn.Error!?Info {
    const a = t.arena();
    const room = json.string(content, "room_id") orelse return null;
    const session_id = json.string(content, "session_id") orelse return null;
    const text = json.string(content, "session_key") orelse return null;
    if (!validNames(room, session_id)) return null;
    const sender_key = json.key(content, "sender_key") orelse return null;
    const sender_ed25519 = json.key(content, "sender_claimed_ed25519_key") orelse return null;
    const key = try a.create(megolm.ExportedSessionKey);
    megolm.ExportedSessionKey.fromBase64(a, text, key) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
    const session = try a.create(megolm.InboundGroupSession);
    megolm.InboundGroupSession.fromExportedKey(key, session) catch return null;
    if (!std.mem.eql(u8, session_id, try session.sessionId(a))) return null;
    return try add(t, arena, room, session_id, "", session, .{
        .pickle = undefined,
        .source = .forwarded,
        .sender_key = sender_key,
        .sender_ed25519 = sender_ed25519,
        .sender_device = null,
        .trust = .unknown_device,
        .shared_history = sharedHistory(content),
    });
}

/// `m.forwarded_room_key` for the session, from its first known message on; null if
/// there is no key, or nothing known of who made it.
pub fn forward(t: *Txn, room: []const u8, session_id: []const u8) txn.Error!?Value {
    const a = t.arena();
    var best: ?Record = null;
    var session: *megolm.InboundGroupSession = undefined;
    for (try t.scan(.inbound, try t.key(&.{ room, session_id }))) |e| {
        const r = try record.decode(Record, a, e.value);
        if (r.sender_ed25519 == null) continue;
        const s = try r.load(t);
        if (best) |b| {
            // The word of the sender before a claim, then the surest, then the oldest.
            if (b.source.namesSender() != r.source.namesSender()) {
                if (b.source.namesSender()) continue;
            } else if (b.trust != r.trust) {
                if (@backingInt(b.trust) > @backingInt(r.trust)) continue;
            } else if (session.firstKnownIndex() <= s.firstKnownIndex()) continue;
        }
        best = r;
        session = s;
    }
    const r = best orelse return null;
    const key = try a.create(megolm.ExportedSessionKey);
    if (!session.exportAt(session.firstKnownIndex(), key)) unreachable;
    return try json.build(a, .{
        .algorithm = account.algorithms.megolm_v1,
        .room_id = room,
        .session_id = session_id,
        .session_key = try key.toBase64(a),
        .sender_key = try json.base64(a, 32, &r.sender_key),
        .sender_claimed_ed25519_key = try json.base64(a, 32, &r.sender_ed25519.?),
        .forwarding_curve25519_key_chain = Value{ .array = .init(a) },
        .shared_history = r.shared_history,
    });
}

/// Keep `session` unless a key at least as good is here. `sender` is empty when
/// the source does not name one.
pub fn add(t: *Txn, arena: Allocator, room: []const u8, session_id: []const u8, sender: []const u8, session: *megolm.InboundGroupSession, new: Record) txn.Error!Info {
    const a = t.arena();
    const k = try t.key(&.{ room, session_id, sender });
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
        if ((sender.len == 0 or std.mem.eql(u8, &old.sender_key, &new.sender_key)) and try connected(t, session, old_session)) {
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
    }
    return .{
        .room = try arena.dupe(u8, room),
        .session_id = try arena.dupe(u8, session_id),
        .sender = if (r.source.namesSender()) try arena.dupe(u8, sender) else null,
        .first_index = first,
        .trust = r.trust,
        .source = r.source,
        .new = better,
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

const WithheldRecord = struct {
    pub const version = 1;
    code: []const u8,
};

/// `m.room_key.withheld`, which is never encrypted: it explains a missing key,
/// and nothing is decided by it.
pub fn withheld(t: *Txn, sender: []const u8, content: Value) txn.Error!void {
    const algorithm = json.string(content, "algorithm") orelse return;
    const code = json.string(content, "code") orelse return;
    const room = json.string(content, "room_id") orelse return;
    const session_id = json.string(content, "session_id") orelse return;
    if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1) or code.len > 64 or !validNames(room, session_id)) return;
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
