// SPDX-License-Identifier: MIT

//! Olm messages between this device and others: opening what `/sync` brought,
//! checking that it was meant for us and made by its sender, and making new
//! sessions where one is missing or broken.

const std = @import("std");
const matrix_json = @import("matrix-json");
const olm = @import("olm");
const account = @import("account.zig");
const gossip = @import("gossip.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const key_bundle = @import("key_bundle.zig");
const outbox = @import("outbox.zig");
const public = @import("public.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const room_key = @import("room_key.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");
const verification = @import("verification.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const DeviceRecord = identity.DeviceRecord;

/// Sessions kept with one `Peer` (specification: at least 4). The one that was
/// used for receiving the longest time ago goes first.
pub const max_sessions = 5;
/// No second new session with a device that cannot be understood within this time.
pub const unwedge_interval_ms = 3600 * 1000;
/// The base64 text of an Olm message.
pub const max_ciphertext_length = 128 * 1024;

/// Verifying costs time, and a device has no reason to offer more than one key.
const max_offered_keys = 3;

/// Who a session is with. Its curve25519 key alone does not say it: anybody can
/// list the key of somebody else's device as their own, and a session made for
/// them must not be used to write to the real owner.
/// Table `olm_sessions`: `curve25519, user, ed25519, session id`.
const Peer = struct {
    user: []const u8,
    curve25519: [32]u8,
    ed25519: [32]u8,

    fn of(user: []const u8, r: *const DeviceRecord) ?Peer {
        return .{ .user = user, .curve25519 = r.curve25519 orelse return null, .ed25519 = r.ed25519 };
    }

    fn prefix(p: *const Peer, t: *Txn) Allocator.Error![]u8 {
        return t.key(&.{ &p.curve25519, p.user, &p.ed25519 });
    }

    fn key(p: *const Peer, t: *Txn, session_id: []const u8) Allocator.Error![]u8 {
        return t.key(&.{ &p.curve25519, p.user, &p.ed25519, session_id });
    }
};

const SessionRecord = struct {
    pub const version = 1;
    /// Private.
    pickle: []const u8,
    created_ms: i64,
    /// Grows with every session made with the device and every message read:
    /// the highest is the one to write with.
    rank: u64,
};

/// What became of one to-device event.
pub const ToDevice = union(enum) {
    decrypted: Decrypted,
    /// `m.room_key`, or `m.forwarded_room_key` after `Machine.requestRoomKey`:
    /// messages that could not be decrypted may be readable now. The key itself is
    /// only in the store.
    room_key: room_key.Info,
    /// A member shares the keys of a room with us, as one does before an invitation. If
    /// our user accepts one from this sender: `Machine.expectKeyBundle`.
    key_bundle: key_bundle.Arrived,
    /// The name of a secret we asked for. It is stored: cross-signing keys
    /// are in use, others `Machine.secret` returns.
    secret: []const u8,
    /// Another device asks for a room key or a secret.
    request: gossip.Asked,
    /// A message of an interactive verification, and how the verification stands now.
    verification: verification.Verification,
    /// Came without encryption: anybody on the way may have written it.
    plaintext: Value,
    /// An Olm message that no session opens. A new session is made, at most one
    /// an hour with a device; the message itself is lost.
    undecryptable: Value,
    ignored: Ignored,

    pub const Decrypted = struct {
        /// `type`, `sender` and `content`.
        event: Value,
        /// The curve25519 key of the device that sent it.
        sender_key: [32]u8,
        /// Null while the sender's devices are not known.
        sender_device: ?[]const u8,
        sender_trust: identity.Trust,
    };

    pub const Ignored = struct {
        /// As it came.
        event: Value,
        why: Reason,
    };

    pub const Reason = enum {
        malformed,
        unsupported_algorithm,
        /// It has no ciphertext for this device.
        not_for_us,
        /// Longer than `max_ciphertext_length`.
        too_large,
        /// A room key or a secret that was not encrypted.
        not_encrypted,
        /// The text names another sender, recipient or key than the event that
        /// carried it: somebody passed on or relabelled a message.
        misattributed,
        /// Dehydrated devices only receive.
        dehydrated_device,
        /// A forwarded key or a secret we did not ask our own devices for.
        not_requested,
        /// The same, asked for, from a device that our verified identity did not
        /// sign or our user blacklisted.
        unverified_device,
        /// A cross-signing key that is not the private half of our user's. We go on asking.
        wrong_secret,
        /// A request for a verification that was made long ago (or in the future).
        expired_verification,
        /// It belongs to no verification known here: one of another device, or one that ended long ago.
        unknown_verification,
        /// This user, or all together, ask for more verifications than are remembered.
        too_many_verifications,
    };
};

/// Event types that mean something only when they were encrypted, and `m.room_key_bundle`.
const secret_types = [_][]const u8{ "m.room_key", "m.forwarded_room_key", "m.secret.send" };

pub fn receive(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, event: Value) txn.Error!ToDevice {
    const sender = json.string(event, "sender") orelse return ignored(event, .malformed);
    const event_type = json.string(event, "type") orelse return ignored(event, .malformed);
    const content = json.object(event, "content") orelse return ignored(event, .malformed);
    _ = matrix_json.UserId.parse(sender) catch return ignored(event, .malformed);
    if (!std.mem.eql(u8, event_type, "m.room.encrypted")) {
        for (secret_types) |s| if (std.mem.eql(u8, s, event_type)) return ignored(event, .not_encrypted);
        if (key_bundle.isType(event_type)) return ignored(event, .not_encrypted);
        if (std.mem.eql(u8, event_type, "m.room_key.withheld")) try room_key.withheld(t, sender, content);
        if (try gossip.requested(t, arena, io, sender, event_type, content)) |asked| return .{ .request = asked };
        if (try verification.received(t, arena, io, now_ms, sender, event_type, content)) |v| return verified(event, v);
        return .{ .plaintext = event };
    }
    const algorithm = json.string(content, "algorithm") orelse return ignored(event, .malformed);
    if (!std.mem.eql(u8, algorithm, account.algorithms.olm_v1)) return ignored(event, .unsupported_algorithm);
    const sender_key = json.key(content, "sender_key") orelse return ignored(event, .malformed);
    const texts = json.object(content, "ciphertext") orelse return ignored(event, .malformed);
    const our_key = matrix_json.signing.encodeBase64(32, &t.m.account.curve25519Key());
    const ciphertext = json.object(texts, &our_key) orelse return ignored(event, .not_for_us);
    const body = json.string(ciphertext, "body") orelse return ignored(event, .malformed);
    const message_type = std.math.cast(u8, json.integer(ciphertext, "type") orelse return ignored(event, .malformed)) orelse return ignored(event, .malformed);
    if (body.len > max_ciphertext_length) return ignored(event, .too_large);

    var opened = try open(t, io, now_ms, sender, &sender_key, message_type, body) orelse {
        try wedged(t, now_ms, sender, &sender_key);
        return .{ .undecryptable = event };
    };
    // Nothing is kept of a message that is not what it says: not the session,
    // and the one-time key stays usable for the one it was meant for.
    errdefer opened.drop(t);
    switch (try check(t, sender, &sender_key, &opened)) {
        .refused => |why| {
            opened.drop(t);
            return ignored(event, why);
        },
        .ok => |m| {
            try opened.keep(t, &.{ .user = sender, .curve25519 = sender_key, .ed25519 = m.signing_key });
            if (std.mem.eql(u8, m.event_type, "m.room_key")) {
                const key_algorithm = json.string(m.content, "algorithm") orelse "";
                if (!std.mem.eql(u8, key_algorithm, account.algorithms.megolm_v1)) return ignored(event, .unsupported_algorithm);
                const info = try room_key.receive(t, arena, sender, &sender_key, &m.signing_key, if (m.device) |*d| d else null, m.content) orelse
                    return ignored(event, .malformed);
                try gossip.arrived(t, io, &info);
                return .{ .room_key = info };
            }
            if (std.mem.eql(u8, m.event_type, "m.forwarded_room_key")) return switch (try gossip.forwardedKey(t, arena, io, sender, &m)) {
                .ok => |info| .{ .room_key = info },
                .refused => |why| ignored(event, why),
            };
            if (std.mem.eql(u8, m.event_type, "m.secret.send")) return switch (try gossip.secretSent(t, arena, io, sender, &m)) {
                .ok => |name| .{ .secret = name },
                .refused => |why| ignored(event, why),
            };
            if (key_bundle.isType(m.event_type)) return if (try key_bundle.received(t, arena, now_ms, sender, &sender_key, &m)) |b|
                .{ .key_bundle = b }
            else
                ignored(event, .malformed);
            if (try verification.received(t, arena, io, now_ms, sender, m.event_type, m.content)) |v| return verified(event, v);
            return .{ .decrypted = .{
                .event = try json.clone(arena, try json.build(t.arena(), .{ .type = m.event_type, .sender = sender, .content = m.content })),
                .sender_key = sender_key,
                .sender_device = if (m.device) |d| try arena.dupe(u8, d.name) else null,
                .sender_trust = try users.trustOf(t, sender, if (m.device) |*d| &d.record else null, .anything),
            } };
        },
    }
}

fn verified(event: Value, v: verification.Received) ToDevice {
    return switch (v) {
        .ok => |now| .{ .verification = now },
        .refused => |why| ignored(event, switch (why) {
            inline else => |tag| @field(ToDevice.Reason, @tagName(tag)),
        }),
    };
}

fn ignored(event: Value, why: ToDevice.Reason) ToDevice {
    return .{ .ignored = .{ .event = event, .why = why } };
}

/// The sessions whose keys in the store start with `prefix`.
fn sessions(t: *Txn, prefix: []const u8) txn.Error![]Stored {
    const entries = try t.scan(.olm_sessions, prefix);
    const out = try t.arena().alloc(Stored, entries.len);
    for (out, entries) |*s, e| s.* = .{ .key = e.key, .record = try record.decode(SessionRecord, t.arena(), e.value) };
    return out;
}

const Stored = struct {
    key: []const u8,
    record: SessionRecord,

    fn load(s: Stored, t: *Txn) txn.Error!*olm.Session {
        const out = try t.arena().create(olm.Session);
        olm.Session.fromBytes(t.arena(), s.record.pickle, out) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidSession => error.CorruptStore,
        };
        return out;
    }
};

fn newest(list: []const Stored) ?*const Stored {
    var best: ?*const Stored = null;
    for (list) |*s| if (best == null or s.record.rank > best.?.record.rank) {
        best = s;
    };
    return best;
}

fn put(t: *Txn, key: []const u8, session: *const olm.Session, created_ms: i64, rank: u64) Allocator.Error!void {
    const pickle = try t.arena().alloc(u8, session.encodedLength());
    _ = session.toBytes(pickle) catch unreachable; // exactly that long
    try t.put(.olm_sessions, key, SessionRecord{ .pickle = pickle, .created_ms = created_ms, .rank = rank });
}

/// Sessions of a user under one curve25519 key, whatever ed25519 keys are claimed
/// with it. Each message under that key is tried on all of them.
pub const max_sessions_of_key = 25;

/// Store a session as the newest one with `peer` and drop the one too many.
fn putNewest(t: *Txn, peer: *const Peer, session: *const olm.Session, created_ms: i64) txn.Error!void {
    const key = try peer.key(t, &session.sessionId());
    const all = try sessions(t, try peer.prefix(t));
    const top = if (newest(all)) |s| s.record.rank else 0;
    try put(t, key, session, created_ms, top + 1);
    var known = false;
    var oldest: ?*const Stored = null;
    for (all) |*s| {
        if (std.mem.eql(u8, s.key, key)) {
            known = true;
        } else if (oldest == null or s.record.rank < oldest.?.record.rank) oldest = s;
    }
    if (known) return;
    if (all.len >= max_sessions) return drop(t, oldest.?.key);
    // A device has one ed25519 key. Who has the private half of the curve25519 key
    // can claim others; the sessions of those that no listed device has go first.
    const under_key = try sessions(t, try t.key(&.{ &peer.curve25519, peer.user }));
    if (under_key.len <= max_sessions_of_key) return;
    oldest = null;
    var listed = true;
    for (under_key) |*s| {
        const ed25519 = try store.part(s.key, 2);
        if (std.mem.eql(u8, ed25519, &peer.ed25519)) continue;
        if (ed25519.len != 32) return error.CorruptStore;
        const is_listed = try users.deviceByKeys(t, peer.user, &peer.curve25519, ed25519[0..32]) != null;
        if (oldest == null or (listed and !is_listed) or (listed == is_listed and s.record.created_ms < oldest.?.record.created_ms)) {
            oldest = s;
            listed = is_listed;
        }
    }
    try drop(t, oldest.?.key); // `peer` alone has fewer
}

/// Sessions with devices the server does not list, of all users together. Anybody can
/// send us the first message of a session, from as many devices as they like; whom we
/// share a room with is listed. The oldest goes first.
pub const max_strangers = 1000;

/// Table `strangers`, under the key of the session.
pub const Stranger = struct {
    pub const version = 1;
    created_ms: i64,
};

/// What is in the table. Read once in a step.
pub const Strangers = std.ArrayList(struct { key: []const u8, created_ms: i64 });

fn strangers(t: *Txn) txn.Error!*Strangers {
    if (t.strangers == null) {
        const kept = t.kept.allocator();
        var out: Strangers = .empty;
        for (try t.scan(.strangers, "")) |e|
            try out.append(kept, .{ .key = try kept.dupe(u8, e.key), .created_ms = (try record.decode(Stranger, t.arena(), e.value)).created_ms });
        t.strangers = out;
    }
    return &t.strangers.?;
}

/// The session under `key` is with a device that is not listed (any more).
fn addStranger(t: *Txn, key: []const u8, created_ms: i64) txn.Error!void {
    const all = try strangers(t);
    for (all.items) |s| if (std.mem.eql(u8, s.key, key)) return;
    while (all.items.len >= max_strangers) {
        var oldest: usize = 0;
        for (all.items, 0..) |s, i| if (s.created_ms < all.items[oldest].created_ms) {
            oldest = i;
        };
        const s = all.items[oldest];
        const curve25519, const ed25519 = .{ try store.part(s.key, 0), try store.part(s.key, 2) };
        if (curve25519.len != 32 or ed25519.len != 32) return error.CorruptStore;
        // The server may have listed it since.
        if (try users.deviceByKeys(t, try store.part(s.key, 1), curve25519[0..32], ed25519[0..32]) == null) try t.delete(.olm_sessions, s.key);
        try t.delete(.strangers, s.key);
        _ = all.swapRemove(oldest);
    }
    try all.append(t.kept.allocator(), .{ .key = try t.kept.allocator().dupe(u8, key), .created_ms = created_ms });
    try t.put(.strangers, key, Stranger{ .created_ms = created_ms });
}

/// The server does not list this device of `user` any more.
pub fn unlisted(t: *Txn, user: []const u8, r: *const DeviceRecord) txn.Error!void {
    const peer = Peer.of(user, r) orelse return;
    for (try sessions(t, try peer.prefix(t))) |s| try addStranger(t, s.key, s.record.created_ms);
}

/// Forget a session.
fn drop(t: *Txn, key: []const u8) txn.Error!void {
    try t.delete(.olm_sessions, key);
    if (try t.getBytes(.strangers, key) == null) return;
    const all = try strangers(t);
    for (all.items, 0..) |s, i| if (std.mem.eql(u8, s.key, key)) {
        _ = all.swapRemove(i);
        break;
    };
    try t.delete(.strangers, key);
}

/// A message that was decrypted, before anything of it is kept.
const Opened = struct {
    plaintext: []const u8,
    /// Where the session is stored; null: a new one.
    key: ?[]const u8,
    session: *olm.Session,
    created_ms: i64,
    /// Of a new session: the account without the one-time key it used.
    account: ?*olm.Account = null,

    fn drop(o: *Opened, t: *Txn) void {
        if (o.account) |a| a.deinit(t.m.gpa);
        o.account = null;
    }

    fn keep(o: *Opened, t: *Txn, peer: *const Peer) txn.Error!void {
        try putNewest(t, peer, o.session, o.created_ms);
        const a = o.account orelse return;
        if (try users.deviceByKeys(t, peer.user, &peer.curve25519, &peer.ed25519)) |found| {
            var r = found.record;
            r.new_sessions +|= 1;
            try t.put(.devices, found.key, r);
        } else try addStranger(t, try peer.key(t, &o.session.sessionId()), o.created_ms);
        t.adopt(a);
        o.account = null;
    }
};

/// Null if no session with a device of `sender` opens it.
fn open(t: *Txn, io: std.Io, now_ms: i64, sender: []const u8, sender_key: *const [32]u8, message_type: u8, body: []const u8) txn.Error!?Opened {
    const a = t.arena();
    const message = olm.OlmMessage.fromBase64(a, message_type, body) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
    const all = try sessions(t, try t.key(&.{ sender_key, sender }));
    const pre = switch (message) {
        .normal => {
            for (all) |s| {
                const session = try s.load(t);
                const plaintext = try decrypt(t, io, session, &message) orelse continue;
                return .{ .plaintext = plaintext, .key = s.key, .session = session, .created_ms = s.record.created_ms };
            }
            return null;
        },
        .prekey => |*p| p,
    };
    const ids: olm.SessionKeys = .{ .identity_key = pre.identity_key, .base_key = pre.base_key, .one_time_key = pre.one_time_key };
    const id = ids.sessionId();
    for (all) |s| if (std.mem.eql(u8, try store.part(s.key, 3), &id)) {
        const session = try s.load(t);
        const plaintext = try decrypt(t, io, session, &message) orelse return null;
        return .{ .plaintext = plaintext, .key = s.key, .session = session, .created_ms = s.record.created_ms };
    };
    const ours = try t.accountCopy();
    errdefer ours.deinit(t.m.gpa);
    const session = try a.create(olm.Session);
    const made = olm.Session.createInbound(ours, a, sender_key, pre, io, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            ours.deinit(t.m.gpa);
            return null;
        },
    };
    return .{ .plaintext = public.text(&t.state, made.plaintext), .key = null, .session = session, .created_ms = now_ms, .account = ours };
}

fn decrypt(t: *Txn, io: std.Io, session: *olm.Session, message: *const olm.OlmMessage) Allocator.Error!?[]const u8 {
    return public.text(&t.state, session.decrypt(t.arena(), message, io) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    });
}

/// What an honest message says. Points into the step's memory.
pub const Content = struct {
    event_type: []const u8,
    content: Value,
    /// The ed25519 key of the sending device.
    signing_key: [32]u8,
    device: ?users.Found,
};

const Checked = union(enum) { ok: Content, refused: ToDevice.Reason };

/// Section "Validation of incoming decrypted events". A sender whose device is
/// not known (yet) passes as `unknown_device`: that is a fact about our list,
/// not about the message.
fn check(t: *Txn, sender: []const u8, sender_key: *const [32]u8, opened: *const Opened) txn.Error!Checked {
    const a = t.arena();
    const payload = matrix_json.parse(a, opened.plaintext, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = .malformed },
    };
    const event_type = json.string(payload, "type") orelse return .{ .refused = .malformed };
    const content = json.object(payload, "content") orelse return .{ .refused = .malformed };
    const inner_sender = json.string(payload, "sender") orelse return .{ .refused = .malformed };
    const recipient = json.string(payload, "recipient") orelse return .{ .refused = .malformed };
    const recipient_key = json.key(json.get(payload, "recipient_keys") orelse .null, "ed25519") orelse return .{ .refused = .malformed };
    const signing_key = json.key(json.get(payload, "keys") orelse .null, "ed25519") orelse return .{ .refused = .malformed };
    if (!std.mem.eql(u8, inner_sender, sender) or !std.mem.eql(u8, recipient, t.m.user_id) or
        !std.mem.eql(u8, &recipient_key, &t.m.account.ed25519Key())) return .{ .refused = .misattributed };
    // A session is with the device that started it, or that it was started for.
    if (opened.key) |k| if (!std.mem.eql(u8, try store.part(k, 2), &signing_key)) return .{ .refused = .misattributed };

    var device: ?users.Found = null;
    if (json.get(payload, "sender_device_keys")) |keys| {
        const name = json.string(keys, "device_id") orelse return .{ .refused = .malformed };
        var r = switch (try identity.checkDevice(a, sender, name, keys)) {
            .ok => |r| r,
            .refused => return .{ .refused = .misattributed },
        };
        const theirs = r.curve25519 orelse return .{ .refused = .misattributed };
        if (!std.mem.eql(u8, &theirs, sender_key) or !std.mem.eql(u8, &r.ed25519, &signing_key)) return .{ .refused = .misattributed };
        r.cross_signed = try users.crossSignedNow(t, sender, keys);
        device = .{ .key = "", .name = name, .record = r };
    }
    if (try users.deviceByKeys(t, sender, sender_key, &signing_key)) |known| {
        device = known;
    } else if ((try users.devicesWithKey(t, sender, sender_key, 1)).len != 0) return .{ .refused = .misattributed };
    if (device) |d| if (d.record.dehydrated) return .{ .refused = .dehydrated_device };
    return .{ .ok = .{ .event_type = event_type, .content = content, .signing_key = signing_key, .device = device } };
}

/// Devices of one user with the same curve25519 key that get a new session after one message.
pub const max_wedged = 8;

/// No session opens what this device sends: plan a new one, unless there is a young one.
fn wedged(t: *Txn, now_ms: i64, sender: []const u8, sender_key: *const [32]u8) txn.Error!void {
    // More than one only if the server added some: the message does not say which one it is from.
    next: for (try users.devicesWithKey(t, sender, sender_key, max_wedged)) |device| {
        if (users.isThisDevice(t.m, sender, device.name) or !device.record.olm) continue;
        for (try sessions(t, try Peer.of(sender, &device.record).?.prefix(t))) |s| {
            // A session from the future: the clock was set back, and nothing is known of its age.
            if (now_ms >= s.record.created_ms and now_ms -| s.record.created_ms <= unwedge_interval_ms) continue :next;
        }
        if (try t.get(todo.Todo, .claims, device.key)) |d| if (d.unwedge) continue;
        try todo.mark(t, .claims, device.key, true);
    }
}

fn hasSession(t: *Txn, user: []const u8, r: *const DeviceRecord) txn.Error!bool {
    const peer = Peer.of(user, r) orelse return false;
    return (try sessions(t, try peer.prefix(t))).len != 0;
}

/// Whether something can be encrypted for a device, whose key in the table `devices` is
/// `key`.
pub const Reach = enum {
    session,
    /// `outgoing` asks for one of its one-time keys.
    claiming,
    /// It cannot do Olm, or its server has no key for it. It is asked again later.
    none,
};

pub fn reach(t: *Txn, user: []const u8, key: []const u8, r: *const DeviceRecord) txn.Error!Reach {
    if (!r.olm or r.curve25519 == null) return .none;
    if (try hasSession(t, user, r)) return .session;
    const open_claim = try t.get(todo.Todo, .claims, key);
    if (open_claim == null) try todo.mark(t, .claims, key, false);
    return if (open_claim == null or open_claim.?.failures == 0) .claiming else .none;
}

pub const EncryptError = txn.Error || error{
    /// The text does not fit into an Olm message.
    TooLarge,
};

/// `content` as the `m.room.encrypted` content for one device; null if there is
/// no session with it. The advanced session is part of the step.
pub fn encrypt(t: *Txn, user: []const u8, r: *const DeviceRecord, event_type: []const u8, content: Value) EncryptError!?Value {
    const a = t.arena();
    const peer = Peer.of(user, r) orelse return null;
    const use = newest(try sessions(t, try peer.prefix(t))) orelse return null;
    const session = try use.load(t);
    if (t.device_keys == null) t.device_keys = try account.deviceKeys(t.kept.allocator(), t.m);
    const payload = try json.text(a, try json.build(a, .{
        .type = event_type,
        .content = content,
        .sender = t.m.user_id,
        .recipient = user,
        .recipient_keys = .{ .ed25519 = try json.base64(a, 32, &r.ed25519) },
        .keys = .{ .ed25519 = try json.base64(a, 32, &t.m.account.ed25519Key()) },
        .sender_device_keys = t.device_keys.?,
    }));
    const message = session.encrypt(a, payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MessageTooLong => return error.TooLarge,
        else => return error.CorruptStore, // a session that cannot send is not one we made
    };
    public.message(&message);
    const body = message.toBase64(a) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MessageTooLong => return error.TooLarge,
    };
    try put(t, use.key, session, use.record.created_ms, use.record.rank);
    var texts: std.json.ObjectMap = .empty;
    try texts.put(a, try json.base64(a, 32, &peer.curve25519), try json.build(a, .{ .type = message.messageType(), .body = body }));
    return try json.build(a, .{
        .algorithm = account.algorithms.olm_v1,
        .sender_key = try json.base64(a, 32, &t.m.account.curve25519Key()),
        .ciphertext = Value{ .object = texts },
    });
}

/// The `/keys/claim` of `p`, whose keys are device keys of the store.
pub fn claim(arena: Allocator, p: *const todo.Pending) (Allocator.Error || error{CorruptStore})!request.Request {
    var wanted: std.json.ObjectMap = .empty;
    for (p.items) |i| try json.putNested(
        arena,
        &wanted,
        try arena.dupe(u8, try store.part(i.key, 0)),
        try arena.dupe(u8, try store.part(i.key, 1)),
        .{ .string = account.key_algorithm },
    );
    return request.keysClaim(p.id, try json.build(arena, .{ .one_time_keys = Value{ .object = wanted }, .timeout = 10_000 }));
}

/// The answer to `p`: a session with every device that got a key.
pub fn claimed(t: *Txn, io: std.Io, now_ms: i64, p: *const todo.Pending, response: Value) (txn.Error || error{MalformedResponse})!void {
    const keys = json.object(response, "one_time_keys") orelse return error.MalformedResponse;
    for (p.items) |item| {
        const user = try store.part(item.key, 0);
        const name = try store.part(item.key, 1);
        const wanted = try t.get(todo.Todo, .claims, item.key) orelse continue;
        const device = try t.get(DeviceRecord, .devices, item.key);
        const peer = if (device) |*r| Peer.of(user, r) else null;
        if (peer == null) {
            try t.delete(.claims, item.key); // the device is gone, or its key
            continue;
        }
        const offered = json.object(json.get(keys, user) orelse .null, name) orelse .null;
        const ok = try start(t, io, now_ms, &peer.?, name, offered);
        if (ok and wanted.unwedge) if (encrypt(t, user, &device.?, "m.dummy", json.emptyObject()) catch |err| switch (err) {
            error.TooLarge => unreachable,
            else => |e| return e,
        }) |content| {
            _ = try outbox.addOne(t, io, "m.room.encrypted", user, name, content);
        };
        try todo.answered(t, now_ms, .claims, item, ok);
    }
}

/// Make a session from the one-time key in `offered`; false if it has none that
/// the device signed.
fn start(t: *Txn, io: std.Io, now_ms: i64, peer: *const Peer, name: []const u8, offered: Value) txn.Error!bool {
    const a = t.arena();
    if (offered != .object) return false;
    var tried: usize = 0;
    for (offered.object.keys(), offered.object.values()) |id, v| {
        if (!std.mem.startsWith(u8, id, account.key_algorithm ++ ":")) continue;
        tried += 1;
        if (tried > max_offered_keys) return false;
        const one_time = json.key(v, "key") orelse continue;
        if (!try identity.signedBy(a, v, peer.user, try account.keyId(a, "ed25519", name), &peer.ed25519)) continue;
        const session = try a.create(olm.Session);
        olm.Session.initOutbound(t.accountNow(), &peer.curve25519, &one_time, io, session) catch continue;
        try putNewest(t, peer, session, now_ms);
        return true;
    }
    return false;
}
