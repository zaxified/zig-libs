// SPDX-License-Identifier: MIT

//! The room key this device writes with: who gets it, who does not and why,
//! when it is replaced, and what may be encrypted with it.

const std = @import("std");
const keyedhash = @import("keyedhash");
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const account = @import("account.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const olm_channel = @import("olm_channel.zig");
const outbox = @import("outbox.zig");
const public = @import("public.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const room_event = @import("room_event.zig");
const room_key = @import("room_key.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const DeviceRecord = identity.DeviceRecord;

/// Devices in one to-device request.
pub const max_per_request = 250;
/// The shortest rotation period: the room's settings are the server's word.
pub const min_period_ms = 3600 * 1000;
pub const max_messages = 10_000;
const default_period_ms = 7 * 24 * 3600 * 1000;
const default_messages = 100;

/// The room's `m.room.history_visibility`.
pub const HistoryVisibility = enum {
    invited,
    joined,
    shared,
    world_readable,

    /// People who join later may be given the key.
    fn sharesHistory(v: HistoryVisibility) bool {
        return v == .shared or v == .world_readable;
    }
};

/// Which devices of the members get the key. What the user decided about a
/// device (`setLocalTrust`) goes before this: `blacklisted` never gets it,
/// `verified` and `ignored` always do.
pub const Recipients = enum {
    /// Devices their owner signed. Of our own user: only once our identity is
    /// verified, because until then it may be the server's.
    cross_signed,
    all_devices,
    /// Devices that are verified: signed by an owner we verified.
    only_verified,
    /// All, but a verified user with an unsigned device blocks the room until
    /// the user has decided about that device.
    error_on_verified_user_problem,
};

pub const RoomSettings = struct {
    /// `rotation_period_ms` of `m.room.encryption`; null when it has none.
    /// Less than an hour counts as an hour; there is no upper limit, as in the SDK.
    rotation_period_ms: ?i64 = null,
    /// `rotation_period_msgs`; null when it has none. Held within 1 and `max_messages`.
    rotation_period_msgs: ?i64 = null,
    /// `shared` in a room that does not say.
    history_visibility: HistoryVisibility,
    recipients: Recipients = .cross_signed,
    /// Write also to members whose identity is not the one seen first, without
    /// asking. With `all_devices` or `only_verified` this includes members who
    /// were verified before.
    ignore_pin_violations: bool = false,

    fn period(s: RoomSettings) i64 {
        return @max(min_period_ms, s.rotation_period_ms orelse default_period_ms);
    }
    fn messages(s: RoomSettings) u32 {
        return @intCast(std.math.clamp(s.rotation_period_msgs orelse default_messages, 1, max_messages));
    }
};

pub const Prepared = struct {
    state: State,
    /// Why the state is `blocked`.
    blocked: []const Blocked = &.{},
    /// Who will not be able to read what is written now. Filled when the state
    /// is `ready`, and when only the sending of the key is still open.
    left_out: []const LeftOut = &.{},

    pub const State = enum {
        /// `encrypt` can be called.
        ready,
        /// Send what `outgoing` returns, report the answers, and call again.
        send_outgoing,
        /// The user has to decide first.
        blocked,
    };
};

/// A member the user has to decide about before anything is encrypted for the room.
pub const Blocked = struct {
    user: []const u8,
    why: Reason,
    /// `unsigned_devices`: those.
    devices: []const []const u8 = &.{},

    pub const Reason = enum {
        /// Not the identity seen first. `pin` accepts it.
        identity_changed,
        /// The user was verified and no longer is. Verify again, or `withdrawVerification`.
        verification_lost,
        /// A verified user has devices without the user's signature:
        /// `setLocalTrust` `ignored` or `blacklisted` for each.
        unsigned_devices,
    };
};

pub const LeftOut = struct {
    user: []const u8,
    /// Null: none of the user's devices are known.
    device: ?[]const u8,
    why: Reason,

    pub const Reason = enum {
        /// `setLocalTrust`.
        blacklisted,
        /// `RoomSettings.recipients` leaves it out.
        unverified,
        /// Its server has no one-time key for it, or the device cannot do Olm.
        /// It is asked for again, later.
        no_session,
        /// The user's server does not answer, or has no devices for the user.
        unknown_devices,
        /// Our server refused the request with the key. It is tried again, later.
        refused,
    };
};

pub const Outbound = struct {
    pub const version = 1;
    /// Private: `megolm.OutboundSession`.
    pickle: []const u8,
    session_id: []const u8,
    created_ms: i64,
    /// Messages written with it.
    used: u32,
    shared_history: bool,
    period_ms: i64,
    max_messages: u32,

    fn expired(o: *const Outbound, now_ms: i64) bool {
        return o.used >= o.max_messages or
            now_ms < o.created_ms or // the clock was set back: its age is not known
            now_ms -| o.created_ms >= o.period_ms;
    }

    fn load(o: *const Outbound, t: *Txn) txn.Error!*megolm.OutboundSession {
        const s = try t.arena().create(megolm.OutboundSession);
        megolm.OutboundSession.fromPickle(o.pickle, s) catch return error.CorruptStore;
        return s;
    }
};

/// What a device was sent of a session (table `shares`, key room, session,
/// user, device). Written before the request leaves; only the server's answer
/// makes it `sent`.
pub const Share = struct {
    pub const version = 1;
    state: State,
    /// The last request with it.
    request: []const u8,
    queued_ms: i64,
    /// Times the server refused it.
    refusals: u8,
    /// Empty: the key. Else the code of an `m.room_key.withheld`.
    code: []const u8,
    /// Of the device, when it was made.
    curve25519: ?[32]u8,
    new_sessions: u32,
    /// The first message the key opens.
    index: u32,

    const State = enum(u8) { queued = 0, sent = 1, refused = 2 };

    fn isKey(s: Share) bool {
        return s.code.len == 0;
    }

    /// The server would not take it: later, and then later and later, again.
    fn retry(s: Share, now_ms: i64) bool {
        if (s.state != .refused) return false;
        const wait: i64 = @min(todo.max_retry_ms, @as(i64, todo.min_retry_ms) << @min(s.refusals -| 1, 10));
        return now_ms < s.queued_ms or now_ms -| s.queued_ms >= wait;
    }

    /// Whether the device needs the key (again).
    fn lacksKey(s: Share, r: *const DeviceRecord, now_ms: i64) bool {
        if (!s.isKey()) return true;
        if (s.state == .refused) return s.retry(now_ms);
        // It made a new Olm session, so it may have lost what it had; or it has other keys.
        return r.new_sessions > s.new_sessions or !std.meta.eql(s.curve25519, r.curve25519);
    }
};

/// In `shares` under the device "": the user was a member while the session was used.
const Member = struct {
    pub const version = 1;
};

/// `user` gets the key `room` is encrypted with now, in a bundle for people who are
/// invited. Who never turns up among the members must not read on.
pub fn givenInBundle(t: *Txn, room: []const u8, user: []const u8) txn.Error!void {
    const o = try t.get(Outbound, .outbound, room) orelse return;
    if (o.shared_history) try t.put(.shares, try t.key(&.{ room, o.session_id, user, "" }), Member{});
}

const Device = struct {
    /// `join(user, id)`, as in the table `devices`.
    key: []const u8,
    user: []const u8,
    id: []const u8,
    record: DeviceRecord,
};

const Notice = struct { device: Device, code: []const u8 };

const codes = struct {
    const blacklisted = "m.blacklisted";
    const unverified = "m.unverified";
    const no_olm = "m.no_olm";
};

pub const Verdict = enum { give, blacklisted, unverified, ask };

/// What is known of the owner of a device.
pub const Owner = struct { verified: bool, violation: bool, signature_counts: bool };

pub fn judge(r: *const DeviceRecord, owner: Owner, recipients: Recipients) Verdict {
    if (r.trust == .blacklisted) return .blacklisted;
    const signed = r.cross_signed and owner.signature_counts;
    // Nobody looks at what a dehydrated device says of itself.
    if (r.dehydrated and (!signed or owner.violation)) return .unverified;
    if (r.trust != .unset) return .give;
    return switch (recipients) {
        .all_devices => .give,
        .cross_signed => if (signed) .give else .unverified,
        .only_verified => if (signed and owner.verified) .give else .unverified,
        .error_on_verified_user_problem => if (owner.verified and !signed) .ask else .give,
    };
}

pub const PrepareError = txn.Error || error{InvalidRoomId};

pub fn prepare(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, members: []const []const u8, settings: RoomSettings) PrepareError!Prepared {
    const a = t.arena();
    _ = matrix_json.RoomId.parse(room) catch return error.InvalidRoomId;
    const current = try t.get(Outbound, .outbound, room);

    var room_users: keyedhash.StringArrayMap(void) = .empty;
    try room_users.put(a, t.m.user_id, {});
    for (members) |u| if (matrix_json.UserId.parse(u)) |_| try room_users.put(a, u, {}) else |_| {};
    try users.track(t, room_users.keys());
    for (room_users.keys()) |u| if (try t.get(todo.Todo, .dirty, u)) |d| if (d.failures == 0)
        return .{ .state = .send_outgoing };

    // Who is to have it.
    var give: keyedhash.StringArrayMap(Device) = .empty;
    var notices: std.ArrayList(Notice) = .empty;
    var blocked: std.ArrayList(Blocked) = .empty;
    var left_out: std.ArrayList(LeftOut) = .empty;
    for (room_users.keys()) |u| {
        const ours = std.mem.eql(u8, u, t.m.user_id);
        const id = try users.identityOf(t, u);
        const lost = if (id) |i| i.verification_violation else false;
        const changed = if (id) |i| i.pin_violation else false;
        const ignore = settings.ignore_pin_violations and
            (!lost or settings.recipients == .all_devices or settings.recipients == .only_verified);
        if ((lost or changed) and !ignore) {
            try blocked.append(a, .{ .user = try arena.dupe(u8, u), .why = if (lost) .verification_lost else .identity_changed });
            continue;
        }
        const verified = if (id) |i| i.verified else false;
        const owner: Owner = .{ .verified = verified, .violation = lost, .signature_counts = !ours or verified };
        var ask: std.ArrayList([]const u8) = .empty;
        const entries = try t.scan(.devices, try t.key(&.{u}));
        for (entries) |e| {
            const d: Device = .{ .key = e.key, .user = u, .id = try partOf(e.key, 1), .record = try record.decode(DeviceRecord, a, e.value) };
            if (users.isThisDevice(t.m, u, d.id)) continue;
            switch (judge(&d.record, owner, settings.recipients)) {
                .give => try give.put(a, d.key, d),
                .blacklisted => try leaveOut(arena, a, &left_out, &notices, d, codes.blacklisted, .blacklisted),
                .unverified => try leaveOut(arena, a, &left_out, &notices, d, codes.unverified, .unverified),
                .ask => try ask.append(arena, try arena.dupe(u8, d.id)),
            }
        }
        if (entries.len == 0) try left_out.append(arena, .{ .user = try arena.dupe(u8, u), .device = null, .why = .unknown_devices });
        if (ask.items.len != 0) try blocked.append(a, .{ .user = try arena.dupe(u8, u), .why = .unsigned_devices, .devices = ask.items });
    }
    if (blocked.items.len != 0) return .{ .state = .blocked, .blocked = try arena.dupe(Blocked, blocked.items) };

    // Who has it.
    var shares: keyedhash.StringArrayMap(Share) = .empty;
    var seen: keyedhash.StringArrayMap(void) = .empty;
    var rotate = true;
    if (current) |o| {
        // The room's settings may be others than when it was made.
        var now = o;
        now.period_ms = settings.period();
        now.max_messages = settings.messages();
        rotate = now.expired(now_ms) or o.shared_history != settings.history_visibility.sharesHistory();
        const prefix = try t.key(&.{ room, o.session_id });
        for (try t.scan(.shares, prefix)) |e| {
            const u = try partOf(e.key, 2);
            if ((try partOf(e.key, 3)).len == 0) {
                // Who was here may have the key from somebody else, too.
                if (!room_users.contains(u)) rotate = true;
                try seen.put(a, u, {});
                continue;
            }
            const s = try record.decode(Share, a, e.value);
            // Also if the server refused it: that is only the server's word.
            if (s.isKey() and !give.contains(e.key[prefix.len..])) rotate = true;
            try shares.put(a, e.key[prefix.len..], s);
        }
    }
    if (rotate) shares.clearRetainingCapacity();

    // Who needs it and can be reached.
    var send: std.ArrayList(Device) = .empty;
    var claiming = false;
    for (give.values()) |d| {
        if (shares.get(d.key)) |s| if (!s.lacksKey(&d.record, now_ms)) {
            if (s.state == .refused) try left_out.append(arena, .{ .user = try arena.dupe(u8, d.user), .device = try arena.dupe(u8, d.id), .why = .refused });
            continue;
        };
        switch (try olm_channel.reach(t, d.user, d.key, &d.record)) {
            .session => try send.append(a, d),
            .claiming => claiming = true,
            .none => try leaveOut(arena, a, &left_out, &notices, d, codes.no_olm, .no_session),
        }
    }
    if (claiming) return .{ .state = .send_outgoing };

    var o = current orelse undefined;
    if (rotate) {
        if (current) |old| for (try t.scan(.shares, try t.key(&.{ room, old.session_id }))) |e| try t.delete(.shares, e.key);
        o = try create(t, io, now_ms, room, settings);
        seen.clearRetainingCapacity();
    }
    for (room_users.keys()) |u| if (!seen.contains(u)) try t.put(.shares, try t.key(&.{ room, o.session_id, u, "" }), Member{});
    if (send.items.len != 0) {
        const content = try keyContent(t, room, &o);
        var rest = send.items;
        while (rest.len != 0) : (rest = rest[@min(max_per_request, rest.len)..])
            try sendKey(t, io, now_ms, room, &o, content, rest[0..@min(max_per_request, rest.len)], &shares);
    }
    try sendNotices(t, io, now_ms, room, o.session_id, notices.items, &shares);

    var open = false;
    for (shares.values()) |s| if (s.isKey() and s.state == .queued) {
        open = true;
    };
    o.period_ms = settings.period();
    o.max_messages = settings.messages();
    if (current == null or !std.meta.eql(current.?, o)) try t.put(.outbound, room, o);
    return .{ .state = if (open) .send_outgoing else .ready, .left_out = left_out.items };
}

fn partOf(key: []const u8, index: usize) error{CorruptStore}![]const u8 {
    return @import("store.zig").part(key, index);
}

fn leaveOut(arena: Allocator, a: Allocator, out: *std.ArrayList(LeftOut), notices: *std.ArrayList(Notice), d: Device, code: []const u8, why: LeftOut.Reason) Allocator.Error!void {
    try notices.append(a, .{ .device = d, .code = code });
    try out.append(arena, .{ .user = try arena.dupe(u8, d.user), .device = try arena.dupe(u8, d.id), .why = why });
}

/// A new session, and our own copy of its key.
fn create(t: *Txn, io: std.Io, now_ms: i64, room: []const u8, settings: RoomSettings) txn.Error!Outbound {
    const a = t.arena();
    const session = try a.create(megolm.OutboundSession);
    megolm.OutboundSession.init(io, session);
    const key = try a.create(megolm.SessionKey);
    try must(session.sessionKey(key));
    const inbound = try a.create(megolm.InboundGroupSession);
    try must(megolm.InboundGroupSession.fromSessionKey(key, inbound));
    const ours = t.m.account.identityKeys();
    const session_id = try session.sessionId(a);
    const shared_history = settings.history_visibility.sharesHistory();
    _ = try room_key.add(t, a, room, session_id, .{ .sender = t.m.user_id }, inbound, .{
        .pickle = undefined,
        .source = .own,
        .sender_key = ours.curve25519,
        .sender_ed25519 = ours.ed25519,
        .sender_device = t.m.device_id,
        .trust = .verified,
        .shared_history = shared_history,
    });
    return .{
        .pickle = try pickled(a, session),
        .session_id = session_id,
        .created_ms = now_ms,
        .used = 0,
        .shared_history = shared_history,
        .period_ms = settings.period(),
        .max_messages = settings.messages(),
    };
}

fn pickled(a: Allocator, s: *const megolm.OutboundSession) Allocator.Error![]const u8 {
    const out = try a.create([megolm.pickle.outbound_len]u8);
    s.pickle(out);
    return out;
}

/// What fails only for a key that is none.
fn must(x: anytype) txn.Error!@typeInfo(@TypeOf(x)).error_union.payload {
    return x catch |err| if (err == error.OutOfMemory) error.OutOfMemory else error.CorruptStore;
}

fn keyContent(t: *Txn, room: []const u8, o: *const Outbound) txn.Error!Value {
    const a = t.arena();
    const key = try a.create(megolm.SessionKey);
    try must((try o.load(t)).sessionKey(key));
    return json.build(a, .{
        .algorithm = account.algorithms.megolm_v1,
        .room_id = room,
        .session_id = o.session_id,
        .session_key = try key.toBase64(a),
        .shared_history = o.shared_history,
    });
}

fn sendKey(t: *Txn, io: std.Io, now_ms: i64, room: []const u8, o: *const Outbound, content: Value, devices: []const Device, shares: *keyedhash.StringArrayMap(Share)) txn.Error!void {
    const a = t.arena();
    var messages: std.json.ObjectMap = .empty;
    for (devices) |d| {
        const encrypted = (olm_channel.encrypt(t, d.user, &d.record, "m.room_key", content) catch |err| switch (err) {
            error.TooLarge => unreachable, // a few hundred bytes
            else => |e| return e,
        }).?; // `prepare` found a session
        try json.putNested(a, &messages, d.user, d.id, encrypted);
        // Should it be unreachable once more, it is told again.
        const told = try t.key(&.{ "", "", d.user, d.id });
        if (try t.getBytes(.shares, told) != null) try t.delete(.shares, told);
    }
    const id = try outbox.add(t, io, "m.room.encrypted", .{ .object = messages }, .{ .room = room, .session_id = o.session_id });
    for (devices) |d| try note(t, shares, room, o.session_id, d, .{
        .state = .queued,
        .request = try a.dupe(u8, &id),
        .queued_ms = now_ms,
        .refusals = if (shares.get(d.key)) |s| (if (s.isKey()) s.refusals else 0) else 0,
        .code = "",
        .curve25519 = d.record.curve25519,
        .new_sessions = d.record.new_sessions,
        .index = o.used,
    });
}

fn note(t: *Txn, shares: *keyedhash.StringArrayMap(Share), room: []const u8, session_id: []const u8, d: Device, s: Share) Allocator.Error!void {
    try shares.put(t.arena(), d.key, s);
    try t.put(.shares, try t.key(&.{ room, session_id, d.user, d.id }), s);
}

/// Tell each device once why it gets no key: for this session, and `m.no_olm`
/// until a key could be sent to it.
fn sendNotices(t: *Txn, io: std.Io, now_ms: i64, room: []const u8, session_id: []const u8, notices: []const Notice, shares: *keyedhash.StringArrayMap(Share)) txn.Error!void {
    const a = t.arena();
    for ([_]bool{ false, true }) |no_olm| {
        var todo_list: std.ArrayList(Notice) = .empty;
        for (notices) |n| {
            if (std.mem.eql(u8, n.code, codes.no_olm) != no_olm) continue;
            const told = if (no_olm) try t.get(Share, .shares, try t.key(&.{ "", "", n.device.user, n.device.id })) else shares.get(n.device.key);
            if (told) |s| if (std.mem.eql(u8, s.code, n.code) and !s.retry(now_ms)) continue;
            try todo_list.append(a, n);
        }
        const to: outbox.Share = if (no_olm) .{ .room = "", .session_id = "" } else .{ .room = room, .session_id = session_id };
        var rest = todo_list.items;
        while (rest.len != 0) {
            const batch = rest[0..@min(max_per_request, rest.len)];
            rest = rest[batch.len..];
            var messages: std.json.ObjectMap = .empty;
            for (batch) |n| try json.putNested(a, &messages, n.device.user, n.device.id, try json.build(a, .{
                .algorithm = account.algorithms.megolm_v1,
                .code = n.code,
                .room_id = if (no_olm) null else @as(?[]const u8, room),
                .session_id = if (no_olm) null else @as(?[]const u8, session_id),
                .sender_key = try json.base64(a, 32, &t.m.account.curve25519Key()),
                .from_device = t.m.device_id,
            }));
            const id = try outbox.add(t, io, "m.room_key.withheld", .{ .object = messages }, to);
            for (batch) |n| {
                const key = try t.key(&.{ to.room, to.session_id, n.device.user, n.device.id });
                const before = try t.get(Share, .shares, key);
                try t.put(.shares, key, Share{
                    .state = .queued,
                    .request = try a.dupe(u8, &id),
                    .queued_ms = now_ms,
                    .refusals = if (before) |s| (if (std.mem.eql(u8, s.code, n.code)) s.refusals else 0) else 0,
                    .code = n.code,
                    .curve25519 = n.device.record.curve25519,
                    .new_sessions = n.device.record.new_sessions,
                    .index = 0,
                });
            }
        }
    }
}

/// The server took request `id`, or will not take it.
pub fn settled(t: *Txn, id: *const request.RequestId, sent: *const outbox.Sent, how: enum { taken, refused }) txn.Error!void {
    const to = sent.share orelse return;
    for (sent.body.object.keys(), sent.body.object.values()) |user, by_device| for (by_device.object.keys()) |name| {
        const key = try t.key(&.{ to.room, to.session_id, user, name });
        var s = try t.get(Share, .shares, key) orelse continue; // the session was replaced
        if (!std.mem.eql(u8, s.request, id)) continue; // there is a newer request
        switch (how) {
            .taken => {
                s.state = .sent;
                s.refusals = 0;
            },
            .refused => {
                s.state = .refused;
                s.refusals +|= 1;
            },
        }
        try t.put(.shares, key, s);
    };
}

/// Never write with the room's key again.
pub fn discard(t: *Txn, room: []const u8) txn.Error!void {
    const o = try t.get(Outbound, .outbound, room) orelse return;
    for (try t.scan(.shares, try t.key(&.{ room, o.session_id }))) |e| try t.delete(.shares, e.key);
    try t.delete(.outbound, room);
}

pub const EncryptError = txn.Error || error{
    /// `content` is not an object.
    MalformedContent,
    /// Call `prepareRoom` (again): it has not said `ready` since the machine was
    /// opened, or since then a user's devices or identity or a decision about
    /// them changed, or the key is too old or was used for as many messages as
    /// the room allows.
    RoomNotReady,
    /// It does not fit into an event.
    TooLarge,
};

/// The content of the `m.room.encrypted` event for an event of `room`.
pub fn encrypt(t: *Txn, now_ms: i64, room: []const u8, event_type: []const u8, content: Value) EncryptError!Value {
    const a = t.arena();
    if (content != .object) return error.MalformedContent;
    var o = try t.get(Outbound, .outbound, room) orelse return error.RoomNotReady;
    if (o.expired(now_ms)) return error.RoomNotReady;
    const plaintext = try json.text(a, try json.build(a, .{ .type = event_type, .content = content, .room_id = room }));
    const session = try o.load(t);
    const message = try must(session.encrypt(a, plaintext));
    public.message(&message);
    const text = try message.toBase64(a);
    if (text.len > room_event.max_ciphertext_length) return error.TooLarge;
    o.pickle = try pickled(a, session);
    o.used += 1;
    try t.put(.outbound, room, o);
    return json.build(a, .{
        .algorithm = account.algorithms.megolm_v1,
        .ciphertext = text,
        .session_id = o.session_id,
        // Deprecated, "SHOULD continue to be sent".
        .sender_key = try json.base64(a, 32, &t.m.account.curve25519Key()),
        .device_id = t.m.device_id,
        // The server needs it in the clear.
        .@"m.relates_to" = json.get(content, "m.relates_to"),
    });
}
