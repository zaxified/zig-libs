// SPDX-License-Identifier: MIT

//! Room keys and secrets that the devices of our user ask each other for.
//! Nothing leaves for a device that our verified identity did not sign, and
//! nothing is taken that we did not ask for or that comes from another device.

const std = @import("std");
const keyedhash = @import("keyedhash");
const b64 = @import("b64ct").standard_no_pad;
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const account = @import("account.zig");
const backup = @import("backup.zig");
const cross_signing = @import("cross_signing.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const olm_channel = @import("olm_channel.zig");
const outbox = @import("outbox.zig");
const record = @import("record.zig");
const room_key = @import("room_key.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const ToDevice = olm_channel.ToDevice;
const DeviceRecord = identity.DeviceRecord;

/// Requests of one device, and of all, that are kept until they can be answered.
pub const max_waiting_per_device = 64;
pub const max_waiting = 512;
/// Room keys we ask for at one time, in one room and in all. A member of a room can
/// write events with sessions that do not exist, and nobody ever answers for those.
pub const max_asked_per_room = 64;
pub const max_asked = 512;
/// The oldest question that is older than this gives way to a new one.
pub const min_asked_ms = 60 * 60 * 1000;
const max_request_id_length = 255;
const max_name_length = 255;
/// Of a secret given to `Machine.setSecret`, or sent to us.
pub const max_secret_length = 16 * 1024;

pub const What = union(enum) {
    room_key: struct { room: []const u8, session_id: []const u8 },
    /// `m.megolm_backup.v1`, `m.cross_signing.master`, …
    secret: []const u8,

    /// In the table `gossip`, for what we asked for.
    fn key(w: What, t: *Txn) Allocator.Error![]u8 {
        return switch (w) {
            .room_key => |k| t.key(&.{ "key", k.room, k.session_id }),
            .secret => |name| t.key(&.{ "secret", name }),
        };
    }

    fn requestType(w: What) []const u8 {
        return switch (w) {
            .room_key => "m.room_key_request",
            .secret => "m.secret.request",
        };
    }

    fn clone(w: What, arena: Allocator) Allocator.Error!What {
        return switch (w) {
            .room_key => |k| .{ .room_key = .{ .room = try arena.dupe(u8, k.room), .session_id = try arena.dupe(u8, k.session_id) } },
            .secret => |name| .{ .secret = try arena.dupe(u8, name) },
        };
    }
};

/// A request from a device that says it is one of our user's.
pub const Asked = struct {
    device: []const u8,
    what: What,
    answer: Answer,

    pub const Answer = enum {
        /// What it asked for is in `outgoing`, encrypted for the device.
        sent,
        /// It is answered when we know the device and have a session with it.
        waiting,
        /// Our verified identity did not sign the device. It is answered if the
        /// user verifies it.
        unverified_device,
        /// `setLocalTrust`.
        blacklisted,
        /// We do not have it, or the device has no keys for Olm.
        missing,
        /// `Machine.answer_key_requests` or `answer_secret_requests` is false.
        switched_off,
        /// `max_waiting_per_device` or `max_waiting` wait already.
        too_many,
    };
};

/// What we asked for: `gossip["key", room, session]` or `gossip["secret", name]`.
const Out = struct {
    pub const version = 1;
    id: []const u8,
    /// Of a room key: the message it has to open.
    index: u32,
    asked_ms: i64,
};

/// What another device asked for: `gossip["in", device, request id]`.
const In = struct {
    pub const version = 1;
    /// Null for a secret.
    room: ?[]const u8,
    /// The secret or the session.
    name: []const u8,

    fn what(r: In) What {
        return if (r.room) |room| .{ .room_key = .{ .room = room, .session_id = r.name } } else .{ .secret = r.name };
    }
};

// ---- what we ask for ----

pub const AskError = txn.Error || error{
    /// `max_asked_per_room` or `max_asked` keys are asked for, the oldest for less than `min_asked_ms`.
    TooManyRequests,
};

/// Ask our other devices for a room key that opens the message `index`.
pub fn askForKey(t: *Txn, io: std.Io, now_ms: i64, room: []const u8, session_id: []const u8, index: u32, again: bool) AskError!void {
    const what: What = .{ .room_key = .{ .room = room, .session_id = session_id } };
    if (try t.getBytes(.gossip, try what.key(t)) == null) {
        const asked = try t.scan(.gossip, try t.key(&.{"key"}));
        const here = try t.scan(.gossip, try t.key(&.{ "key", room }));
        for ([_][]const store.Store.Entry{ here, asked }, [_]usize{ max_asked_per_room, max_asked }) |list, max| {
            if (list.len < max) continue;
            try giveWay(t, io, now_ms, list);
            break; // what went was one of all
        }
    }
    return ask(t, io, now_ms, what, index, again);
}

/// Take the oldest of the questions `list` back.
fn giveWay(t: *Txn, io: std.Io, now_ms: i64, list: []const store.Store.Entry) AskError!void {
    var oldest: usize = undefined;
    var since: i64 = std.math.maxInt(i64);
    for (list, 0..) |e, i| {
        const r = try record.decode(Out, t.arena(), e.value);
        // From the future: the clock was set back, and nothing is known of its age.
        const asked_ms = if (r.asked_ms > now_ms) std.math.minInt(i64) else r.asked_ms;
        if (asked_ms < since) oldest, since = .{ i, asked_ms };
    }
    if (now_ms -| since < min_asked_ms) return error.TooManyRequests;
    const key = list[oldest].key;
    try stopAsking(t, io, .{ .room_key = .{ .room = try store.part(key, 1), .session_id = try store.part(key, 2) } });
}

/// Ask our other devices. If they were asked already: nothing, or with `again` the
/// old request is taken back and a new one made.
fn ask(t: *Txn, io: std.Io, now_ms: i64, what: What, index: u32, again: bool) txn.Error!void {
    const a = t.arena();
    const key = try what.key(t);
    var new: Out = .{ .id = undefined, .index = index, .asked_ms = now_ms };
    if (try t.get(Out, .gossip, key)) |old| {
        new.index = @min(index, old.index);
        if (!again) {
            new.id = old.id;
            new.asked_ms = old.asked_ms;
            if (new.index != old.index) try t.put(.gossip, key, new);
            return;
        }
        try takeBack(t, io, what, old.id);
    }
    new.id = try a.dupe(u8, &machine.newId(io));
    try t.put(.gossip, key, new);
    try broadcast(t, io, what.requestType(), switch (what) {
        .room_key => |k| try json.build(a, .{
            .action = "request",
            .body = .{ .algorithm = account.algorithms.megolm_v1, .room_id = k.room, .session_id = k.session_id },
            .request_id = new.id,
            .requesting_device_id = t.m.device_id,
        }),
        .secret => |name| try json.build(a, .{
            .action = "request",
            .name = name,
            .request_id = new.id,
            .requesting_device_id = t.m.device_id,
        }),
    });
}

fn stopAsking(t: *Txn, io: std.Io, what: What) txn.Error!void {
    const key = try what.key(t);
    const old = try t.get(Out, .gossip, key) orelse return;
    try t.delete(.gossip, key);
    try takeBack(t, io, what, old.id);
}

fn takeBack(t: *Txn, io: std.Io, what: What, id: []const u8) Allocator.Error!void {
    try broadcast(t, io, what.requestType(), try json.build(t.arena(), .{
        .action = "request_cancellation",
        .request_id = id,
        .requesting_device_id = t.m.device_id,
    }));
}

/// To all devices of our user, not encrypted: there is nothing secret in it.
fn broadcast(t: *Txn, io: std.Io, event_type: []const u8, content: Value) Allocator.Error!void {
    _ = try outbox.addOne(t, io, event_type, t.m.user_id, "*", content);
}

/// A key came, from wherever: nobody has to look for it any more, unless it
/// starts after the message that needs it.
pub fn arrived(t: *Txn, io: std.Io, info: *const room_key.Info) txn.Error!void {
    const what: What = .{ .room_key = .{ .room = info.room, .session_id = info.session_id } };
    const asked = try t.get(Out, .gossip, try what.key(t)) orelse return;
    if (info.first_index <= asked.index) try stopAsking(t, io, what);
}

/// Whether what `m` carries may be believed because of who sent it.
fn fromOurs(t: *Txn, m: *const olm_channel.Content) txn.Error!bool {
    // Only a device the server lists now: one that logged out has no say.
    if (m.device) |*d| if (d.key.len != 0) return mayShare(t, &d.record);
    try todo.remind(t, .dirty, t.m.user_id);
    return false;
}

/// `m.forwarded_room_key`, over Olm.
pub fn forwardedKey(t: *Txn, arena: Allocator, io: std.Io, sender: []const u8, m: *const olm_channel.Content) txn.Error!union(enum) { ok: room_key.Info, refused: ToDevice.Reason } {
    const algorithm = json.string(m.content, "algorithm") orelse return .{ .refused = .malformed };
    if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1)) return .{ .refused = .unsupported_algorithm };
    const room = json.string(m.content, "room_id") orelse return .{ .refused = .malformed };
    const session_id = json.string(m.content, "session_id") orelse return .{ .refused = .malformed };
    const what: What = .{ .room_key = .{ .room = room, .session_id = session_id } };
    if (!std.mem.eql(u8, sender, t.m.user_id) or try t.getBytes(.gossip, try what.key(t)) == null) return .{ .refused = .not_requested };
    if (!try fromOurs(t, m)) return .{ .refused = .unverified_device };
    const info = try room_key.receiveForwarded(t, arena, m.content) orelse return .{ .refused = .malformed };
    try arrived(t, io, &info);
    return .{ .ok = info };
}

/// `m.secret.send`, over Olm.
pub fn secretSent(t: *Txn, arena: Allocator, io: std.Io, sender: []const u8, m: *const olm_channel.Content) txn.Error!union(enum) { ok: []const u8, refused: ToDevice.Reason } {
    const id = json.string(m.content, "request_id") orelse return .{ .refused = .malformed };
    const value = json.string(m.content, "secret") orelse return .{ .refused = .malformed };
    const name = (if (std.mem.eql(u8, sender, t.m.user_id)) try askedAs(t, id) else null) orelse return .{ .refused = .not_requested };
    if (!try fromOurs(t, m)) return .{ .refused = .unverified_device };
    const keys = try t.arena().create(cross_signing.PrivateKeys);
    keys.* = .{};
    if (crossSigningSeed(keys, name)) |seed| {
        seed.* = (try decodeKey(t.arena(), value) orelse return .{ .refused = .wrong_secret }).*;
        cross_signing.import(t, io, keys) catch |err| return switch (err) {
            error.WrongKeys, error.OwnIdentityUnknown => .{ .refused = .wrong_secret },
            else => |e| e,
        };
    } else {
        if (value.len > max_secret_length) return .{ .refused = .too_large };
        // The only other one we ask for is `backup_secret`.
        if (!try backup.opens(t, value)) return .{ .refused = .wrong_secret };
        try t.putBytes(.secrets, name, value);
    }
    try stopAsking(t, io, .{ .secret = name });
    return .{ .ok = try arena.dupe(u8, name) };
}

/// The secret we asked for in the request `id`.
fn askedAs(t: *Txn, id: []const u8) txn.Error!?[]const u8 {
    for (try t.scan(.gossip, try t.key(&.{"secret"}))) |e| {
        const r = try record.decode(Out, t.arena(), e.value);
        if (std.mem.eql(u8, r.id, id)) return try store.part(e.key, 1);
    }
    return null;
}

/// A private key as these messages carry it. `a` has to wipe.
pub fn encodeKey(a: Allocator, key: *const [32]u8) Allocator.Error![]const u8 {
    return b64.encode(try a.alloc(u8, b64.encodedLen(key.len)), key);
}

pub fn decodeKey(a: Allocator, text: []const u8) Allocator.Error!?*const [32]u8 {
    if ((b64.decodedLen(text) catch return null) != 32) return null;
    const out = try a.create([32]u8);
    _ = b64.decode(out, text) catch return null;
    return out;
}

// ---- secrets ----

pub const backup_secret = "m.megolm_backup.v1";
pub const cross_signing_secrets = [3][]const u8{ "m.cross_signing.master", "m.cross_signing.self_signing", "m.cross_signing.user_signing" };

fn crossSigningSeed(k: *cross_signing.PrivateKeys, name: []const u8) ?*?[32]u8 {
    for (cross_signing_secrets, [_]*?[32]u8{ &k.master, &k.self_signing, &k.user_signing }) |n, seed|
        if (std.mem.eql(u8, n, name)) return seed;
    return null;
}

/// Ask for the private cross-signing keys and the backup key, as far as they are missing.
pub fn askMissing(t: *Txn, io: std.Io, now_ms: i64, again: bool) txn.Error!void {
    for (cross_signing_secrets) |name|
        if (try secret(t, name) == null) try ask(t, io, now_ms, .{ .secret = name }, 0, again);
    if (try backup.keyMissing(t)) try ask(t, io, now_ms, .{ .secret = backup_secret }, 0, again);
}

/// The text `m.secret.send` carries.
pub fn secret(t: *Txn, name: []const u8) txn.Error!?[]const u8 {
    const keys = try t.arena().create(cross_signing.PrivateKeys);
    const seed = crossSigningSeed(keys, name) orelse return t.getBytes(.secrets, name);
    try cross_signing.@"export"(t, keys);
    return try encodeKey(t.arena(), &(seed.* orelse return null));
}

pub const SetSecretError = txn.Error || error{
    /// Cross-signing keys (they have their own calls), a name that is empty or
    /// too long, or a value that is too long or not UTF-8.
    InvalidSecret,
};

pub fn setSecret(t: *Txn, io: std.Io, name: []const u8, value: ?[]const u8) SetSecretError!void {
    var none: cross_signing.PrivateKeys = .{};
    if (name.len == 0 or name.len > max_name_length or crossSigningSeed(&none, name) != null) return error.InvalidSecret;
    const v = value orelse return t.delete(.secrets, name);
    if (v.len > max_secret_length or !std.unicode.utf8ValidateSlice(v)) return error.InvalidSecret;
    try t.putBytes(.secrets, name, v);
    try stopAsking(t, io, .{ .secret = name });
}

// ---- what others ask for ----

/// How many requests wait, counted once in a step.
pub const Waiting = struct {
    all: usize = 0,
    by_device: keyedhash.StringArrayMap(usize) = .empty,

    fn of(t: *Txn) txn.Error!*Waiting {
        if (t.waiting_requests) |*w| return w;
        var w: Waiting = .{};
        for (try t.scan(.gossip, try t.key(&.{"in"}))) |e| try w.add(t, try store.part(e.key, 1));
        t.waiting_requests = w;
        return &t.waiting_requests.?;
    }

    fn add(w: *Waiting, t: *Txn, device: []const u8) Allocator.Error!void {
        const kept = t.kept.allocator();
        if (!w.by_device.contains(device)) try w.by_device.put(kept, try kept.dupe(u8, device), 0);
        w.by_device.getPtr(device).?.* += 1;
        w.all += 1;
    }
};

/// False if too many wait.
fn keepWaiting(t: *Txn, key: []const u8, device: []const u8, r: In) txn.Error!bool {
    const w = try Waiting.of(t);
    if (w.all >= max_waiting or (w.by_device.get(device) orelse 0) >= max_waiting_per_device) return false;
    try w.add(t, device);
    try t.put(.gossip, key, r);
    return true;
}

fn stopWaiting(t: *Txn, key: []const u8, device: []const u8) txn.Error!void {
    try t.delete(.gossip, key);
    if (t.waiting_requests) |*w| {
        w.all -= 1;
        w.by_device.getPtr(device).?.* -= 1;
    }
}

/// `m.room_key_request` or `m.secret.request`, which are not encrypted: who sent it
/// is the server's word. It decides nothing, because the answer is
/// encrypted for a device we know ourselves. Null: not a request of another device of ours.
pub fn requested(t: *Txn, arena: Allocator, io: std.Io, sender: []const u8, event_type: []const u8, content: Value) txn.Error!?Asked {
    const for_key = std.mem.eql(u8, event_type, "m.room_key_request");
    if (!for_key and !std.mem.eql(u8, event_type, "m.secret.request")) return null;
    if (!std.mem.eql(u8, sender, t.m.user_id)) return null;
    const device = json.string(content, "requesting_device_id") orelse return null;
    const id = json.string(content, "request_id") orelse return null;
    const action = json.string(content, "action") orelse return null;
    if (device.len > matrix_json.ids.max_id_length or id.len > max_request_id_length or std.mem.eql(u8, device, t.m.device_id)) return null;
    const key = try t.key(&.{ "in", device, id });
    const known = try t.getBytes(.gossip, key) != null;
    if (std.mem.eql(u8, action, "request_cancellation")) {
        if (known) try stopWaiting(t, key, device);
        return null;
    }
    if (!std.mem.eql(u8, action, "request")) return null;
    const wanted: In = if (for_key) blk: {
        const body = json.get(content, "body") orelse return null;
        const algorithm = json.string(body, "algorithm") orelse return null;
        const room = json.string(body, "room_id") orelse return null;
        const session_id = json.string(body, "session_id") orelse return null;
        if (!std.mem.eql(u8, algorithm, account.algorithms.megolm_v1) or !room_key.validNames(room, session_id)) return null;
        break :blk .{ .room = room, .name = session_id };
    } else blk: {
        const name = json.string(content, "name") orelse return null;
        if (name.len > max_name_length) return null;
        break :blk .{ .room = null, .name = name };
    };
    const what = wanted.what();
    var answer = try serve(t, io, device, id, what);
    if (answer == .waiting or answer == .unverified_device) {
        if (known) try t.put(.gossip, key, wanted) else if (!try keepWaiting(t, key, device, wanted)) answer = .too_many;
    } else if (known) try stopWaiting(t, key, device);
    return .{ .device = try arena.dupe(u8, device), .what = try what.clone(arena), .answer = answer };
}

/// Something changed that a request may have waited for. `listed`: the server has
/// just said which devices our user has, so one that is unknown does not exist.
pub fn serveWaiting(t: *Txn, io: std.Io, listed: bool) txn.Error!void {
    for (try t.scan(.gossip, try t.key(&.{"in"}))) |e| {
        const device = try store.part(e.key, 1);
        const gone = listed and try t.getBytes(.devices, try t.key(&.{ t.m.user_id, device })) == null;
        const r = try record.decode(In, t.arena(), e.value);
        if (gone or switch (try serve(t, io, device, try store.part(e.key, 2), r.what())) {
            .waiting, .unverified_device => false,
            else => true,
        }) try stopWaiting(t, e.key, device);
    }
}

/// `id`: of the device's request.
fn serve(t: *Txn, io: std.Io, name: []const u8, id: []const u8, what: What) txn.Error!Asked.Answer {
    switch (what) {
        .room_key => if (!t.m.answer_key_requests) return .switched_off,
        .secret => if (!t.m.answer_secret_requests) return .switched_off,
    }
    const key = try t.key(&.{ t.m.user_id, name });
    const r = try t.get(DeviceRecord, .devices, key) orelse {
        // Not an answer that is on its way: it may be older than the device.
        try todo.remind(t, .dirty, t.m.user_id);
        return .waiting;
    };
    if (r.trust == .blacklisted) return .blacklisted;
    if (!try mayShare(t, &r)) return .unverified_device;
    const event_type, const content = switch (what) {
        .room_key => |k| .{ "m.forwarded_room_key", try room_key.forward(t, k.room, k.session_id) orelse return .missing },
        .secret => |s| .{ "m.secret.send", try json.build(t.arena(), .{
            .request_id = id,
            .secret = if (std.mem.eql(u8, s, backup_secret) and try backup.keyMissing(t)) return .missing else try secret(t, s) orelse return .missing,
        }) },
    };
    const encrypted = (olm_channel.encrypt(t, t.m.user_id, &r, event_type, content) catch |err| switch (err) {
        error.TooLarge => unreachable, // `max_secret_length`
        else => |e| return e,
    }) orelse {
        if (!r.olm or r.curve25519 == null) return .missing;
        if (try t.getBytes(.claims, key) == null) try todo.mark(t, .claims, key, false);
        return .waiting;
    };
    _ = try outbox.addOne(t, io, "m.room.encrypted", t.m.user_id, name, encrypted);
    return .sent;
}

/// Whether our verified identity signed the device. What the user said of it on
/// this device alone (`setLocalTrust`) is not enough for what cannot be taken back,
/// but enough to prevent it.
fn mayShare(t: *Txn, r: *const DeviceRecord) txn.Error!bool {
    return r.trust != .blacklisted and try users.trustOf(t, t.m.user_id, r, .cross_signing) == .verified;
}
