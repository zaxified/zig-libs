// SPDX-License-Identifier: MIT

//! The room keys a member gives to somebody before inviting them (Matrix
//! specification, "Sharing keys between users"): a file in the media repository,
//! encrypted as an attachment, and an `m.room_key_bundle` over Olm that says where it
//! is and how to open it. The caller uploads and downloads the file.
//!
//! Anybody can send us such a message. What it says is kept, and nothing is done
//! with it before our user has accepted an invitation of its sender.

const std = @import("std");
const keyedhash = @import("keyedhash");
const matrix_json = @import("matrix-json");
const attachment = @import("attachment.zig");
const backup = @import("backup.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const olm_channel = @import("olm_channel.zig");
const outbox = @import("outbox.zig");
const public = @import("public.zig");
const record = @import("record.zig");
const room_key = @import("room_key.zig");
const share = @import("share.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;

pub const event_type = "m.room_key_bundle";
/// What it was called before the specification had it.
const unstable_type = "io.element.msc4268.room_key_bundle";

pub fn isType(name: []const u8) bool {
    return std.mem.eql(u8, name, event_type) or std.mem.eql(u8, name, unstable_type);
}

/// Bundles that are remembered of one sender, and of all. The oldest gives way.
pub const max_per_sender = 16;
pub const max_remembered = 512;
/// How long after it was accepted an invitation lets a bundle in.
pub const expected_for_ms = 24 * 60 * 60 * 1000;
const max_url_length = 1024;

// ---- giving ----

pub const Made = struct {
    /// To be uploaded, as `application/octet-stream`.
    data: []const u8,
    /// Sessions whose keys are in it.
    keys: usize,
    /// Sessions it only names: their makers do not let people who come later have them.
    withheld: usize,
};

pub const MakeError = txn.Error || std.Io.RandomSecureError || error{ InvalidRoomId, InvalidUserId };

/// Null if there is nothing to give.
pub fn make(t: *Txn, arena: Allocator, io: std.Io, room: []const u8, user: []const u8, file: *attachment.File) MakeError!?Made {
    try checkNames(t, room, user);
    const kept = t.kept.allocator();
    var sessions: keyedhash.StringArrayMap(void) = .empty;
    for ([_]store.Table{ .inbound, .withheld }) |table| for (try t.scan(table, try t.key(&.{room}))) |e| {
        const entry = try sessions.getOrPut(kept, try store.part(e.key, 1));
        if (!entry.found_existing) entry.key_ptr.* = try kept.dupe(u8, entry.key_ptr.*);
    };
    var out: Made = .{ .data = "", .keys = 0, .withheld = 0 };
    var text: std.ArrayList(u8) = .empty;
    var withheld: std.ArrayList(u8) = .empty;
    try text.appendSlice(kept, "{\"room_keys\":[");
    for (sessions.keys()) |id| {
        t.nextEvent();
        const list, const n, const v = switch (try room_key.forBundle(t, room, id) orelse continue) {
            .key => |v| .{ &text, &out.keys, v },
            .withheld => |v| .{ &withheld, &out.withheld, v },
        };
        if (n.* != 0) try list.append(kept, ',');
        n.* += 1;
        try list.appendSlice(kept, try json.text(t.arena(), v));
    }
    if (out.keys + out.withheld == 0) return null;
    try text.appendSlice(kept, "],\"withheld\":[");
    try text.appendSlice(kept, withheld.items);
    try text.appendSlice(kept, "]}");
    // Nobody tells us of new devices of people we share no room with.
    try users.track(t, &.{user});
    try todo.mark(t, .dirty, user, false);
    try attachment.encrypt(file, io, text.items);
    errdefer file.wipe();
    out.data = try arena.dupe(u8, text.items);
    return out;
}

fn checkNames(t: *Txn, room: []const u8, user: []const u8) error{ InvalidRoomId, InvalidUserId }!void {
    _ = matrix_json.RoomId.parse(room) catch return error.InvalidRoomId;
    _ = matrix_json.UserId.parse(user) catch return error.InvalidUserId;
    if (std.mem.eql(u8, user, t.m.user_id)) return error.InvalidUserId;
}

pub const Options = struct {
    /// Only to devices of a user we verified.
    only_verified: bool = false,
};

pub const Shared = struct {
    state: State,
    /// Why the state is `blocked`.
    blocked: ?share.Blocked = null,
    /// How many devices get it.
    devices: usize = 0,
    /// Devices that do not: the specification gives them only to those their owner signed.
    left_out: []const share.LeftOut = &.{},

    pub const State = enum {
        /// The messages are in `outgoing`. Send them, then invite the user.
        queued,
        /// Send what `outgoing` returns, report the answers, and call again.
        send_outgoing,
        /// The user has to decide first. Nothing was sent.
        blocked,
    };
};

pub const ShareError = txn.Error || error{
    InvalidRoomId,
    /// Or our own.
    InvalidUserId,
    /// `url` is not the `mxc:` address of a file.
    InvalidMxcUri,
};

/// Tell the devices of `user` where the bundle is.
pub fn give(t: *Txn, arena: Allocator, io: std.Io, room: []const u8, user: []const u8, url: []const u8, file: *const attachment.File, options: Options) ShareError!Shared {
    const a = t.arena();
    try checkNames(t, room, user);
    if (url.len > max_url_length) return error.InvalidMxcUri;
    _ = try matrix_json.MxcUri.parse(url);
    try users.track(t, &.{user});
    if (try stillAsking(t, user)) return .{ .state = .send_outgoing };
    const owner = try users.identityOf(t, user);
    if (owner) |o| if (o.pin_violation or o.verification_violation) return .{ .state = .blocked, .blocked = .{
        .user = try arena.dupe(u8, user),
        .why = if (o.verification_violation) .verification_lost else .identity_changed,
    } };

    var left_out: std.ArrayList(share.LeftOut) = .empty;
    const Device = struct { id: []const u8, record: identity.DeviceRecord };
    var to: std.ArrayList(Device) = .empty;
    var claiming = false;
    const entries = try t.scan(.devices, try t.key(&.{user}));
    for (entries) |e| {
        const d: Device = .{ .id = try store.part(e.key, 1), .record = try record.decode(identity.DeviceRecord, a, e.value) };
        const why: share.LeftOut.Reason = blk: {
            if (d.record.trust == .blacklisted) break :blk .blacklisted;
            // Whatever `setLocalTrust` says: a whole history is at stake.
            if (!d.record.cross_signed or (options.only_verified and !owner.?.verified)) break :blk .unverified;
            switch (try olm_channel.reach(t, user, e.key, &d.record)) {
                .session => {
                    try to.append(a, d);
                    continue;
                },
                .claiming => {
                    claiming = true;
                    continue;
                },
                .none => break :blk .no_session,
            }
        };
        try left_out.append(arena, .{ .user = try arena.dupe(u8, user), .device = try arena.dupe(u8, d.id), .why = why });
    }
    if (entries.len == 0) try left_out.append(arena, .{ .user = try arena.dupe(u8, user), .device = null, .why = .unknown_devices });
    if (claiming) return .{ .state = .send_outgoing };

    const content = try json.build(a, .{ .room_id = room, .file = try file.content(a, url) });
    var rest = to.items;
    while (rest.len != 0) {
        const batch = rest[0..@min(share.max_per_request, rest.len)];
        rest = rest[batch.len..];
        var messages: std.json.ObjectMap = .empty;
        for (batch) |d| try json.putNested(a, &messages, user, d.id, (olm_channel.encrypt(t, user, &d.record, event_type, content) catch |err| switch (err) {
            error.TooLarge => unreachable, // two names and a URL
            else => |e| return e,
        }).?); // `reach` found a session
        _ = try outbox.add(t, io, "m.room.encrypted", .{ .object = messages }, null);
    }
    if (to.items.len != 0) try share.givenInBundle(t, room, user);
    return .{ .state = .queued, .devices = to.items.len, .left_out = left_out.items };
}

/// The server has not answered yet who the devices of `user` are.
fn stillAsking(t: *Txn, user: []const u8) txn.Error!bool {
    return if (try t.get(todo.Todo, .dirty, user)) |d| d.failures == 0 else false;
}

// ---- getting ----

/// Table `key_bundles`: `room, sender`.
pub const Record = struct {
    pub const version = 1;
    /// Private.
    key: [32]u8,
    iv: [16]u8,
    sha256: [32]u8,
    url: []const u8,
    /// The device that sent it.
    sender_key: [32]u8,
    sender_ed25519: [32]u8,
    /// The master key of the sender, if its owner had signed the device when this came.
    signed_by: ?[32]u8,
    received_ms: i64,
};

/// Table `key_bundles`: `room, ""`.
pub const Expected = struct {
    pub const version = 1;
    inviter: []const u8,
    since_ms: i64,

    fn over(e: Expected, now_ms: i64) bool {
        return now_ms < e.since_ms or now_ms -| e.since_ms > expected_for_ms;
    }
};

/// What is in the table, without the secrets. Read once in a step.
pub const Known = struct {
    bundles: std.ArrayList(Head) = .empty,
    expected: std.ArrayList(Invitation) = .empty,

    const Head = struct {
        room: []const u8,
        sender: []const u8,
        received_ms: i64,
        /// The sender is followed, or had signed the device.
        known: bool,

        fn goesBefore(h: *const Head, other: *const Head) bool {
            return if (h.known != other.known) !h.known else h.received_ms < other.received_ms;
        }
    };
    const Invitation = struct { room: []const u8, record: Expected };

    fn isExpected(k: *const Known, h: *const Head) bool {
        for (k.expected.items) |e| if (std.mem.eql(u8, e.room, h.room) and std.mem.eql(u8, e.record.inviter, h.sender)) return true;
        return false;
    }
};

fn known(t: *Txn) txn.Error!*Known {
    if (t.key_bundles == null) {
        const kept = t.kept.allocator();
        var out: Known = .{};
        for (try t.scan(.key_bundles, "")) |e| {
            const room = try kept.dupe(u8, try store.part(e.key, 0));
            const sender = try store.part(e.key, 1);
            if (sender.len == 0) {
                const x = try record.decode(Expected, t.arena(), e.value);
                try out.expected.append(kept, .{ .room = room, .record = .{ .inviter = try kept.dupe(u8, x.inviter), .since_ms = x.since_ms } });
            } else {
                const r = try record.decode(Record, t.arena(), e.value);
                try out.bundles.append(kept, .{
                    .room = room,
                    .sender = try kept.dupe(u8, sender),
                    .received_ms = r.received_ms,
                    .known = r.signed_by != null or try users.isTracked(t, sender),
                });
            }
        }
        t.key_bundles = out;
    }
    return &t.key_bundles.?;
}

/// A member says where the keys of a room are.
pub const Arrived = struct { room: []const u8, sender: []const u8 };

/// `m.room_key_bundle`, over Olm. Null if it is not one.
pub fn received(t: *Txn, arena: Allocator, now_ms: i64, sender: []const u8, sender_key: *const [32]u8, m: *const olm_channel.Content) txn.Error!?Arrived {
    const a = t.arena();
    const room = json.string(m.content, "room_id") orelse return null;
    _ = matrix_json.RoomId.parse(room) catch return null;
    const content = json.object(m.content, "file") orelse return null;
    const url = json.string(content, "url") orelse return null;
    if (url.len > max_url_length) return null;
    _ = matrix_json.MxcUri.parse(url) catch return null;
    const file = try a.create(attachment.File);
    attachment.File.parse(file, content) catch return null;
    const signed = @backingInt(try users.trustOf(t, sender, if (m.device) |*d| &d.record else null, .cross_signing)) >= @backingInt(identity.Trust.unverified_user);

    const is_known = signed or try users.isTracked(t, sender);

    const k = try known(t);
    for (k.bundles.items) |*h| {
        if (!std.mem.eql(u8, h.room, room) or !std.mem.eql(u8, h.sender, sender)) continue;
        h.received_ms = now_ms; // a newer one
        h.known = is_known;
        break;
    } else {
        try makePlace(t, k, sender);
        const kept = t.kept.allocator();
        try k.bundles.append(kept, .{ .room = try kept.dupe(u8, room), .sender = try kept.dupe(u8, sender), .received_ms = now_ms, .known = is_known });
    }
    try t.put(.key_bundles, try t.key(&.{ room, sender }), Record{
        .key = file.key,
        .iv = file.iv,
        .sha256 = file.sha256,
        .url = url,
        .sender_key = sender_key.*,
        .sender_ed25519 = m.signing_key,
        .signed_by = if (signed) (try users.identityOf(t, sender)).?.master_key else null,
        .received_ms = now_ms,
    });
    return .{ .room = try arena.dupe(u8, room), .sender = try arena.dupe(u8, sender) };
}

/// One more of `sender` fits. Those our user waits for stay, and those of strangers go
/// first: anybody can send us one, and our user may not have seen the invitation yet.
fn makePlace(t: *Txn, k: *Known, sender: []const u8) txn.Error!void {
    var of_sender: usize = 0;
    var first: ?usize = null;
    var first_of_sender: ?usize = null;
    const all = k.bundles.items;
    for (all, 0..) |*h, i| {
        const theirs = std.mem.eql(u8, h.sender, sender);
        of_sender += @intFromBool(theirs);
        if (k.isExpected(h)) continue;
        if (first == null or h.goesBefore(&all[first.?])) first = i;
        if (theirs and (first_of_sender == null or h.goesBefore(&all[first_of_sender.?]))) first_of_sender = i;
    }
    const gone = (if (of_sender >= max_per_sender) first_of_sender else if (all.len >= max_remembered) first else null) orelse return;
    const h = k.bundles.swapRemove(gone);
    try t.delete(.key_bundles, try t.key(&.{ h.room, h.sender }));
}

pub const ExpectError = txn.Error || error{ InvalidRoomId, InvalidUserId };

pub fn expect(t: *Txn, now_ms: i64, room: []const u8, inviter: []const u8) ExpectError!void {
    try checkNames(t, room, inviter);
    for ((try known(t)).expected.items) |e| if (e.record.over(now_ms)) try t.delete(.key_bundles, try t.key(&.{ e.room, "" }));
    try t.put(.key_bundles, try t.key(&.{ room, "" }), Expected{ .inviter = inviter, .since_ms = now_ms });
    t.key_bundles = null;
    // Whose devices they are has to be known now.
    try users.track(t, &.{inviter});
    try todo.mark(t, .dirty, inviter, false);
}

/// A bundle our user's acceptance of an invitation lets in.
pub const Waiting = struct {
    room: []const u8,
    sender: []const u8,
    /// `mxc:`
    url: []const u8,
    state: State,

    pub const State = enum {
        /// Download it, then `importKeyBundle`.
        ready,
        /// Whose device sent it is not known yet. Send what `outgoing` returns first.
        send_outgoing,
        /// The sender did not sign the device that sent it, or has another identity than
        /// the one seen first (`pin`) or verified (`withdrawVerification`).
        untrusted,
    };
};

fn stateOf(t: *Txn, sender: []const u8, r: *const Record) txn.Error!Waiting.State {
    if (try users.identityOf(t, sender)) |now| if (!now.pin_violation and !now.verification_violation) {
        // A device that logged out since then was still the sender's when it wrote.
        if (r.signed_by) |key| if (std.mem.eql(u8, &key, &now.master_key)) return .ready;
        if (try users.deviceByKeys(t, sender, &r.sender_key, &r.sender_ed25519)) |d| if (d.record.cross_signed) return .ready;
    };
    return if (try stillAsking(t, sender)) .send_outgoing else .untrusted;
}

pub fn waiting(t: *Txn, arena: Allocator, now_ms: i64) txn.Error![]const Waiting {
    var out: std.ArrayList(Waiting) = .empty;
    for ((try known(t)).expected.items) |e| {
        const sender = e.record.inviter;
        if (e.record.over(now_ms)) continue;
        const r = try t.get(Record, .key_bundles, try t.key(&.{ e.room, sender })) orelse continue;
        try out.append(arena, .{
            .room = try arena.dupe(u8, e.room),
            .sender = try arena.dupe(u8, sender),
            .url = try arena.dupe(u8, r.url),
            .state = try stateOf(t, sender, &r),
        });
    }
    return out.items;
}

pub const ImportError = txn.Error || error{
    /// No invitation to this room was accepted within a day, or its sender has sent no bundle.
    NoKeyBundle,
    /// `KeyBundle.state` is not `ready`.
    UntrustedSender,
    /// Not the file that was shared. If a newer one came meanwhile, `keyBundles` has its address.
    WrongHash,
    /// The file is no bundle. `forgetKeyBundle` then.
    MalformedKeyBundle,
};

pub fn import(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, data: []const u8) ImportError!backup.Imported {
    const kept = t.kept.allocator();
    const expected = try t.get(Expected, .key_bundles, try t.key(&.{ room, "" })) orelse return error.NoKeyBundle;
    if (expected.over(now_ms)) return error.NoKeyBundle;
    const giver = try kept.dupe(u8, expected.inviter);
    const r = try t.get(Record, .key_bundles, try t.key(&.{ room, giver })) orelse return error.NoKeyBundle;
    if (try stateOf(t, giver, &r) != .ready) return error.UntrustedSender;
    const text = try kept.dupe(u8, data);
    const file = try t.arena().create(attachment.File);
    file.* = .{ .key = r.key, .iv = r.iv, .sha256 = r.sha256 };
    try attachment.decrypt(file, text);
    const bundle = matrix_json.parse(kept, public.text(&t.kept, text), .{}) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.MalformedKeyBundle,
    };
    const keys = json.get(bundle, "room_keys") orelse return error.MalformedKeyBundle;
    if (keys != .array) return error.MalformedKeyBundle;
    try forget(t, room);
    var out: backup.Imported.Builder = .{ .arena = arena, .io = io };
    for (keys.array.items) |v| {
        defer t.nextEvent();
        const id = json.string(v, "session_id") orelse "";
        const here = std.mem.eql(u8, json.string(v, "room_id") orelse "", room);
        try out.add(t, if (here) try room_key.receiveExported(t, arena, room, id, v, .bundle, giver) else null);
    }
    if (json.get(bundle, "withheld")) |list| if (list == .array) for (list.array.items) |v| {
        defer t.nextEvent();
        _ = try room_key.withheldInBundle(t, giver, room, v);
    };
    return out.done();
}

/// Wait no longer for the keys of `room`.
pub fn forget(t: *Txn, room: []const u8) txn.Error!void {
    const key = try t.key(&.{ room, "" });
    const e = try t.get(Expected, .key_bundles, key) orelse return;
    try t.delete(.key_bundles, key);
    try t.delete(.key_bundles, try t.key(&.{ room, e.inviter }));
    t.key_bundles = null;
}
