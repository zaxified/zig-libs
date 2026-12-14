// SPDX-License-Identifier: MIT

//! Whose devices this machine follows, the `/keys/query` requests that keep the
//! list current, and what their answers may change.

const std = @import("std");
const matrix_json = @import("matrix-json");
const account = @import("account.zig");
const cross_signing = @import("cross_signing.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const olm_channel = @import("olm_channel.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Machine = machine.Machine;
const Txn = txn.Txn;
const DeviceRecord = identity.DeviceRecord;
const IdentityRecord = identity.IdentityRecord;

/// A user with more devices keeps the old list. Each costs a signature check.
pub const max_devices = 5000;
const Tracked = struct {
    pub const version = 1;
};

/// Follow `users` from now on. Those already followed stay as they are; what is
/// not a user id is left out.
pub fn track(t: *Txn, users: []const []const u8) txn.Error!void {
    for (users) |user| {
        _ = matrix_json.UserId.parse(user) catch continue;
        if (try isTracked(t, user)) continue;
        try t.put(.users, user, Tracked{});
        try todo.mark(t, .dirty, user, false);
    }
}

pub fn isTracked(t: *Txn, user: []const u8) txn.Error!bool {
    return try t.getBytes(.users, user) != null;
}

/// `device_lists` of a sync response. Users who left are no longer followed;
/// what is known of them stays, so a changed identity is noticed on return.
pub fn listsChanged(t: *Txn, changed: []const []const u8, left: []const []const u8) txn.Error!void {
    for (changed) |user| if (try isTracked(t, user)) try todo.mark(t, .dirty, user, false);
    for (left) |user| {
        if (std.mem.eql(u8, user, t.m.user_id) or !try isTracked(t, user)) continue;
        try t.delete(.users, user);
        try t.delete(.dirty, user);
    }
}

/// The `/keys/query` of `p`.
pub fn query(arena: Allocator, p: *const todo.Pending) Allocator.Error!request.Request {
    var wanted: std.json.ObjectMap = .empty;
    for (p.items) |u| try wanted.put(arena, try arena.dupe(u8, u.key), .{ .array = .init(arena) });
    return request.keysQuery(p.id, try json.build(arena, .{ .device_keys = Value{ .object = wanted } }));
}

/// What an answer changed.
pub const Outcome = struct {
    arena: Allocator,
    changed: std.ArrayList([]const u8) = .empty,
    refused: std.ArrayList(machine.Refused) = .empty,
    /// Our new cross-signing keys are our user's identity now.
    new_own_keys: bool = false,
    /// The server listed our user's devices.
    own_listed: bool = false,

    pub fn refuse(o: *Outcome, user: []const u8, name: []const u8, why: identity.Refusal) Allocator.Error!void {
        try o.refused.append(o.arena, .{ .user = try o.arena.dupe(u8, user), .key = try o.arena.dupe(u8, name), .why = why });
    }
};

/// The answer to `p`. Only users it asked about are looked at.
pub fn answered(t: *Txn, now_ms: i64, p: *const todo.Pending, response: Value, out: *Outcome) (txn.Error || error{MalformedResponse})!void {
    if (response != .object) return error.MalformedResponse;
    // Our own first: whether the others are verified depends on it.
    for ([_]bool{ true, false }) |ours| for (p.items) |asked| {
        if (std.mem.eql(u8, asked.key, t.m.user_id) != ours) continue;
        // Asked before something changed, maybe by ourselves: the answer could
        // bring the identity back that our user has just replaced.
        if (ours) if (try t.get(todo.Todo, .dirty, asked.key)) |d| if (d.since != asked.since) continue;
        try todo.answered(t, now_ms, .dirty, asked, try answerFor(t, now_ms, asked.key, response, out));
    };
}

/// False if the server had nothing usable for `user`.
fn answerFor(t: *Txn, now_ms: i64, user: []const u8, response: Value, out: *Outcome) txn.Error!bool {
    const listed = json.object(json.get(response, "device_keys") orelse return false, user) orelse return false;
    if (listed.object.count() > max_devices) {
        try out.refuse(user, "", .too_many_devices);
        return false;
    }
    var changed = try updateIdentity(t, user, response, out);
    if (try updateDevices(t, now_ms, user, listed, out)) changed = true;
    if (changed) try out.changed.append(out.arena, try out.arena.dupe(u8, user));
    if (std.mem.eql(u8, user, t.m.user_id)) {
        out.own_listed = true;
        try cross_signing.settle(t, json.get(json.get(response, "master_keys") orelse .null, user));
    }
    return true;
}

/// Take the cross-signing keys `response` lists for `user`.
pub fn updateIdentity(t: *Txn, user: []const u8, response: Value, out: *Outcome) txn.Error!bool {
    const a = t.arena();
    const ours = std.mem.eql(u8, user, t.m.user_id);
    const listed_master = json.get(json.get(response, "master_keys") orelse return false, user) orelse return false;
    const master = switch (try identity.checkCrossSigningKey(a, user, .master, listed_master, null)) {
        .ok => |k| k,
        .refused => |why| return refuse(out, user, "master", why),
    };
    const listed_self = json.get(json.get(response, "self_signing_keys") orelse .null, user) orelse .null;
    const self_signing = switch (try identity.checkCrossSigningKey(a, user, .self_signing, listed_self, &master.key)) {
        .ok => |k| k,
        .refused => |why| return refuse(out, user, "self_signing", why),
    };
    const user_signing: ?identity.CrossSigningKey = if (!ours) null else blk: {
        const listed = json.get(json.get(response, "user_signing_keys") orelse .null, user) orelse .null;
        break :blk switch (try identity.checkCrossSigningKey(a, user, .user_signing, listed, &master.key)) {
            .ok => |k| k,
            .refused => |why| return refuse(out, user, "user_signing", why),
        };
    };

    if (ours and try cross_signing.shown(t, &master.key)) out.new_own_keys = true;
    const old = try t.get(IdentityRecord, .identities, user);
    if (old) |o| if (std.mem.eql(u8, o.master, master.text) and std.mem.eql(u8, o.self_signing, self_signing.text) and
        (user_signing == null or std.mem.eql(u8, o.user_signing orelse "", user_signing.?.text))) return false;
    var new: IdentityRecord = .{
        .master = master.text,
        .self_signing = self_signing.text,
        .user_signing = if (user_signing) |k| k.text else null,
        .master_key = master.key,
        .self_signing_key = self_signing.key,
        .user_signing_key = if (user_signing) |k| k.key else null,
        .pinned = if (old) |o| (if (ours) master.key else o.pinned) else master.key,
        .signed_by_us = false,
        .previously_verified = if (old) |o| o.previously_verified else false,
        .own_verified = false,
    };
    if (ours) {
        // Another master key: whatever verified the old one says nothing of it.
        if (old) |o| new.own_verified = o.own_verified and std.mem.eql(u8, &o.master_key, &master.key);
        if (try cross_signing.holds(t, &master.key)) new.own_verified = true;
        if (new.own_verified) new.previously_verified = true;
        try t.put(.identities, user, new);
        if (old == null or !std.meta.eql(old.?.user_signing_key, new.user_signing_key) or old.?.own_verified != new.own_verified)
            try ownKeysChanged(t);
    } else {
        try vouch(t, &new, master.value, try ownIdentity(t));
        try t.put(.identities, user, new);
    }
    const same_signer = if (old) |o| std.mem.eql(u8, &o.self_signing_key, &self_signing.key) else false;
    if (!same_signer) try resignDevices(t, user, self_signing.key);
    return true;
}

fn refuse(out: *Outcome, user: []const u8, name: []const u8, why: identity.Refusal) Allocator.Error!bool {
    try out.refuse(user, name, why);
    return false;
}

pub fn ownIdentity(t: *Txn) txn.Error!?IdentityRecord {
    return t.get(IdentityRecord, .identities, t.m.user_id);
}

/// Set what depends on our own keys in `r`, whose master key is `master`.
fn vouch(t: *Txn, r: *IdentityRecord, master: Value, own: ?IdentityRecord) txn.Error!void {
    r.signed_by_us = false;
    const o = own orelse return;
    const usk = o.user_signing_key orelse return;
    r.signed_by_us = try identity.signedBy(t.arena(), master, t.m.user_id, &identity.crossSigningKeyId(&usk), &usk);
    if (r.verified(&o)) r.previously_verified = true;
}

/// The identity our user has now is ours: we hold its private master key, or a
/// verified device of ours said so.
pub fn trustOwnIdentity(t: *Txn) (txn.Error || error{UnknownUser})!void {
    var own = try ownIdentity(t) orelse return error.UnknownUser;
    own.own_verified = true;
    own.previously_verified = true;
    try t.put(.identities, t.m.user_id, own);
    try ownKeysChanged(t);
}

/// Our own user-signing key or our trust in it is another one than before:
/// look at every identity again.
pub fn ownKeysChanged(t: *Txn) txn.Error!void {
    const own = try ownIdentity(t);
    for (try t.scan(.identities, "")) |e| {
        if (std.mem.eql(u8, e.key, t.m.user_id)) continue;
        const old = try record.decode(IdentityRecord, t.arena(), e.value);
        var new = old;
        try vouch(t, &new, try identity.parseStored(t.arena(), old.master), own);
        if (new.signed_by_us != old.signed_by_us or new.previously_verified != old.previously_verified)
            try t.put(.identities, e.key, new);
    }
}

/// Whether `user` signed device keys with the self-signing key stored now.
pub fn crossSignedNow(t: *Txn, user: []const u8, keys: Value) txn.Error!bool {
    const i = try t.get(IdentityRecord, .identities, user) orelse return false;
    return crossSigned(t, user, keys, i.self_signing_key);
}

/// Whether the owner of `keys` signed them with `signer`.
fn crossSigned(t: *Txn, user: []const u8, keys: Value, signer: ?[32]u8) Allocator.Error!bool {
    const key = signer orelse return false;
    return identity.signedBy(t.arena(), keys, user, &identity.crossSigningKeyId(&key), &key);
}

/// `user` has a new self-signing key.
fn resignDevices(t: *Txn, user: []const u8, signer: [32]u8) txn.Error!void {
    for (try t.scan(.devices, try t.key(&.{user}))) |e| {
        var r = try record.decode(DeviceRecord, t.arena(), e.value);
        const now = try crossSigned(t, user, try identity.parseStored(t.arena(), r.keys), signer);
        if (now == r.cross_signed) continue;
        r.cross_signed = now;
        try t.put(.devices, e.key, r);
    }
}

fn updateDevices(t: *Txn, now_ms: i64, user: []const u8, listed: Value, out: *Outcome) txn.Error!bool {
    const a = t.arena();
    const signer = if (try t.get(IdentityRecord, .identities, user)) |i| i.self_signing_key else null;
    var changed = false;
    for (listed.object.keys(), listed.object.values()) |name, v| {
        var new = switch (try identity.checkDevice(a, user, name, v)) {
            .ok => |r| r,
            .refused => |why| {
                try out.refuse(user, name, why);
                continue;
            },
        };
        const k = try t.key(&.{ user, name });
        if (try t.get(DeviceRecord, .devices, k)) |old| {
            if (!std.mem.eql(u8, &old.ed25519, &new.ed25519)) {
                try out.refuse(user, name, .key_changed);
                continue;
            }
            if (std.mem.eql(u8, old.keys, new.keys)) continue;
            new.trust = old.trust;
            new.first_seen_ms = old.first_seen_ms;
            new.new_sessions = old.new_sessions;
        } else {
            new.first_seen_ms = now_ms;
            new.trust = if (try t.get(Decision, .device_trust, try decisionKey(t, user, name, &new.ed25519))) |d| d.trust else .unset;
        }
        if (isThisDevice(t.m, user, name)) {
            const ours = t.m.account.identityKeys();
            if (!std.mem.eql(u8, &ours.ed25519, &new.ed25519) or new.curve25519 == null or
                !std.mem.eql(u8, &ours.curve25519, &new.curve25519.?))
            {
                try out.refuse(user, name, .not_our_keys);
                continue;
            }
            new.trust = .verified;
        }
        new.cross_signed = try crossSigned(t, user, v, signer);
        try t.put(.devices, k, new);
        changed = true;
    }
    var gone: std.ArrayList(DeviceRecord) = .empty;
    for (try t.scan(.devices, try t.key(&.{user}))) |e| {
        const name = try store.part(e.key, 1);
        if (listed.object.contains(name) or isThisDevice(t.m, user, name)) continue;
        try t.delete(.devices, e.key);
        try gone.append(a, try record.decode(DeviceRecord, a, e.value));
        changed = true;
    }
    if (changed) _ = t.listed_devices.swapRemove(user);
    for (gone.items) |*r| try olm_channel.unlisted(t, user, r);
    return changed;
}

pub fn isThisDevice(m: *const Machine, user: []const u8, name: []const u8) bool {
    return std.mem.eql(u8, user, m.user_id) and std.mem.eql(u8, name, m.device_id);
}

pub const Found = struct {
    /// In the table `devices`.
    key: []const u8,
    name: []const u8,
    record: DeviceRecord,
};

/// The public keys of a device in the store.
pub const Listed = struct { name: []const u8, curve25519: [32]u8, ed25519: [32]u8 };

/// The devices of `user` that can do Olm, read once in a step.
fn listedDevices(t: *Txn, user: []const u8) txn.Error![]const Listed {
    if (t.listed_devices.get(user)) |known| return known;
    const kept = t.kept.allocator();
    var out: std.ArrayList(Listed) = .empty;
    for (try t.scan(.devices, try t.key(&.{user}))) |e| {
        const r = try record.decode(DeviceRecord, t.arena(), e.value);
        const curve25519 = r.curve25519 orelse continue;
        try out.append(kept, .{ .name = try kept.dupe(u8, try store.part(e.key, 1)), .curve25519 = curve25519, .ed25519 = r.ed25519 });
    }
    try t.listed_devices.put(kept, try kept.dupe(u8, user), out.items);
    return out.items;
}

/// The device of `user` with these keys.
pub fn deviceByKeys(t: *Txn, user: []const u8, curve25519: *const [32]u8, ed25519: *const [32]u8) txn.Error!?Found {
    for (try listedDevices(t, user)) |*d| if (std.mem.eql(u8, &d.curve25519, curve25519) and std.mem.eql(u8, &d.ed25519, ed25519)) return try found(t, user, d);
    return null;
}

/// The first `limit` devices listed for `user` with this curve25519 key. One, unless
/// the server made another one up.
pub fn devicesWithKey(t: *Txn, user: []const u8, curve25519: *const [32]u8, limit: usize) txn.Error![]const Found {
    var out: std.ArrayList(Found) = .empty;
    for (try listedDevices(t, user)) |*d| {
        if (out.items.len == limit) break;
        if (std.mem.eql(u8, &d.curve25519, curve25519)) try out.append(t.arena(), try found(t, user, d));
    }
    return out.items;
}

fn found(t: *Txn, user: []const u8, d: *const Listed) txn.Error!Found {
    const key = try t.key(&.{ user, d.name });
    return .{ .key = key, .name = d.name, .record = try t.get(DeviceRecord, .devices, key) orelse return error.CorruptStore };
}

/// What can be said of a message from `r`, a device of `user`; null: no such device.
/// `.cross_signing` leaves `setLocalTrust` out: for what is stored and stays
/// when the local decision is taken back.
pub fn trustOf(t: *Txn, user: []const u8, r: ?*const DeviceRecord, by: enum { anything, cross_signing }) txn.Error!identity.Trust {
    const d = r orelse return .unknown_device;
    if (by == .anything and d.trust == .verified) return .verified;
    if (!d.cross_signed) return .unsigned_device;
    if (try userVerified(t, user)) return .verified;
    const i = try t.get(IdentityRecord, .identities, user) orelse return .unsigned_device;
    return if (i.previously_verified) .verification_violation else .unverified_user;
}

/// A device as the caller sees it.
pub const Device = struct {
    user: []const u8,
    id: []const u8,
    ed25519: [32]u8,
    curve25519: ?[32]u8,
    /// What its owner's client calls it. Not signed: the server can write
    /// anything there.
    display_name: ?[]const u8,
    local_trust: identity.LocalTrust,
    /// Its owner signed it with the user's cross-signing keys.
    cross_signed: bool,
    /// `local_trust` is `.verified`, or it is cross-signed and its owner verified.
    /// So a device can be `blacklisted` and `verified`: for who may get keys look
    /// at `local_trust` first.
    verified: bool,
    first_seen_ms: i64,
};

fn view(t: *Txn, arena: Allocator, user: []const u8, name: []const u8, r: *const DeviceRecord, owner_verified: bool) txn.Error!Device {
    const keys = try identity.parseStored(t.arena(), r.keys);
    const display = if (json.get(keys, "unsigned")) |u| json.string(u, "device_display_name") else null;
    return .{
        .user = try arena.dupe(u8, user),
        .id = try arena.dupe(u8, name),
        .ed25519 = r.ed25519,
        .curve25519 = r.curve25519,
        .display_name = if (display) |d| try arena.dupe(u8, d) else null,
        .local_trust = r.trust,
        .cross_signed = r.cross_signed,
        .verified = r.trust == .verified or (r.cross_signed and owner_verified),
        .first_seen_ms = r.first_seen_ms,
    };
}

pub fn userVerified(t: *Txn, user: []const u8) txn.Error!bool {
    const own = try ownIdentity(t) orelse return false;
    if (std.mem.eql(u8, user, t.m.user_id)) return own.verified(&own);
    const r = try t.get(IdentityRecord, .identities, user) orelse return false;
    return r.verified(&own);
}

pub fn device(t: *Txn, arena: Allocator, user: []const u8, name: []const u8) txn.Error!?Device {
    const r = try t.get(DeviceRecord, .devices, try t.key(&.{ user, name })) orelse return null;
    return try view(t, arena, user, name, &r, try userVerified(t, user));
}

pub fn devices(t: *Txn, arena: Allocator, user: []const u8) txn.Error![]const Device {
    const entries = try t.scan(.devices, try t.key(&.{user}));
    const verified = try userVerified(t, user);
    const out = try arena.alloc(Device, entries.len);
    for (out, entries) |*d, e| {
        const r = try record.decode(DeviceRecord, t.arena(), e.value);
        d.* = try view(t, arena, user, try store.part(e.key, 1), &r, verified);
    }
    return out;
}

/// A user's cross-signing identity as the caller sees it.
pub const Identity = struct {
    /// Both are public keys.
    master_key: [32]u8,
    self_signing_key: [32]u8,
    verified: bool,
    /// The master key is not the one seen first or accepted by `pin`. Somebody
    /// made a new identity for this user: the user, or whoever runs the server.
    pin_violation: bool,
    /// The user was verified, and this identity is not.
    verification_violation: bool,
};

pub fn identityOf(t: *Txn, user: []const u8) txn.Error!?Identity {
    const own = try ownIdentity(t);
    const own_ptr: ?*const IdentityRecord = if (own) |*o| o else null;
    const other = if (std.mem.eql(u8, user, t.m.user_id)) null else try t.get(IdentityRecord, .identities, user);
    const r: *const IdentityRecord = if (other) |*o| o else if (std.mem.eql(u8, user, t.m.user_id)) own_ptr orelse return null else return null;
    return .{
        .master_key = r.master_key,
        .self_signing_key = r.self_signing_key,
        .verified = r.verified(own_ptr),
        .pin_violation = r.pinViolation(own_ptr),
        .verification_violation = r.verificationViolation(own_ptr),
    };
}

/// What our user decided about a device. Apart from the device, which is gone
/// whenever the server leaves it out of an answer, and bound to its key: another
/// device of the same name gets nothing of it.
const Decision = struct {
    pub const version = 1;
    trust: identity.LocalTrust,
};

fn decisionKey(t: *Txn, user: []const u8, name: []const u8, ed25519: *const [32]u8) Allocator.Error![]u8 {
    return t.key(&.{ user, name, ed25519 });
}

pub fn setLocalTrust(t: *Txn, user: []const u8, name: []const u8, trust: identity.LocalTrust) (txn.Error || error{UnknownDevice})!void {
    const k = try t.key(&.{ user, name });
    var r = try t.get(DeviceRecord, .devices, k) orelse return error.UnknownDevice;
    if (isThisDevice(t.m, user, name) or r.trust == trust) return;
    r.trust = trust;
    try t.put(.devices, k, r);
    const d = try decisionKey(t, user, name, &r.ed25519);
    if (trust == .unset) try t.delete(.device_trust, d) else try t.put(.device_trust, d, Decision{ .trust = trust });
}

/// Accept the identity `user` has now; with `forget`, also that it is no longer verified.
pub fn accept(t: *Txn, user: []const u8, forget: bool) (txn.Error || error{UnknownUser})!void {
    var r = try t.get(IdentityRecord, .identities, user) orelse return error.UnknownUser;
    r.pinned = r.master_key;
    if (forget and !try userVerified(t, user)) r.previously_verified = false;
    try t.put(.identities, user, r);
}
