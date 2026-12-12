// SPDX-License-Identifier: MIT

//! Whose devices this machine follows, the `/keys/query` requests that keep the
//! list current, and what their answers may change.

const std = @import("std");
const matrix_json = @import("matrix-json");
const account = @import("account.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Machine = machine.Machine;
const Txn = txn.Txn;
const DeviceRecord = identity.DeviceRecord;
const IdentityRecord = identity.IdentityRecord;

/// Users asked about in one request.
pub const max_users_per_query = 250;
/// A user with more devices keeps the old list. Each costs a signature check.
pub const max_devices = 5000;
/// A user the server had no answer for is asked about again after this, then
/// after twice as long, up to the second number.
pub const min_retry_ms = 15 * 1000;
pub const max_retry_ms = 15 * 60 * 1000;

const Tracked = struct {
    pub const version = 1;
};

/// A followed user whose devices have to be asked for.
const Dirty = struct {
    pub const version = 1;
    /// The generation that marked the user: an answer to a question asked
    /// before that does not count.
    since: u64,
    /// Questions the server had no answer to.
    failures: u8,
    retry_at_ms: i64,

    fn due(d: Dirty, now_ms: i64) bool {
        // Further away than the longest wait: the clock was set back.
        return now_ms >= d.retry_at_ms or d.retry_at_ms -| now_ms > max_retry_ms;
    }
};

/// A `/keys/query` that was handed out and not answered yet.
pub const Query = struct {
    id: request.RequestId,
    users: []const Asked,

    const Asked = struct { user: []const u8, since: u64 };

    fn deinit(q: Query, gpa: Allocator) void {
        for (q.users) |u| gpa.free(u.user);
        gpa.free(q.users);
    }

    fn asks(q: Query, user: []const u8) bool {
        for (q.users) |u| if (std.mem.eql(u8, u.user, user)) return true;
        return false;
    }
};

pub const Queries = std.ArrayList(Query);

pub fn deinitQueries(m: *Machine) void {
    for (m.queries.items) |q| q.deinit(m.gpa);
    m.queries.deinit(m.gpa);
}

pub fn findQuery(m: *const Machine, id: *const request.RequestId) ?usize {
    for (m.queries.items, 0..) |q, i| if (std.mem.eql(u8, &q.id, id)) return i;
    return null;
}

pub fn forgetQuery(m: *Machine, index: usize) void {
    m.queries.orderedRemove(index).deinit(m.gpa);
}

/// Follow `users` from now on. Those already followed stay as they are; what is
/// not a user id is left out.
pub fn track(t: *Txn, users: []const []const u8) txn.Error!void {
    for (users) |user| {
        _ = matrix_json.UserId.parse(user) catch continue;
        if (try isTracked(t, user)) continue;
        try t.put(.users, user, Tracked{});
        try markDirty(t, user);
    }
}

pub fn isTracked(t: *Txn, user: []const u8) txn.Error!bool {
    return try t.getBytes(.users, user) != null;
}

fn markDirty(t: *Txn, user: []const u8) txn.Error!void {
    try t.put(.dirty, user, Dirty{ .since = t.m.generation + 1, .failures = 0, .retry_at_ms = std.math.minInt(i64) });
}

/// `device_lists` of a sync response. Users who left are no longer followed;
/// what is known of them stays, so a changed identity is noticed on return.
pub fn listsChanged(t: *Txn, changed: []const []const u8, left: []const []const u8) txn.Error!void {
    for (changed) |user| if (try isTracked(t, user)) try markDirty(t, user);
    for (left) |user| {
        if (std.mem.eql(u8, user, t.m.user_id) or !try isTracked(t, user)) continue;
        try t.delete(.users, user);
        try t.delete(.dirty, user);
    }
}

/// The requests that wait for an answer, after adding one for every followed
/// user who has to be asked about and is in none of them.
pub fn outgoing(arena: Allocator, io: std.Io, now_ms: i64, m: *Machine, out: *std.ArrayList(request.Request)) txn.Error!void {
    var after: ?[]const u8 = null;
    while (true) {
        const page = try m.store.scan(arena, .dirty, "", after, max_users_per_query);
        var due: std.ArrayList(Query.Asked) = .empty;
        next: for (page) |e| {
            const d = try record.decode(Dirty, arena, e.value);
            if (!d.due(now_ms)) continue;
            for (m.queries.items) |q| if (q.asks(e.key)) continue :next;
            try due.append(arena, .{ .user = e.key, .since = d.since });
        }
        if (due.items.len != 0) try addQuery(m, machine.newId(io), due.items);
        if (page.len < max_users_per_query) break;
        after = page[page.len - 1].key;
    }
    for (m.queries.items) |q| {
        var wanted: std.json.ObjectMap = .empty;
        for (q.users) |u| try wanted.put(arena, try arena.dupe(u8, u.user), .{ .array = .init(arena) });
        try out.append(arena, request.keysQuery(q.id, try json.build(arena, .{ .device_keys = Value{ .object = wanted } })));
    }
}

fn addQuery(m: *Machine, id: request.RequestId, asked: []const Query.Asked) Allocator.Error!void {
    const gpa = m.gpa;
    const users = try gpa.alloc(Query.Asked, asked.len);
    var n: usize = 0;
    errdefer {
        for (users[0..n]) |u| gpa.free(u.user);
        gpa.free(users);
    }
    for (asked) |u| {
        users[n] = .{ .user = try gpa.dupe(u8, u.user), .since = u.since };
        n += 1;
    }
    try m.queries.append(gpa, .{ .id = id, .users = users });
}

/// What an answer changed.
pub const Outcome = struct {
    arena: Allocator,
    changed: std.ArrayList([]const u8) = .empty,
    refused: std.ArrayList(machine.Refused) = .empty,

    fn refuse(o: *Outcome, user: []const u8, name: []const u8, why: identity.Refusal) Allocator.Error!void {
        try o.refused.append(o.arena, .{ .user = try o.arena.dupe(u8, user), .key = try o.arena.dupe(u8, name), .why = why });
    }
};

/// The answer to `q`. Only users it asked about are looked at.
pub fn answered(t: *Txn, now_ms: i64, q: *const Query, response: Value, out: *Outcome) (txn.Error || error{MalformedResponse})!void {
    if (response != .object) return error.MalformedResponse;
    // Our own first: whether the others are verified depends on it.
    for ([_]bool{ true, false }) |ours| for (q.users) |asked| {
        if (std.mem.eql(u8, asked.user, t.m.user_id) != ours) continue;
        const ok = try answerFor(t, now_ms, asked.user, response, out);
        const d = try t.get(Dirty, .dirty, asked.user) orelse continue; // no longer followed
        if (d.since != asked.since) continue; // changed while we asked
        if (ok) {
            try t.delete(.dirty, asked.user);
        } else {
            const wait: i64 = @min(max_retry_ms, @as(i64, min_retry_ms) << @min(d.failures, 10));
            try t.put(.dirty, asked.user, Dirty{ .since = d.since, .failures = d.failures +| 1, .retry_at_ms = now_ms +| wait });
        }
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
    return true;
}

fn updateIdentity(t: *Txn, user: []const u8, response: Value, out: *Outcome) txn.Error!bool {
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

    const old = try t.get(IdentityRecord, .identities, user);
    if (old) |o| if (std.mem.eql(u8, o.master, master.text) and std.mem.eql(u8, o.self_signing, self_signing.text) and
        (user_signing == null or std.mem.eql(u8, o.user_signing.?, user_signing.?.text))) return false;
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

/// Whether `r`'s owner signed it with `signer`.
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
        } else {
            new.first_seen_ms = now_ms;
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
    for (try t.scan(.devices, try t.key(&.{user}))) |e| {
        const name = try store.part(e.key, 1);
        if (listed.object.contains(name) or isThisDevice(t.m, user, name)) continue;
        try t.delete(.devices, e.key);
        changed = true;
    }
    return changed;
}

pub fn isThisDevice(m: *const Machine, user: []const u8, name: []const u8) bool {
    return std.mem.eql(u8, user, m.user_id) and std.mem.eql(u8, name, m.device_id);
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

pub fn setLocalTrust(t: *Txn, user: []const u8, name: []const u8, trust: identity.LocalTrust) (txn.Error || error{UnknownDevice})!void {
    const k = try t.key(&.{ user, name });
    var r = try t.get(DeviceRecord, .devices, k) orelse return error.UnknownDevice;
    if (isThisDevice(t.m, user, name) or r.trust == trust) return;
    r.trust = trust;
    try t.put(.devices, k, r);
}

/// Accept the identity `user` has now; with `forget`, also that it is no longer verified.
pub fn accept(t: *Txn, user: []const u8, forget: bool) (txn.Error || error{UnknownUser})!void {
    var r = try t.get(IdentityRecord, .identities, user) orelse return error.UnknownUser;
    r.pinned = r.master_key;
    if (forget and !try userVerified(t, user)) r.previously_verified = false;
    try t.put(.identities, user, r);
}
