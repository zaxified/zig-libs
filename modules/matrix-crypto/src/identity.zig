// SPDX-License-Identifier: MIT

//! The public keys of other people: a device as its owner signed it, a user's
//! cross-signing keys, and what follows from them. Everything here comes from
//! the server, so nothing counts that is not signed by the right key.

const std = @import("std");
const matrix_json = @import("matrix-json");
const account = @import("account.zig");
const json = @import("json.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// What the user of this machine decided about one device. Only this machine
/// knows it.
pub const LocalTrust = enum(u8) {
    unset = 0,
    /// Trusted, whatever cross-signing says.
    verified = 1,
    /// Gets no keys.
    blacklisted = 2,
    /// Gets keys although it is not verified, and nobody is asked about it.
    ignored = 3,
};

/// How sure it is that a message came from the user it names, worst first.
pub const Trust = enum(u8) {
    /// We do not know the device that sent it. Its owner may be somebody else.
    unknown_device = 0,
    /// The server lists the device for the user, who did not sign it.
    unsigned_device = 1,
    /// The user signed the device, but has another identity than the one that was verified.
    verification_violation = 2,
    /// The user signed the device. We never verified the user.
    unverified_user = 3,
    verified = 4,
};

pub const DeviceRecord = struct {
    pub const version = 1;
    /// The device keys as they were signed, canonical JSON.
    keys: []const u8,
    ed25519: [32]u8,
    /// Without it the device cannot receive encrypted messages.
    curve25519: ?[32]u8,
    /// It knows `m.olm.v1…` and `m.megolm.v1…`.
    olm: bool,
    megolm: bool,
    /// Says of itself that nobody runs it: it only collects what is sent to it.
    dehydrated: bool,
    /// What the table `device_trust` says.
    trust: LocalTrust,
    first_seen_ms: i64,
    /// Its owner's self-signing key, as stored now, signed it.
    cross_signed: bool,
    /// How often the device started a new Olm session with us. It may have lost
    /// what it got before.
    new_sessions: u32,
};

pub const IdentityRecord = struct {
    pub const version = 1;
    /// The keys as they came, canonical JSON; `user_signing` only for our own user.
    master: []const u8,
    self_signing: []const u8,
    user_signing: ?[]const u8,
    master_key: [32]u8,
    self_signing_key: [32]u8,
    user_signing_key: ?[32]u8,
    /// The master key the user of this machine accepted: the first one seen, until `pin`.
    pinned: [32]u8,
    /// Our own user-signing key, as stored now, signed the master key.
    signed_by_us: bool,
    /// It was verified once, and nobody has accepted that it no longer is.
    /// For our own user: the state before the master key changed.
    previously_verified: bool,
    /// Our own user only: this machine holds the private master key, or a
    /// verified device of ours vouched for it.
    own_verified: bool,

    /// `own`: the record of our own user, if there is one.
    pub fn verified(r: *const IdentityRecord, own: ?*const IdentityRecord) bool {
        const o = own orelse return false;
        return o.own_verified and (r == o or r.signed_by_us);
    }

    /// The master key is not the accepted one, and no verification covers it.
    pub fn pinViolation(r: *const IdentityRecord, own: ?*const IdentityRecord) bool {
        return !std.mem.eql(u8, &r.pinned, &r.master_key) and !r.verified(own);
    }

    pub fn verificationViolation(r: *const IdentityRecord, own: ?*const IdentityRecord) bool {
        return r.previously_verified and !r.verified(own);
    }
};

pub const Refusal = enum {
    /// Not the object the specification describes.
    malformed,
    /// Names another user or device than the one it was listed for.
    wrong_owner,
    /// Not signed by the key that has to sign it.
    bad_signature,
    /// Another ed25519 key than the known device of that name has.
    key_changed,
    /// Our own device, with keys that are not ours.
    not_our_keys,
    /// More devices than a user can have here.
    too_many_devices,
    /// A signature of ours the server did not take; `Refused.key` is the device
    /// or the cross-signing key it was for.
    signature_refused,
};

pub fn Checked(comptime T: type) type {
    return union(enum) { ok: T, refused: Refusal };
}

/// `ed25519:<key>`, the name of a cross-signing key.
pub fn crossSigningKeyId(key: *const [32]u8) [8 + 43]u8 {
    return "ed25519:".* ++ matrix_json.signing.encodeBase64(32, key);
}

pub fn signedBy(arena: Allocator, object: Value, user: []const u8, key_id: []const u8, key: *const [32]u8) Allocator.Error!bool {
    matrix_json.verify(arena, object, user, key_id, key) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    return true;
}

/// Check device keys listed under `user` and `device` in an answer of the server, or
/// sent along by the device. `trust`, `first_seen_ms` and `cross_signed` are left to the caller.
pub fn checkDevice(arena: Allocator, user: []const u8, device: []const u8, v: Value) Allocator.Error!Checked(DeviceRecord) {
    if (device.len == 0 or device.len > matrix_json.ids.max_id_length) return .{ .refused = .malformed };
    const owner = json.string(v, "user_id") orelse return .{ .refused = .malformed };
    const name = json.string(v, "device_id") orelse return .{ .refused = .malformed };
    if (!std.mem.eql(u8, owner, user) or !std.mem.eql(u8, name, device)) return .{ .refused = .wrong_owner };
    const keys = json.object(v, "keys") orelse return .{ .refused = .malformed };
    const id = try account.keyId(arena, "ed25519", device);
    const ed25519 = json.key(keys, id) orelse return .{ .refused = .malformed };
    if (!try signedBy(arena, v, user, id, &ed25519)) return .{ .refused = .bad_signature };
    return .{ .ok = .{
        .keys = try canonical(arena, v) orelse return .{ .refused = .malformed },
        .ed25519 = ed25519,
        .curve25519 = json.key(keys, try account.keyId(arena, "curve25519", device)),
        .olm = json.lists(v, "algorithms", account.algorithms.olm_v1),
        .megolm = json.lists(v, "algorithms", account.algorithms.megolm_v1),
        .dehydrated = if (json.get(v, "dehydrated")) |d| d == .bool and d.bool else false,
        .trust = .unset,
        .first_seen_ms = 0,
        .cross_signed = false,
        .new_sessions = 0,
    } };
}

fn canonical(arena: Allocator, v: Value) Allocator.Error!?[]const u8 {
    return matrix_json.canonical.toOwnedSlice(arena, v, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

/// A record's own JSON, read back.
pub fn parseStored(arena: Allocator, text: []const u8) error{ OutOfMemory, CorruptStore }!Value {
    return matrix_json.parse(arena, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CorruptStore,
    };
}

pub const Usage = enum { master, self_signing, user_signing };

pub const CrossSigningKey = struct { text: []const u8, value: Value, key: [32]u8 };

/// One cross-signing key listed for `user`. Its usage must be `usage` and
/// nothing else, and it must hold one key under that key's own name.
/// `master` is the key that has to sign it, null for the master key itself.
pub fn checkCrossSigningKey(arena: Allocator, user: []const u8, usage: Usage, v: Value, master: ?*const [32]u8) Allocator.Error!Checked(CrossSigningKey) {
    const owner = json.string(v, "user_id") orelse return .{ .refused = .malformed };
    if (!std.mem.eql(u8, owner, user)) return .{ .refused = .wrong_owner };
    const usages = json.get(v, "usage") orelse return .{ .refused = .malformed };
    if (usages != .array or usages.array.items.len != 1 or !json.lists(v, "usage", @tagName(usage))) return .{ .refused = .malformed };
    const keys = json.object(v, "keys") orelse return .{ .refused = .malformed };
    if (keys.object.count() != 1) return .{ .refused = .malformed };
    const key = json.key(keys, keys.object.keys()[0]) orelse return .{ .refused = .malformed };
    if (!std.mem.eql(u8, keys.object.keys()[0], &crossSigningKeyId(&key))) return .{ .refused = .malformed };
    if (master) |m| if (!try signedBy(arena, v, user, &crossSigningKeyId(m), m)) return .{ .refused = .bad_signature };
    return .{ .ok = .{ .text = try canonical(arena, v) orelse return .{ .refused = .malformed }, .value = v, .key = key } };
}
