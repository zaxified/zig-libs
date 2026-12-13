// SPDX-License-Identifier: MIT

//! Our own user's cross-signing keys: made here or brought in, kept in the
//! store, and what is signed with them.

const std = @import("std");
const matrix_json = @import("matrix-json");
const account = @import("account.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const outbox = @import("outbox.zig");
const public = @import("public.zig");
const request = @import("request.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Value = std.json.Value;
const Machine = machine.Machine;
const Txn = txn.Txn;
const Usage = identity.Usage;

/// The private keys, as Ed25519 seeds: what `m.cross_signing.*` holds in
/// secret storage (there in unpadded base64). Null: not here.
pub const PrivateKeys = struct {
    pub const version = 1;
    master: ?[32]u8 = null,
    self_signing: ?[32]u8 = null,
    user_signing: ?[32]u8 = null,

    pub fn wipe(k: *PrivateKeys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(k));
        k.* = .{};
    }
};

/// Table `meta`: the keys in use, and new ones that are not our identity yet.
const in_use = "cross_signing";
const waiting = "cross_signing_new";

const New = struct {
    pub const version = 1;
    keys: PrivateKeys,
    /// They are in `outgoing`. Otherwise the server refused them, and they are kept
    /// until it says whose keys it has: it may have taken them in an earlier
    /// try whose answer was lost.
    offered: bool,
};

/// Which private keys are here that belong to our user's identity as the
/// server shows it.
pub const Status = struct {
    master: bool,
    self_signing: bool,
    user_signing: bool,
    /// New keys wait in `outgoing` for the server.
    uploading: bool,

    pub fn complete(s: Status) bool {
        return s.master and s.self_signing and s.user_signing;
    }
};

const Signer = struct {
    pair: Ed25519.KeyPair,

    /// In memory of the step, which is wiped: it holds a private key.
    fn init(a: Allocator, seed: *const [32]u8) Allocator.Error!*Signer {
        const s = try a.create(Signer);
        // Only a seed whose public key is the identity is refused; nobody finds one.
        s.pair = Ed25519.KeyPair.generateDeterministic(seed.*) catch unreachable;
        public.bytes(&s.pair.public_key.bytes);
        return s;
    }

    fn key(s: *const Signer) [32]u8 {
        return s.pair.public_key.toBytes();
    }

    pub fn sign(s: *const Signer, message: []const u8, out: *[64]u8) void {
        out.* = (s.pair.sign(message, null) catch unreachable).toBytes();
        public.bytes(out);
    }
};

fn publicOf(a: Allocator, seed: *const [32]u8) Allocator.Error![32]u8 {
    return (try Signer.init(a, seed)).key();
}

fn sign(a: Allocator, object: *Value, user: []const u8, s: *const Signer) Allocator.Error!void {
    matrix_json.sign(a, object, user, &identity.crossSigningKeyId(&s.key()), s) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => unreachable, // objects that were checked when they came, or made here
    };
}

/// If the private master key is here.
pub fn signWithMaster(t: *Txn, object: *Value) txn.Error!void {
    const own = try users.ownIdentity(t) orelse return;
    const k = try usable(t, &own);
    try sign(t.arena(), object, t.m.user_id, try Signer.init(t.arena(), &(k.master orelse return)));
}

/// Those of our private keys that belong to `own`.
fn usable(t: *Txn, own: ?*const identity.IdentityRecord) txn.Error!PrivateKeys {
    const o = own orelse return .{};
    var k = try t.get(PrivateKeys, .meta, in_use) orelse return .{};
    const a = t.arena();
    if (k.master) |*s| if (!std.mem.eql(u8, &try publicOf(a, s), &o.master_key)) {
        k.master = null;
    };
    if (k.self_signing) |*s| if (!std.mem.eql(u8, &try publicOf(a, s), &o.self_signing_key)) {
        k.self_signing = null;
    };
    if (k.user_signing) |*s| if (!std.meta.eql(@as(?[32]u8, try publicOf(a, s)), o.user_signing_key)) {
        k.user_signing = null;
    };
    return k;
}

/// The server shows `master` as our user's key. If it is one that was waiting,
/// that set is in use from here on.
pub fn shown(t: *Txn, master: *const [32]u8) txn.Error!bool {
    const new = try t.get(New, .meta, waiting) orelse return false;
    if (!std.mem.eql(u8, &try publicOf(t.arena(), &new.keys.master.?), master)) return false;
    try t.put(.meta, in_use, new.keys);
    try t.delete(.meta, waiting);
    return true;
}

/// Whether the private half of `master` is here and in use.
pub fn holds(t: *Txn, master: *const [32]u8) txn.Error!bool {
    const k = try t.get(PrivateKeys, .meta, in_use) orelse return false;
    return std.mem.eql(u8, &try publicOf(t.arena(), &(k.master orelse return false)), master);
}

pub fn status(t: *Txn) txn.Error!Status {
    const own = try users.ownIdentity(t);
    const k = try usable(t, if (own) |*o| o else null);
    return .{
        .master = k.master != null,
        .self_signing = k.self_signing != null,
        .user_signing = k.user_signing != null,
        .uploading = if (try t.get(New, .meta, waiting)) |n| n.offered else false,
    };
}

pub const When = enum {
    /// Only if our user has no identity yet.
    missing,
    /// In any case; keys that wait already are offered (again). All verifications of
    /// and by our user have to be made again.
    reset,
};

pub const BootstrapError = txn.Error || error{
    /// The server has not said yet whether our user has an identity: complete
    /// what `outgoing` returns first.
    OwnIdentityUnknown,
    /// Our user has one, but not all of its private keys are here: get them from another
    /// device or from secret storage (`importCrossSigning`), or `reset`.
    IdentityExists,
} || std.Io.RandomSecureError; // nothing was made

pub fn bootstrap(t: *Txn, io: std.Io, when: When) BootstrapError!void {
    if (when == .missing) {
        const now = try status(t);
        if (now.uploading or now.complete()) return;
        if (try users.ownIdentity(t) != null) return error.IdentityExists;
        if (try t.getBytes(.dirty, t.m.user_id) != null) return error.OwnIdentityUnknown;
    }
    if (try t.get(New, .meta, waiting)) |new| {
        // As good as others, and never replaced: the server may have them already.
        var again = new;
        again.offered = true;
        if (!new.offered) try t.put(.meta, waiting, again);
        return;
    }
    const seeds = try t.arena().create([3][32]u8);
    for (seeds) |*s| try io.randomSecure(s);
    try t.put(.meta, waiting, New{
        .keys = .{ .master = seeds[0], .self_signing = seeds[1], .user_signing = seeds[2] },
        .offered = true,
    });
}

/// The public keys that belong to `k`, signed as the server wants them.
fn publicKeys(a: Allocator, m: *const Machine, k: *const PrivateKeys) Allocator.Error![3]Value {
    const master = try Signer.init(a, &k.master.?);
    var out: [3]Value = undefined;
    for (&out, [_]*const [32]u8{ &k.master.?, &k.self_signing.?, &k.user_signing.? }, std.enums.values(Usage)) |*v, seed, usage| {
        const key = try publicOf(a, seed);
        var keys: std.json.ObjectMap = .empty;
        try keys.put(a, try a.dupe(u8, &identity.crossSigningKeyId(&key)), .{ .string = try json.base64(a, 32, &key) });
        var usages: std.json.Array = try .initCapacity(a, 1);
        usages.appendAssumeCapacity(.{ .string = @tagName(usage) });
        v.* = try json.build(a, .{ .user_id = m.user_id, .usage = Value{ .array = usages }, .keys = Value{ .object = keys } });
        // The device vouches for the master key, the master key for the others.
        if (usage == .master) try account.sign(a, m, v) else try sign(a, v, m.user_id, master);
    }
    return out;
}

/// `/keys/device_signing/upload`, as long as new keys wait for it.
pub fn outgoing(arena: Allocator, io: std.Io, m: *Machine) txn.Error!?request.Request {
    var t: Txn = undefined;
    t.begin(m);
    defer t.end();
    const new = try t.get(New, .meta, waiting) orelse return null;
    if (!new.offered) return null;
    const keys = try publicKeys(t.arena(), m, &new.keys);
    if (m.signing_upload == null) m.signing_upload = machine.newId(io);
    return request.signingKeysUpload(m.signing_upload.?, try json.clone(arena, try json.build(t.arena(), .{
        .master_key = keys[0],
        .self_signing_key = keys[1],
        .user_signing_key = keys[2],
    })));
}

/// The server took the new keys: from here on they are our user's identity.
pub fn uploaded(t: *Txn, io: std.Io) txn.Error!void {
    const a = t.arena();
    const new = try t.get(New, .meta, waiting) orelse return; // it has shown them already
    // As if it did now; it is asked anyway.
    var answer: [3]Value = undefined;
    for (&answer, try publicKeys(a, t.m, &new.keys)) |*s, v| {
        var map: std.json.ObjectMap = .empty;
        try map.put(a, t.m.user_id, v);
        s.* = .{ .object = map };
    }
    var outcome: users.Outcome = .{ .arena = a };
    _ = try users.updateIdentity(t, t.m.user_id, try json.build(a, .{ .master_keys = answer[0], .self_signing_keys = answer[1], .user_signing_keys = answer[2] }), &outcome);
    std.debug.assert(outcome.refused.items.len == 0 and outcome.new_own_keys);
    try todo.mark(t, .dirty, t.m.user_id, false);
    try signThisDevice(t, io);
}

/// The server does not take the new keys, or the user gave up: the identity
/// stays as it was.
pub fn refused(t: *Txn) txn.Error!void {
    var new = try t.get(New, .meta, waiting) orelse return;
    new.offered = false;
    try t.put(.meta, waiting, new);
    try todo.mark(t, .dirty, t.m.user_id, false);
}

/// The server lists `master` (null: nothing) as our user's key, asked after it
/// refused the keys that wait: if these are not they, it never took them.
pub fn settle(t: *Txn, master: ?Value) txn.Error!void {
    const new = try t.get(New, .meta, waiting) orelse return;
    if (new.offered) return;
    const name = identity.crossSigningKeyId(&try publicOf(t.arena(), &new.keys.master.?));
    if (master) |m| if (json.object(m, "keys")) |keys| if (keys.object.contains(&name)) return;
    try t.delete(.meta, waiting);
}

pub const ImportError = txn.Error || error{
    /// Our user has no identity, or the server has not shown it yet.
    OwnIdentityUnknown,
    /// One of the keys is not the private half of our user's key. Nothing was taken.
    WrongKeys,
};

pub fn import(t: *Txn, io: std.Io, keys: *const PrivateKeys) ImportError!void {
    const own = try users.ownIdentity(t) orelse return error.OwnIdentityUnknown;
    const given = try t.arena().create(PrivateKeys);
    given.* = keys.*;
    const all = try t.arena().create(PrivateKeys);
    all.* = try usable(t, &own);
    inline for (.{ "master", "self_signing", "user_signing" }) |name| if (@field(given, name)) |*seed| {
        const key: ?[32]u8 = try publicOf(t.arena(), seed);
        if (!std.meta.eql(key, @as(?[32]u8, @field(own, name ++ "_key")))) return error.WrongKeys;
        @field(all, name) = seed.*;
    };
    try t.put(.meta, in_use, all.*);
    // Whoever has the private master key knows that it is the right one. The
    // other two prove nothing: the server could put them under its own master key.
    if (all.master != null and !own.own_verified) users.trustOwnIdentity(t) catch |err| switch (err) {
        error.UnknownUser => unreachable,
        else => |e| return e,
    };
    try signThisDevice(t, io);
}

pub const ForgetError = txn.Error || error{
    /// New keys of `bootstrapCrossSigning` wait for the server, and go there signed
    /// with their master key: complete what `outgoing` returns first.
    KeysWaiting,
};

/// The private master key is not kept here any longer.
pub fn forgetMasterKey(t: *Txn) ForgetError!void {
    if (try t.getBytes(.meta, waiting) != null) return error.KeysWaiting;
    var k = try t.get(PrivateKeys, .meta, in_use) orelse return;
    k.master = null;
    try t.put(.meta, in_use, k);
}

/// Copies the private keys that belong to our user's identity.
pub fn @"export"(t: *Txn, out: *PrivateKeys) txn.Error!void {
    const own = try users.ownIdentity(t);
    out.* = try usable(t, if (own) |*o| o else null);
}

/// So that others can see that this device is ours, unless it is signed already.
pub fn signThisDevice(t: *Txn, io: std.Io) txn.Error!void {
    const own = try users.ownIdentity(t) orelse return;
    const k = try usable(t, &own);
    const seed = &(k.self_signing orelse return);
    if (!own.own_verified) return;
    const name = try t.key(&.{ t.m.user_id, t.m.device_id });
    if (try t.get(identity.DeviceRecord, .devices, name)) |r| if (r.cross_signed) return;
    try upload(t, io, t.m.user_id, t.m.device_id, try account.deviceKeys(t.arena(), t.m), try Signer.init(t.arena(), seed));
}

pub const VerifyError = txn.Error || error{
    UnknownUser,
    UnknownDevice,
    /// The key is not the one that was compared.
    KeyChanged,
    /// The private key that has to sign is not here.
    MissingPrivateKey,
    /// Our own identity is not verified here, so its signature means nothing to us.
    OwnIdentityNotVerified,
    /// The user has a device whose id is one of the user's cross-signing keys.
    /// Servers do not allow that: this one, or somebody on it, wants a signature for
    /// the one to pass for the other. Warn the user.
    DeviceNamedLikeKey,
};

pub fn checkNames(t: *Txn, user: []const u8, i: *const identity.IdentityRecord) (txn.Error || error{DeviceNamedLikeKey})!void {
    for ([_]?[32]u8{ i.master_key, i.self_signing_key, i.user_signing_key }) |key| {
        const name = matrix_json.signing.encodeBase64(32, &(key orelse continue));
        if (try t.getBytes(.devices, try t.key(&.{ user, &name })) != null) return error.DeviceNamedLikeKey;
    }
}

/// Our user has compared `key` with the master key of `user`. Named by the key, so
/// that nothing the server does meanwhile puts another one in its place.
pub fn verifyUser(t: *Txn, io: std.Io, user: []const u8, key: *const [32]u8) VerifyError!void {
    const a = t.arena();
    const i = try t.get(identity.IdentityRecord, .identities, user) orelse return error.UnknownUser;
    if (!std.mem.eql(u8, &i.master_key, key)) return error.KeyChanged;
    const master = try identity.parseStored(a, i.master);
    const name = try json.base64(a, 32, &i.master_key);
    try checkNames(t, user, &i);
    if (std.mem.eql(u8, user, t.m.user_id)) {
        try users.trustOwnIdentity(t);
        // Signed with the device key, so that other devices of ours that trust this one can follow.
        var v = try bare(a, master);
        try account.sign(a, t.m, &v);
        try queue(t, io, user, name, v);
        return signThisDevice(t, io);
    }
    const own = try users.ownIdentity(t) orelse return error.MissingPrivateKey;
    if (!own.own_verified) return error.OwnIdentityNotVerified;
    const k = try usable(t, &own);
    try upload(t, io, user, name, master, try Signer.init(a, &(k.user_signing orelse return error.MissingPrivateKey)));
}

/// Our user knows that the device `id` of ours, with the ed25519 key `key`, is in the right hands.
pub fn verifyDevice(t: *Txn, io: std.Io, id: []const u8, key: *const [32]u8) VerifyError!void {
    const own = try users.ownIdentity(t) orelse return error.MissingPrivateKey;
    const r = try t.get(identity.DeviceRecord, .devices, try t.key(&.{ t.m.user_id, id })) orelse return error.UnknownDevice;
    if (!std.mem.eql(u8, &r.ed25519, key)) return error.KeyChanged;
    try checkNames(t, t.m.user_id, &own);
    if (!own.own_verified) return error.OwnIdentityNotVerified;
    const k = try usable(t, &own);
    const seed = &(k.self_signing orelse return error.MissingPrivateKey);
    try upload(t, io, t.m.user_id, id, try identity.parseStored(t.arena(), r.keys), try Signer.init(t.arena(), seed));
}

/// Without the signatures it has: the server keeps them.
fn bare(a: Allocator, object: Value) Allocator.Error!Value {
    var v = try json.clone(a, object);
    for (matrix_json.signing.uncovered) |name| _ = v.object.orderedRemove(name);
    return v;
}

fn upload(t: *Txn, io: std.Io, user: []const u8, name: []const u8, object: Value, signer: *const Signer) Allocator.Error!void {
    var v = try bare(t.arena(), object);
    try sign(t.arena(), &v, t.m.user_id, signer);
    try queue(t, io, user, name, v);
}

fn queue(t: *Txn, io: std.Io, user: []const u8, name: []const u8, signed: Value) Allocator.Error!void {
    var body: std.json.ObjectMap = .empty;
    try json.putNested(t.arena(), &body, user, name, signed);
    _ = try outbox.addSignatures(t, io, .{ .object = body });
}

/// The server has the signatures of `body`, but for those it refuses. What they
/// change is seen when it shows them.
pub fn signaturesTaken(t: *Txn, body: Value, response: Value, out: *users.Outcome) Allocator.Error!void {
    for (body.object.keys()) |user| try todo.mark(t, .dirty, user, false);
    const failures = json.object(response, "failures") orelse return;
    for (failures.object.keys(), failures.object.values()) |user, by_key| if (by_key == .object) for (by_key.object.keys()) |name|
        try out.refuse(user, name, .signature_refused);
}
