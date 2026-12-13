// SPDX-License-Identifier: MIT

//! Our device's keys on the server: the signed device keys, one-time keys and
//! the fallback key, and when to make new ones.

const std = @import("std");
const matrix_json = @import("matrix-json");
const olm = @import("olm");
const json = @import("json.zig");
const public = @import("public.zig");
const request = @import("request.zig");
const txn = @import("txn.zig");
const machine = @import("machine.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Machine = machine.Machine;
const Txn = txn.Txn;
const ms_per_hour = 3600 * 1000;

pub const algorithms = struct {
    pub const olm_v1 = "m.olm.v1.curve25519-aes-sha2";
    pub const megolm_v1 = "m.megolm.v1.aes-sha2";
};
pub const key_algorithm = "signed_curve25519";

/// One-time keys kept on the server.
pub const one_time_key_target = olm.account.max_number_of_one_time_keys;
/// The age at which the fallback key is replaced, used or not: whether it was
/// used is the server's word.
pub const fallback_max_age_ms = 7 * 24 * ms_per_hour;
/// How long the secret of a replaced fallback key is kept for messages on
/// their way (specification, "One-time and fallback keys": about an hour).
pub const fallback_grace_ms = ms_per_hour;

/// An upload that was handed out and not answered yet: the keys it carries.
pub const Upload = struct {
    id: request.RequestId,
    device_keys: bool,
    /// One-time keys with an id up to this one.
    last_one_time_key: ?u64,
    fallback: ?u64,
};

/// `ed25519:<device>` and the like.
pub fn keyId(arena: Allocator, algorithm: []const u8, device: []const u8) Allocator.Error![]u8 {
    return std.mem.concat(arena, u8, &.{ algorithm, ":", device });
}

const Signer = struct {
    account: *const olm.Account,

    pub fn sign(s: *const Signer, message: []const u8, out: *[64]u8) void {
        s.account.sign(message, out);
        public.bytes(out);
    }
};

/// Sign `object`, made of checked or own parts, with the device key.
pub fn sign(arena: Allocator, m: *const Machine, object: *Value) Allocator.Error!void {
    const id = try keyId(arena, "ed25519", m.device_id);
    const signer: Signer = .{ .account = &m.account };
    matrix_json.sign(arena, object, m.user_id, id, &signer) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => unreachable, // an object built here, of strings checked at `open`
    };
}

/// This device's signed keys, as other users see them.
pub fn deviceKeys(arena: Allocator, m: *const Machine) Allocator.Error!Value {
    const ours = m.account.identityKeys();
    var keys: std.json.ObjectMap = .empty;
    try keys.put(arena, try keyId(arena, "curve25519", m.device_id), .{ .string = try json.base64(arena, 32, &ours.curve25519) });
    try keys.put(arena, try keyId(arena, "ed25519", m.device_id), .{ .string = try json.base64(arena, 32, &ours.ed25519) });
    var list: std.json.Array = try .initCapacity(arena, 2);
    list.appendAssumeCapacity(.{ .string = algorithms.olm_v1 });
    list.appendAssumeCapacity(.{ .string = algorithms.megolm_v1 });
    var object = try json.build(arena, .{
        .algorithms = Value{ .array = list },
        .device_id = try arena.dupe(u8, m.device_id),
        .keys = Value{ .object = keys },
        .user_id = try arena.dupe(u8, m.user_id),
    });
    try sign(arena, m, &object);
    return object;
}

fn signedKey(arena: Allocator, m: *const Machine, key: *const [32]u8, is_fallback: ?bool) Allocator.Error!Value {
    var object = try json.build(arena, .{ .key = try json.base64(arena, 32, key), .fallback = is_fallback });
    try sign(arena, m, &object);
    return object;
}

fn oneTimeKeyId(arena: Allocator, id: u64) Allocator.Error![]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, id, .big);
    return keyId(arena, key_algorithm, &matrix_json.signing.encodeBase64(8, &bytes));
}

/// What has to be uploaded now, if anything. Repeats the same request, with the
/// same id, until it is answered.
pub fn outgoing(arena: Allocator, io: std.Io, m: *Machine) Allocator.Error!?request.Request {
    if (m.upload == null) {
        var up: Upload = .{ .id = machine.newId(io), .device_keys = !m.info.shared, .last_one_time_key = null, .fallback = null };
        for (m.account.one_time_keys.items) |k| if (!k.published) {
            up.last_one_time_key = k.id;
        };
        if (m.account.fallback) |f| if (!f.published) {
            up.fallback = f.id;
        };
        if (!up.device_keys and up.last_one_time_key == null and up.fallback == null) return null;
        m.upload = up;
    }
    const up = m.upload.?;
    var keys: std.json.ObjectMap = .empty;
    if (up.last_one_time_key) |last| for (m.account.one_time_keys.items) |k| {
        if (!k.published and k.id <= last)
            try keys.put(arena, try oneTimeKeyId(arena, k.id), try signedKey(arena, m, &k.public, null));
    };
    var fallback_keys: std.json.ObjectMap = .empty;
    if (up.fallback) |id| if (m.account.fallback) |f| if (f.id == id)
        try fallback_keys.put(arena, try oneTimeKeyId(arena, id), try signedKey(arena, m, &f.public, true));
    return request.keysUpload(up.id, try json.build(arena, .{
        .device_keys = if (up.device_keys) try deviceKeys(arena, m) else null,
        .one_time_keys = if (keys.count() != 0) Value{ .object = keys } else null,
        .fallback_keys = if (fallback_keys.count() != 0) Value{ .object = fallback_keys } else null,
    }));
}

/// The server took the upload. The caller commits and then forgets `m.upload`.
pub fn uploaded(t: *Txn, io: std.Io, now_ms: i64, response: Value) (txn.Error || error{MalformedResponse})!void {
    const counts = json.object(response, "one_time_key_counts") orelse return error.MalformedResponse;
    const up = t.m.upload.?;
    const account = try t.accountMut();
    if (up.device_keys) t.info.shared = true;
    if (up.last_one_time_key) |last| for (account.one_time_keys.items) |*k| {
        if (k.id <= last) k.published = true;
    };
    if (up.fallback) |id| if (account.fallback) |*f| if (f.id == id) {
        f.published = true;
        if (account.previous_fallback != null) t.info.forget_fallback_ms = now_ms +| fallback_grace_ms;
    };
    try serverHas(t, io, counts);
}

/// The server said how many one-time keys it holds; an algorithm it does not
/// mention has none.
pub fn serverHas(t: *Txn, io: std.Io, counts: Value) txn.Error!void {
    t.info.uploaded = std.math.cast(u64, json.integer(counts, key_algorithm) orelse 0) orelse 0;
    try refill(t, io);
}

/// Make as many one-time keys as the server lacks, unless some still wait for
/// their upload.
pub fn refill(t: *Txn, io: std.Io) txn.Error!void {
    for (t.accountNow().one_time_keys.items) |k| if (!k.published) return;
    if (t.info.uploaded >= one_time_key_target) return;
    const account = try t.accountMut();
    const made = account.generateOneTimeKeys(t.m.gpa, io, @intCast(one_time_key_target - t.info.uploaded)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooManyKeys => unreachable, // at most the target
    };
    made.deinit(t.m.gpa);
}

/// Replace the fallback key when it is old, drop the one before it when its
/// time has come. `supported`: the server spoke of fallback keys.
pub fn rotateFallback(t: *Txn, io: std.Io, now_ms: i64, supported: bool) txn.Error!void {
    if (t.info.forget_fallback_ms) |at| if (now_ms >= at) {
        _ = (try t.accountMut()).forgetFallbackKey();
        t.info.forget_fallback_ms = null;
    };
    const created = t.info.fallback_created_ms;
    if (created == null and !supported) return;
    if (t.accountNow().fallback) |f| if (!f.published) return;
    // A creation time in the future: the clock was set back; start again.
    if (created) |c| if (now_ms >= c and now_ms - c <= fallback_max_age_ms) return;
    _ = (try t.accountMut()).generateFallbackKey(io);
    t.info.fallback_created_ms = now_ms;
    t.info.forget_fallback_ms = null;
}
