// SPDX-License-Identifier: MIT

//! The state machine of one device: what it received goes in, what has to be
//! sent comes out, and everything that must survive a restart is in the store
//! before a call returns.

const std = @import("std");
const matrix_json = @import("matrix-json");
const olm = @import("olm");
const burn = @import("burn.zig");
const json = @import("json.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const store = @import("store.zig");
const account = @import("account.zig");
const txn = @import("txn.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const Request = request.Request;
const RequestId = request.RequestId;

pub const Error = txn.Error;

pub const Owner = struct {
    pub const version = 1;
    user: []const u8,
    device: []const u8,
};

/// What a `/sync` response brought. The names are those of `matrix-client`'s
/// `sync.Response`.
pub const SyncChanges = struct {
    /// The events of `to_device`, as they came.
    to_device: []const Value = &.{},
    devices_changed: []const []const u8 = &.{},
    devices_left: []const []const u8 = &.{},
    /// `device_one_time_keys_count`, null when the response had none.
    one_time_keys: ?Value = null,
    /// `device_unused_fallback_key_types`, null when the response had none.
    unused_fallback_keys: ?[]const []const u8 = null,
    next_batch: []const u8,
};

pub const Machine = struct {
    gpa: Allocator,
    store: store.Store,
    user: []const u8,
    device: []const u8,
    /// Holds the private keys of the device.
    account: olm.Account,
    info: txn.AccountRecord.Info,
    generation: u64,
    next_batch: ?[]const u8,
    upload: ?account.Upload = null,

    pub const OpenError = Error || error{
        /// The store belongs to another user or device.
        WrongOwner,
        InvalidUserId,
        /// Empty, or longer than 255 bytes, or not UTF-8.
        InvalidDeviceId,
    };

    /// Load the machine of `owner` from `s`, or make a new account when `s` is
    /// empty. `gpa` and `s` must outlive the machine, which must not move.
    ///
    /// `io` is used for randomness only, here and in every call that takes it;
    /// `now_ms` is the Unix time in milliseconds.
    pub fn open(m: *Machine, gpa: Allocator, io: std.Io, now_ms: i64, s: store.Store, owner: Owner) OpenError!void {
        return burn.run(burn.machine_burn, OpenError!void, openBody, .{ m, gpa, io, now_ms, s, owner });
    }

    fn openBody(m: *Machine, gpa: Allocator, io: std.Io, now_ms: i64, s: store.Store, owner: Owner) OpenError!void {
        _ = now_ms;
        _ = matrix_json.UserId.parse(owner.user) catch return error.InvalidUserId;
        if (owner.device.len == 0 or owner.device.len > matrix_json.ids.max_id_length or !std.unicode.utf8ValidateSlice(owner.device))
            return error.InvalidDeviceId;
        const user = try gpa.dupe(u8, owner.user);
        errdefer gpa.free(user);
        const device = try gpa.dupe(u8, owner.device);
        errdefer gpa.free(device);
        m.* = .{
            .gpa = gpa,
            .store = s,
            .user = user,
            .device = device,
            .account = undefined,
            .info = .{},
            .generation = try txn.storedGeneration(gpa, s),
            .next_batch = null,
        };
        if (m.generation != 0) return m.load();

        olm.Account.init(io, &m.account);
        errdefer m.account.deinit(gpa);
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try account.refill(&t, io);
        try t.put(.meta, "owner", owner);
        try t.commit(.durable);
    }

    fn load(m: *Machine) OpenError!void {
        var t: Txn = undefined;
        m.account = undefined;
        t.begin(m);
        defer t.end();
        const owner = try t.get(Owner, .meta, "owner") orelse return error.CorruptStore;
        if (!std.mem.eql(u8, owner.user, m.user) or !std.mem.eql(u8, owner.device, m.device)) return error.WrongOwner;
        const stored = try t.get(txn.AccountRecord, .meta, "account") orelse return error.CorruptStore;
        if (try t.get(txn.SyncRecord, .meta, "sync")) |sync| m.next_batch = try m.gpa.dupe(u8, sync.next_batch);
        errdefer if (m.next_batch) |n| m.gpa.free(n);
        olm.Account.fromBytes(m.gpa, stored.pickle, &m.account) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidAccount => error.CorruptStore,
        };
        m.info = stored.info;
    }

    /// Wipes the private keys in memory. The store stays as it is.
    pub fn deinit(m: *Machine) void {
        m.account.deinit(m.gpa);
        if (m.next_batch) |n| m.gpa.free(n);
        m.gpa.free(m.user);
        m.gpa.free(m.device);
        m.* = undefined;
    }

    pub fn identityKeys(m: *const Machine) olm.account.PublicIdentity {
        return m.account.identityKeys();
    }

    /// Where the next `/sync` has to start. Not the client's own token: to-device
    /// events are deleted on the server once a later sync starts after them, so
    /// the position must be the one that was stored together with their effects.
    pub fn nextBatch(m: *const Machine) ?[]const u8 {
        return m.next_batch;
    }

    /// Process one `/sync` response. All of it is stored in one step: after an
    /// error nothing of it happened, and the response has to be passed again.
    pub fn receiveSync(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, changes: SyncChanges) Error!void {
        return burn.run(burn.machine_burn, Error!void, receiveSyncBody, .{ m, arena, io, now_ms, changes });
    }

    fn receiveSyncBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, changes: SyncChanges) Error!void {
        _ = arena;
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        if (changes.one_time_keys) |counts| try account.serverHas(&t, io, counts);
        try account.rotateFallback(&t, io, now_ms, changes.unused_fallback_keys != null);
        t.next_batch = changes.next_batch;
        try t.commit(.durable);
    }

    /// Everything that waits to be sent, in the order to send it. A request is
    /// repeated, with the same id, until `completed` or `failed` is called for it.
    pub fn outgoing(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64) Error![]const Request {
        _ = now_ms;
        var out: std.ArrayList(Request) = .empty;
        if (try account.outgoing(arena, io, m)) |r| try out.append(arena, r);
        return out.items;
    }

    pub const CompleteError = Error || error{
        /// Not a request of this machine, or one already completed.
        UnknownRequest,
        /// The response is not what the endpoint answers; nothing changed, and
        /// the request is still waiting.
        MalformedResponse,
    };

    /// The server answered the request `id` with success and the JSON `response`.
    pub fn completed(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, id: *const RequestId, response: Value) CompleteError!void {
        return burn.run(burn.machine_burn, CompleteError!void, completedBody, .{ m, arena, io, now_ms, id, response });
    }

    fn completedBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, id: *const RequestId, response: Value) CompleteError!void {
        _ = arena;
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        if (m.upload) |up| if (std.mem.eql(u8, &up.id, id)) {
            try account.uploaded(&t, io, now_ms, response);
            try t.commit(.durable);
            m.upload = null;
            return;
        };
        return error.UnknownRequest;
    }

    /// The request got no answer, or an error. It will be made again.
    pub fn failed(m: *Machine, now_ms: i64, id: *const RequestId) CompleteError!void {
        _ = now_ms;
        if (m.upload) |up| if (std.mem.eql(u8, &up.id, id)) {
            m.upload = null;
            return;
        };
        return error.UnknownRequest;
    }
};

/// A fresh request id. It has to be unique, not secret.
pub fn newId(io: std.Io) RequestId {
    var bytes: [16]u8 = undefined;
    io.random(&bytes);
    return std.fmt.bytesToHex(bytes, .lower);
}
