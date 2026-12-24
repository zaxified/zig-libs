// SPDX-License-Identifier: MIT

//! The state machine of one device: what it received goes in, what has to be
//! sent comes out, and everything that must survive a restart is in the store
//! before a call returns.

const std = @import("std");
const keyedhash = @import("keyedhash");
const matrix_json = @import("matrix-json");
const olm = @import("olm");
const attachment = @import("attachment.zig");
const backup_glue = @import("backup.zig");
const burn = @import("burn.zig");
const cross_signing = @import("cross_signing.zig");
const gossip = @import("gossip.zig");
const json = @import("json.zig");
const key_bundle = @import("key_bundle.zig");
const key_file = @import("key_file.zig");
const record = @import("record.zig");
const olm_channel = @import("olm_channel.zig");
const outbox = @import("outbox.zig");
const request = @import("request.zig");
const room_event = @import("room_event.zig");
const room_key = @import("room_key.zig");
const share = @import("share.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const account = @import("account.zig");
const identity_keys = @import("identity.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");
const verification_flow = @import("verification.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const Request = request.Request;
const RequestId = request.RequestId;

pub const Error = txn.Error;

pub const Device = users.Device;
pub const Identity = users.Identity;
pub const LocalTrust = identity_keys.LocalTrust;
pub const Trust = identity_keys.Trust;
pub const ToDevice = olm_channel.ToDevice;
pub const RoomKeyInfo = room_key.Info;
pub const Withheld = room_key.Withheld;
/// Another device's request for a room key or a secret, and what became of it.
pub const KeyRequest = gossip.Asked;
pub const CrossSigningKeys = cross_signing.PrivateKeys;
pub const CrossSigningStatus = cross_signing.Status;
pub const RoomSettings = share.RoomSettings;
pub const Prepared = share.Prepared;
pub const Blocked = share.Blocked;
pub const LeftOut = share.LeftOut;
pub const Verification = verification_flow.Verification;
pub const VerificationMethods = verification_flow.Methods;
pub const BackupStatus = backup_glue.Status;
pub const BackupPart = backup_glue.Part;
pub const Imported = backup_glue.Imported;
pub const KeyBundle = key_bundle.Made;
pub const SharedKeyBundle = key_bundle.Shared;
pub const WaitingKeyBundle = key_bundle.Waiting;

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

pub const SyncResult = struct {
    /// What became of each event of `SyncChanges.to_device`, in their order.
    to_device: []const ToDevice,
};

pub const Machine = struct {
    gpa: Allocator,
    store: store.Store,
    user_id: []const u8,
    device_id: []const u8,
    /// Holds the private keys of the device.
    account: olm.Account,
    info: txn.AccountRecord.Info,
    generation: u64,
    next_batch: ?[]const u8,
    upload: ?account.Upload = null,
    /// The request that carries new cross-signing keys, once it was handed out.
    signing_upload: ?RequestId = null,
    /// The same for a new backup.
    backup_creation: ?RequestId = null,
    pending: todo.List = .empty,
    /// Rooms `prepareRoom` found in order. A step that changes what is known of
    /// anybody's devices empties it (`Txn.commit`).
    ready: keyedhash.StringArrayMap(void) = .empty,
    /// Whether the devices our verified identity signed get the room keys and the
    /// secrets they ask for. Set after `open`.
    answer_key_requests: bool = true,
    answer_secret_requests: bool = true,
    /// Whether this client can show a QR code, and scan one, to verify somebody.
    /// Set after `open`.
    shows_codes: bool = false,
    scans_codes: bool = false,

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
        const user_id = try gpa.dupe(u8, owner.user);
        errdefer gpa.free(user_id);
        const device_id = try gpa.dupe(u8, owner.device);
        errdefer gpa.free(device_id);
        m.* = .{
            .gpa = gpa,
            .store = s,
            .user_id = user_id,
            .device_id = device_id,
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
        try users.track(&t, &.{owner.user});
        try t.commit(.durable);
    }

    fn load(m: *Machine) OpenError!void {
        var t: Txn = undefined;
        m.account = undefined;
        t.begin(m);
        defer t.end();
        const owner = try t.get(Owner, .meta, "owner") orelse return error.CorruptStore;
        if (!std.mem.eql(u8, owner.user, m.user_id) or !std.mem.eql(u8, owner.device, m.device_id)) return error.WrongOwner;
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
        todo.deinit(m);
        m.forgetReady();
        m.ready.deinit(m.gpa);
        if (m.next_batch) |n| m.gpa.free(n);
        m.gpa.free(m.user_id);
        m.gpa.free(m.device_id);
        m.* = undefined;
    }

    /// No room is ready any more. Cannot fail.
    pub fn forgetReady(m: *Machine) void {
        for (m.ready.keys()) |room| m.gpa.free(room);
        m.ready.clearRetainingCapacity();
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
    ///
    /// The server does not send a to-device event twice. Everything the machine
    /// itself uses (keys, sessions) is in the store when this returns, but the
    /// events in `SyncResult.to_device` are only in `arena`: a client that
    /// crashes before it has handled them cannot get them again. That concerns
    /// the `decrypted` and `plaintext` events of the client's own types; store
    /// them, if they matter, before the next call.
    pub fn receiveSync(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, changes: SyncChanges) Error!SyncResult {
        return burn.run(burn.machine_burn, Error!SyncResult, receiveSyncBody, .{ m, arena, io, now_ms, changes });
    }

    fn receiveSyncBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, changes: SyncChanges) Error!SyncResult {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const events = try arena.alloc(ToDevice, changes.to_device.len);
        for (events, changes.to_device) |*out, event| {
            out.* = try olm_channel.receive(&t, arena, io, now_ms, event);
            t.nextEvent();
        }
        if (changes.one_time_keys) |counts| try account.serverHas(&t, io, counts);
        try account.rotateFallback(&t, io, now_ms, changes.unused_fallback_keys != null);
        try users.listsChanged(&t, changes.devices_changed, changes.devices_left);
        t.next_batch = changes.next_batch;
        try t.commit(.durable);
        return .{ .to_device = events };
    }

    /// Everything that waits to be sent, in the order to send it. A request is
    /// repeated, with the same id, until `completed` or `failed` is called for it.
    pub fn outgoing(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64) Error![]const Request {
        return burn.run(burn.machine_burn, Error![]const Request, outgoingBody, .{ m, arena, io, now_ms });
    }

    fn outgoingBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64) Error![]const Request {
        var out: std.ArrayList(Request) = .empty;
        try m.expireVerifications(io, now_ms);
        if (try account.outgoing(arena, io, m)) |r| try out.append(arena, r);
        if (try cross_signing.outgoing(arena, io, m)) |r| try out.append(arena, r);
        try todo.collect(arena, io, now_ms, m, .dirty);
        try todo.collect(arena, io, now_ms, m, .claims);
        for (m.pending.items) |*p| switch (p.table) {
            .dirty => try out.append(arena, try users.query(arena, p)),
            .backup => {}, // after what others wait for
            else => try out.append(arena, try olm_channel.claim(arena, p)),
        };
        try outbox.collect(arena, m, &out);
        if (try backup_glue.outgoing(arena, io, m)) |r| try out.append(arena, r);
        if (try backup_glue.upload(arena, io, m)) |r| try out.append(arena, r);
        return out.items;
    }

    fn expireVerifications(m: *Machine, io: std.Io, now_ms: i64) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try verification_flow.expire(&t, io, now_ms);
        try t.commit(.durable);
    }

    pub const Failure = enum {
        /// No answer, a 5xx status, or `M_LIMIT_EXCEEDED`.
        retry,
        /// The server will not take this request: another 4xx status.
        refused,
    };

    pub const CompleteError = Error || error{
        /// Not a request of this machine, or one already completed.
        UnknownRequest,
        /// The response is not what the endpoint answers; nothing changed, and
        /// the request is still waiting.
        MalformedResponse,
    };

    /// The server answered the request `id` with success and the JSON `response`.
    pub fn completed(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, id: *const RequestId, response: Value) CompleteError!Completed {
        return burn.run(burn.machine_burn, CompleteError!Completed, completedBody, .{ m, arena, io, now_ms, id, response });
    }

    fn completedBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, id: *const RequestId, response: Value) CompleteError!Completed {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        if (m.upload) |up| if (std.mem.eql(u8, &up.id, id)) {
            try account.uploaded(&t, io, now_ms, response);
            try t.commit(.durable);
            m.upload = null;
            return .{};
        };
        if (m.isSigningUpload(id)) {
            // The question for the user's consent, taken for the answer.
            if (response != .object or json.get(response, "flows") != null) return error.MalformedResponse;
            try cross_signing.uploaded(&t, io);
            const changed = try arena.dupe([]const u8, &.{try arena.dupe(u8, m.user_id)});
            try t.commit(.durable);
            m.signing_upload = null;
            return .{ .changed_users = changed };
        }
        if (m.isBackupCreation(id)) {
            try backup_glue.created(&t, io, response);
            try t.commit(.durable);
            m.backup_creation = null;
            return .{};
        }
        var outcome: users.Outcome = .{ .arena = arena };
        if (todo.find(m, id)) |i| {
            const p = &m.pending.items[i];
            switch (p.table) {
                .dirty => try users.answered(&t, now_ms, p, response, &outcome),
                .backup => try backup_glue.uploaded(&t, now_ms, p, response),
                else => try olm_channel.claimed(&t, io, now_ms, p, response),
            }
            if (outcome.new_own_keys) try cross_signing.signThisDevice(&t, io);
            if (outcome.own_listed or p.table == .claims) try gossip.serveWaiting(&t, io, outcome.own_listed);
            try t.commit(.durable);
            todo.forget(m, i);
            return .{ .changed_users = outcome.changed.items, .refused = outcome.refused.items };
        }
        if (try outbox.remove(&t, id)) |sent| {
            var began: ?Verification = null;
            switch (sent.kind) {
                .to_device => try share.settled(&t, id, &sent, .taken),
                .signatures => try cross_signing.signaturesTaken(&t, sent.body, response, &outcome),
                .room_message => began = try verification_flow.taken(&t, arena, io, now_ms, &sent, response),
            }
            try t.commit(.relaxed); // lost: sent again, with the same id
            return .{ .refused = outcome.refused.items, .verification = began };
        }
        return error.UnknownRequest;
    }

    /// The request got no answer, an error, or an answer `completed` refused. It
    /// will be made again by the next `outgoing`: waiting before that is the
    /// caller's part. Dropped is only what the server refused of these kinds: a
    /// to-device or room message (if it carried a room key, `prepareRoom` makes a new
    /// one for the same devices), signatures, new cross-signing keys, also when
    /// the user did not consent: `bootstrapCrossSigning` offers keys again, and a new
    /// backup. When it refused room keys for the backup, that one is gone or no longer
    /// the newest: `backup` is null then; ask the server and call `useBackup`.
    pub fn failed(m: *Machine, id: *const RequestId, why: Failure) CompleteError!void {
        if (m.upload) |up| if (std.mem.eql(u8, &up.id, id)) {
            m.upload = null;
            return;
        };
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        if (todo.find(m, id)) |i| {
            if (why == .refused and m.pending.items[i].table == .backup) {
                try backup_glue.uploadRefused(&t, &m.pending.items[i]);
                try t.commit(.durable);
            }
            return todo.forget(m, i);
        }
        if (m.isBackupCreation(id)) {
            if (why == .refused) {
                try backup_glue.refused(&t);
                try t.commit(.durable);
            }
            m.backup_creation = null;
            return;
        }
        if (m.isSigningUpload(id)) {
            if (why == .refused) {
                try cross_signing.refused(&t);
                try t.commit(.durable);
            }
            m.signing_upload = null;
            return;
        }
        const sent = try outbox.remove(&t, id) orelse return error.UnknownRequest;
        if (why == .retry) return;
        try share.settled(&t, id, &sent, .refused);
        try t.commit(.durable);
    }

    fn isSigningUpload(m: *const Machine, id: *const RequestId) bool {
        return if (m.signing_upload) |up| std.mem.eql(u8, &up, id) else false;
    }

    fn isBackupCreation(m: *const Machine, id: *const RequestId) bool {
        return if (m.backup_creation) |b| std.mem.eql(u8, &b, id) else false;
    }

    pub const BootstrapWhen = cross_signing.When;
    pub const BootstrapError = cross_signing.BootstrapError;
    pub const ImportCrossSigningError = cross_signing.ImportError;
    pub const VerifyError = cross_signing.VerifyError;
    pub const ForgetMasterKeyError = cross_signing.ForgetError;

    /// Make cross-signing keys for our user. They are the user's identity once
    /// the server has taken them: complete the `signing_keys_upload` that
    /// `outgoing` has now, and the signature for this device that comes after it.
    ///
    /// Then put the private keys (`exportCrossSigning`) into secret storage, or the
    /// user's next device cannot get them.
    pub fn bootstrapCrossSigning(m: *Machine, io: std.Io, when: BootstrapWhen) BootstrapError!void {
        return burn.run(burn.machine_burn, BootstrapError!void, bootstrapBody, .{ m, io, when });
    }

    fn bootstrapBody(m: *Machine, io: std.Io, when: BootstrapWhen) BootstrapError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try cross_signing.bootstrap(&t, io, when);
        if (t.writes.count() == 0) return;
        try t.commit(.durable);
        m.signing_upload = null; // it had other keys
    }

    pub fn crossSigningStatus(m: *Machine) Error!CrossSigningStatus {
        return burn.run(burn.machine_burn, Error!CrossSigningStatus, statusBody, .{m});
    }

    fn statusBody(m: *Machine) Error!CrossSigningStatus {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return cross_signing.status(&t);
    }

    /// The private keys of our user's identity that are here. `wipe` them after use.
    pub fn exportCrossSigning(m: *Machine, out: *CrossSigningKeys) Error!void {
        return burn.run(burn.machine_burn, Error!void, exportBody, .{ m, out });
    }

    fn exportBody(m: *Machine, out: *CrossSigningKeys) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try cross_signing.@"export"(&t, out);
    }

    /// Take the private keys of our user's identity, from secret storage for
    /// example. Those that are null stay as they were. With the master key here the
    /// identity counts as verified; with the self-signing key, this device is signed.
    pub fn importCrossSigning(m: *Machine, io: std.Io, keys: *const CrossSigningKeys) ImportCrossSigningError!void {
        return burn.run(burn.machine_burn, ImportCrossSigningError!void, importBody, .{ m, io, keys });
    }

    fn importBody(m: *Machine, io: std.Io, keys: *const CrossSigningKeys) ImportCrossSigningError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try cross_signing.import(&t, io, keys);
        try t.commit(.durable);
    }

    /// Delete the private master key here, for a client whose store is not a safe
    /// place: the specification forbids it to keep that key ("Key and signature
    /// security"). The identity stays verified, and the other two keys do the daily work.
    pub fn forgetMasterKey(m: *Machine) ForgetMasterKeyError!void {
        return burn.run(burn.machine_burn, ForgetMasterKeyError!void, forgetMasterKeyBody, .{m});
    }

    fn forgetMasterKeyBody(m: *Machine) ForgetMasterKeyError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try cross_signing.forgetMasterKey(&t);
        try t.commit(.durable);
    }

    /// Our user has made sure, by comparing it with `user` in some other way, that
    /// `Identity.master_key` is theirs. For another user this makes a signature with
    /// the user-signing key; `identity` says `verified` when the server shows it. Our
    /// own identity is verified at once.
    ///
    /// `master_key` is the key that was compared, not one read again afterwards.
    pub fn verifyUser(m: *Machine, io: std.Io, user: []const u8, master_key: *const [32]u8) VerifyError!void {
        return burn.run(burn.machine_burn, VerifyError!void, verifyUserBody, .{ m, io, user, master_key });
    }

    fn verifyUserBody(m: *Machine, io: std.Io, user: []const u8, master_key: *const [32]u8) VerifyError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try cross_signing.verifyUser(&t, io, user, master_key);
        try t.commit(.durable);
    }

    /// Our user knows that the device `id` of ours, whose ed25519 key is `key`, is in
    /// the right hands: sign it with the self-signing key, for everybody.
    pub fn verifyDevice(m: *Machine, io: std.Io, id: []const u8, key: *const [32]u8) VerifyError!void {
        return burn.run(burn.machine_burn, VerifyError!void, verifyDeviceBody, .{ m, io, id, key });
    }

    fn verifyDeviceBody(m: *Machine, io: std.Io, id: []const u8, key: *const [32]u8) VerifyError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try cross_signing.verifyDevice(&t, io, id, key);
        try t.commit(.durable);
    }

    pub const RequestVerificationError = verification_flow.RequestError;
    pub const VerificationError = verification_flow.StepError;
    pub const CancelReason = verification_flow.CancelReason;
    pub const RequestRoomVerificationError = verification_flow.RoomRequestError;
    pub const VerificationCodeError = verification_flow.CodeError;
    pub const ScanVerificationCodeError = verification_flow.ScanError;

    /// Ask `user`, with `device` null all known devices of theirs, for a
    /// verification; with our own user id, our other devices. The result names it.
    /// `outgoing` has the messages of this and of every later step, and
    /// `ToDevice.verification` says how it goes on:
    ///
    /// `ready` → one side calls `startSas` → `compare` → the users compare →
    /// `confirmVerification` on both sides → `done`. Or, with a QR code: `ready` →
    /// one side shows `verificationCode`, the other one passes what it has scanned to
    /// `scanVerificationCode` and is `scanned` → the first one is asked
    /// (`confirm_scan`) → `confirmVerification` there → `done`.
    ///
    /// It ends by itself after ten minutes.
    ///
    /// What was verified when it is `done`: the keys that were known when both
    /// devices were ready. If the server shows others meanwhile, it is cancelled.
    pub fn requestVerification(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, to: ?[]const u8) RequestVerificationError!RequestId {
        return burn.run(burn.machine_burn, RequestVerificationError!RequestId, requestVerificationBody, .{ m, io, now_ms, user, to });
    }

    fn requestVerificationBody(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, to: ?[]const u8) RequestVerificationError!RequestId {
        try m.expireVerifications(io, now_ms);
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const id = try verification_flow.request(&t, io, now_ms, user, to);
        try t.commit(.durable);
        return id;
    }

    /// Our user takes part in a verification that is `asked`. Only then does the
    /// other side learn that this device got the question.
    pub fn acceptVerification(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) VerificationError!void {
        return m.act(io, now_ms, user, id, .accept);
    }

    /// Ask `user` in `room`, which should be one with nobody else in it, instead of
    /// by to-device messages: everybody sees the messages, and the user can answer
    /// later from a device that is not known yet. `outgoing` has the request, and a
    /// `room_message` for each step of any verification in a room. When the server
    /// has taken it, `Completed.verification` is the new verification.
    ///
    /// In an encrypted room the one who answers has to read the messages: encrypt them
    /// for all devices (`prepareRoom` with `.all_devices`), also for those that are
    /// not verified yet.
    pub fn requestRoomVerification(m: *Machine, io: std.Io, now_ms: i64, room: []const u8, user: []const u8) RequestRoomVerificationError!RequestId {
        return burn.run(burn.machine_burn, RequestRoomVerificationError!RequestId, requestRoomBody, .{ m, io, now_ms, room, user });
    }

    fn requestRoomBody(m: *Machine, io: std.Io, now_ms: i64, room: []const u8, user: []const u8) RequestRoomVerificationError!RequestId {
        try m.expireVerifications(io, now_ms);
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const id = try verification_flow.requestInRoom(&t, io, room, user);
        try t.commit(.durable);
        return id;
    }

    /// Pass every event of a room's timeline whose type begins with
    /// `m.key.verification.` or whose `msgtype` is `m.key.verification.request`, our
    /// user's own too, in their order: `event` is the event as it came or, if it was
    /// encrypted, `RoomEvent.event`. Once more does no harm. Null: it concerns
    /// nothing on this device. Old requests are not asked about.
    pub fn receiveRoomVerification(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, event: Value) Error!?Verification {
        return burn.run(burn.machine_burn, Error!?Verification, receiveRoomBody, .{ m, arena, io, now_ms, room, event });
    }

    fn receiveRoomBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, event: Value) Error!?Verification {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const v = try verification_flow.receivedInRoom(&t, arena, io, now_ms, room, event);
        try t.commit(.durable);
        return v;
    }

    /// Begin with the emoji of one that is `ready`. If the other side does so too,
    /// the machine settles which of the two counts.
    pub fn startSas(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) VerificationError!void {
        return m.act(io, now_ms, user, id, .start);
    }

    /// The bytes of the QR code to show for one that is `ready`, for a code in byte
    /// mode. The same each time. If the other side scans it, the state is
    /// `confirm_scan` next; `startSas` is possible until then.
    ///
    /// For our own devices it works in both directions; another user's identity and
    /// our own have to be known, and ours verified.
    pub fn verificationCode(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) VerificationCodeError![]const u8 {
        return burn.run(burn.machine_burn, VerificationCodeError![]const u8, codeBody, .{ m, arena, io, now_ms, user, id });
    }

    fn codeBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) VerificationCodeError![]const u8 {
        try m.expireVerifications(io, now_ms);
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const bytes = try verification_flow.showCode(&t, arena, io, now_ms, user, id);
        try t.commit(.durable);
        return bytes;
    }

    /// `code`: the bytes of the QR code the other device shows. An error leaves the
    /// verification as it was, so that the user can try again.
    ///
    /// No error does not mean that the code was right: if it holds other keys than
    /// those known here, the verification is cancelled, with `m.key_mismatch`. Look at
    /// `verification` afterwards: `scanned`, or `cancelled`, which deserves a warning.
    pub fn scanVerificationCode(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, code: []const u8) ScanVerificationCodeError!void {
        return burn.run(burn.machine_burn, ScanVerificationCodeError!void, scanBody, .{ m, io, now_ms, user, id, code });
    }

    fn scanBody(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, code: []const u8) ScanVerificationCodeError!void {
        try m.expireVerifications(io, now_ms);
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try verification_flow.scanCode(&t, io, now_ms, user, id, code);
        try t.commit(.durable);
    }

    /// Our user says that both devices show the same (`compare`), or that the other
    /// device shows success after it scanned ours (`confirm_scan`). Everything depends
    /// on that: never call it unless the user has looked.
    pub fn confirmVerification(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) VerificationError!void {
        return m.act(io, now_ms, user, id, .confirm);
    }

    /// End a verification, or refuse one that is `asked`.
    pub fn cancelVerification(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, why: CancelReason) VerificationError!void {
        return m.act(io, now_ms, user, id, .{ .cancel = why });
    }

    fn act(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, what: verification_flow.Act) VerificationError!void {
        return burn.run(burn.machine_burn, VerificationError!void, actBody, .{ m, io, now_ms, user, id, what });
    }

    fn actBody(m: *Machine, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, what: verification_flow.Act) VerificationError!void {
        // A step of its own: what is over stays over when this call is refused.
        try m.expireVerifications(io, now_ms);
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try verification_flow.act(&t, io, now_ms, user, id, what);
        try t.commit(.durable);
    }

    /// How the verification `id` with `user` stands, null if it is not known (any
    /// more): an ended one is forgotten after ten minutes, or earlier for newer ones.
    pub fn verification(m: *Machine, arena: Allocator, user: []const u8, id: []const u8) Error!?Verification {
        return burn.run(burn.machine_burn, Error!?Verification, verificationBody, .{ m, arena, user, id });
    }

    fn verificationBody(m: *Machine, arena: Allocator, user: []const u8, id: []const u8) Error!?Verification {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return verification_flow.find(&t, arena, user, id);
    }

    /// All of them. After a restart they are where they were.
    pub fn verifications(m: *Machine, arena: Allocator) Error![]const Verification {
        return burn.run(burn.machine_burn, Error![]const Verification, verificationsBody, .{ m, arena });
    }

    fn verificationsBody(m: *Machine, arena: Allocator) Error![]const Verification {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return verification_flow.list(&t, arena);
    }

    /// Follow the devices of `members` (the members of an encrypted room) from
    /// now on. `outgoing` asks for them. What is not a user id is left out.
    pub fn trackUsers(m: *Machine, members: []const []const u8) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try users.track(&t, members);
        try t.commit(.durable);
    }

    /// Encrypt an event of the client's own for one device; `outgoing` has it
    /// then. `error.NoSession`: there is no session with the device yet, and
    /// `outgoing` now asks for one; complete that and call again.
    ///
    /// The caller chose the device: look at its trust first.
    pub fn sendToDevice(m: *Machine, io: std.Io, user: []const u8, id: []const u8, event_type: []const u8, content: Value) SendError!void {
        return burn.run(burn.machine_burn, SendError!void, sendToDeviceBody, .{ m, io, user, id, event_type, content });
    }

    pub const SendError = olm_channel.EncryptError || error{
        UnknownDevice,
        /// The device has no keys for Olm.
        UnsupportedDevice,
        NoSession,
    };

    fn sendToDeviceBody(m: *Machine, io: std.Io, user: []const u8, id: []const u8, event_type: []const u8, content: Value) SendError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const key = try t.key(&.{ user, id });
        const r = try t.get(identity_keys.DeviceRecord, .devices, key) orelse return error.UnknownDevice;
        if (users.isThisDevice(m, user, id) or !r.olm or r.curve25519 == null) return error.UnsupportedDevice;
        const encrypted = try olm_channel.encrypt(&t, user, &r, event_type, content) orelse {
            if (try t.getBytes(.claims, key) == null) {
                try todo.mark(&t, .claims, key, false);
                try t.commit(.durable);
            }
            return error.NoSession;
        };
        _ = try outbox.addOne(&t, io, "m.room.encrypted", user, id, encrypted);
        try t.commit(.durable);
    }

    pub const PrepareError = share.PrepareError;
    pub const EncryptRoomError = share.EncryptError;

    /// Get the key of `room` to everybody who is to read the next message. Call
    /// it before each one, until it says `ready`:
    ///
    /// `members` are all users who may read the room now: the joined ones, and the
    /// invited ones unless the history visibility is `joined`. Then an invited
    /// user may not read this message, and the key would let them; nothing here
    /// can tell the two apart.
    ///
    /// Only the caller knows them: when somebody joins, leaves or is invited,
    /// `encrypt` goes on for the old members until this is called again. When
    /// one of those named before is missing, the room gets a new session. A user
    /// who came and went between two calls is seen by the caller alone:
    /// `discardRoomKey` then.
    ///
    /// Nothing waits for a device or server that does not answer: after one try
    /// it is in `Prepared.left_out`, and it is tried again later. Its key then
    /// opens what is written from that time on.
    pub fn prepareRoom(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, members: []const []const u8, settings: RoomSettings) PrepareError!Prepared {
        return burn.run(burn.machine_burn, PrepareError!Prepared, prepareRoomBody, .{ m, arena, io, now_ms, room, members, settings });
    }

    fn prepareRoomBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, members: []const []const u8, settings: RoomSettings) PrepareError!Prepared {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        if (m.ready.fetchSwapRemove(room)) |old| m.gpa.free(old.key);
        const out = try share.prepare(&t, arena, io, now_ms, room, members, settings);
        const name = try m.gpa.dupe(u8, room);
        errdefer m.gpa.free(name);
        try m.ready.ensureUnusedCapacity(m.gpa, 1);
        try t.commit(.durable);
        if (out.state == .ready) m.ready.putAssumeCapacityNoClobber(name, {}) else m.gpa.free(name);
        return out;
    }

    /// The content of an `m.room.encrypted` event that carries an event of
    /// `event_type` with `content`. The message's place in the session is used up
    /// when this returns, whether it is sent or not.
    pub fn encrypt(m: *Machine, arena: Allocator, now_ms: i64, room: []const u8, event_type: []const u8, content: Value) EncryptRoomError!Value {
        return burn.run(burn.machine_burn, EncryptRoomError!Value, encryptBody, .{ m, arena, now_ms, room, event_type, content });
    }

    fn encryptBody(m: *Machine, arena: Allocator, now_ms: i64, room: []const u8, event_type: []const u8, content: Value) EncryptRoomError!Value {
        var t: Txn = undefined;
        if (!m.ready.contains(room)) return error.RoomNotReady;
        t.begin(m);
        defer t.end();
        const out = try json.clone(arena, try share.encrypt(&t, now_ms, room, event_type, content));
        try t.commit(.durable);
        return out;
    }

    /// The next message in `room` needs a new key. Call it when somebody left
    /// whom no `prepareRoom` had among the members.
    pub fn discardRoomKey(m: *Machine, room: []const u8) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try share.discard(&t, room);
        try t.commit(.durable);
        if (m.ready.fetchSwapRemove(room)) |old| m.gpa.free(old.key);
    }

    pub const DecryptOptions = room_event.DecryptOptions;
    pub const DecryptError = room_event.DecryptError;
    pub const Decrypted = room_event.Decrypted;

    /// Decrypt `event`, an `m.room.encrypted` event of `room` as `/sync` or
    /// `/messages` has it. Look at `Decrypted.trust` before showing the text as
    /// the words of its `sender`. `event` has to come from a parser with a limit on
    /// nesting, as everything given to the machine (`matrix_json.parse` has one).
    ///
    /// The message's place in its session is remembered with the event's id: the
    /// same event can be decrypted again, another one with the same text cannot.
    pub fn decrypt(m: *Machine, arena: Allocator, room: []const u8, event: Value, options: DecryptOptions) DecryptError!Decrypted {
        return burn.run(burn.machine_burn, DecryptError!Decrypted, decryptBody, .{ m, arena, room, event, options });
    }

    fn decryptBody(m: *Machine, arena: Allocator, room: []const u8, event: Value, options: DecryptOptions) DecryptError!Decrypted {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const out = try room_event.decrypt(&t, arena, room, event, options);
        // A mark that is lost in a crash is made again by the next decryption.
        try t.commit(.relaxed);
        return out;
    }

    pub const RequestKeyError = room_event.DecryptError || gossip.AskError;

    /// Ask our user's other devices for the key of `event`, an event of `room`
    /// that `decrypt` had no key for. Once for each session; with `again` the
    /// question is put anew. The answer is a `ToDevice.room_key`.
    ///
    /// `error.TooManyRequests`: 64 keys of this room or 512 in all are asked for. A
    /// member can write events nobody has a key for; the message cannot be read now,
    /// and after an hour the oldest question gives way to a new one.
    pub fn requestRoomKey(m: *Machine, io: std.Io, now_ms: i64, room: []const u8, event: Value, again: bool) RequestKeyError!void {
        return burn.run(burn.machine_burn, RequestKeyError!void, requestRoomKeyBody, .{ m, io, now_ms, room, event, again });
    }

    fn requestRoomKeyBody(m: *Machine, io: std.Io, now_ms: i64, room: []const u8, event: Value, again: bool) RequestKeyError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const it = try room_event.missing(&t, room, event) orelse return;
        try gossip.askForKey(&t, io, now_ms, room, it.session_id, it.index, again);
        try t.commit(.durable);
    }

    /// Ask our user's other devices for the private cross-signing keys and the key
    /// of the backup, as far as they are not here. They answer when they have
    /// verified this device, so ask after that. Once for each; with `again` anew.
    /// What comes is a `ToDevice.secret`.
    pub fn requestMissingSecrets(m: *Machine, io: std.Io, now_ms: i64, again: bool) Error!void {
        return burn.run(burn.machine_burn, Error!void, requestSecretsBody, .{ m, io, now_ms, again });
    }

    fn requestSecretsBody(m: *Machine, io: std.Io, now_ms: i64, again: bool) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try gossip.askMissing(&t, io, now_ms, again);
        try t.commit(.durable);
    }

    /// A secret as our devices send it to each other, null if it is not here: `m.megolm_backup.v1`
    /// (base64), or one given to `setSecret`.
    pub fn secret(m: *Machine, arena: Allocator, name: []const u8) Error!?[]const u8 {
        return burn.run(burn.machine_burn, Error!?[]const u8, secretBody, .{ m, arena, name });
    }

    fn secretBody(m: *Machine, arena: Allocator, name: []const u8) Error!?[]const u8 {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return if (try gossip.secret(&t, name)) |s| try arena.dupe(u8, s) else null;
    }

    pub const SetSecretError = gossip.SetSecretError;

    /// Keep `value` for our user's other devices, which get it when they ask, or
    /// forget it. Cross-signing keys: `importCrossSigning`.
    pub fn setSecret(m: *Machine, io: std.Io, name: []const u8, value: ?[]const u8) SetSecretError!void {
        return burn.run(burn.machine_burn, SetSecretError!void, setSecretBody, .{ m, io, name, value });
    }

    fn setSecretBody(m: *Machine, io: std.Io, name: []const u8, value: ?[]const u8) SetSecretError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try gossip.setSecret(&t, io, name, value);
        try t.commit(.durable);
    }

    pub const CreateBackupError = Error || std.Io.RandomSecureError;
    pub const UseBackupError = backup_glue.UseError;
    pub const ImportBackupError = backup_glue.ImportError;

    /// Make a new backup of the room keys on the server, with a new private key.
    /// `outgoing` has the request for it and, when the server has answered that, all
    /// room keys, a hundred in each request. It takes the place of the one that was there.
    ///
    /// Then put the private key (`secret` of `m.megolm_backup.v1`) into secret storage:
    /// it is the only thing that can read the backup.
    pub fn createBackup(m: *Machine, io: std.Io) CreateBackupError!void {
        return burn.run(burn.machine_burn, CreateBackupError!void, createBackupBody, .{ m, io });
    }

    fn createBackupBody(m: *Machine, io: std.Io) CreateBackupError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try backup_glue.create(&t, io);
        try t.commit(.durable);
        m.backup_creation = null; // it had another key
    }

    /// Use the backup that is on the server: `info` is the answer of
    /// `GET /_matrix/client/v3/room_keys/version`. Call it at the start and when the
    /// server refused keys for the old one.
    ///
    /// `key` is its private key, if the user typed it in or it came from secret
    /// storage. Without it the one that is here already or came from another device is
    /// taken if it fits, and otherwise a signature of ours has to be on the backup,
    /// which is enough for writing to it.
    pub fn useBackup(m: *Machine, io: std.Io, info: Value, key: ?*const [32]u8) UseBackupError!void {
        return burn.run(burn.machine_burn, UseBackupError!void, useBackupBody, .{ m, io, info, key });
    }

    fn useBackupBody(m: *Machine, io: std.Io, info: Value, key: ?*const [32]u8) UseBackupError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try backup_glue.use(&t, io, info, key);
        try t.commit(.durable);
    }

    /// No key goes to the backup any more. The server keeps it until the caller
    /// deletes it there, and this machine its private key: `setSecret` forgets that.
    pub fn stopBackup(m: *Machine) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try backup_glue.stop(&t);
        try t.commit(.durable);
    }

    /// The backup in use, null if there is none.
    pub fn backup(m: *Machine, arena: Allocator) Error!?BackupStatus {
        return burn.run(burn.machine_burn, Error!?BackupStatus, backupBody, .{ m, arena });
    }

    fn backupBody(m: *Machine, arena: Allocator) Error!?BackupStatus {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return backup_glue.status(&t, arena);
    }

    /// Take room keys out of the backup in use. `response` is what the server answers to
    /// a GET of `request.backupPath` for the same `what`. All of a large backup at once takes
    /// many times the memory of its text; go through it room by room then.
    ///
    /// Who made these keys is not proven: what they open has the trust `unknown_device`.
    pub fn importBackup(m: *Machine, arena: Allocator, io: std.Io, what: BackupPart, response: Value) ImportBackupError!Imported {
        return burn.run(burn.machine_burn, ImportBackupError!Imported, importBackupBody, .{ m, arena, io, what, response });
    }

    fn importBackupBody(m: *Machine, arena: Allocator, io: std.Io, what: BackupPart, response: Value) ImportBackupError!Imported {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const out = try backup_glue.import(&t, arena, io, what, response);
        try t.commit(.durable);
        return out;
    }

    pub const ExportKeysOptions = key_file.ExportOptions;
    pub const ImportKeysLimits = key_file.ReadLimits;
    pub const ImportKeysError = key_file.ReadError;

    /// The text of a file with the room keys under `passphrase`, which other clients
    /// can read. Whoever has both reads all these rooms. It takes a good part of a
    /// second: `ExportKeysOptions.rounds`.
    pub fn exportRoomKeys(m: *Machine, arena: Allocator, io: std.Io, passphrase: []const u8, options: ExportKeysOptions) Error![]const u8 {
        return burn.run(burn.machine_burn, Error![]const u8, exportKeysBody, .{ m, arena, io, passphrase, options });
    }

    fn exportKeysBody(m: *Machine, arena: Allocator, io: std.Io, passphrase: []const u8, options: ExportKeysOptions) Error![]const u8 {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return key_file.write(&t, arena, io, passphrase, options);
    }

    /// Take the room keys out of such a file. Nothing is taken when it returns an error.
    /// Whoever wrote the file knew the passphrase; who made the keys is not proven.
    pub fn importRoomKeys(m: *Machine, arena: Allocator, io: std.Io, passphrase: []const u8, text: []const u8, limits: ImportKeysLimits) ImportKeysError!Imported {
        return burn.run(burn.machine_burn, ImportKeysError!Imported, importKeysBody, .{ m, arena, io, passphrase, text, limits });
    }

    fn importKeysBody(m: *Machine, arena: Allocator, io: std.Io, passphrase: []const u8, text: []const u8, limits: ImportKeysLimits) ImportKeysError!Imported {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const out = try key_file.read(&t, arena, io, passphrase, text, limits);
        try t.commit(.durable);
        return out;
    }

    pub const MakeKeyBundleError = key_bundle.MakeError;
    pub const ShareKeyBundleOptions = key_bundle.Options;
    pub const ShareKeyBundleError = key_bundle.ShareError;
    pub const ExpectKeyBundleError = key_bundle.ExpectError;
    pub const ImportKeyBundleError = key_bundle.ImportError;

    /// The keys of `room` for `user`, whom our user is about to invite, so that they can
    /// read what was written before. The machine does not know the room's history
    /// visibility: call this only while it is `shared` or `world_readable`. In the bundle are the sessions whose makers allow it, as far
    /// as they are here: take those of `room` out of the backup first (`importBackup`).
    /// Null if there are none.
    ///
    /// Upload `KeyBundle.data` to the media repository, call `shareKeyBundle` with its
    /// address and `file` until it says `queued`, send what `outgoing` has, and then
    /// invite the user. `file` is a secret: `wipe` it.
    pub fn makeKeyBundle(m: *Machine, arena: Allocator, io: std.Io, room: []const u8, user: []const u8, file: *attachment.File) MakeKeyBundleError!?KeyBundle {
        return burn.run(burn.machine_burn, MakeKeyBundleError!?KeyBundle, makeKeyBundleBody, .{ m, arena, io, room, user, file });
    }

    fn makeKeyBundleBody(m: *Machine, arena: Allocator, io: std.Io, room: []const u8, user: []const u8, file: *attachment.File) MakeKeyBundleError!?KeyBundle {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const out = try key_bundle.make(&t, arena, io, room, user, file) orelse return null;
        errdefer file.wipe();
        try t.commit(.durable);
        return out;
    }

    /// Tell `user`'s devices where the bundle is and how to open it: those only that
    /// the user signed, whatever `setLocalTrust` says. `encrypt` waits for a
    /// `prepareRoom` afterwards, because `user` can read the room from now on; if
    /// `prepareRoom` does not find them among the members then, it makes a new key.
    /// `queued` with no `devices` means that nobody gets the keys; `left_out` says why.
    // secret-api-ok: the result is a state, a count and names of devices; the file key goes into encrypted messages only.
    pub fn shareKeyBundle(m: *Machine, arena: Allocator, io: std.Io, room: []const u8, user: []const u8, url: []const u8, file: *const attachment.File, options: ShareKeyBundleOptions) ShareKeyBundleError!SharedKeyBundle {
        return burn.run(burn.machine_burn, ShareKeyBundleError!SharedKeyBundle, shareKeyBundleBody, .{ m, arena, io, room, user, url, file, options });
    }

    fn shareKeyBundleBody(m: *Machine, arena: Allocator, io: std.Io, room: []const u8, user: []const u8, url: []const u8, file: *const attachment.File, options: ShareKeyBundleOptions) ShareKeyBundleError!SharedKeyBundle {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const out = try key_bundle.give(&t, arena, io, room, user, url, file, options);
        try t.commit(.durable);
        if (out.devices != 0) if (m.ready.fetchSwapRemove(room)) |old| m.gpa.free(old.key);
        return out;
    }

    /// Our user has accepted an invitation to `room` that came from `inviter`: for a day a
    /// bundle of theirs is welcome, whether it is here already or comes later.
    /// `keyBundles` has it then.
    pub fn expectKeyBundle(m: *Machine, now_ms: i64, room: []const u8, inviter: []const u8) ExpectKeyBundleError!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try key_bundle.expect(&t, now_ms, room, inviter);
        try t.commit(.durable);
    }

    /// The bundles that `expectKeyBundle` lets in and that are here. Ask at the start and
    /// after each `receiveSync`, and for those that are `ready` download `url` and call
    /// `importKeyBundle`. The server deletes old files: if there is none,
    /// `forgetKeyBundle`. No entry for a room: nothing has come, and most inviters send
    /// nothing. Of the bundles that came before the invitation was accepted 16 are kept
    /// for each sender and 512 in all, those of strangers go first.
    pub fn keyBundles(m: *Machine, arena: Allocator, now_ms: i64) Error![]const WaitingKeyBundle {
        return burn.run(burn.machine_burn, Error![]const WaitingKeyBundle, keyBundlesBody, .{ m, arena, now_ms });
    }

    fn keyBundlesBody(m: *Machine, arena: Allocator, now_ms: i64) Error![]const WaitingKeyBundle {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return key_bundle.waiting(&t, arena, now_ms);
    }

    /// Take the room keys out of the bundle for `room`, whose file is `data` as it was
    /// downloaded. The memory for it is several times its size: put a limit on the
    /// download. Keys of other rooms in it are `Imported.refused`.
    ///
    /// Only the inviter's word says whose these keys are: what they open has the trust
    /// `unknown_device`, and `Decrypted.given_by` is to be shown.
    pub fn importKeyBundle(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, data: []const u8) ImportKeyBundleError!Imported {
        return burn.run(burn.machine_burn, ImportKeyBundleError!Imported, importKeyBundleBody, .{ m, arena, io, now_ms, room, data });
    }

    fn importKeyBundleBody(m: *Machine, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, data: []const u8) ImportKeyBundleError!Imported {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        const out = try key_bundle.import(&t, arena, io, now_ms, room, data);
        try t.commit(.durable);
        return out;
    }

    /// Do not wait for a bundle for `room` any longer.
    pub fn forgetKeyBundle(m: *Machine, room: []const u8) Error!void {
        return burn.run(burn.machine_burn, Error!void, forgetKeyBundleBody, .{ m, room });
    }

    fn forgetKeyBundleBody(m: *Machine, room: []const u8) Error!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try key_bundle.forget(&t, room);
        try t.commit(.durable);
    }

    /// Who said that they keep the key of a session from us, and why. Anybody on
    /// the way can have written that.
    pub fn withheld(m: *Machine, arena: Allocator, room: []const u8, session_id: []const u8) Error![]const Withheld {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return room_key.whyWithheld(&t, arena, room, session_id);
    }

    /// One device, null if it is not known (yet).
    pub fn device(m: *Machine, arena: Allocator, user: []const u8, id: []const u8) Error!?Device {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return users.device(&t, arena, user, id);
    }

    /// The known devices of `user`, ours among them, in the order of their ids' length, then text.
    pub fn devices(m: *Machine, arena: Allocator, user: []const u8) Error![]const Device {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return users.devices(&t, arena, user);
    }

    /// The cross-signing identity of `user`, null if there is none or it is not known (yet).
    // secret-api-ok: `Identity` has the two keys as the server lists them, the public halves
    pub fn identity(m: *Machine, user: []const u8) Error!?Identity {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        return users.identityOf(&t, user);
    }

    /// What the user decided about a device. This device itself stays verified.
    pub fn setLocalTrust(m: *Machine, user: []const u8, id: []const u8, trust: LocalTrust) (Error || error{UnknownDevice})!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try users.setLocalTrust(&t, user, id, trust);
        try t.commit(.durable);
    }

    /// The user accepts the changed identity of `user` without verifying it. A
    /// `verification_violation` stays.
    pub fn pin(m: *Machine, user: []const u8) (Error || error{UnknownUser})!void {
        return m.accept(user, false);
    }

    /// The user accepts the identity of `user` and that it is no longer a verified one.
    pub fn withdrawVerification(m: *Machine, user: []const u8) (Error || error{UnknownUser})!void {
        return m.accept(user, true);
    }

    fn accept(m: *Machine, user: []const u8, forget: bool) (Error || error{UnknownUser})!void {
        var t: Txn = undefined;
        t.begin(m);
        defer t.end();
        try users.accept(&t, user, forget);
        try t.commit(.durable);
    }
};

/// What an answer changed.
pub const Completed = struct {
    /// Users whose devices or identity are not as they were.
    changed_users: []const []const u8 = &.{},
    /// Keys in the answer that were not accepted: a broken client, or a server
    /// that makes keys up. The keys known before stay.
    refused: []const Refused = &.{},
    /// The one `requestRoomVerification` asked for: now it has its id.
    verification: ?Verification = null,
};

pub const Refused = struct {
    user: []const u8,
    /// The device id, or the usage of the cross-signing key.
    key: []const u8,
    why: identity_keys.Refusal,
};

/// A fresh request id. It has to be unique, not secret.
pub fn newId(io: std.Io) RequestId {
    var bytes: [16]u8 = undefined;
    io.random(&bytes);
    return std.fmt.bytesToHex(bytes, .lower);
}
