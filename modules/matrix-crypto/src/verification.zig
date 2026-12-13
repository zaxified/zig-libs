// SPDX-License-Identifier: MIT

//! Interactive verification, with emoji or numbers (`m.sas.v1`) or with a QR
//! code (`m.reciprocate.v1`), over to-device messages or in a room: the event
//! flow around `matrix-sas`. A verification lives in the store
//! (table `verifications`, `user, id`), so it goes on after a restart and every
//! step of it is written together with the message it sends.
//!
//! None of these messages is trusted: whoever can write them can end a
//! verification, but only the two people who compare the same string, or scan
//! a screen they see, can make it succeed.

const std = @import("std");
const matrix_json = @import("matrix-json");
const matrix_sas = @import("matrix-sas");
const account = @import("account.zig");
const cross_signing = @import("cross_signing.zig");
const gossip = @import("gossip.zig");
const identity = @import("identity.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const outbox = @import("outbox.zig");
const public = @import("public.zig");
const record = @import("record.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Txn = txn.Txn;
const DeviceRecord = identity.DeviceRecord;

/// A verification that takes longer is cancelled; an ended one is remembered as long.
pub const lifetime_ms = 10 * 60 * 1000;
/// How long the user is asked, if the request is not older than `lifetime_ms` before that.
pub const prompt_ms = 2 * 60 * 1000;
/// A request from further in the future is dropped.
const max_ahead_ms = 5 * 60 * 1000;
/// Verifications that are remembered, with one user and with all others than our own.
pub const max_per_user = 8;
pub const max_with_others = 32;
pub const max_waiting_cancels = 32;
const max_id_length = 255;
const max_code_length = 255;
const max_start_length = 4 * 1024;
const max_room_length = 255;
/// A verification in a room takes at most seven from each side.
const max_seen = 16;
/// Of a QR code. "It is recommended to use at least 8 bytes"; the Rust SDK takes 16.
const secret_length = 16;
/// The most a QR code holds.
const max_scanned_length = 2953;
/// Devices in one request.
const max_per_request = 250;

const prefix = "m.key.verification.";
const sas_method = "m.sas.v1";
const show_method = "m.qr_code.show.v1";
const scan_method = "m.qr_code.scan.v1";
/// What a code is answered with; offered beside both of the others.
const reciprocate_method = "m.reciprocate.v1";
const request_msgtype = "m.key.verification.request";

/// Why a verification ended, as `m.key.verification.cancel` says it.
pub const code = struct {
    pub const user = "m.user";
    pub const timeout = "m.timeout";
    pub const accepted = "m.accepted";
    pub const unknown_method = "m.unknown_method";
    pub const unexpected_message = "m.unexpected_message";
    pub const key_mismatch = "m.key_mismatch";
    pub const invalid_message = "m.invalid_message";
    pub const mismatched_commitment = "m.mismatched_commitment";
    pub const mismatched_sas = "m.mismatched_sas";
};

/// Ways to verify each other.
pub const Methods = struct {
    /// Emoji or numbers: `Machine.startSas`.
    sas: bool = false,
    /// We show a QR code, the other device scans it: `Machine.verificationCode`.
    show_code: bool = false,
    /// We scan what the other device shows: `Machine.scanVerificationCode`.
    scan_code: bool = false,

    fn any(m: Methods) bool {
        return m.sas or m.show_code or m.scan_code;
    }

    /// Those this device knows.
    fn ours(m: *const machine.Machine) Methods {
        return .{ .sas = true, .show_code = m.shows_codes, .scan_code = m.scans_codes };
    }

    /// Those the other side names in `content`.
    fn offered(content: Value) Methods {
        const codes = json.lists(content, "methods", reciprocate_method);
        return .{
            .sas = json.lists(content, "methods", sas_method),
            .show_code = codes and json.lists(content, "methods", show_method),
            .scan_code = codes and json.lists(content, "methods", scan_method),
        };
    }

    fn common(us: Methods, them: Methods) Methods {
        return .{
            .sas = us.sas and them.sas,
            .show_code = us.show_code and them.scan_code,
            .scan_code = us.scan_code and them.show_code,
        };
    }

    fn names(m: Methods, a: Allocator) Allocator.Error!Value {
        var out: std.json.Array = .init(a);
        if (m.sas) try out.append(.{ .string = sas_method });
        if (m.show_code) try out.append(.{ .string = show_method });
        if (m.scan_code) try out.append(.{ .string = scan_method });
        if (m.show_code or m.scan_code) try out.append(.{ .string = reciprocate_method });
        return .{ .array = out };
    }
};

/// One verification as the user sees it.
pub const Verification = struct {
    user: []const u8,
    /// Null while several devices are asked and none has answered.
    device: ?[]const u8,
    /// With `user`, its name in every call.
    id: []const u8,
    /// The room whose messages it goes through, null for to-device messages.
    room: ?[]const u8,
    we_asked: bool,
    state: State,

    pub const State = union(enum) {
        /// We asked; nobody has answered yet.
        requested,
        /// The other side asks our user: `acceptVerification` or `cancelVerification`.
        asked: Asked,
        /// Both sides take part, in one of these ways: one of them has to start.
        ready: Methods,
        /// The devices exchange keys.
        exchanging,
        /// Show this and ask the user whether the other device shows the same:
        /// `confirmVerification`, or `cancelVerification` with `.mismatched_sas`.
        compare: Short,
        /// The other side says that it has scanned our code. Ask the user whether
        /// the other device shows that it worked: `confirmVerification`, or
        /// `cancelVerification`. If the code had held wrong keys, that device would
        /// show an error now.
        confirm_scan,
        /// We have scanned their code, and its keys are the right ones: show that,
        /// the other user is asked about it. It is `done` with the next message of the
        /// other side. That message proves nothing (a server can write it): what
        /// verifies the keys is our scan.
        scanned,
        /// Our user said yes; the other one has not yet.
        confirmed,
        done: Verified,
        cancelled: Cancelled,
    };

    pub const Asked = struct {
        /// False: the device is not known yet. Our own devices are asked for by
        /// themselves; another user has to be followed (`Machine.trackUsers`). Then
        /// complete what `outgoing` has before accepting.
        device_known: bool,
        /// What both sides know. If it is nothing, another device of our user may
        /// know more: say so, and leave it to the user to refuse.
        methods: Methods,
    };

    pub const Short = struct {
        /// Null if one of the two devices cannot show them.
        emoji: ?[7]matrix_sas.emoji.Emoji,
        /// The same for three numbers.
        decimals: ?[3]u16,
    };

    /// What the other side vouched for and is verified now.
    pub const Verified = struct {
        /// The device's key: its `local_trust` is `verified`, and a device of our own
        /// is signed if the private key for it is here.
        device: bool,
        user: User,

        pub const User = enum {
            /// The other device said nothing of its user's identity.
            not_vouched,
            /// It vouched for another identity than the one known here, or none is known
            /// here. The device is verified, so this is its word: the server may show a
            /// false identity. Warn our user. (Or the identity was changed a moment ago.)
            other_identity,
            /// The identity is right, but we have no private key to sign it with, or ours is not verified.
            not_signed,
            /// Signed: `Identity.verified` when the server shows it.
            signed,
            /// Our own identity, which counts at once.
            verified,
        };
    };

    pub const Cancelled = struct {
        /// `code`, or another one the other side gave.
        code: []const u8,
        by_us: bool,
    };
};

const Stage = enum(u8) {
    requested,
    asked,
    ready,
    /// We sent `start`.
    started,
    /// We sent `accept`.
    accepted,
    /// We sent the key first, having started.
    key_sent,
    compare,
    confirmed,
    done,
    cancelled,
    /// They scanned our code; our user has not said yes.
    confirm_scan,
    /// We scanned theirs.
    scanned,

    fn over(s: Stage) bool {
        return s == .done or s == .cancelled;
    }
};

pub const Record = struct {
    pub const version = 1;
    stage: Stage,
    we_asked: bool,
    began_ms: i64,
    until_ms: i64,
    /// Those we asked, or the one that takes part. None when we asked in a room
    /// and nobody has answered yet.
    devices: []const []const u8,
    /// Empty: to-device messages.
    room: []const u8 = "",
    /// Events of a room that were read: a client may be given them again.
    seen: []const []const u8 = &.{},
    /// What the side that asked offered; from `ready` on, what both know.
    methods: Methods = .{},
    /// Of the code we showed.
    code_secret: ?[secret_length]u8 = null,
    keys: ?Keys = null,
    we_started: bool = false,
    /// The content of the `start` that counts: ours, or one that came without a request.
    start: []const u8 = "",
    commitment: []const u8 = "",
    emoji: bool = false,
    decimal: bool = false,
    ephemeral: ?Ephemeral = null,
    shared: ?Shared = null,
    vouched: ?Vouched = null,
    verified: Verified = .{},
    code: []const u8 = "",
    by_us: bool = false,

    const Ephemeral = struct { secret: [32]u8, public: [32]u8 };
    const Shared = struct { prk: [32]u8, ours: [32]u8, theirs: [32]u8 };
    /// Their message authentication codes, or the scanned code, were right for these.
    const Vouched = struct { device: bool, master: bool, other_master: bool };
    const Verified = struct { device: bool = false, user: UserTag = .not_vouched };
    const UserTag = enum(u8) { not_vouched, not_signed, signed, verified, other_identity };
};

/// The keys the verification is about, as they were when it began. What is
/// compared, vouched for and verified is these, whatever the server lists later.
const Keys = struct {
    device: [32]u8,
    master: ?[32]u8,
    /// Our user's master key, and whether it was verified, so that we vouch for it.
    own: ?[32]u8,
    own_verified: bool,
};

pub const StepError = txn.Error || error{
    /// There is none with this user and id, or no longer.
    UnknownVerification,
    /// Not now: look at `Verification.state`.
    WrongState,
    /// `Asked.device_known` is false, or the device is gone.
    UnknownDevice,
    /// `Methods` says no to this one.
    NoCommonMethod,
    /// The user has a device whose id is one of the user's cross-signing keys.
    /// Servers do not allow that. Warn our user.
    DeviceNamedLikeKey,
};

pub const RequestError = txn.Error || error{
    /// No such device, or none at all that could answer.
    UnknownDevice,
    /// `max_per_user` or `max_with_others` are open.
    TooManyVerifications,
};

pub const RoomRequestError = RequestError || error{
    InvalidRoomId,
    /// Verify our own devices with `requestVerification`.
    OwnUser,
};

pub const IdentityError = error{
    /// A code holds the identities of both sides, and one has none, or it is not
    /// known here.
    UnknownIdentity,
    /// Only who knows their own identity to be the right one can tell somebody
    /// else so. Verify this device first, or compare emoji.
    OwnIdentityNotVerified,
};

pub const CodeError = StepError || IdentityError || std.Io.RandomSecureError;

pub const ScanError = StepError || IdentityError || error{
    /// Not a code of a Matrix verification, or not one for these two users.
    InvalidCode,
    /// The code of another verification: the other device may show an old one.
    OtherVerification,
};

/// A verification in the step `t`.
const Flow = struct {
    t: *Txn,
    io: std.Io,
    now_ms: i64,
    user: []const u8,
    id: []const u8,
    r: Record,

    fn key(f: *const Flow) Allocator.Error![]u8 {
        return f.t.key(&.{ f.user, f.id });
    }

    fn save(f: *const Flow) Allocator.Error!void {
        try f.t.put(.verifications, try f.key(), f.r);
        if (f.r.room.len != 0 and !f.r.we_asked) {
            const k = try questionKey(f.t, f.r.room, f.id, f.user);
            if (f.r.stage == .asked) try f.t.putBytes(.meta, k, &.{}) else try f.t.delete(.meta, k);
        }
        const known = if (f.t.verifications) |*l| l else return;
        for (known.items) |*h| if (h.is(f.user, f.id)) {
            h.stage = f.r.stage;
            h.until_ms = f.r.until_ms;
            return;
        };
        try known.append(f.t.kept.allocator(), try Head.of(f.user, f.id, &f.r).keep(f.t));
    }

    /// Its time is over. Further away than it can be: the clock was set back.
    fn late(f: *const Flow) bool {
        return Head.of(f.user, f.id, &f.r).late(f.now_ms);
    }

    /// End it, because it is `late`. False: nothing is left of it.
    fn expired(f: *Flow) txn.Error!bool {
        // The others may be at it: a question nobody answered just goes away.
        if (f.r.stage.over() or f.r.stage == .asked) {
            try forget(f.t, .of(f.user, f.id, &f.r));
            return false;
        }
        try f.cancel(code.timeout);
        return true;
    }

    fn own(f: *const Flow) bool {
        return std.mem.eql(u8, f.user, f.t.m.user_id);
    }

    /// The device that takes part.
    fn device(f: *const Flow) []const u8 {
        return f.r.devices[0];
    }

    /// `content` as a message of this verification.
    fn named(f: *const Flow, content: Value) Allocator.Error!Value {
        const a = f.t.arena();
        var v = content;
        if (f.r.room.len == 0) {
            try v.object.put(a, "transaction_id", .{ .string = f.id });
        } else try v.object.put(a, "m.relates_to", try json.build(a, .{ .rel_type = "m.reference", .event_id = f.id }));
        return v;
    }

    /// `content` to each of `devices`, or once to the room.
    fn send(f: *const Flow, comptime kind: Kind, devices: []const []const u8, content: Value) Allocator.Error!void {
        const a = f.t.arena();
        const v = try f.named(content);
        if (f.r.room.len != 0) {
            _ = try outbox.addRoom(f.t, f.io, f.r.room, prefix ++ @tagName(kind), v);
            return;
        }
        var rest = devices;
        while (rest.len != 0) {
            const n = @min(rest.len, max_per_request);
            var messages: std.json.ObjectMap = .empty;
            for (rest[0..n]) |d| try json.putNested(a, &messages, f.user, d, v);
            _ = try outbox.add(f.t, f.io, prefix ++ @tagName(kind), .{ .object = messages }, null);
            rest = rest[n..];
        }
    }

    fn sendCancel(f: *const Flow, devices: []const []const u8, why: []const u8) Allocator.Error!void {
        if (f.t.waiting_cancels) |*n| n.* += 1;
        try f.send(.cancel, devices, try json.build(f.t.arena(), .{ .code = why, .reason = reason(why) }));
    }

    /// It is over: nothing secret stays.
    fn end(f: *Flow, stage: Stage) void {
        const r = &f.r;
        r.stage = stage;
        r.until_ms = f.now_ms +| lifetime_ms;
        r.keys = null;
        r.ephemeral = null;
        r.shared = null;
        r.code_secret = null;
        r.seen = &.{};
        r.start = "";
        r.commitment = "";
    }

    fn cancel(f: *Flow, why: []const u8) txn.Error!void {
        // What others make us refuse waits a limited number of times for a server that does
        // not answer. Beyond that they are not told, and their request ends in time.
        const ours = f.r.stage != .asked or std.mem.eql(u8, why, code.user);
        if (ours or try outbox.waitingCancels(f.t) < max_waiting_cancels) try f.sendCancel(f.r.devices, why);
        f.end(.cancelled);
        f.r.code = why;
        f.r.by_us = true;
        try f.save();
    }

    /// The two parties, as the calculations want them.
    fn sas(f: *const Flow) matrix_sas.Flow {
        const us: matrix_sas.Party = .{ .user_id = f.t.m.user_id, .device_id = f.t.m.device_id };
        const them: matrix_sas.Party = .{ .user_id = f.user, .device_id = f.device() };
        return .{
            .starter = if (f.r.we_started) us else them,
            .accepter = if (f.r.we_started) them else us,
            .transaction_id = f.id,
            .we_are = if (f.r.we_started) .starter else .accepter,
        };
    }

    fn established(f: *const Flow, out: *matrix_sas.Established) void {
        const s = &f.r.shared.?;
        out.* = .{ .prk = s.prk, .our_public = s.ours, .their_public = s.theirs };
    }

    // ---- the steps ----

    /// The keys as they are known now; null if the device is not.
    fn keysNow(f: *const Flow) (txn.Error || error{DeviceNamedLikeKey})!?Keys {
        const d = try f.t.get(DeviceRecord, .devices, try f.t.key(&.{ f.user, f.device() })) orelse return null;
        const theirs = try f.t.get(identity.IdentityRecord, .identities, f.user);
        const ours = try users.ownIdentity(f.t);
        if (theirs) |*i| try cross_signing.checkNames(f.t, f.user, i);
        return .{
            .device = d.ed25519,
            .master = if (theirs) |i| i.master_key else null,
            .own = if (ours) |i| i.master_key else null,
            .own_verified = if (ours) |i| i.own_verified else false,
        };
    }

    /// Fix the keys; from now on the device takes part.
    fn begin(f: *Flow) (txn.Error || error{ UnknownDevice, DeviceNamedLikeKey })!void {
        f.r.keys = try f.keysNow() orelse return error.UnknownDevice;
        f.r.until_ms = f.r.began_ms +| lifetime_ms;
    }

    /// Whether the keys are still those it began with.
    fn unchanged(f: *const Flow) txn.Error!bool {
        const then = &f.r.keys.?;
        const now = f.keysNow() catch |err| switch (err) {
            error.DeviceNamedLikeKey => return false,
            else => |e| return e,
        } orelse return false;
        return std.mem.eql(u8, &then.device, &now.device) and sameKey(then.master, now.master) and sameKey(then.own, now.own);
    }

    fn step(f: *Flow, kind: Kind, content: Value) txn.Error!void {
        switch (kind) {
            .request => return, // the same once more
            .cancel => return f.cancelledByThem(content),
            .ready => return f.ready(content),
            .start => return f.theirStart(content),
            .done => {
                // Their user has seen that we scanned the code. With emoji theirs
                // comes after their `mac`, so ours was sent.
                if (f.r.stage != .scanned) return f.cancel(code.unexpected_message);
                return f.finish();
            },
            .accept => {
                if (f.r.stage != .started) return f.cancel(code.unexpected_message);
                return f.theirAccept(content);
            },
            .key => {
                if (f.r.stage != .accepted and f.r.stage != .key_sent) return f.cancel(code.unexpected_message);
                return f.theirKey(content);
            },
            .mac => {
                if ((f.r.stage != .compare and f.r.stage != .confirmed) or f.r.vouched != null) return f.cancel(code.unexpected_message);
                return f.theirMac(content);
            },
        }
    }

    fn cancelledByThem(f: *Flow, content: Value) txn.Error!void {
        const why = json.string(content, "code") orelse code.invalid_message;
        // Whichever device it was: the user refused, and the others need not ask any more.
        if (f.r.stage == .requested and f.r.devices.len > 1) try f.sendCancel(f.r.devices, code.user);
        f.end(.cancelled);
        f.r.code = if (why.len <= max_code_length) why else code.invalid_message;
        try f.save();
    }

    fn ready(f: *Flow, content: Value) txn.Error!void {
        const from = json.string(content, "from_device") orelse return f.cancel(code.invalid_message);
        if (f.r.stage != .requested) {
            // Another device of the user, which will get or has our `m.accepted`.
            if (!std.mem.eql(u8, from, f.device())) return;
            return f.cancel(code.unexpected_message);
        }
        const a = f.t.arena();
        if (f.r.room.len == 0) {
            const at = for (f.r.devices, 0..) |d, i| {
                if (std.mem.eql(u8, d, from)) break i;
            } else return; // not asked
            var others: std.ArrayList([]const u8) = .empty;
            for (f.r.devices, 0..) |d, i| if (i != at) try others.append(a, d);
            try f.sendCancel(others.items, code.accepted);
        } else if (!validName(from)) return f.cancel(code.invalid_message);
        f.r.devices = try a.dupe([]const u8, &.{from});
        f.begin() catch |err| switch (err) {
            error.UnknownDevice => {
                // The next try finds it.
                if (try users.isTracked(f.t, f.user)) try todo.remind(f.t, .dirty, f.user);
                return f.cancel(code.key_mismatch);
            },
            error.DeviceNamedLikeKey => return f.cancel(code.key_mismatch),
            else => |e| return e,
        };
        f.r.methods = f.r.methods.common(.offered(content));
        if (!f.r.methods.any()) return f.cancel(code.unknown_method);
        f.r.stage = .ready;
        try f.save();
    }

    fn start(f: *Flow) (txn.Error || error{NoCommonMethod})!void {
        if (!f.r.methods.sas) return error.NoCommonMethod;
        const a = f.t.arena();
        const content = try f.named(try json.build(a, .{
            .from_device = f.t.m.device_id,
            .method = sas_method,
            .key_agreement_protocols = try json.strings(a, &.{matrix_sas.sas.key_agreement_protocol}),
            .hashes = try json.strings(a, &.{matrix_sas.sas.hash}),
            .message_authentication_codes = try json.strings(a, &.{matrix_sas.sas.message_authentication_code}),
            .short_authentication_string = try json.strings(a, &.{ "decimal", "emoji" }),
        }));
        f.r.start = try json.text(a, content);
        f.r.we_started = true;
        f.r.stage = .started;
        try f.send(.start, f.r.devices, content);
        try f.save();
    }

    fn theirStart(f: *Flow, content: Value) txn.Error!void {
        const from = json.string(content, "from_device") orelse return f.cancel(code.invalid_message);
        const method = json.string(content, "method") orelse "";
        const our_method = switch (f.r.stage) {
            .ready => null,
            .started => sas_method,
            .scanned => {
                if (!std.mem.eql(u8, from, f.device()) or !std.mem.eql(u8, method, reciprocate_method)) return f.cancel(code.unexpected_message);
                return f.bothScanned(content);
            },
            else => return f.cancel(code.unexpected_message),
        };
        if (!std.mem.eql(u8, from, f.device())) return f.cancel(code.unexpected_message);
        if (our_method) |ours| {
            // Both started. The smaller user counts, or the smaller device of one user.
            if (!std.mem.eql(u8, method, ours)) return f.cancel(code.unexpected_message);
            const order = if (f.own()) std.mem.order(u8, f.t.m.device_id, f.device()) else std.mem.order(u8, f.t.m.user_id, f.user);
            if (order == .lt) return f.save();
            f.r.we_started = false;
            f.r.start = "";
        }
        if (std.mem.eql(u8, method, reciprocate_method)) return f.theyScanned(content);
        return f.accept(content);
    }

    /// Answer `start_content`: the hash of our key goes out before we see theirs.
    fn accept(f: *Flow, start_content: Value) txn.Error!void {
        if (!offersSas(start_content)) return f.cancel(code.unknown_method);
        const a = f.t.arena();
        f.r.emoji = json.lists(start_content, "short_authentication_string", "emoji");
        f.r.decimal = json.lists(start_content, "short_authentication_string", "decimal");
        const e = try f.draw();
        const commitment = matrix_sas.commitment(a, &e.public, start_content) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return f.cancel(code.invalid_message), // a number canonical JSON does not have
        };
        var shown: std.ArrayList([]const u8) = .empty;
        if (f.r.decimal) try shown.append(a, "decimal");
        if (f.r.emoji) try shown.append(a, "emoji");
        try f.send(.accept, f.r.devices, try json.build(a, .{
            .commitment = @as([]const u8, try a.dupe(u8, &commitment)),
            .hash = matrix_sas.sas.hash,
            .key_agreement_protocol = matrix_sas.sas.key_agreement_protocol,
            .message_authentication_code = matrix_sas.sas.message_authentication_code,
            .short_authentication_string = try json.strings(a, shown.items),
        }));
        f.r.start = "";
        f.r.stage = .accepted;
        try f.save();
    }

    /// A new key pair, in the record.
    fn draw(f: *Flow) Allocator.Error!*const Record.Ephemeral {
        const e = try f.t.arena().create(matrix_sas.Ephemeral);
        matrix_sas.Ephemeral.generate(f.io, e);
        f.r.ephemeral = .{ .secret = e.secret, .public = e.public };
        return &f.r.ephemeral.?;
    }

    fn sendKey(f: *const Flow) Allocator.Error!void {
        const a = f.t.arena();
        try f.send(.key, f.r.devices, try json.build(a, .{ .key = try json.base64(a, 32, &f.r.ephemeral.?.public) }));
    }

    fn theirAccept(f: *Flow, content: Value) txn.Error!void {
        const commitment = json.string(content, "commitment") orelse return f.cancel(code.invalid_message);
        for ([_][]const u8{ "hash", "key_agreement_protocol", "message_authentication_code" }, [_][]const u8{
            matrix_sas.sas.hash, matrix_sas.sas.key_agreement_protocol, matrix_sas.sas.message_authentication_code,
        }) |name, ours| if (!std.mem.eql(u8, json.string(content, name) orelse "", ours)) return f.cancel(code.unknown_method);
        f.r.emoji = json.lists(content, "short_authentication_string", "emoji");
        f.r.decimal = json.lists(content, "short_authentication_string", "decimal");
        if (!f.r.emoji and !f.r.decimal) return f.cancel(code.unknown_method);
        if (matrix_json.signing.decodeBase64(32, commitment) == null) return f.cancel(code.invalid_message);
        f.r.commitment = commitment;
        _ = try f.draw();
        try f.sendKey();
        f.r.stage = .key_sent;
        try f.save();
    }

    fn theirKey(f: *Flow, content: Value) txn.Error!void {
        const theirs = json.key(content, "key") orelse return f.cancel(code.invalid_message);
        const a = f.t.arena();
        const e = try a.create(matrix_sas.Ephemeral);
        e.* = .{ .secret = f.r.ephemeral.?.secret, .public = f.r.ephemeral.?.public };
        const out = try a.create(matrix_sas.Established);
        if (f.r.we_started) {
            const start_content = try identity.parseStored(a, f.r.start);
            e.establishAsStarter(a, &theirs, f.r.commitment, start_content, out) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.MismatchedCommitment => f.cancel(code.mismatched_commitment),
                error.NonContributoryKey => f.cancel(code.invalid_message),
                else => error.CorruptStore, // our own text and key pair
            };
        } else {
            e.establishAsAccepter(&theirs, out) catch |err| return switch (err) {
                error.NonContributoryKey => f.cancel(code.invalid_message),
                error.AlreadyUsed => error.CorruptStore,
            };
            try f.sendKey();
        }
        f.r.ephemeral = null;
        f.r.shared = .{ .prk = out.prk, .ours = out.our_public, .theirs = out.their_public };
        f.r.stage = .compare;
        try f.save();
    }

    /// The ids of a device and a master key in `mac`.
    fn keyId(f: *const Flow, name: []const u8) Allocator.Error![]const u8 {
        return account.keyId(f.t.arena(), "ed25519", name);
    }

    fn masterKey(f: *const Flow, k: *const [32]u8) Allocator.Error!matrix_sas.Key {
        return .{ .id = try f.keyId(try json.base64(f.t.arena(), 32, k)), .public = k.* };
    }

    fn theirMac(f: *Flow, content: Value) txn.Error!void {
        const a = f.t.arena();
        const keys = &f.r.keys.?;
        var known: std.ArrayList(matrix_sas.Key) = .empty;
        try known.append(a, .{ .id = try f.keyId(f.device()), .public = keys.device });
        if (keys.master) |*k| try known.append(a, try f.masterKey(k));
        const good = try a.alloc(bool, known.items.len);
        const shared = try a.create(matrix_sas.Established);
        f.established(shared);
        shared.verifyMacContent(a, &f.sas(), content, known.items, good) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Malformed => f.cancel(code.invalid_message),
            error.MismatchedMac, error.AmbiguousKeyId, error.NoKnownKey => f.cancel(code.key_mismatch),
            error.LengthMismatch => unreachable,
        };
        f.r.vouched = .{ .device = good[0], .master = good.len > 1 and good[1], .other_master = false };
        // The names are under a MAC of their own, so they are what the other device wrote.
        if (!f.r.vouched.?.master) for (json.get(content, "mac").?.object.keys()) |id| {
            const at = std.mem.cutPrefix(u8, id, "ed25519:") orelse continue;
            if (!std.mem.eql(u8, at, f.device()) and matrix_json.signing.decodeBase64(32, at) != null) f.r.vouched.?.other_master = true;
        };
        if (f.r.stage == .confirmed) return f.finish();
        try f.save();
    }

    // ---- with a code ----

    /// The code of this verification as it has to be, without its secret: the one
    /// we show, or one they show in `their_mode`.
    fn payload(f: *const Flow, their_mode: ?matrix_sas.qr.Mode) IdentityError!matrix_sas.QrPayload {
        const keys = &f.r.keys.?;
        const own_master = keys.own orelse return error.UnknownIdentity;
        const mode: matrix_sas.qr.Mode = their_mode orelse if (!f.own()) .other_user else if (keys.own_verified) .self_trusted else .self_untrusted;
        // Who tells somebody else what our identity is has to know that it is the right one.
        if (mode == .other_user or (mode == .self_untrusted and their_mode != null))
            if (!keys.own_verified) return error.OwnIdentityNotVerified;
        const us, const them = switch (mode) {
            .other_user => .{ own_master, keys.master orelse return error.UnknownIdentity },
            // Who shows the code has the master key, the other one is named by its device key, or the other way round.
            .self_trusted => if (their_mode == null) .{ own_master, keys.device } else .{ f.t.m.account.ed25519Key(), own_master },
            .self_untrusted => if (their_mode == null) .{ f.t.m.account.ed25519Key(), own_master } else .{ own_master, keys.device },
        };
        return .{
            .mode = mode,
            .flow_id = f.id,
            .first_key = if (their_mode == null) us else them,
            .second_key = if (their_mode == null) them else us,
            .secret = "",
        };
    }

    fn showCode(f: *Flow, arena: Allocator) CodeError![]u8 {
        if (f.r.stage != .ready) return error.WrongState;
        if (!f.r.methods.show_code) return error.NoCommonMethod;
        var it = try f.payload(null);
        if (f.r.code_secret == null) {
            const drawn = try f.t.arena().create([secret_length]u8);
            try f.io.randomSecure(drawn);
            f.r.code_secret = drawn.*;
            try f.save();
        }
        it.secret = &f.r.code_secret.?;
        const out = try arena.alloc(u8, it.encodedLength());
        return it.encode(out) catch error.CorruptStore; // the length is right, and no other id gets in
    }

    fn scan(f: *Flow, bytes: []const u8) ScanError!void {
        if (f.r.stage != .ready) return error.WrongState;
        if (!f.r.methods.scan_code) return error.NoCommonMethod;
        if (bytes.len > max_scanned_length) return error.InvalidCode;
        const theirs = matrix_sas.QrPayload.decode(bytes) catch return error.InvalidCode;
        if (f.own() == (theirs.mode == .other_user)) return error.InvalidCode;
        if (!std.mem.eql(u8, theirs.flow_id, f.id)) return error.OtherVerification;
        const right = try f.payload(theirs.mode);
        if (!std.mem.eql(u8, &theirs.first_key, &right.first_key) or !std.mem.eql(u8, &theirs.second_key, &right.second_key))
            return f.cancel(code.key_mismatch);
        f.r.vouched = .{ .device = theirs.mode == .self_untrusted, .master = theirs.mode != .self_untrusted, .other_master = false };
        const a = f.t.arena();
        try f.send(.start, f.r.devices, try json.build(a, .{
            .from_device = f.t.m.device_id,
            .method = reciprocate_method,
            .secret = try json.base64Slice(a, theirs.secret),
        }));
        f.r.we_started = true;
        f.r.stage = .scanned;
        try f.save();
    }

    /// Both of us scanned the other's code. Each has found the right keys in it, so there
    /// is nothing to ask the users. Of two that each wait for the other's word, as
    /// matrix-sdk-crypto does here, none would end.
    fn bothScanned(f: *Flow, content: Value) txn.Error!void {
        if (f.notOurCode(content)) |why| return f.cancel(why);
        return f.finish();
    }

    /// The secret shows that they have seen our screen. Why it does not, if so.
    fn notOurCode(f: *const Flow, content: Value) ?[]const u8 {
        const secret = &(f.r.code_secret orelse return code.unexpected_message);
        var shown: matrix_sas.QrPayload = undefined;
        shown.secret = secret;
        return if (shown.secretMatches(json.string(content, "secret") orelse "")) null else code.key_mismatch;
    }

    fn theyScanned(f: *Flow, content: Value) txn.Error!void {
        if (f.notOurCode(content)) |why| return f.cancel(why);
        const their_device = f.own() and f.r.keys.?.own_verified;
        f.r.vouched = .{ .device = their_device, .master = !their_device, .other_master = false };
        f.r.code_secret = null;
        f.r.stage = .confirm_scan;
        try f.save();
    }

    /// Our user says that both devices show the same.
    fn confirm(f: *Flow) txn.Error!void {
        if (!try f.unchanged()) return f.cancel(code.key_mismatch);
        const a = f.t.arena();
        var keys: std.ArrayList(matrix_sas.Key) = .empty;
        try keys.append(a, .{ .id = try f.keyId(f.t.m.device_id), .public = f.t.m.account.ed25519Key() });
        if (f.r.keys.?.own_verified) try keys.append(a, try f.masterKey(&f.r.keys.?.own.?));
        const shared = try a.create(matrix_sas.Established);
        f.established(shared);
        const content = shared.macContent(a, &f.sas(), keys.items) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.AmbiguousKeyId => return f.cancel(code.key_mismatch), // our device is named like our key
        };
        try f.send(.mac, f.r.devices, content);
        f.r.stage = .confirmed;
        if (f.r.vouched != null) return f.finish();
        try f.save();
    }

    /// Both users have said yes, and the other device vouched for its keys; or
    /// one device scanned the other's code, and the user there has seen that.
    fn finish(f: *Flow) txn.Error!void {
        // Other keys than those that were compared are not verified by this.
        if (!try f.unchanged()) return f.cancel(code.key_mismatch);
        const keys = f.r.keys.?;
        const vouched = f.r.vouched.?;
        var out: Record.Verified = .{ .device = vouched.device, .user = if (vouched.other_master) .other_identity else .not_vouched };
        if (vouched.master) out.user = f.verifyUser(&keys.master.?) catch |err| switch (err) {
            error.UnknownUser, error.UnknownDevice, error.KeyChanged, error.DeviceNamedLikeKey => return f.cancel(code.key_mismatch),
            error.MissingPrivateKey, error.OwnIdentityNotVerified => .not_signed,
            else => |e| return e,
        };
        if (vouched.device) {
            if (f.own()) cross_signing.verifyDevice(f.t, f.io, f.device(), &keys.device) catch |err| switch (err) {
                error.UnknownUser, error.UnknownDevice, error.KeyChanged, error.DeviceNamedLikeKey => return f.cancel(code.key_mismatch),
                error.MissingPrivateKey, error.OwnIdentityNotVerified => {},
                else => |e| return e,
            };
            users.setLocalTrust(f.t, f.user, f.device(), .verified) catch |err| switch (err) {
                error.UnknownDevice => unreachable, // `unchanged`
                else => |e| return e,
            };
        }
        try f.send(.done, f.r.devices, json.emptyObject());
        // That device gives them away now; it may have refused before. Some sign us
        // only when they have our `done`, which therefore goes first.
        if (out.user == .verified) try gossip.askMissing(f.t, f.io, f.now_ms, true);
        f.end(.done);
        f.r.verified = out;
        try f.save();
    }

    fn verifyUser(f: *Flow, master: *const [32]u8) cross_signing.VerifyError!Record.UserTag {
        if (!f.own()) {
            try cross_signing.verifyUser(f.t, f.io, f.user, master);
            return .signed;
        }
        if (!(try users.ownIdentity(f.t)).?.own_verified) try cross_signing.verifyUser(f.t, f.io, f.user, master);
        return .verified;
    }

    fn view(f: *const Flow, arena: Allocator) txn.Error!Verification {
        const r = &f.r;
        return .{
            .user = try arena.dupe(u8, f.user),
            .device = if (r.devices.len == 1) try arena.dupe(u8, f.device()) else null,
            .id = try arena.dupe(u8, f.id),
            .room = if (r.room.len != 0) try arena.dupe(u8, r.room) else null,
            .we_asked = r.we_asked,
            .state = switch (r.stage) {
                .requested => .requested,
                .asked => .{ .asked = .{
                    .device_known = try f.t.getBytes(.devices, try f.t.key(&.{ f.user, f.device() })) != null,
                    .methods = Methods.ours(f.t.m).common(r.methods),
                } },
                .ready => .{ .ready = r.methods },
                .started, .accepted, .key_sent => .exchanging,
                .compare => .{ .compare = try f.short() },
                .confirmed => .confirmed,
                .confirm_scan => .confirm_scan,
                .scanned => .scanned,
                .done => .{ .done = .{ .device = r.verified.device, .user = switch (r.verified.user) {
                    inline else => |tag| @field(Verification.Verified.User, @tagName(tag)),
                } } },
                .cancelled => .{ .cancelled = .{ .code = try arena.dupe(u8, r.code), .by_us = r.by_us } },
            },
        };
    }

    fn short(f: *const Flow) Allocator.Error!Verification.Short {
        const shared = try f.t.arena().create(matrix_sas.Established);
        f.established(shared);
        const s = shared.shortString(&f.sas());
        public.bytes(&s.bytes); // both users read it out
        return .{ .emoji = if (f.r.emoji) s.emojis() else null, .decimals = if (f.r.decimal) s.decimals() else null };
    }
};

fn sameKey(a: ?[32]u8, b: ?[32]u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, &a.?, &b.?);
}

/// A device id anybody could have.
fn validName(name: []const u8) bool {
    return name.len != 0 and name.len <= matrix_json.ids.max_id_length;
}

fn reason(why: []const u8) []const u8 {
    const texts = [_]struct { []const u8, []const u8 }{
        .{ code.user, "The user cancelled the verification." },
        .{ code.timeout, "The verification took too long." },
        .{ code.accepted, "Another device accepted the request." },
        .{ code.unknown_method, "The devices have no method in common." },
        .{ code.unexpected_message, "The message does not belong here." },
        .{ code.key_mismatch, "The keys are not the expected ones." },
        .{ code.invalid_message, "The message is malformed." },
        .{ code.mismatched_commitment, "The key is not the one committed to." },
        .{ code.mismatched_sas, "The users see different strings." },
    };
    for (texts) |t| if (std.mem.eql(u8, t[0], why)) return t[1];
    unreachable; // only codes of this file are sent
}

fn offersSas(start: Value) bool {
    return std.mem.eql(u8, json.string(start, "method") orelse "", sas_method) and
        json.lists(start, "key_agreement_protocols", matrix_sas.sas.key_agreement_protocol) and
        json.lists(start, "hashes", matrix_sas.sas.hash) and
        json.lists(start, "message_authentication_codes", matrix_sas.sas.message_authentication_code) and
        (json.lists(start, "short_authentication_string", "emoji") or json.lists(start, "short_authentication_string", "decimal"));
}

// ---- in the store ----

/// What counting and choosing needs of a verification.
pub const Head = struct {
    user: []const u8,
    id: []const u8,
    room: []const u8,
    /// The one that asked, if the other side did.
    asked_by: ?[]const u8,
    stage: Stage,
    until_ms: i64,

    fn of(user: []const u8, id: []const u8, r: *const Record) Head {
        return .{ .user = user, .id = id, .room = r.room, .asked_by = if (r.we_asked) null else r.devices[0], .stage = r.stage, .until_ms = r.until_ms };
    }

    /// A copy that stays as long as the step.
    fn keep(h: Head, t: *Txn) Allocator.Error!Head {
        const kept = t.kept.allocator();
        var out = h;
        out.user = try kept.dupe(u8, h.user);
        out.id = try kept.dupe(u8, h.id);
        out.room = try kept.dupe(u8, h.room);
        if (h.asked_by) |d| out.asked_by = try kept.dupe(u8, d);
        return out;
    }

    fn is(h: *const Head, user: []const u8, id: []const u8) bool {
        return std.mem.eql(u8, h.user, user) and std.mem.eql(u8, h.id, id);
    }

    fn late(h: Head, now_ms: i64) bool {
        return now_ms >= h.until_ms or h.until_ms -| now_ms > lifetime_ms;
    }
};

/// There as long as `user` asks ours in `room` and waits for an answer. The answer of
/// another device of ours has only the id of the request, and a server may give one id to
/// the requests of two users.
fn questionKey(t: *Txn, room: []const u8, id: []const u8, user: []const u8) Allocator.Error![]const u8 {
    return t.key(&.{ question, room, id, user });
}
const question = "verification question";

/// Of all verifications, read once in a step; `Flow.save` and `forget` keep it right.
fn heads(t: *Txn) txn.Error!*std.ArrayList(Head) {
    if (t.verifications) |*l| return l;
    var known: std.ArrayList(Head) = .empty;
    for (try all(t, undefined, 0)) |*f| try known.append(t.kept.allocator(), try Head.of(f.user, f.id, &f.r).keep(t));
    t.verifications = known;
    return &t.verifications.?;
}

/// Whether `r` has what the steps take for granted in its stage. No other is ever
/// written, so one that has not was damaged.
fn sound(r: *const Record) bool {
    if (r.devices.len == 0) return r.we_asked and r.room.len != 0 and (r.stage == .requested or r.stage.over());
    if (r.stage == .requested or r.stage.over()) return true;
    if (r.devices.len != 1) return false;
    if (r.stage == .asked) return true;
    const keys = &(r.keys orelse return false);
    if (keys.own_verified and keys.own == null) return false;
    if (r.vouched) |v| if (v.master and keys.master == null) return false;
    return switch (r.stage) {
        .ready, .started => true,
        .accepted, .key_sent => r.ephemeral != null,
        .compare, .confirmed => r.shared != null,
        .confirm_scan, .scanned => r.vouched != null,
        .requested, .asked, .done, .cancelled => unreachable, // above
    };
}

fn load(t: *Txn, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) txn.Error!?Flow {
    const r = try t.get(Record, .verifications, try t.key(&.{ user, id })) orelse return null;
    if (!sound(&r)) return error.CorruptStore;
    return .{ .t = t, .io = io, .now_ms = now_ms, .user = user, .id = id, .r = r };
}

fn all(t: *Txn, io: std.Io, now_ms: i64) txn.Error![]Flow {
    const entries = try t.scan(.verifications, "");
    const out = try t.arena().alloc(Flow, entries.len);
    for (out, entries) |*f, e| f.* = try load(t, io, now_ms, try store.part(e.key, 0), try store.part(e.key, 1)) orelse return error.CorruptStore;
    return out;
}

fn forget(t: *Txn, gone: Head) txn.Error!void {
    try t.delete(.verifications, try t.key(&.{ gone.user, gone.id }));
    if (gone.room.len != 0) try t.delete(.meta, try questionKey(t, gone.room, gone.id, gone.user));
    const known = if (t.verifications) |*l| l else return;
    for (known.items, 0..) |*h, i| if (h.is(gone.user, gone.id)) {
        _ = known.orderedRemove(i);
        return;
    };
}

/// End what has taken too long, forget what ended long ago.
pub fn expire(t: *Txn, io: std.Io, now_ms: i64) txn.Error!void {
    const known = try heads(t);
    var i: usize = 0;
    while (i < known.items.len) {
        const h = known.items[i];
        i += 1;
        if (!h.late(now_ms)) continue;
        var f = try load(t, io, now_ms, h.user, h.id) orelse return error.CorruptStore;
        if (!try f.expired()) i -= 1;
    }
}

/// Forget one that is over if there are too many; false if none of them is. What
/// strangers ask does not keep our user from asking somebody else, or somebody
/// our user follows from asking.
fn makeRoom(t: *Txn, user: []const u8, we_ask: bool) txn.Error!bool {
    const own = we_ask or std.mem.eql(u8, user, t.m.user_id);
    var with_user: usize = 0;
    var with_others: usize = 0;
    var oldest: ?Head = null;
    var oldest_of_user: ?Head = null;
    const known = (try heads(t)).items;
    for (known) |h| {
        const same = std.mem.eql(u8, h.user, user);
        const ours = std.mem.eql(u8, h.user, t.m.user_id);
        if (!ours) with_others += 1;
        if (same) with_user += 1;
        if (!h.stage.over()) continue;
        if (!ours and (oldest == null or h.until_ms < oldest.?.until_ms)) oldest = h;
        if (same and (oldest_of_user == null or h.until_ms < oldest_of_user.?.until_ms)) oldest_of_user = h;
    }
    if (with_user < max_per_user and (own or with_others < max_with_others)) return true;
    var gone = if (with_user >= max_per_user) oldest_of_user else oldest;
    if (gone == null and with_user < max_per_user and try users.isTracked(t, user)) {
        // Nobody has answered it, so it goes without a word, as it would a little
        // later. Our own user is always followed.
        for (known) |h| if (h.stage == .asked and (gone == null or h.until_ms < gone.?.until_ms) and !try users.isTracked(t, h.user)) {
            gone = h;
        };
    }
    const h = gone orelse return false;
    try forget(t, h);
    return true;
}

// ---- what the other side sends ----

const Kind = enum { request, ready, start, accept, key, mac, done, cancel };

/// Why a message changed nothing; the names are those of `ToDevice.Reason`.
const Refusal = enum { malformed, expired_verification, unknown_verification, too_many_verifications };

pub const Received = union(enum) { ok: Verification, refused: Refusal };

/// Null: not an event of a verification.
pub fn received(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, sender: []const u8, event_type: []const u8, content: Value) txn.Error!?Received {
    if (!std.mem.startsWith(u8, event_type, prefix)) return null;
    const kind = std.meta.stringToEnum(Kind, event_type[prefix.len..]) orelse return null;
    const id = json.string(content, "transaction_id") orelse return .{ .refused = .malformed };
    if (!validId(id)) return .{ .refused = .malformed };
    if (try load(t, io, now_ms, sender, id)) |found| {
        var f = found;
        if (f.r.room.len != 0) return .{ .refused = .unknown_verification };
        if (!f.late() or try f.expired()) {
            if (!f.r.stage.over()) try f.step(kind, content);
            return .{ .ok = try f.view(arena) };
        }
    }
    // From here on it is about the others too. A message of no verification does
    // not come this far, so that it costs nothing to refuse it.
    const sent: i64 = switch (kind) {
        .request => json.integer(content, "timestamp") orelse return .{ .refused = .malformed },
        .start => now_ms, // without a request
        else => return .{ .refused = .unknown_verification },
    };
    return try asked(t, arena, io, now_ms, sender, id, "", sent, content, kind == .start);
}

/// The other side asks for a verification that is not known yet, or begins one at once.
fn asked(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, sender: []const u8, id: []const u8, room: []const u8, sent: i64, content: Value, started: bool) txn.Error!Received {
    const from = json.string(content, "from_device") orelse return .{ .refused = .malformed };
    if (!validName(from) or users.isThisDevice(t.m, sender, from)) return .{ .refused = .malformed };
    if (now_ms -| sent > lifetime_ms or sent -| now_ms > max_ahead_ms) return .{ .refused = .expired_verification };
    const began = @min(now_ms, sent);
    var f: Flow = .{ .t = t, .io = io, .now_ms = now_ms, .user = sender, .id = id, .r = .{
        .stage = .asked,
        .we_asked = false,
        .began_ms = began,
        .until_ms = @min(began +| lifetime_ms, now_ms +| prompt_ms),
        .devices = try t.arena().dupe([]const u8, &.{from}),
        .room = room,
    } };
    if (started) {
        f.r.methods = .{ .sas = true };
        f.r.start = try json.text(t.arena(), content);
        if (f.r.start.len > max_start_length) return .{ .refused = .malformed };
    } else {
        const methods = json.get(content, "methods") orelse return .{ .refused = .malformed };
        if (methods != .array) return .{ .refused = .malformed };
        f.r.methods = .offered(content);
    }
    try expire(t, io, now_ms);
    if (!try makeRoom(t, sender, false)) return .{ .refused = .too_many_verifications };

    // "When the same device attempts to initiate multiple verification
    // attempts, the recipient should cancel all attempts with that device."
    var several = false;
    for ((try heads(t)).items) |h| {
        if (h.stage.over() or !std.mem.eql(u8, h.user, sender) or !std.mem.eql(u8, h.asked_by orelse continue, from)) continue;
        var other = try load(t, io, now_ms, h.user, h.id) orelse return error.CorruptStore;
        try other.cancel(code.unexpected_message);
        several = true;
    }
    if (several) {
        try f.cancel(code.unexpected_message);
    } else if (started and !offersSas(content)) {
        try f.cancel(code.unknown_method);
    } else {
        try f.save();
        if (try t.getBytes(.devices, try t.key(&.{ sender, from })) == null and try users.isTracked(t, sender))
            try todo.remind(t, .dirty, sender);
    }
    return .{ .ok = try f.view(arena) };
}

/// An event of `room`, decrypted if it was encrypted. Null: it is of no
/// verification this device has a part in.
pub fn receivedInRoom(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, event: Value) txn.Error!?Verification {
    const sender = json.string(event, "sender") orelse return null;
    const event_type = json.string(event, "type") orelse return null;
    const event_id = json.string(event, "event_id") orelse return null;
    const content = json.object(event, "content") orelse return null;
    const own = std.mem.eql(u8, sender, t.m.user_id);
    if (!validRoom(room) or !validId(event_id)) return null;
    _ = matrix_json.UserId.parse(sender) catch return null;

    if (isRequest(event_type, content)) {
        const to = json.string(content, "to") orelse return null;
        if (own) return sentAs(t, arena, io, now_ms, room, event_id, content);
        if (!std.mem.eql(u8, to, t.m.user_id)) return null;
        const sent = json.integer(event, "origin_server_ts") orelse return null;
        if (try load(t, io, now_ms, sender, event_id)) |found| {
            var f = found; // read once more
            if (!std.mem.eql(u8, f.r.room, room)) return null;
            if (!f.late() or try f.expired()) return try f.view(arena);
        }
        return switch (try asked(t, arena, io, now_ms, sender, event_id, room, sent, content, false)) {
            .ok => |v| v,
            .refused => null,
        };
    }
    if (!std.mem.startsWith(u8, event_type, prefix)) return null;
    const kind = std.meta.stringToEnum(Kind, event_type[prefix.len..]) orelse return null;
    const relation = json.object(content, "m.relates_to") orelse return null;
    if (!std.mem.eql(u8, json.string(relation, "rel_type") orelse "", "m.reference")) return null;
    const id = json.string(relation, "event_id") orelse return null;
    if (own) {
        if (kind != .ready and kind != .cancel) return null;
        // Another device of our user has answered, so nobody has to be asked here.
        const asking = try t.scan(.meta, try t.key(&.{ question, room, id }));
        // Two users under one id: it does not say whom, so both questions stay until their time is over.
        if (asking.len != 1) return null;
        var f = try load(t, io, now_ms, try store.part(asking[0].key, 3), id) orelse return error.CorruptStore;
        const why = if (kind == .ready) code.accepted else json.string(content, "code") orelse code.user;
        f.end(.cancelled);
        f.r.code = if (why.len <= max_code_length) why else code.user;
        try f.save();
        return try f.view(arena);
    }
    var f = try load(t, io, now_ms, sender, id) orelse return null;
    if (!std.mem.eql(u8, f.r.room, room)) return null;
    if (f.late() and !try f.expired()) return null;
    const again = for (f.r.seen) |e| {
        if (std.mem.eql(u8, e, event_id)) break true;
    } else false;
    if (!f.r.stage.over() and !again) {
        if (f.r.seen.len == max_seen) {
            try f.cancel(code.unexpected_message);
            return try f.view(arena);
        }
        const a = t.arena();
        const seen = try a.alloc([]const u8, f.r.seen.len + 1);
        @memcpy(seen[0..f.r.seen.len], f.r.seen);
        seen[f.r.seen.len] = event_id;
        f.r.seen = seen;
        try f.step(kind, content);
    }
    return try f.view(arena);
}

fn isRequest(event_type: []const u8, content: Value) bool {
    return std.mem.eql(u8, event_type, "m.room.message") and std.mem.eql(u8, json.string(content, "msgtype") orelse "", request_msgtype);
}

/// Text: a code can hold it. A `Value` need not come from a parser that checks this.
fn validId(id: []const u8) bool {
    return id.len != 0 and id.len <= max_id_length and std.unicode.utf8ValidateSlice(id);
}

fn validRoom(room: []const u8) bool {
    return room.len > 1 and room.len <= max_room_length and room[0] == '!';
}

/// Our own request, as the server shows it to everybody. Its answer may be lost
/// or late; the event has the id that names the verification.
fn sentAs(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, event_id: []const u8, content: Value) txn.Error!?Verification {
    if (!std.mem.eql(u8, json.string(content, "from_device") orelse "", t.m.device_id)) return null;
    const to = json.string(content, "to").?;
    if (try load(t, io, now_ms, to, event_id)) |f| return if (std.mem.eql(u8, f.r.room, room)) try f.view(arena) else null;
    // Who asks and what, as we wrote it: the server could have changed the rest.
    const ours = try outbox.waitingRequest(t, room, to) orelse return null;
    try expire(t, io, now_ms);
    // Only the server's word says that this is the one: it gets no room for more.
    if (!try makeRoom(t, to, true)) return null;
    try outbox.shownAs(t, room, to, event_id);
    return try registered(t, arena, io, now_ms, room, event_id, ours);
}

pub const TakenError = txn.Error || error{MalformedResponse};

/// The server took a message for a room, and gave it an id.
pub fn taken(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, sent: *const outbox.Sent, response: Value) TakenError!?Verification {
    const content = sent.body;
    if (!isRequest(sent.event_type, content)) return null;
    const answered = json.string(response, "event_id") orelse return error.MalformedResponse;
    if (!validId(answered)) return error.MalformedResponse;
    // One request is one verification: if `sentAs` has seen it under another id, that stays.
    const event_id = if (sent.shown_as.len != 0) sent.shown_as else answered;
    if (try load(t, io, now_ms, json.string(content, "to") orelse return error.CorruptStore, event_id)) |f| {
        if (!std.mem.eql(u8, f.r.room, sent.room)) return error.MalformedResponse;
        return try f.view(arena); // `sentAs`
    }
    if (sent.shown_as.len != 0) return null; // over and forgotten
    try expire(t, io, now_ms);
    _ = try makeRoom(t, json.string(content, "to").?, true); // there was when our user asked
    return try registered(t, arena, io, now_ms, sent.room, event_id, content);
}

fn registered(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, room: []const u8, event_id: []const u8, content: Value) txn.Error!Verification {
    const to = json.string(content, "to") orelse return error.CorruptStore;
    const f: Flow = .{ .t = t, .io = io, .now_ms = now_ms, .user = to, .id = event_id, .r = .{
        .stage = .requested,
        .we_asked = true,
        .began_ms = now_ms,
        .until_ms = now_ms +| lifetime_ms,
        .devices = &.{},
        .room = room,
        .methods = .offered(content),
    } };
    try f.save();
    return f.view(arena);
}

// ---- what our user does ----

/// The id of the new verification.
pub fn request(t: *Txn, io: std.Io, now_ms: i64, user: []const u8, device: ?[]const u8) RequestError!@import("request.zig").RequestId {
    const a = t.arena();
    const to = try answering(t, user, device);
    if (!try makeRoom(t, user, true)) return error.TooManyVerifications;
    const id = machine.newId(io);
    const methods: Methods = .ours(t.m);
    const f: Flow = .{ .t = t, .io = io, .now_ms = now_ms, .user = user, .id = &id, .r = .{
        .stage = .requested,
        .we_asked = true,
        .began_ms = now_ms,
        .until_ms = now_ms +| lifetime_ms,
        .devices = to,
        .methods = methods,
    } };
    try f.send(.request, to, try json.build(a, .{
        .from_device = t.m.device_id,
        .methods = try methods.names(a),
        .timestamp = now_ms,
    }));
    try f.save();
    return id;
}

/// The devices of `user` that could answer: `device`, or all.
fn answering(t: *Txn, user: []const u8, device: ?[]const u8) (txn.Error || error{UnknownDevice})![]const []const u8 {
    const a = t.arena();
    var to: std.ArrayList([]const u8) = .empty;
    for (try t.scan(.devices, try t.key(&.{user}))) |e| {
        const name = try store.part(e.key, 1);
        if (device) |d| if (!std.mem.eql(u8, d, name)) continue;
        const r = try record.decode(DeviceRecord, a, e.value);
        if (r.dehydrated or users.isThisDevice(t.m, user, name)) continue;
        try to.append(a, name);
    }
    return if (to.items.len == 0) error.UnknownDevice else to.items;
}

/// The request that asks `user` in `room`. The verification begins, and gets its
/// id, when the server has taken it.
pub fn requestInRoom(t: *Txn, io: std.Io, room: []const u8, user: []const u8) RoomRequestError!@import("request.zig").RequestId {
    if (!validRoom(room)) return error.InvalidRoomId;
    if (std.mem.eql(u8, user, t.m.user_id)) return error.OwnUser;
    const a = t.arena();
    _ = try answering(t, user, null);
    if (!try makeRoom(t, user, true)) return error.TooManyVerifications;
    return outbox.addVerificationRequest(t, io, room, user, try json.build(a, .{
        .msgtype = request_msgtype,
        .body = try a.print("{s} asks you to verify each other's keys, but this client cannot do that.", .{t.m.user_id}),
        .from_device = t.m.device_id,
        .methods = try Methods.ours(t.m).names(a),
        .to = user,
    }));
}

pub const Act = union(enum) {
    accept,
    start,
    confirm,
    cancel: CancelReason,
};

pub const CancelReason = enum {
    /// The user does not want it, or no longer.
    user,
    /// The two devices show different strings: somebody is in between.
    mismatched_sas,
};

pub fn act(t: *Txn, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, what: Act) StepError!void {
    var f = try load(t, io, now_ms, user, id) orelse return error.UnknownVerification;
    const needed: Stage = switch (what) {
        .accept => .asked,
        .start => .ready,
        .confirm => if (f.r.stage == .confirm_scan) return f.finish() else .compare,
        .cancel => |why| {
            if (f.r.stage.over() or (why == .mismatched_sas and f.r.stage != .compare)) return error.WrongState;
            return f.cancel(if (why == .user) code.user else code.mismatched_sas);
        },
    };
    if (f.r.stage != needed) return error.WrongState;
    switch (what) {
        .accept => {
            const methods = Methods.ours(t.m).common(f.r.methods);
            if (!methods.any()) return error.NoCommonMethod;
            f.r.methods = methods;
            try f.begin();
            if (f.r.start.len != 0) return f.accept(try identity.parseStored(t.arena(), f.r.start));
            const a = t.arena();
            try f.send(.ready, f.r.devices, try json.build(a, .{ .from_device = t.m.device_id, .methods = try methods.names(a) }));
            f.r.stage = .ready;
            try f.save();
        },
        .start => try f.start(),
        .confirm => try f.confirm(),
        .cancel => unreachable, // above
    }
}

/// What the QR code of this verification says. The same each time.
pub fn showCode(t: *Txn, arena: Allocator, io: std.Io, now_ms: i64, user: []const u8, id: []const u8) CodeError![]u8 {
    var f = try load(t, io, now_ms, user, id) orelse return error.UnknownVerification;
    return f.showCode(arena);
}

pub fn scanCode(t: *Txn, io: std.Io, now_ms: i64, user: []const u8, id: []const u8, bytes: []const u8) ScanError!void {
    var f = try load(t, io, now_ms, user, id) orelse return error.UnknownVerification;
    return f.scan(bytes);
}

pub fn find(t: *Txn, arena: Allocator, user: []const u8, id: []const u8) txn.Error!?Verification {
    const f = try load(t, undefined, 0, user, id) orelse return null;
    return try f.view(arena);
}

pub fn list(t: *Txn, arena: Allocator) txn.Error![]Verification {
    const flows = try all(t, undefined, 0);
    const out = try arena.alloc(Verification, flows.len);
    for (out, flows) |*v, *f| v.* = try f.view(arena);
    return out;
}
