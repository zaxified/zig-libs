// SPDX-License-Identifier: MIT

//! ctgrind_harness — constant-time evidence for matrix-crypto, driven by
//! `scripts/checks/ctgrind.sh`; run by hand as `xeddsa`'s harness documents.
//!
//! Two machines talk over a `Store` that taints the secrets in every value it
//! hands out: the private halves in stored Olm sessions, the Megolm ratchets
//! and signing keys in stored room keys. The private keys of the account are
//! tainted in place.
//!
//! - **`upload`** — the device's keys and one-time keys signed for the server.
//! - **`share`** — a member is added: the stored room key goes out in a stored
//!   Olm session.
//! - **`receive`** — `receiveSync` with that message: a new Olm session from
//!   the account's one-time key, the room key stored.
//! - **`room`** — `encrypt` with the stored outbound key, `decrypt` with the
//!   stored inbound one.
//! - **`sas`** — a verification by emoji, on both sides: the stored ephemeral
//!   secrets and the stored shared secret at work.
//! - **`code`** — a verification with a QR code: the stored secret of the code
//!   drawn once more, and compared with what the other device has read.
//! - **`gossip`** — the same by emoji between two devices of one user; the new one
//!   asks for the private keys, and the other one gives them away.
//! - **`signing`** — new cross-signing keys offered and taken, this device and
//!   another user signed, the private keys given out and taken back.
//!
//! - **`backup`** — a new backup, its stored private key at work: a stored room
//!   key goes there, and another machine takes it out with the private key.
//! - **`file`** — the same with a file under a passphrase.
//! - **`attachment`** — a file encrypted, its key into an event and out of it, and
//!   the file decrypted. The key is tainted.
//! - **`sealed`** — values through a `SealedStore` whose key is tainted.
//!
//! Public by contract (`public.zig`): signatures, encrypted messages, and the
//! text of a decrypted message, because it is JSON; the emoji and numbers to compare.
//! The harness declares the code public where the camera sees it.

const std = @import("std");
const builtin = @import("builtin");
const gossip = @import("gossip.zig");
const root = @import("root.zig");
const stored_secrets = @import("stored_secrets.zig");
const store = root.store;

const memcheck = std.valgrind.memcheck;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const now: i64 = 1_800_000_000_000;
const room = "!room:example.org";

/// Reproducible "random" bytes, untainted: public keys are derived from them.
const FixedIo = struct {
    prng: std.Random.ChaCha = .init(@splat(7)),
    vtable: std.Io.VTable = undefined,

    fn io(f: *FixedIo, inner: std.Io) std.Io {
        f.vtable = inner.vtable.*;
        f.vtable.random = random;
        f.vtable.randomSecure = randomSecure;
        f.vtable.swapCancelProtection = swap;
        return .{ .userdata = f, .vtable = &f.vtable };
    }
    fn random(ctx: ?*anyopaque, out: []u8) void {
        const f: *FixedIo = @ptrCast(@alignCast(ctx.?));
        f.prng.fill(out);
    }
    fn randomSecure(ctx: ?*anyopaque, out: []u8) std.Io.RandomSecureError!void {
        random(ctx, out);
    }
    fn swap(_: ?*anyopaque, _: std.Io.CancelProtection) std.Io.CancelProtection {
        return .unblocked;
    }
};

/// `MemoryStore` that taints what it hands out. At rest the values are defined,
/// so that the store's own bookkeeping adds nothing.
const TaintStore = struct {
    memory: store.MemoryStore,
    on: bool = false,
    /// The records with secrets that were written, as they came: still tainted.
    written: ?*std.ArrayList(u8) = null,

    const vtable: store.Store.VTable = .{ .get = get, .scan = scan, .commit = commit };

    fn it(s: *TaintStore) store.Store {
        return .{ .ctx = s, .vtable = &vtable };
    }
    fn get(ctx: *anyopaque, gpa: Allocator, table: store.Table, key: []const u8) store.Store.GetError!?[]u8 {
        const s: *TaintStore = @ptrCast(@alignCast(ctx));
        const v = try s.memory.store().get(gpa, table, key) orelse return null;
        if (s.on) taintRecord(table, key, v);
        return v;
    }
    fn scan(ctx: *anyopaque, arena: Allocator, table: store.Table, prefix: []const u8, after: ?[]const u8, limit: usize) store.Store.GetError![]store.Store.Entry {
        const s: *TaintStore = @ptrCast(@alignCast(ctx));
        const entries = try s.memory.store().scan(arena, table, prefix, after, limit);
        if (s.on) for (entries) |e| taintRecord(table, e.key, @constCast(e.value));
        return entries;
    }
    fn commit(ctx: *anyopaque, guard: store.Store.Guard, ops: []const store.Store.Op, durability: store.Durability) store.Store.CommitError!void {
        const s: *TaintStore = @ptrCast(@alignCast(ctx));
        for (ops) |op| if (op.value) |v| {
            if (s.written) |w| switch (op.table) {
                .meta, .outbound, .inbound, .olm_sessions, .verifications, .secrets, .key_bundles => try w.appendSlice(std.heap.page_allocator, v), // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from
                else => {},
            };
            memcheck.makeMemDefined(v);
        };
        return s.memory.store().commit(guard, ops, durability);
    }
};

fn taintRecord(table: store.Table, key: []const u8, v: []u8) void {
    var copy: [1 << 14]u8 = undefined;
    const clean = copy[0..v.len];
    @memcpy(clean, v);
    stored_secrets.each(table, key, clean, v, taintAt);
}

fn taintAt(v: []u8, at: usize, len: usize) void {
    memcheck.makeMemUndefined(v[at..][0..len]);
}

/// The whole of the homeserver: what one machine uploaded, and the last
/// to-device message for it.
const Party = struct {
    user: []const u8,
    device: []const u8,
    stored: TaintStore,
    machine: root.Machine = undefined,
    keys: Value = .null,
    one_time_keys: std.json.ObjectMap = .empty,
    inbox: std.ArrayList(Value) = .empty,
    /// Master, self-signing, user-signing.
    cross_signing: ?[3]Value = null,
    backup: Value = .null,
    backed_up: Value = .null,

    fn open(p: *Party, gpa: Allocator, io: std.Io) !void {
        p.stored = .{ .memory = .init(gpa) };
        try p.machine.open(gpa, io, now, p.stored.it(), .{ .user = p.user, .device = p.device });
    }

    fn taint(p: *Party) void {
        p.stored.on = true;
        const a = &p.machine.account;
        taintHere(&a.identity.secret_key);
        taintHere(a.signing.secret_key.bytes[0..32]); // the second half is the public key
        for (a.one_time_keys.items) |*k| taintHere(&k.secret);
        for ([_]*?@TypeOf(a.fallback.?){ &a.fallback, &a.previous_fallback }) |f| if (f.*) |*k| taintHere(&k.secret);
    }
};

/// Undefined from here on, and no defined copy from before in a register.
fn taintHere(bytes: []u8) void {
    memcheck.makeMemUndefined(bytes);
    for (bytes) |*b| {
        const v: *volatile u8 = b;
        v.* = v.*;
    }
}

fn answer(arena: Allocator, people: []const *Party, from: *Party, r: root.Request) !Value {
    const sent = r.body.object;
    var found: Value = .{ .object = .empty };
    switch (r.kind) {
        .keys_upload => {
            if (sent.get("device_keys")) |k| from.keys = k;
            if (sent.get("one_time_keys")) |k| from.one_time_keys = k.object;
            return object(arena, "one_time_key_counts", try object(arena, "signed_curve25519", .{ .integer = @intCast(from.one_time_keys.count()) }));
        },
        .keys_query => {
            for (people) |p| if (p.keys != .null and sent.get("device_keys").?.object.contains(p.user)) {
                const user = try found.object.getOrPutValue(arena, p.user, .{ .object = .empty });
                try user.value_ptr.object.put(arena, p.device, p.keys);
            };
            var out = try object(arena, "device_keys", found);
            for ([_][]const u8{ "master_keys", "self_signing_keys", "user_signing_keys" }, 0..) |name, i| {
                var list: std.json.ObjectMap = .empty;
                for (people) |p| if (p.cross_signing) |keys| try list.put(arena, p.user, keys[i]);
                try out.object.put(arena, name, .{ .object = list });
            }
            return out;
        },
        .keys_claim => {
            for (people) |p| if (sent.get("one_time_keys").?.object.get(p.user)) |of_user| if (of_user.object.contains(p.device)) {
                const k = p.one_time_keys.pop().?;
                try found.object.put(arena, p.user, try object(arena, p.device, try object(arena, k.key, k.value)));
            };
            return object(arena, "one_time_keys", found);
        },
        .to_device => {
            for (people) |p| if (sent.get("messages").?.object.get(p.user)) |by_device| {
                // …/sendToDevice/<type>/<transaction id>
                var path = std.mem.splitBackwardsScalar(u8, r.target, '/');
                _ = path.next();
                var event = try object(arena, "type", .{ .string = path.next().? });
                try event.object.put(arena, "sender", .{ .string = from.user });
                try event.object.put(arena, "content", by_device.object.get(p.device) orelse by_device.object.get("*") orelse continue);
                try p.inbox.append(arena, event);
            };
            return found;
        },
        .signing_keys_upload => {
            from.cross_signing = .{ sent.get("master_key").?, sent.get("self_signing_key").?, sent.get("user_signing_key").? };
            return found;
        },
        .signatures_upload => {
            // Between two devices of one user somebody looks at them, and before room keys are given away.
            if (people[0].user.ptr == people[1].user.ptr or signatures_count) for (people) |p| if (sent.get(p.user)) |of_user| if (of_user.object.get(p.device)) |signed| {
                const signatures = p.keys.object.getPtr("signatures").?.object.getPtr(p.user).?;
                const new = signed.object.get("signatures").?.object.get(from.user).?.object;
                for (new.keys(), new.values()) |name, v| try signatures.object.put(arena, name, v);
            };
            return found;
        },
        .room_message => return error.NoRoom,
        .backup_version => {
            from.backup = try object(arena, "version", .{ .string = "1" });
            for ([_][]const u8{ "algorithm", "auth_data" }) |name| try from.backup.object.put(arena, name, sent.get(name).?);
            return object(arena, "version", .{ .string = "1" });
        },
        .backup_keys => {
            from.backed_up = r.body;
            var out = try object(arena, "etag", .{ .string = "1" });
            try out.object.put(arena, "count", .{ .integer = 1 });
            return out;
        },
    }
}

fn object(arena: Allocator, name: []const u8, value: Value) !Value {
    var map: std.json.ObjectMap = .empty;
    try map.put(arena, name, value);
    return .{ .object = map };
}

const Target = enum { upload, share, receive, room, signing, sas, code, gossip, backup, file, bundle, attachment, sealed };

/// The server keeps what one user signed.
var signatures_count = false;

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next();
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse return error.UnknownTarget;
    const taint = std.mem.eql(u8, it.next() orelse return error.MissingTaint, "yes");
    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});

    var threaded: std.Io.Threaded = .init_single_threaded;
    var fixed_io: FixedIo = .{};
    const io = fixed_io.io(threaded.io());
    var arena_state: std.heap.ArenaAllocator = .init(std.heap.page_allocator); // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from
    const arena = arena_state.allocator();

    var alice: Party = .{ .user = "@alice:example.org", .device = "ALICE", .stored = undefined };
    var bob: Party = .{ .user = "@bob:example.org", .device = "BOB", .stored = undefined };
    var carol: Party = .{ .user = "@carol:example.org", .device = "CAROL", .stored = undefined };
    // The other device of one user takes the place of Bob.
    if (target == .gossip) bob = .{ .user = alice.user, .device = "SECOND", .stored = undefined };
    const people = [_]*Party{ &alice, &bob, &carol };
    // Printed at the end: the witness that the taint went all the way, and the
    // bytes the expected table pins.
    var written: std.ArrayList(u8) = .empty;
    try run(target, taint, arena, io, &people, &written);
    std.debug.print("ctgrind_result={x}\n", .{written.items});
}

/// What went through these is public: the encrypted bytes. The file itself is not,
/// and nothing here reads it.
fn attachment(taint: bool, arena: Allocator, io: std.Io, written: *std.ArrayList(u8)) !void {
    const File = root.attachment.File;
    var data: [300]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i);
    var file: File = undefined;
    if (taint) taintHere(&data);
    try root.attachment.encrypt(&file, io, &data);
    if (taint) taintHere(&file.key);
    const content = try file.content(arena, "mxc://example.org/abc");
    var back: File = undefined;
    try back.parse(content);
    var d: root.attachment.Decryptor = undefined;
    d.init(&back);
    for ([_][2]usize{ .{ 0, 5 }, .{ 5, 280 }, .{ 280, 300 } }) |at| d.update(data[at[0]..at[1]], data[at[0]..at[1]]);
    try d.finish();
    try written.appendSlice(arena, &data);
}

fn sealed(taint: bool, gpa: Allocator, io: std.Io, written: *std.ArrayList(u8)) !void {
    var memory: store.MemoryStore = .init(gpa);
    defer memory.deinit();
    var key: [root.SealedStore.key_length]u8 = @splat(9);
    if (taint) taintHere(&key);
    var s: root.SealedStore = undefined;
    s.init(memory.store(), gpa, io, &key);
    defer s.deinit();
    var value: [100]u8 = @splat('v');
    if (taint) taintHere(&value);
    const it = s.store();
    try it.commit(.{ .table = .meta, .key = "generation", .value = null }, &.{.{ .table = .secrets, .key = "s", .value = &value }}, .durable);
    const back = (try it.get(gpa, .secrets, "s")) orelse return error.NothingStored;
    defer gpa.free(back);
    try written.appendSlice(gpa, back);
}

fn run(target: Target, taint: bool, arena: Allocator, io: std.Io, people: []const *Party, written: *std.ArrayList(u8)) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from
    const alice, const bob, const carol = people[0..3].*;
    if (target == .attachment) return attachment(taint, arena, io, written);
    if (target == .sealed) return sealed(taint, gpa, io, written);
    for (people) |p| {
        try p.open(gpa, io);
        if (target == .upload) {
            if (taint) p.taint();
            p.stored.written = written;
        }
        try pump(arena, io, people, p);
        if (target == .upload) return;
    }

    if (target == .signing) {
        try bob.machine.bootstrapCrossSigning(io, .missing);
        try pump(arena, io, people, bob);
        try alice.machine.trackUsers(&.{bob.user});
        try pump(arena, io, people, alice);
        if (taint) alice.taint();
        alice.stored.written = written;
        try alice.machine.bootstrapCrossSigning(io, .missing);
        for (0..2) |_| try pump(arena, io, people, alice);
        try alice.machine.verifyUser(io, bob.user, &(try alice.machine.identity(bob.user)).?.master_key);
        var keys: root.CrossSigningKeys = .{};
        try alice.machine.exportCrossSigning(&keys);
        try alice.machine.importCrossSigning(io, &keys);
        if (!(try alice.machine.crossSigningStatus()).complete()) return error.KeysMissing;
        return pump(arena, io, people, alice);
    }

    if (target == .sas or target == .code or target == .gossip) {
        if (target == .gossip) {
            try alice.machine.bootstrapCrossSigning(io, .missing);
            try pump(arena, io, people, alice);
            for ([_]*Party{ alice, bob }) |p| try hear(arena, io, people, p);
        }
        if (target == .code) for ([_]*Party{ alice, bob }) |p| {
            p.machine.shows_codes = p == alice;
            p.machine.scans_codes = p == bob;
            try p.machine.bootstrapCrossSigning(io, .missing);
            try pump(arena, io, people, p);
        };
        for ([_]*Party{ alice, bob }, [_]*Party{ bob, alice }) |p, other| {
            try p.machine.trackUsers(&.{other.user});
            try pump(arena, io, people, p);
            if (taint) p.taint();
            p.stored.written = written;
        }
        const id = try alice.machine.requestVerification(io, now, bob.user, bob.device);
        const step = struct {
            fn f(al: Allocator, i: std.Io, all: []const *Party, p: *Party, flow: []const u8, peer: []const u8) !root.Verification.State {
                try pump(al, i, all, if (p == all[0]) all[1] else all[0]);
                _ = try p.machine.receiveSync(al, i, now, .{ .to_device = p.inbox.items, .next_batch = "s" });
                p.inbox.clearRetainingCapacity();
                return (try p.machine.verification(al, peer, flow)).?.state;
            }
        }.f;
        _ = try step(arena, io, people, bob, &id, alice.user);
        try bob.machine.acceptVerification(io, now, alice.user, &id);
        _ = try step(arena, io, people, alice, &id, bob.user);
        if (target == .code) {
            const first = try alice.machine.verificationCode(arena, io, now, bob.user, &id);
            const seen = try alice.machine.verificationCode(arena, io, now, bob.user, &id);
            try written.appendSlice(arena, seen);
            for ([_][]const u8{ first, seen }) |c| memcheck.makeMemDefined(c);
            if (!std.mem.eql(u8, first, seen)) return error.NotTheSame;
            try bob.machine.scanVerificationCode(io, now, alice.user, &id, seen);
            if (try step(arena, io, people, alice, &id, bob.user) != .confirm_scan) return error.NotScanned;
            try alice.machine.confirmVerification(io, now, bob.user, &id);
            if (try step(arena, io, people, bob, &id, alice.user) != .done) return error.NotDone;
            return;
        }
        try alice.machine.startSas(io, now, bob.user, &id);
        for (0..2) |_| {
            _ = try step(arena, io, people, bob, &id, alice.user);
            _ = try step(arena, io, people, alice, &id, bob.user);
        }
        const ours = (try alice.machine.verification(arena, bob.user, &id)).?.state.compare;
        const theirs = (try bob.machine.verification(arena, alice.user, &id)).?.state.compare;
        if (!std.mem.eql(u16, &ours.decimals.?, &theirs.decimals.?)) return error.NotTheSame;
        try alice.machine.confirmVerification(io, now, bob.user, &id);
        _ = try step(arena, io, people, bob, &id, alice.user);
        try bob.machine.confirmVerification(io, now, alice.user, &id);
        if (try step(arena, io, people, alice, &id, bob.user) != .done) return error.NotDone;
        if (target == .gossip) {
            // Both hear of the signatures; only then are the keys given away.
            for (0..8) |_| for ([_]*Party{ bob, alice }) |p| {
                try pump(arena, io, people, p);
                try hear(arena, io, people, p);
            };
            if (!(try bob.machine.crossSigningStatus()).complete()) return error.KeysMissing;
        }
        return;
    }

    if (target == .bundle) return bundle(taint, arena, io, people, written);
    try prepare(arena, io, people, alice, &.{ alice.user, bob.user });
    const content = try object(arena, "body", .{ .string = "hello" });
    if (target == .share) {
        // A session with Carol, so that what is measured is a stored one at work.
        try alice.machine.trackUsers(&.{carol.user});
        try pump(arena, io, people, alice);
        for (0..2) |_| {
            alice.machine.sendToDevice(io, carol.user, carol.device, "m.dummy", .{ .object = .empty }) catch |err| switch (err) {
                error.NoSession => try pump(arena, io, people, alice), // claims a key
                else => return err,
            };
        }
        try pump(arena, io, people, alice);
        if (taint) alice.taint();
        alice.stored.written = written;
        try prepare(arena, io, people, alice, &.{ alice.user, bob.user, carol.user });
        return;
    }
    if (target == .backup or target == .file) {
        for ([_]*Party{ alice, bob }) |p| {
            if (taint) p.taint();
            p.stored.written = written;
        }
        const got = if (target == .backup) blk: {
            try alice.machine.createBackup(io);
            for (0..2) |_| try pump(arena, io, people, alice);
            // The base64 of the key, as the user's other device would get it.
            const text = (try alice.machine.secret(arena, "m.megolm_backup.v1")).?;
            const key = (try gossip.decodeKey(arena, text)).?;
            try bob.machine.useBackup(io, alice.backup, key);
            break :blk try bob.machine.importBackup(arena, io, .all, alice.backed_up);
        } else blk: {
            const passphrase = try arena.dupe(u8, "correct horse battery");
            if (taint) taintHere(passphrase);
            const text = try alice.machine.exportRoomKeys(arena, io, passphrase, .{ .rounds = 2 });
            try written.appendSlice(arena, text);
            // The module gives the file away as public: what it was made from shows the taint.
            for (try alice.stored.it().scan(arena, .inbound, "", null, 1)) |e| try written.appendSlice(arena, e.value);
            break :blk try bob.machine.importRoomKeys(arena, io, passphrase, text, .{});
        };
        if (got.keys.len != 1) return error.NoRoomKey;
        return;
    }
    if (target == .receive) {
        if (taint) bob.taint();
        bob.stored.written = written;
    }
    const synced = try bob.machine.receiveSync(arena, io, now, .{ .to_device = bob.inbox.items, .next_batch = "s1" });
    if (synced.to_device.len != 1 or synced.to_device[0] != .room_key) return error.NoRoomKey;
    if (target == .receive) return;

    for ([_]*Party{ alice, bob }) |p| {
        if (taint) p.taint();
        p.stored.written = written;
    }
    for ([_][]const u8{ "$1", "$2" }) |id| {
        var event = try object(arena, "type", .{ .string = "m.room.encrypted" });
        try event.object.put(arena, "sender", .{ .string = alice.user });
        try event.object.put(arena, "event_id", .{ .string = id });
        try event.object.put(arena, "origin_server_ts", .{ .integer = now });
        try event.object.put(arena, "content", try alice.machine.encrypt(arena, now, room, "m.room.message", content));
        const read = try bob.machine.decrypt(arena, room, event, .{});
        if (!std.mem.eql(u8, read.event.object.get("content").?.object.get("body").?.string, "hello")) return error.WrongText;
    }
}

/// Alice invites Bob and gives him the key of the room.
fn bundle(taint: bool, arena: Allocator, io: std.Io, people: []const *Party, written: *std.ArrayList(u8)) !void {
    const alice, const bob = people[0..2].*;
    signatures_count = true;
    for ([_]*Party{ alice, bob }) |p| {
        try p.machine.bootstrapCrossSigning(io, .missing);
        for (0..2) |_| try pump(arena, io, people, p);
    }
    try prepare(arena, io, people, alice, &.{alice.user});
    for ([_]*Party{ alice, bob }) |p| {
        if (taint) p.taint();
        p.stored.written = written;
    }
    var file: root.attachment.File = undefined;
    const made = (try alice.machine.makeKeyBundle(arena, io, room, bob.user, &file)) orelse return error.NoRoomKey;
    if (taint) taintHere(&file.key);
    for (0..4) |_| {
        const r = try alice.machine.shareKeyBundle(arena, io, room, bob.user, "mxc://example.org/abc", &file, .{});
        try pump(arena, io, people, alice);
        if (r.state != .send_outgoing) break if (r.devices != 1) return error.NotShared;
    } else return error.NeverReady;
    try bob.machine.expectKeyBundle(now, room, alice.user);
    try pump(arena, io, people, bob);
    const synced = try bob.machine.receiveSync(arena, io, now, .{ .to_device = bob.inbox.items, .next_batch = "s1" });
    if (synced.to_device.len != 1 or synced.to_device[0] != .key_bundle) return error.NoKeyBundle;
    if ((try bob.machine.importKeyBundle(arena, io, now, room, made.data)).keys.len != 1) return error.NoRoomKey;
}

fn pump(arena: Allocator, io: std.Io, people: []const *Party, p: *Party) !void {
    for (try p.machine.outgoing(arena, io, now)) |r|
        _ = try p.machine.completed(arena, io, now, &r.id, try answer(arena, people, p, r));
}

/// What came for `p`, and that the devices of its user changed.
fn hear(arena: Allocator, io: std.Io, people: []const *Party, p: *Party) !void {
    _ = try p.machine.receiveSync(arena, io, now, .{ .to_device = p.inbox.items, .devices_changed = &.{p.user}, .next_batch = "s" });
    p.inbox.clearRetainingCapacity();
    try pump(arena, io, people, p);
}

fn prepare(arena: Allocator, io: std.Io, people: []const *Party, p: *Party, members: []const []const u8) !void {
    for (0..8) |_| {
        const r = try p.machine.prepareRoom(arena, io, now, room, members, .{ .history_visibility = .shared, .recipients = .all_devices });
        switch (r.state) {
            .ready => return if (r.left_out.len != 0) error.LeftOut,
            .send_outgoing => try pump(arena, io, people, p),
            .blocked => return error.Blocked,
        }
    }
    return error.NeverReady;
}
