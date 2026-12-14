// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for matrix-crypto: `MATRIX_CRYPTO_FUZZ=<runs>[,
//! <first seed>]` (testkit's driver; `_ONLY` selects a harness).
//!
//! Both start from a machine that is in the middle of something: it waits for a
//! room key and for secrets, or it is in some step of a verification.
//!
//!   - `matrix-crypto-input`: what a server and other devices send, damaged at
//!     random: to-device events, the JSON inside Olm messages (room keys,
//!     forwarded keys, secrets, verification messages), room events, the QR codes
//!     our user scans, backups, key bundles of an inviter, answers to our requests, between steps of our user. No call
//!     may fail that has no reason to, no key may be there that nobody signed,
//!     nothing may be verified without the genuine `mac`, the secret of our code or
//!     the keys of theirs, and the machine must open again from its store.
//!   - `matrix-crypto-store`: damaged records in the store: `CorruptStore` or
//!     another answer, never a crash.

const std = @import("std");
const testkit = @import("testkit");
const attachment = @import("attachment.zig");
const matrix_backup = @import("matrix-backup");
const matrix_json = @import("matrix-json");
const backup_test = @import("backup_test.zig");
const matrix_sas = @import("matrix-sas");
const gossip_test = @import("gossip_test.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const request = @import("request.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");
const verification_code_test = @import("verification_code_test.zig");
const verification_test = @import("verification_test.zig");

const driver = testkit.fuzz.driver;
const testing = std.testing;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Fake = harness.Fake;
const Pair = verification_test.Pair;
const alice = harness.alice;
const bob = "@bob:example.org";
const room = "!room:example.org";
const t0 = harness.t0;

const Sealed = struct { from: *const Fake, event_type: []const u8, content: Value };

/// A machine at rest, and what may come next.
const Start = struct {
    memory: store.MemoryStore,
    server: *const harness.Server,
    /// To-device events.
    events: []const Value = &.{},
    /// To-device events still to be encrypted.
    sealed: []const Sealed = &.{},
    rooms: []const Value = &.{},
    /// The events of a room a verification goes through.
    timeline: []const Value = &.{},
    /// The machine can show and scan codes.
    codes: bool = false,
    /// The one the other side shows.
    code: []const u8 = "",
    /// The genuine `mac` or code was read, or will be taken as read.
    vouched: bool = false,
    /// What the server says of the backup, and what is in it.
    backup: ?struct { info: Value, keys: Value } = null,
    /// The room keys bob shares with his invitation, and the file the machine heard of.
    bundle: ?struct { from: *const Fake, keys: Value, data: []const u8 } = null,
    /// How many of `events` and `timeline` the machine has read.
    seen: [2]usize = .{ 0, 0 },
};

const Template = struct {
    asking: gossip_test.Asking,
    pairs: [12]Pair,
    pairs_made: usize = 0,
    starts: std.ArrayList(Start) = .empty,

    fn init(t: *Template) !void {
        t.* = .{ .asking = undefined, .pairs = undefined };
        try t.asking.init();
        errdefer t.deinit();
        try t.waiting();
        for ([_][2][]const u8{ .{ bob, "BOBDEVICE" }, .{ alice.user, "SECOND" } }) |other| for ([_]u1{ 0, 1 }) |asker| {
            const p = &t.pairs[t.pairs_made];
            try p.init(other[0], other[1], if (std.mem.eql(u8, other[0], bob)) .private else .public);
            t.pairs_made += 1;
            p.asker = asker;
            try t.verifying(p, null);
        };
        for ([_]?u1{ null, null, 0, 1 }, [_]u1{ 0, 1, 0, 0 }) |shower, asker| {
            const p = &t.pairs[t.pairs_made];
            try p.init(bob, "BOBDEVICE", .private);
            t.pairs_made += 1;
            p.in_room = true;
            p.asker = asker;
            try t.verifying(p, shower);
        }
        for ([_][2][]const u8{ .{ bob, "BOBDEVICE" }, .{ alice.user, "SECOND" } }) |other| for ([_]u1{ 0, 1 }) |shower| {
            const p = &t.pairs[t.pairs_made];
            try p.init(other[0], other[1], if (std.mem.eql(u8, other[0], bob)) .private else .public);
            t.pairs_made += 1;
            try t.verifying(p, shower);
        };
    }

    fn deinit(t: *Template) void {
        for (t.starts.items) |*s| s.memory.deinit();
        t.starts.deinit(testing.allocator);
        for (t.pairs[0..t.pairs_made]) |*p| p.deinit();
        t.asking.w.deinit();
        t.* = undefined;
    }

    /// Asked for the key of a message of bob's and for all secrets; has the key
    /// of another of his devices.
    fn waiting(t: *Template) !void {
        const p = &t.asking;
        const w = &p.w;
        const a = w.a();
        const io = w.fixed.io();
        try p.other.f.send("m.room_key", try p.other.key());
        _ = try w.receive(t0);
        const exported = [_]Value{ try backup_test.exportedKey(&p.b), try backup_test.exportedKey(&p.other) };
        const rooms = try a.dupe(Value, &.{
            try p.b.event("$0", try p.b.text(room, "genuine")),
            try p.other.event("$1", try p.other.text(room, "genuine")),
            try p.other.event("$2", try p.other.text(room, "genuine")),
        });
        _ = try w.m.decrypt(a, room, rooms[1], .{});
        try w.m.requestRoomKey(io, t0, room, rooms[0], false);
        try w.m.requestMissingSecrets(io, t0, false);
        try w.pumpAll();
        var sealed: std.ArrayList(Sealed) = .empty;
        const asked = try w.server.take(alice.user, "SECOND");
        const answers = [_][]const u8{
            "",
            try json.base64(a, 32, &@as([32]u8, @splat(50))),
            try json.base64(a, 32, &@as([32]u8, @splat(51))),
            try json.base64(a, 32, &@as([32]u8, @splat(52))),
            gossip_test.backup_key,
        };
        for (asked, answers) |e, secret| if (secret.len != 0) try sealed.append(a, .{
            .from = &p.second,
            .event_type = "m.secret.send",
            .content = try json.build(a, .{ .request_id = json.string(json.get(e, "content").?, "request_id").?, .secret = secret }),
        });
        try sealed.appendSlice(a, &.{
            .{ .from = &p.second, .event_type = "m.forwarded_room_key", .content = try gossip_test.forwardedKey(&p.b) },
            .{ .from = &p.b.f, .event_type = "m.room_key", .content = try p.b.key() },
            .{ .from = &p.b.f, .event_type = "m.dummy", .content = json.emptyObject() },
            .{ .from = &p.second, .event_type = "m.key.verification.request", .content = try json.build(a, .{
                .from_device = "SECOND",
                .methods = try json.strings(a, &.{"m.sas.v1"}),
                .timestamp = t0,
                .transaction_id = "encrypted",
            }) },
        });
        var events: std.ArrayList(Value) = .empty;
        for (sealed.items) |s| {
            var from = s.from.*;
            try events.append(a, try from.seal(try json.text(a, try from.payload(s.event_type, s.content))));
        }
        const key = genuineKey();
        var auth_data = try matrix_backup.backup.authData(a, &key.public);
        const master = w.person(alice.user, 50).master();
        try matrix_json.sign(a, &auth_data, alice.user, try harness.keyName(a, &master), &master);
        const info = try json.build(a, .{ .version = "1", .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2", .auth_data = auth_data });
        var keys_of_room = json.emptyObject();
        for ([_]*room_test.Member{ &p.b, &p.other }, exported) |m, content| try keys_of_room.object.put(a, try m.sessionId(), try json.build(a, .{
            .first_message_index = 0,
            .forwarded_count = 0,
            .is_verified = false,
            .session_data = try matrix_backup.backup.seal(a, io, &key.public, try json.text(a, content)),
        }));
        var keys = try json.build(a, .{ .rooms = json.emptyObject() });
        try keys.object.getPtr("rooms").?.object.put(a, room, try json.build(a, .{ .sessions = keys_of_room }));
        const session = json.get(rooms[1], "content").?;
        try events.appendSlice(a, &.{
            try gossip_test.request(a, "SECOND", "r1", .{ .secret = "m.cross_signing.master" }),
            try gossip_test.request(a, "SECOND", "r2", .{ .room_key = .{ .room = room, .session_id = json.string(session, "session_id").? } }),
            try json.build(a, .{ .type = "m.room_key.withheld", .sender = bob, .content = .{
                .algorithm = "m.megolm.v1.aes-sha2",
                .room_id = room,
                .session_id = json.string(json.get(rooms[0], "content").?, "session_id").?,
                .sender_key = try json.base64(a, 32, &p.b.f.account.curve25519Key()),
                .code = "m.unverified",
            } }),
        });
        try t.starts.append(testing.allocator, .{
            .memory = try copy(testing.allocator, &w.memory),
            .server = &w.server,
            .events = events.items,
            .sealed = sealed.items,
            .rooms = rooms,
            .backup = .{ .info = info, .keys = keys },
        });
        // The same with the backup in use: without its key, and with it.
        for ([_]?*const [32]u8{ null, &key.secret }) |given| {
            try w.m.useBackup(io, info, given);
            var next = t.starts.items[0];
            next.memory = try copy(testing.allocator, &w.memory);
            try t.starts.append(testing.allocator, next);
        }
        // Bob has an identity, his invitation was accepted and his message is here.
        const person = w.person(bob, 60);
        try person.publish();
        try person.signDevice("BOBDEVICE");
        try w.m.expectKeyBundle(t0, room, bob);
        try w.sync(&.{bob}, &.{});
        try w.pumpAll();
        var next = t.starts.items[0];
        const keys_of_bundle = try json.build(a, .{ .room_keys = Value{ .array = .init(a) }, .withheld = Value{ .array = .init(a) } });
        for ([_]*room_test.Member{ &p.b, &p.other }, exported) |m, content| {
            var v = try json.clone(a, content);
            try v.object.put(a, "room_id", .{ .string = room });
            try v.object.put(a, "session_id", .{ .string = try m.sessionId() });
            try keys_of_bundle.object.getPtr("room_keys").?.array.append(v);
        }
        var notice = try json.clone(a, json.get(events.items[events.items.len - 1], "content").?);
        try notice.object.put(a, "code", .{ .string = "m.history_not_shared" });
        try notice.object.put(a, "session_id", .{ .string = "another" });
        try keys_of_bundle.object.getPtr("withheld").?.array.append(notice);
        const data = try a.dupe(u8, try json.text(a, keys_of_bundle));
        try p.b.f.send("m.room_key_bundle", try bundleMessage(a, io, data));
        _ = try w.receive(t0);
        if ((try w.m.keyBundles(a, t0))[0].state != .ready) return error.NotReady;
        next.bundle = .{ .from = &p.b.f, .keys = keys_of_bundle, .data = data };
        next.memory = try copy(testing.allocator, &w.memory);
        try t.starts.append(testing.allocator, next);
    }

    /// One start after every step of a whole verification, by emoji or with the
    /// code that `shower` shows.
    fn verifying(t: *Template, p: *Pair, shower: ?u1) !void {
        const a = p.w.a();
        const role: u1 = p.asker; // alice's
        const first = t.starts.items.len;
        var events: std.ArrayList(Value) = .empty;
        if (shower != null) p.useCodes();
        const Step = verification_code_test.Step;
        for (0..if (shower == null) Pair.last_step + 1 else 3 + Step.last + 1) |n| {
            const code: ?Step = if (shower != null and n >= 3) .{ .shower = shower.?, .n = n - 3 } else null;
            if (code) |c| try c.do(p) else if (shower != null and n == 2) {
                for ([_]u1{ 0, 1 }) |x| _ = try p.sync(p.side(x));
            } else try p.step(n);
            const seen = events.items.len;
            if ((if (code) |c| c.role() else Pair.actor(n)) != role) {
                if (p.w.server.inboxes.getPtr(alice.user ++ " " ++ alice.device)) |inbox| try events.appendSlice(a, inbox.items);
            }
            const r = if (n == 0 and role == 1) null else try p.stored(role);
            try t.starts.append(testing.allocator, .{
                .memory = try copy(testing.allocator, &p.w.memory),
                .server = &p.w.server,
                .vouched = if (r) |x| x.vouched != null or x.stage == .done else false,
                .codes = p.codes,
                .seen = .{ seen, p.read_to[0] },
            });
        }
        if (p.in_room) try events.append(a, try gossip_test.request(a, "SECOND", "r1", .{ .secret = "m.cross_signing.master" }));
        for (t.starts.items[first..]) |*s| {
            s.events = events.items;
            s.timeline = p.w.server.timeline.items;
            if (shower) |x| if (x != role) {
                s.code = p.code;
            };
        }
    }
};

/// What names the file that `data` becomes.
fn bundleMessage(a: Allocator, io: std.Io, data: []u8) !Value {
    var file: attachment.File = undefined;
    try attachment.encrypt(&file, io, data);
    return json.build(a, .{ .room_id = room, .file = try file.content(a, "mxc://example.org/bundle") });
}

/// `gossip_test.backup_key` is the genuine private key.
fn genuineKey() matrix_backup.backup.DecryptionKey {
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    var out: matrix_backup.backup.DecryptionKey = undefined;
    out.init(&seed);
    return out;
}

fn copy(gpa: Allocator, from: *const store.MemoryStore) !store.MemoryStore {
    var out: store.MemoryStore = .init(gpa);
    errdefer out.deinit();
    for (&out.tables, &from.tables) |*to, *t| {
        try to.ensureTotalCapacityPrecise(gpa, t.items.len);
        for (t.items) |e| {
            const key = try gpa.dupe(u8, e.key);
            errdefer gpa.free(key);
            to.appendAssumeCapacity(.{ .key = key, .value = try gpa.dupe(u8, e.value) });
        }
    }
    return out;
}

/// Made by the first run of a test and freed by the test.
var template: ?*Template = null;

fn starts() ![]const Start {
    if (template == null) {
        const t = try testing.allocator.create(Template);
        errdefer testing.allocator.destroy(t);
        try t.init();
        template = t;
    }
    return template.?.starts.items;
}

fn dropTemplate() void {
    const t = template orelse return;
    t.deinit();
    testing.allocator.destroy(t);
    template = null;
}

/// Names that mean something in these conversations, to put in wrong places.
const words = [_][]const u8{
    alice.user,          alice.device,             bob,                      "BOBDEVICE",        "SECOND",         "OTHERDEVICE",
    room,                "m.megolm.v1.aes-sha2",   "m.sas.v1",               "m.secret.send",    "m.room_key",     "m.forwarded_room_key",
    "signed_curve25519", "m.megolm_backup.v1",     "m.cross_signing.master", "m.room.encrypted", "*",              "",
    "m.user",            "m.key.verification.mac", "emoji",                  "encrypted",        "ed25519:SECOND", "\u{0}\u{ffff}/%",
};

/// Change one place somewhere in `v`.
fn damage(src: anytype, a: Allocator, v: *Value) Allocator.Error!void {
    var at = v;
    while (true) switch (at.*) {
        .object => |*o| {
            if (o.count() == 0 or src.index(16) == 0) break;
            const i = src.index(o.count());
            switch (src.valueRangeAtMost(u8, 0, 15)) {
                0 => {
                    o.orderedRemoveAt(i);
                    return;
                },
                1 => {
                    const value = try json.clone(a, o.values()[i]); // what is in it must not be changed twice
                    return o.put(a, words[src.index(words.len)], value);
                },
                else => at = &o.values()[i],
            }
        },
        .array => |*l| {
            if (l.items.len == 0 or src.index(16) == 0) break;
            const i = src.index(l.items.len);
            if (src.index(16) == 0) return l.append(try json.clone(a, l.items[i]));
            at = &l.items[i];
        },
        else => break,
    };
    if (at.* == .string and src.index(4) != 0) {
        const old = at.string;
        const text = try a.alloc(u8, old.len + 1);
        @memcpy(text[0..old.len], old);
        text[old.len] = 'A';
        at.* = .{ .string = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => text[0..src.index(old.len + 1)],
            1 => text,
            else => blk: {
                text[src.index(text.len)] = "ABab01+/= -_$@!:.\"\\{"[src.index(20)];
                break :blk text[0..old.len];
            },
        } };
        return;
    }
    at.* = switch (src.valueRangeAtMost(u8, 0, 7)) {
        0 => .null,
        1 => .{ .bool = true },
        2 => .{ .integer = src.value(i64) },
        3 => .{ .integer = src.valueRangeAtMost(i64, -2, 70_000) },
        4 => .{ .float = 1.5 },
        5 => .{ .array = .init(a) },
        6 => json.emptyObject(),
        else => .{ .string = words[src.index(words.len)] },
    };
}

/// A copy of `v`, damaged up to three times, as it is in every fourth run. Half
/// of the damage to an event is in its content.
fn perhaps(src: anytype, a: Allocator, v: Value) !Value {
    var out = try json.clone(a, v);
    for (0..src.index(4)) |_| {
        const content = if (out == .object) out.object.getPtr("content") else null;
        try damage(src, a, if (content != null and src.value(bool)) content.? else &out);
    }
    return out;
}

const Run = struct {
    m: machine.Machine,
    memory: store.MemoryStore,
    fixed: harness.FixedIo,
    now_ms: i64 = t0,
    a: Allocator,
    start: *const Start,
    vouched: bool,
    /// What is being delivered holds another secret than the genuine one.
    wrong_secret: bool = false,
    /// The genuine backup was in use before that.
    genuine_backup: bool = false,
    seen: [2]usize,

    /// Mostly the next message of the conversation, otherwise any.
    fn pick(r: *Run, src: anytype, which: u1, from: []const Value) Value {
        if (r.seen[which] >= from.len or src.index(4) == 0) return from[src.index(from.len)];
        defer r.seen[which] += 1;
        return from[r.seen[which]];
    }

    fn deliver(r: *Run, event: Value) !void {
        for ((try r.m.receiveSync(r.a, r.fixed.io(), r.now_ms, .{ .to_device = &.{event}, .next_batch = "n" })).to_device) |e| switch (e) {
            .ignored => |i| switch (i.why) {
                inline else => |why| driver.hit("ignored " ++ @tagName(why)),
            },
            .verification => |v| switch (v.state) {
                inline else => |_, tag| driver.hit("verification " ++ @tagName(tag)),
            },
            .room_key => |k| if (k.source == .sender) driver.hit("room_key") else driver.hit("forwarded_room_key"),
            .secret => |got| {
                driver.hit("secret");
                // Without a backup nothing tells what its key should be.
                const known = !std.mem.eql(u8, got, "m.megolm_backup.v1") or r.genuine_backup;
                if (known) try testing.expect(!r.wrong_secret);
                if (known) driver.hit("known secret");
            },
            inline else => |_, tag| driver.hit(@tagName(tag)),
        };
    }

    fn plain(r: *Run, src: anytype) !void {
        const genuine = r.pick(src, 0, r.start.events);
        const event = try perhaps(src, r.a, genuine);
        r.vouches(genuine, event);
        return r.deliver(event);
    }

    /// Whether what proves something in `genuine` is still in `event`.
    fn vouches(r: *Run, genuine: Value, event: Value) void {
        const t = json.string(genuine, "type") orelse return;
        if (std.mem.eql(u8, t, "m.key.verification.mac")) {
            r.vouched = r.vouched or same(r.a, genuine, event, "mac") and same(r.a, genuine, event, "keys");
        } else if (std.mem.eql(u8, t, "m.key.verification.start")) r.vouched = r.vouched or same(r.a, genuine, event, "secret");
    }

    /// A message of a verification in a room.
    fn timeline(r: *Run, src: anytype) !void {
        const genuine = r.pick(src, 1, r.start.timeline);
        const event = try perhaps(src, r.a, genuine);
        r.vouches(genuine, event);
        const in = if (src.index(16) == 0) words[src.index(words.len)] else Pair.room;
        if (try r.m.receiveRoomVerification(r.a, r.fixed.io(), r.now_ms, in, event)) |v| {
            try testing.expectEqualStrings(in, v.room.?);
            switch (v.state) {
                inline else => |_, tag| driver.hit("in a room " ++ @tagName(tag)),
            }
        } else driver.hit("in a room nothing");
    }

    /// Our user points the camera at something.
    fn scan(r: *Run, src: anytype, v: machine.Verification) !void {
        const bytes = try r.a.dupe(u8, r.start.code);
        if (bytes.len != 0) for (0..src.index(3)) |_| {
            bytes[src.index(bytes.len)] = src.value(u8);
        };
        try r.m.scanVerificationCode(r.fixed.io(), r.now_ms, v.user, v.id, bytes[0 .. bytes.len - if (src.index(8) == 0) src.index(bytes.len + 1) else 0]);
        if ((try r.m.verification(r.a, v.user, v.id)).?.state != .scanned) return driver.hit("code of other keys");
        driver.hit("code scanned");
        const right = try matrix_sas.QrPayload.decode(r.start.code);
        const seen = try matrix_sas.QrPayload.decode(bytes);
        try testing.expectEqual(right.mode, seen.mode);
        try testing.expectEqualStrings(right.flow_id, seen.flow_id);
        try testing.expectEqual(right.first_key, seen.first_key);
        try testing.expectEqual(right.second_key, seen.second_key);
        r.vouched = true;
    }

    /// Damage inside the encryption: only a device that is part of the
    /// conversation can do that.
    fn sealed(r: *Run, src: anytype) !void {
        const s = r.start.sealed[src.index(r.start.sealed.len)];
        var from = s.from.*;
        var server = r.start.server.*;
        server.arena = r.a;
        from.s = &server;
        var content = try perhaps(src, r.a, s.content);
        // A key like the genuine one, which random damage hardly makes.
        if (json.string(s.content, "secret") != null and src.index(4) == 0)
            content = try room_test.set(r.a, s.content, &.{"secret"}, .{ .string = try json.base64(r.a, 32, &@as([32]u8, @splat(1))) });
        const payload = try perhaps(src, r.a, try from.payload(s.event_type, content));
        if (json.string(s.content, "secret")) |secret| {
            const given = json.string(json.get(payload, "content") orelse .null, "secret") orelse "";
            r.wrong_secret = !std.mem.eql(u8, secret, given);
            r.genuine_backup = if (try r.m.backup(r.a)) |b| std.mem.eql(u8, &b.public_key, &genuineKey().public) else false;
        }
        defer r.wrong_secret = false;
        return r.deliver(try from.seal(try json.text(r.a, payload)));
    }

    fn roomEvent(r: *Run, src: anytype) !void {
        const event = try perhaps(src, r.a, r.start.rooms[src.index(r.start.rooms.len)]);
        if (src.index(4) == 0) {
            return r.m.requestRoomKey(r.fixed.io(), r.now_ms, room, event, src.value(bool)) catch |err| allowed(err);
        }
        const before = r.m.generation;
        const d = r.m.decrypt(r.a, room, event, .{}) catch |err| {
            try testing.expectEqual(before, r.m.generation);
            switch (err) {
                error.MissingRoomKey => driver.hit("no room key"),
                error.Replayed => driver.hit("replayed"),
                error.InvalidMessage => driver.hit("invalid message"),
                else => {},
            }
            return allowed(err);
        };
        driver.hit("room event read");
        try testing.expectEqualStrings("genuine", json.string(json.get(d.event, "content").?, "body").?);
        // Other keys name nobody.
        if (d.source.namesSender()) {
            try testing.expectEqualStrings(bob, json.string(d.event, "sender").?);
        } else try testing.expectEqual(.unknown_device, d.trust);
        switch (d.source) {
            inline else => |tag| driver.hit("read with a key of " ++ @tagName(tag)),
        }
    }

    /// Our user and the client around a backup the server shows.
    fn backup(r: *Run, src: anytype) !void {
        const b = r.start.backup.?;
        const io = r.fixed.io();
        switch (src.index(8)) {
            0 => try r.m.createBackup(io),
            1 => try r.m.stopBackup(),
            2, 3 => {
                const key = genuineKey();
                const other: [32]u8 = @splat(1);
                const given = switch (src.index(4)) {
                    0 => &key.secret,
                    1 => &other,
                    else => null,
                };
                r.m.useBackup(io, try perhaps(src, r.a, b.info), given) catch |err| return switch (err) {
                    error.UnsupportedBackup, error.UntrustedBackup, error.WrongKey => driver.hit("backup refused"),
                    else => err,
                };
                driver.hit("backup used");
            },
            else => {
                const got = r.m.importBackup(r.a, io, if (src.index(8) == 0) .{ .room = room } else .all, try perhaps(src, r.a, b.keys)) catch |err| return switch (err) {
                    error.NoBackup, error.MissingPrivateKey, error.MalformedResponse => driver.hit("no import"),
                    else => err,
                };
                driver.hit("import");
                if (got.keys.len != 0) driver.hit("import of keys");
                if (got.refused != 0) driver.hit("import refused");
            },
        }
    }

    /// An invitation and the room keys that come with it.
    fn keyBundle(r: *Run, src: anytype) !void {
        const b = r.start.bundle.?;
        const io = r.fixed.io();
        switch (src.index(8)) {
            0 => r.m.expectKeyBundle(r.now_ms, if (src.index(4) == 0) words[src.index(words.len)] else room, if (src.index(4) == 0) words[src.index(words.len)] else bob) catch |err| switch (err) {
                error.InvalidRoomId, error.InvalidUserId => {},
                else => return err,
            },
            1 => try r.m.forgetKeyBundle(room),
            2 => {
                var file: attachment.File = undefined;
                const carol = "@carol:example.org";
                const who = if (src.value(bool)) bob else carol;
                const made = try r.m.makeKeyBundle(r.a, io, room, who, &file) orelse return driver.hit("no bundle of ours");
                driver.hit("bundle of ours");
                try testing.expect(made.keys + made.withheld != 0);
                const s = try r.m.shareKeyBundle(r.a, io, room, who, "mxc://example.org/ours", &file, .{});
                switch (s.state) {
                    inline else => |tag| driver.hit("bundle " ++ @tagName(tag)),
                }
            },
            else => {
                // Mostly a new one, otherwise the file that is known already.
                const data = if (src.index(4) == 0) try r.a.dupe(u8, b.data) else blk: {
                    var server = r.start.server.*;
                    server.arena = r.a;
                    var from = b.from.*;
                    from.s = &server;
                    const data = try r.a.dupe(u8, try json.text(r.a, try perhaps(src, r.a, b.keys)));
                    const content = try bundleMessage(r.a, io, data);
                    try r.deliver(try from.seal(try json.text(r.a, try perhaps(src, r.a, try from.payload("m.room_key_bundle", content)))));
                    break :blk data;
                };
                if (src.index(16) == 0) data[src.index(data.len)] ^= 1;
                const got = r.m.importKeyBundle(r.a, io, r.now_ms, room, data) catch |err| return switch (err) {
                    error.NoKeyBundle => driver.hit("no such bundle"),
                    error.UntrustedSender => driver.hit("bundle not trusted"),
                    error.WrongHash => driver.hit("another file"),
                    error.MalformedKeyBundle => driver.hit("malformed bundle"),
                    else => err,
                };
                driver.hit("bundle imported");
                for (got.keys) |k| {
                    driver.hit("key of a bundle");
                    try testing.expectEqualStrings(bob, k.given_by.?);
                    try testing.expectEqual(null, k.sender);
                }
                try testing.expectEqual(0, (try r.m.keyBundles(r.a, r.now_ms)).len);
            },
        }
    }

    fn allowed(err: anyerror) anyerror!void {
        return switch (err) {
            error.CorruptStore, error.Conflict, error.StoreFailed, error.OutOfMemory => err,
            else => {},
        };
    }

    /// What the server answers to one of our requests.
    fn answer(r: *Run, src: anytype) !void {
        _ = try r.m.receiveSync(r.a, r.fixed.io(), r.now_ms, .{
            .devices_changed = &.{ if (src.value(bool)) bob else alice.user, words[src.index(words.len)] },
            .one_time_keys = if (src.value(bool)) try perhaps(src, r.a, try harness.parse(r.a, "{\"signed_curve25519\":3}")) else null,
            .next_batch = "n",
        });
        const out = try r.m.outgoing(r.a, r.fixed.io(), r.now_ms);
        if (out.len == 0) return;
        const q = out[src.index(out.len)];
        if (src.index(8) == 0) return r.m.failed(&q.id, if (src.value(bool)) .retry else .refused) catch |err| switch (err) {
            error.UnknownRequest, error.MalformedResponse => error.Unexpected,
            else => |e| e,
        };
        var server = r.start.server.*;
        server.arena = r.a;
        const genuine: Value = switch (q.kind) {
            .keys_query => try server.query(alice.user, q.body),
            .keys_claim => blk: {
                server.one_time = .empty;
                for (r.start.server.one_time.keys(), r.start.server.one_time.values()) |k, v| try server.one_time.put(r.a, k, try json.clone(r.a, v));
                break :blk try server.claim(q.body);
            },
            .keys_upload => try harness.parse(r.a, "{\"one_time_key_counts\":{\"signed_curve25519\":50}}"),
            .room_message => try harness.parse(r.a, "{\"event_id\":\"$of-ours\"}"),
            .backup_version => try harness.parse(r.a, "{\"version\":\"2\"}"),
            .backup_keys => try harness.parse(r.a, "{\"etag\":\"1\",\"count\":1}"),
            else => json.emptyObject(),
        };
        const before = r.m.generation;
        if (r.m.completed(r.a, r.fixed.io(), r.now_ms, &q.id, try perhaps(src, r.a, genuine))) |_| switch (q.kind) {
            inline else => |kind| driver.hit("answered " ++ @tagName(kind)),
        } else |err| {
            if (err != error.MalformedResponse) return err;
            driver.hit("malformed answer");
            try testing.expectEqual(before, r.m.generation);
        }
    }

    /// Our user does something.
    fn user(r: *Run, src: anytype) !void {
        const list = try r.m.verifications(r.a);
        const io = r.fixed.io();
        if (list.len == 0 or src.index(16) == 0) {
            _ = r.m.requestRoomVerification(io, r.now_ms, Pair.room, bob) catch |err| if (err != error.UnknownDevice and err != error.TooManyVerifications) return err;
            return;
        }
        const v = list[src.index(list.len)];
        (switch (v.state) {
            .asked => if (src.index(4) == 0) r.m.cancelVerification(io, r.now_ms, v.user, v.id, .user) else r.m.acceptVerification(io, r.now_ms, v.user, v.id),
            .ready => switch (src.valueRangeAtMost(u8, 0, 3)) {
                0 => r.m.startSas(io, r.now_ms, v.user, v.id),
                1 => if (r.m.verificationCode(r.a, io, r.now_ms, v.user, v.id)) |_| driver.hit("code shown") else |err| err,
                else => r.scan(src, v),
            },
            .confirm_scan => if (src.index(8) == 0) r.m.cancelVerification(io, r.now_ms, v.user, v.id, .user) else r.m.confirmVerification(io, r.now_ms, v.user, v.id),
            .compare => if (src.index(8) == 0) r.m.cancelVerification(io, r.now_ms, v.user, v.id, .mismatched_sas) else r.m.confirmVerification(io, r.now_ms, v.user, v.id),
            else => return,
        }) catch |err| switch (err) {
            error.UnknownDevice, error.NoCommonMethod, error.DeviceNamedLikeKey, error.UnknownVerification, error.WrongState => {},
            error.InvalidCode, error.OtherVerification, error.UnknownIdentity, error.OwnIdentityNotVerified => driver.hit("no such code"),
            else => return err,
        };
    }

    fn check(r: *Run) !void {
        const a = r.a;
        for ([_][]const u8{ alice.user, bob }) |u| {
            for (try r.m.devices(a, u)) |d| {
                const listed = json.get(r.start.server.devices.get(u) orelse return error.InventedDevice, d.id) orelse return error.InventedDevice;
                const keys = json.get(listed, "keys").?;
                try testing.expectEqual(json.key(keys, try a.print("ed25519:{s}", .{d.id})).?, d.ed25519);
                try testing.expectEqual(json.key(keys, try a.print("curve25519:{s}", .{d.id})), d.curve25519);
                const ours = std.mem.eql(u8, u, alice.user) and std.mem.eql(u8, d.id, alice.device);
                if (d.local_trust == .verified and !ours) {
                    driver.hit("device verified");
                    try testing.expect(r.vouched);
                }
            }
            if (try r.m.identity(u)) |i| {
                const listed = r.start.server.cross_signing[0].get(u) orelse return error.InventedIdentity;
                try testing.expectEqual(json.key(json.get(listed, "keys").?, json.get(listed, "keys").?.object.keys()[0]).?, i.master_key);
                if (i.verified and std.mem.eql(u8, u, bob)) {
                    driver.hit("user verified");
                    // Our own signature on his key, which the server shows once
                    // the undamaged verification was over.
                    if (!r.vouched) try testing.expect(json.get(json.get(listed, "signatures") orelse .null, alice.user) != null);
                }
            }
        }
        var keys: machine.CrossSigningKeys = .{};
        defer keys.wipe();
        try r.m.exportCrossSigning(&keys);
        for ([_]?[32]u8{ keys.master, keys.self_signing, keys.user_signing }, 50..) |k, seed| if (k) |x|
            try testing.expectEqual(@as([32]u8, @splat(@intCast(seed))), x);
        // Keys go to the backup the server showed us rightly, or to one that we can open.
        if (try r.m.backup(a)) |b| if (!std.mem.eql(u8, &b.public_key, &genuineKey().public)) {
            try testing.expect(b.readable);
            const text = (try r.m.secret(a, "m.megolm_backup.v1")).?;
            try testing.expectEqual(b.public_key, std.crypto.dh.X25519.recoverPublicKey(matrix_json.signing.decodeBase64(32, text).?));
            driver.hit("backup of our own");
        };
        // Everything that was stored can be read again.
        const before = (try r.m.verifications(a)).len;
        _ = try r.m.keyBundles(a, r.now_ms);
        _ = try r.m.outgoing(a, r.fixed.io(), r.now_ms);
        _ = try r.m.prepareRoom(a, r.fixed.io(), r.now_ms, room, &.{bob}, .{ .history_visibility = .shared });
        r.m.deinit();
        r.m.open(r.memory.gpa, r.fixed.io(), r.now_ms, r.memory.store(), alice) catch |err| {
            // `fuzzInput` ends the machine.
            r.memory.deinit();
            r.memory = try copy(r.start.memory.gpa, &r.start.memory);
            r.memory.gpa = r.start.memory.gpa;
            try r.m.open(r.memory.gpa, r.fixed.io(), r.now_ms, r.memory.store(), alice);
            return err;
        };
        try testing.expect((try r.m.verifications(a)).len <= before);
    }
};

/// Whether the member `name` of both contents is the same.
fn same(a: Allocator, x: Value, y: Value, name: []const u8) bool {
    const v = json.get(json.get(x, "content") orelse return false, name) orelse return false;
    const u = json.get(json.get(y, "content") orelse return false, name) orelse return false;
    return std.mem.eql(u8, json.text(a, v) catch return false, json.text(a, u) catch return false);
}

fn fuzzInput(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const all = try starts();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const start = &all[if (src.index(2) == 0) src.index(4) else src.index(all.len)];
    var r: Run = .{
        .m = undefined,
        .memory = try copy(gpa, &start.memory),
        .fixed = .init(9),
        .a = arena.allocator(),
        .start = start,
        .vouched = start.vouched,
        .seen = start.seen,
    };
    defer r.memory.deinit();
    try r.m.open(gpa, r.fixed.io(), t0, r.memory.store(), alice);
    defer r.m.deinit();
    r.m.shows_codes = start.codes;
    r.m.scans_codes = start.codes;
    for (0..1 + src.index(6)) |_| switch (src.valueRangeAtMost(u8, 0, 13)) {
        0...3 => if (start.timeline.len != 0) try r.timeline(src) else try r.plain(src),
        4, 5 => if (start.bundle != null and src.value(bool)) try r.keyBundle(src) else if (start.sealed.len != 0) try r.sealed(src) else try r.user(src),
        6, 7 => if (start.rooms.len != 0) try r.roomEvent(src) else try r.user(src),
        8, 9 => try r.answer(src),
        10 => try r.user(src),
        11, 12 => if (start.bundle != null and src.index(4) != 0) try r.keyBundle(src) else if (start.backup != null) try r.backup(src) else try r.user(src),
        else => r.now_ms += src.valueRangeAtMost(i64, -60_000, 200_000),
    };
    try r.check();
}

fn fuzzStore(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const all = try starts();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const start = &all[src.index(all.len)];
    var memory = try copy(gpa, &start.memory);
    defer memory.deinit();
    for (0..1 + src.index(4)) |_| {
        const t = &memory.tables[src.index(memory.tables.len)];
        if (t.items.len == 0) continue;
        const e = &t.items[src.index(t.items.len)];
        const value = @constCast(e.value);
        if (value.len == 0) continue;
        switch (src.valueRangeAtMost(u8, 0, 3)) {
            // Lengths and tags are in the first bytes.
            0 => value[src.index(@min(value.len, 12))] = src.value(u8),
            1 => value[src.index(value.len)] = src.value(u8),
            2 => value[src.index(value.len)] ^= @as(u8, 1) << src.valueRangeAtMost(u3, 0, 7),
            else => {
                const shorter = try gpa.dupe(u8, value[0..src.index(value.len)]);
                gpa.free(e.value);
                e.value = shorter;
            },
        }
    }
    var fixed: harness.FixedIo = .init(9);
    const io = fixed.io();
    var m: machine.Machine = undefined;
    m.open(gpa, io, t0, memory.store(), alice) catch |err| {
        driver.hit("not opened");
        return if (err == error.CorruptStore or err == error.WrongOwner) {} else err;
    };
    defer m.deinit();
    driver.hit("opened");
    const a = arena.allocator();
    work(src, &m, a, io, start) catch |err| return switch (err) {
        error.OutOfMemory, error.StoreFailed => err,
        error.CorruptStore => driver.hit("corrupt"),
        else => {},
    };
    driver.hit("worked");
}

/// Use everything that is stored once.
fn work(src: anytype, m: *machine.Machine, a: Allocator, io: std.Io, start: *const Start) !void {
    const event = start.events[src.index(start.events.len)];
    _ = try m.receiveSync(a, io, t0, .{ .to_device = &.{event}, .next_batch = "n" });
    if (start.timeline.len != 0) _ = try m.receiveRoomVerification(a, io, t0, Pair.room, start.timeline[src.index(start.timeline.len)]);
    for (try m.verifications(a)) |v| switch (v.state) {
        .asked => m.acceptVerification(io, t0, v.user, v.id) catch |err| if (err == error.CorruptStore) return err,
        .ready => switch (src.valueRangeAtMost(u8, 0, 2)) {
            0 => try m.startSas(io, t0, v.user, v.id),
            1 => _ = m.verificationCode(a, io, t0, v.user, v.id) catch |err| if (err == error.CorruptStore) return err,
            else => m.scanVerificationCode(io, t0, v.user, v.id, start.code) catch |err| if (err == error.CorruptStore) return err,
        },
        .confirm_scan, .compare => try m.confirmVerification(io, t0, v.user, v.id),
        else => {},
    };
    for ([_][]const u8{ alice.user, bob }) |u| {
        _ = try m.devices(a, u);
        _ = try m.identity(u);
    }
    _ = try m.crossSigningStatus();
    _ = try m.exportRoomKeys(a, io, "x", .{ .rounds = 1 });
    if (start.backup) |b| {
        const key = genuineKey();
        m.useBackup(io, b.info, &key.secret) catch |err| if (err == error.CorruptStore) return err;
        _ = m.importBackup(a, io, .all, b.keys) catch |err| if (err == error.CorruptStore) return err;
        _ = try m.backup(a);
        try m.createBackup(io);
        _ = try m.outgoing(a, io, t0);
    }
    if (start.bundle) |b| {
        for (try m.keyBundles(a, t0)) |k| if (k.state == .ready) driver.hit("bundle to import");
        if (m.importKeyBundle(a, io, t0, room, b.data)) |_| driver.hit("bundle imported") else |err| if (err == error.CorruptStore) return err;
        var file: attachment.File = undefined;
        if (try m.makeKeyBundle(a, io, room, "@carol:example.org", &file) != null)
            _ = try m.shareKeyBundle(a, io, room, bob, "mxc://example.org/ours", &file, .{});
        try m.expectKeyBundle(t0, "!other:example.org", bob);
        try m.forgetKeyBundle(room);
    }
    for (start.rooms) |e| _ = m.decrypt(a, room, e, .{}) catch |err| if (err == error.CorruptStore) return err;
    for (0..3) |_| {
        if ((try m.prepareRoom(a, io, t0, room, &.{bob}, .{ .history_visibility = .shared, .recipients = .all_devices })).state == .ready) {
            _ = try m.encrypt(a, t0, room, "m.room.message", json.emptyObject());
            break;
        }
        var server = start.server.*;
        server.arena = a;
        for (try m.outgoing(a, io, t0)) |q| _ = m.completed(a, io, t0, &q.id, if (q.kind == .keys_query) try server.query(alice.user, q.body) else json.emptyObject()) catch |err|
            if (err == error.CorruptStore) return err;
    }
}

const harnesses = .{
    .{ fuzzInput, driver.Options{ .prefix = "MATRIX_CRYPTO_FUZZ", .name = "matrix-crypto-input", .default_limit_ms = 5000 } },
    .{ fuzzStore, driver.Options{ .prefix = "MATRIX_CRYPTO_FUZZ", .name = "matrix-crypto-store", .default_limit_ms = 5000 } },
};

test "fuzz driver: MATRIX_CRYPTO_FUZZ" {
    defer dropTemplate();
    try driver.runAll(harnesses);
}

test "fuzz harnesses: the first seeds pass in the suite" {
    defer dropTemplate();
    inline for (harnesses) |h| for (0..100) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        h[0](driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("{s} seed {d}: {t}\n", .{ h[1].name, seed, err });
            return err;
        };
    };
}

test "fuzz: raw text as a to-device event, a room event and a server's answer" {
    defer dropTemplate();
    const Raw = struct {
        fn one(_: void, s: *testing.Smith) !void {
            var buf: [1024]u8 = undefined;
            const text = buf[0..s.slice(&buf)];
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            const a = arena.allocator();
            const v = matrix_json.parse(a, text, .{}) catch return;
            const start = &(try starts())[0];
            var memory = try copy(testing.allocator, &start.memory);
            defer memory.deinit();
            var fixed: harness.FixedIo = .init(9);
            const io = fixed.io();
            var m: machine.Machine = undefined;
            try m.open(testing.allocator, io, t0, memory.store(), alice);
            defer m.deinit();
            _ = try m.receiveSync(a, io, t0, .{ .to_device = &.{v}, .one_time_keys = v, .devices_changed = &.{bob}, .next_batch = "n" });
            _ = m.decrypt(a, room, v, .{}) catch |err| if (err == error.CorruptStore) return err;
            _ = try m.receiveRoomVerification(a, io, t0, room, v);
            for (try m.outgoing(a, io, t0)) |q| _ = m.completed(a, io, t0, &q.id, v) catch |err| if (err != error.MalformedResponse) return err;
        }
    };
    const corpus = [_][]const u8{
        testkit.fuzz.seed("{\"type\":\"m.key.verification.request\",\"sender\":\"@bob:example.org\",\"content\":{\"from_device\":\"B\",\"methods\":[\"m.sas.v1\"],\"timestamp\":1800000000000,\"transaction_id\":\"t\"}}"),
        testkit.fuzz.seed("{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{\"algorithm\":\"m.olm.v1.curve25519-aes-sha2\",\"sender_key\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ciphertext\":{}}}"),
        testkit.fuzz.seed("{\"type\":\"m.room.message\",\"sender\":\"@bob:example.org\",\"event_id\":\"$1\",\"origin_server_ts\":1800000000000,\"content\":{\"msgtype\":\"m.key.verification.request\",\"to\":\"@alice:example.org\",\"from_device\":\"B\",\"methods\":[\"m.sas.v1\"]}}"),
        testkit.fuzz.seed("{\"device_keys\":{\"@bob:example.org\":{}},\"one_time_key_counts\":{\"signed_curve25519\":1}}"),
    };
    try testing.fuzz({}, Raw.one, .{ .corpus = &corpus });
}
