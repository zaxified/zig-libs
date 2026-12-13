// SPDX-License-Identifier: MIT

//! Test only: a homeserver in memory, an `Io` with a fixed random stream, and
//! matrix-sdk-crypto as the other client.
//!
//! The other client is a recording (`testdata/*.jsonl`): every command the test
//! gives it must be the recorded one, byte for byte, and gets the recorded
//! answer. Our machine's output is the same in every run because its randomness
//! is, so a recording proves both directions: what we made was accepted by the
//! real client, and what it made is read here. With `MATRIX_CRYPTO_ORACLE` set
//! to the program of `tools/sdk`, the test talks to that instead and, with
//! `MATRIX_CRYPTO_RECORD` set to a directory, writes a new recording there.

const std = @import("std");
const testkit = @import("testkit");
const matrix_json = @import("matrix-json");
const json = @import("json.zig");
const machine = @import("machine.zig");
const olm = @import("olm");
const record = @import("record.zig");
const request = @import("request.zig");
const room_key = @import("room_key.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");
const users = @import("users.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const testing = std.testing;

/// `std.testing.io` with random bytes that are the same in every run.
pub const FixedIo = struct {
    prng: std.Random.ChaCha,
    /// Draws of `randomSecure` until it has no entropy any more. `random` goes on.
    secure_draws: usize = std.math.maxInt(usize),
    vtable: std.Io.VTable = undefined,

    pub fn init(seed: u8) FixedIo {
        return .{ .prng = .init(@splat(seed)) };
    }

    pub fn io(f: *FixedIo) std.Io {
        f.vtable = testing.io.vtable.*;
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
        const f: *FixedIo = @ptrCast(@alignCast(ctx.?));
        if (f.secure_draws == 0) return error.EntropyUnavailable;
        f.secure_draws -= 1;
        random(ctx, out);
    }

    fn swap(_: ?*anyopaque, _: std.Io.CancelProtection) std.Io.CancelProtection {
        return .unblocked;
    }
};

pub fn canonical(a: Allocator, v: Value) ![]u8 {
    return matrix_json.canonical.toOwnedSlice(a, v, .{});
}

pub fn parse(a: Allocator, text: []const u8) !Value {
    return matrix_json.parse(a, text, .{});
}

pub fn expectJson(a: Allocator, want: []const u8, got: Value) !void {
    try testing.expectEqualStrings(try canonical(a, try parse(a, want)), try canonical(a, got));
}

pub const Peer = struct {
    arena: Allocator,
    name: []const u8,
    recording: std.mem.TokenIterator(u8, .scalar),
    live: ?*Live = null,
    written: std.ArrayList(u8) = .empty,
    /// The text of the last refusal.
    refusal: []const u8 = "",

    const Live = struct {
        child: std.process.Child,
        out: std.Io.File.Writer,
        in: std.Io.File.Reader,
        out_buf: [4096]u8 = undefined,
        in_buf: [1 << 22]u8 = undefined,
    };

    pub fn init(arena: Allocator, name: []const u8, recording: []const u8) !Peer {
        var p: Peer = .{ .arena = arena, .name = name, .recording = std.mem.tokenizeScalar(u8, recording, '\n') };
        const program = testkit.getEnv("MATRIX_CRYPTO_ORACLE") orelse return p;
        const io = testing.io;
        const live = try arena.create(Live);
        live.child = try std.process.spawn(io, .{ .argv = &.{program}, .stdin = .pipe, .stdout = .pipe });
        live.out = live.child.stdin.?.writer(io, &live.out_buf);
        live.in = live.child.stdout.?.reader(io, &live.in_buf);
        p.live = live;
        return p;
    }

    /// Ends the program; checks that the whole recording was used, or writes the new one.
    pub fn finish(p: *Peer) !void {
        const live = p.live orelse return testing.expectEqual(null, p.recording.next());
        const io = testing.io;
        live.child.stdin.?.close(io);
        live.child.stdin = null;
        _ = try live.child.wait(io);
        const dir = testkit.getEnv("MATRIX_CRYPTO_RECORD") orelse return;
        const path = try p.arena.print("{s}/{s}.jsonl", .{ dir, p.name });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = p.written.items });
    }

    /// `error.Refused` (and `refusal`) when the other client said no.
    pub fn call(p: *Peer, command: anytype) !Value {
        const line = try canonical(p.arena, try json.build(p.arena, command));
        const answer = if (p.live) |live| blk: {
            try live.out.interface.writeAll(line);
            try live.out.interface.writeByte('\n');
            try live.out.interface.flush();
            const text = (try live.in.interface.takeDelimiter('\n')) orelse return error.PeerDied;
            const answer = try p.arena.dupe(u8, text);
            try p.written.print(p.arena, "{s}\n{s}\n", .{ line, answer });
            break :blk answer;
        } else blk: {
            try testing.expectEqualStrings(p.recording.next() orelse return error.RecordingEnded, line);
            break :blk p.recording.next() orelse return error.RecordingEnded;
        };
        const v = try matrix_json.parse(p.arena, answer, .{ .duplicate_keys = .last });
        if (json.string(v, "error")) |e| {
            p.refusal = e;
            return error.Refused;
        }
        return json.get(v, "ok").?;
    }

    /// The real time, or that of the recording.
    pub fn now(p: *Peer) !i64 {
        return (try p.call(.{ .op = "now" })).integer;
    }
};

/// What a homeserver does with the requests of both clients.
pub const Server = struct {
    arena: Allocator,
    devices: std.array_hash_map.String(Value) = .empty, // user → device → keys
    one_time: std.array_hash_map.String(Value) = .empty, // "user device" → id → key
    fallback: std.array_hash_map.String(Value) = .empty,
    cross_signing: [3]std.array_hash_map.String(Value) = @splat(.empty), // master, self, user → user → key
    inboxes: std.array_hash_map.String(std.ArrayList(Value)) = .empty,
    /// The events of all rooms, in order.
    timeline: std.ArrayList(Value) = .empty,
    now_ms: i64 = t0,
    /// Backups of room keys, the newest last: `GET /room_keys/version` and `rooms`.
    backups: std.ArrayList(Backup) = .empty,
    /// A signature for a key that is not here any more is a failure in the answer, not in the test.
    forgets_keys: bool = false,

    const Backup = struct { owner: []const u8, version: []const u8, algorithm: Value, auth_data: Value, rooms: std.json.ObjectMap = .empty, etag: usize = 0 };

    const kinds = [3][]const u8{ "master", "self_signing", "user_signing" };

    fn address(s: *Server, user: []const u8, device: []const u8) ![]u8 {
        return s.arena.print("{s} {s}", .{ user, device });
    }

    pub fn answer(s: *Server, user: []const u8, device: []const u8, kind: []const u8, body: Value) !Value {
        const a = s.arena;
        const owned = try json.clone(a, body);
        if (std.mem.eql(u8, kind, "keys_upload")) return s.upload(user, device, owned);
        if (std.mem.eql(u8, kind, "keys_query")) return s.query(user, owned);
        if (std.mem.eql(u8, kind, "keys_claim")) return s.claim(owned);
        if (std.mem.eql(u8, kind, "to_device")) {
            const messages = json.object(owned, "messages").?.object;
            for (messages.keys(), messages.values()) |to, by_device| for (by_device.object.keys(), by_device.object.values()) |d, content| {
                const event = try json.build(a, .{ .sender = try a.dupe(u8, user), .type = json.string(owned, "event_type").?, .content = content });
                if (std.mem.eql(u8, d, "*")) {
                    if (s.devices.get(to)) |all| for (all.object.keys()) |each| try s.deliver(to, each, event);
                } else try s.deliver(to, d, event);
            };
            return json.emptyObject();
        }
        if (std.mem.eql(u8, kind, "signing_keys_upload")) {
            try s.uploadSigningKeys(user, owned);
            return json.emptyObject();
        }
        if (std.mem.eql(u8, kind, "signatures_upload") or std.mem.eql(u8, kind, "signatures")) {
            return s.uploadSignatures(owned);
        }
        if (std.mem.eql(u8, kind, "room_message")) {
            const id = try a.print("$event-{d}:example.org", .{s.timeline.items.len});
            try s.timeline.append(a, try json.build(a, .{
                .type = json.string(owned, "type").?,
                .sender = try a.dupe(u8, user),
                .room_id = json.string(owned, "room_id").?,
                .event_id = id,
                .origin_server_ts = s.now_ms,
                .content = json.get(owned, "content").?,
            }));
            return json.build(a, .{ .event_id = id });
        }
        if (std.mem.eql(u8, kind, "backup_version")) {
            const version = try a.print("v {d}", .{s.backups.items.len + 1}); // "an opaque string"
            try s.backups.append(a, .{ .owner = try a.dupe(u8, user), .version = version, .algorithm = json.get(owned, "algorithm").?, .auth_data = json.get(owned, "auth_data").? });
            return json.build(a, .{ .version = version });
        }
        if (std.mem.eql(u8, kind, "backup_keys")) return s.backUp(user, owned);
        return error.NoSuchRequest;
    }

    pub fn newestBackup(s: *Server, user: []const u8) ?*Backup {
        var i = s.backups.items.len;
        while (i != 0) {
            i -= 1;
            if (std.mem.eql(u8, s.backups.items[i].owner, user)) return &s.backups.items[i];
        }
        return null;
    }

    /// `GET /room_keys/version`
    pub fn backupVersion(s: *Server, user: []const u8) !Value {
        const b = s.newestBackup(user).?;
        return json.clone(s.arena, try json.build(s.arena, .{ .algorithm = b.algorithm, .auth_data = b.auth_data, .version = b.version, .etag = try s.arena.print("{d}", .{b.etag}), .count = countKeys(b) }));
    }

    fn countKeys(b: *const Backup) usize {
        var n: usize = 0;
        for (b.rooms.values()) |r| n += json.object(r, "sessions").?.object.count();
        return n;
    }

    /// `GET /room_keys/keys`
    pub fn backedUp(s: *Server, user: []const u8) !Value {
        return json.clone(s.arena, try json.build(s.arena, .{ .rooms = Value{ .object = s.newestBackup(user).?.rooms } }));
    }

    /// `PUT /room_keys/keys`: the newest version only, and of two keys the better one.
    fn backUp(s: *Server, user: []const u8, body: Value) !Value {
        const a = s.arena;
        const b = s.newestBackup(user) orelse return error.WrongBackupVersion;
        if (!std.mem.eql(u8, b.version, json.string(body, "version").?)) return error.WrongBackupVersion;
        const rooms = json.object(body, "rooms").?.object;
        for (rooms.keys(), rooms.values()) |room, r| {
            const entry = try b.rooms.getOrPut(a, room);
            if (!entry.found_existing) entry.value_ptr.* = try json.build(a, .{ .sessions = json.emptyObject() });
            const sessions = json.object(r, "sessions").?.object;
            for (sessions.keys(), sessions.values()) |id, new| {
                const there = try entry.value_ptr.object.getPtr("sessions").?.object.getOrPut(a, id);
                if (there.found_existing and !better(new, there.value_ptr.*)) continue;
                there.value_ptr.* = new;
                b.etag += 1;
            }
        }
        return json.build(a, .{ .etag = try a.print("{d}", .{b.etag}), .count = countKeys(b) });
    }

    fn better(new: Value, old: Value) bool {
        const a, const b = .{ json.get(new, "is_verified").?.bool, json.get(old, "is_verified").?.bool };
        if (a != b) return a;
        const names = [_][]const u8{ "first_message_index", "forwarded_count" };
        for (names) |n| if (json.integer(new, n).? != json.integer(old, n).?) return json.integer(new, n).? < json.integer(old, n).?;
        return false;
    }

    pub fn deliver(s: *Server, user: []const u8, device: []const u8, event: Value) !void {
        const entry = try s.inboxes.getOrPutValue(s.arena, try s.address(user, device), .empty);
        try entry.value_ptr.append(s.arena, event);
    }

    /// The to-device events waiting for a device; they are gone then.
    pub fn take(s: *Server, user: []const u8, device: []const u8) ![]Value {
        const list = s.inboxes.getPtr(try s.address(user, device)) orelse return &.{};
        return list.toOwnedSlice(s.arena);
    }

    pub fn upload(s: *Server, user: []const u8, device: []const u8, body: Value) !Value {
        const a = s.arena;
        if (json.object(body, "device_keys")) |keys| {
            // The names belong to the machine, which may be closed before the server.
            const entry = try s.devices.getOrPutValue(a, try a.dupe(u8, user), json.emptyObject());
            try entry.value_ptr.object.put(a, try a.dupe(u8, device), keys);
        }
        const at = try s.address(user, device);
        const stock = (try s.one_time.getOrPutValue(a, at, json.emptyObject())).value_ptr;
        if (json.object(body, "one_time_keys")) |keys| for (keys.object.keys(), keys.object.values()) |id, k| {
            const entry = try stock.object.getOrPut(a, id);
            if (entry.found_existing) try testing.expectEqualStrings(try canonical(a, entry.value_ptr.*), try canonical(a, k));
            entry.value_ptr.* = k;
        };
        if (json.object(body, "fallback_keys")) |keys| if (keys.object.count() != 0) try s.fallback.put(a, at, keys);
        return json.build(a, .{ .one_time_key_counts = .{ .signed_curve25519 = stock.object.count() } });
    }

    pub fn count(s: *Server, user: []const u8, device: []const u8) !Value {
        const stock = s.one_time.get(try s.address(user, device)) orelse return json.emptyObject();
        return json.build(s.arena, .{ .signed_curve25519 = stock.object.count() });
    }

    pub fn query(s: *Server, asking: []const u8, body: Value) !Value {
        const a = s.arena;
        var found: std.json.ObjectMap = .empty;
        var keys: [3]std.json.ObjectMap = @splat(.empty);
        for (json.object(body, "device_keys").?.object.keys()) |user| {
            try found.put(a, user, s.devices.get(user) orelse continue);
            for (&keys, &s.cross_signing, 0..) |*out, *from, i| {
                if (i == 2 and !std.mem.eql(u8, user, asking)) continue;
                if (from.get(user)) |k| try out.put(a, user, k);
            }
        }
        return json.build(a, .{
            .device_keys = Value{ .object = found },
            .master_keys = Value{ .object = keys[0] },
            .self_signing_keys = Value{ .object = keys[1] },
            .user_signing_keys = Value{ .object = keys[2] },
        });
    }

    /// `/keys/device_signing/upload`.
    pub fn uploadSigningKeys(s: *Server, user: []const u8, body: Value) !void {
        for (kinds, &s.cross_signing) |kind, *map|
            try map.put(s.arena, user, json.get(body, try s.arena.print("{s}_key", .{kind})).?);
    }

    /// `/keys/signatures/upload`: the signatures go to the key or device they are for.
    pub fn uploadSignatures(s: *Server, body: Value) !Value {
        const a = s.arena;
        var failures: std.json.ObjectMap = .empty;
        for (body.object.keys(), body.object.values()) |user, by_key| for (by_key.object.keys(), by_key.object.values()) |name, signed| {
            const target = if (s.devices.getPtr(user).?.object.getPtr(name)) |d| d else for (&s.cross_signing) |*map| {
                const k = map.getPtr(user) orelse continue;
                if (std.mem.endsWith(u8, json.get(k.*, "keys").?.object.keys()[0], name)) break k;
            } else {
                if (!s.forgets_keys) return error.NoSuchKey;
                try json.putNested(a, &failures, user, name, try json.build(a, .{ .errcode = "M_NOT_FOUND" }));
                continue;
            };
            target.* = try json.clone(a, target.*);
            _ = try target.object.getOrPutValue(a, "signatures", json.emptyObject());
            const new = json.get(signed, "signatures").?.object;
            for (new.keys(), new.values()) |signer, list| for (list.object.keys(), list.object.values()) |id, signature|
                try json.putNested(a, &target.object.getPtr("signatures").?.object, signer, id, signature);
        };
        return json.build(a, .{ .failures = Value{ .object = failures } });
    }

    pub fn claim(s: *Server, body: Value) !Value {
        const a = s.arena;
        var out: std.json.ObjectMap = .empty;
        const wanted = json.object(body, "one_time_keys").?.object;
        for (wanted.keys(), wanted.values()) |user, by_device| for (by_device.object.keys()) |device| {
            const at = try s.address(user, device);
            const given = if (s.one_time.getPtr(at)) |stock| if (stock.object.count() != 0) blk: {
                const id = stock.object.keys()[0];
                const k = stock.object.values()[0];
                _ = stock.object.orderedRemove(id);
                var one: std.json.ObjectMap = .empty;
                try one.put(a, id, k);
                break :blk Value{ .object = one };
            } else s.fallback.get(at) else null;
            try json.putNested(a, &out, user, device, given orelse continue);
        };
        return json.build(a, .{ .one_time_keys = Value{ .object = out } });
    }
};

/// Send everything our machine wants sent; returns how many requests there were.
pub fn pump(s: *Server, m: *machine.Machine, io: std.Io, now_ms: i64) !usize {
    var n: usize = 0;
    while (true) {
        const out = try m.outgoing(s.arena, io, now_ms);
        if (out.len == 0) return n;
        for (out) |r| try send(s, m, io, now_ms, r);
        n += out.len;
        try testing.expect(n < 100);
    }
}

pub fn send(s: *Server, m: *machine.Machine, io: std.Io, now_ms: i64, r: request.Request) !void {
    const answer = answerTo(s, m, r) catch |err| switch (err) {
        error.WrongBackupVersion => return m.failed(&r.id, .refused),
        else => |e| return e,
    };
    _ = try m.completed(s.arena, io, now_ms, &r.id, answer);
}

/// What the server says to a request of `m`.
pub fn answerTo(s: *Server, m: *const machine.Machine, r: request.Request) !Value {
    const body = switch (r.kind) {
        .to_device => try toDeviceBody(s.arena, r),
        .room_message => try json.build(s.arena, .{ .room_id = r.room.?.id, .type = r.room.?.event_type, .content = r.body }),
        .backup_keys => try json.build(s.arena, .{ .version = try backupOf(s.arena, r), .rooms = json.object(r.body, "rooms").? }),
        else => r.body,
    };
    return s.answer(m.user_id, m.device_id, @tagName(r.kind), body);
}

fn backupOf(a: Allocator, r: request.Request) ![]u8 {
    const prefix = "/_matrix/client/v3/room_keys/keys?version=";
    try testing.expect(std.mem.startsWith(u8, r.target, prefix));
    return std.Uri.percentDecodeInPlace(try a.dupe(u8, r.target[prefix.len..]));
}

/// `/sendToDevice/<type>/<id>` and the body as the one object the peer uses.
fn toDeviceBody(a: Allocator, r: request.Request) !Value {
    const prefix = "/_matrix/client/v3/sendToDevice/";
    try testing.expect(std.mem.startsWith(u8, r.target, prefix));
    const rest = r.target[prefix.len..];
    const slash = std.mem.findScalar(u8, rest, '/').?;
    try testing.expectEqualStrings(&r.id, rest[slash + 1 ..]);
    return json.build(a, .{ .event_type = rest[0..slash], .messages = json.object(r.body, "messages").? });
}

/// One `OlmMachine` of the other client.
pub const Sdk = struct {
    /// Make a cross-signing identity and sign the device with it.
    pub fn bootstrap(c: Sdk) !void {
        const r = try c.p.call(.{ .op = "bootstrap", .m = c.m, .reset = false });
        if (json.object(r, "keys_upload")) |u| try c.send(u);
        try c.s.uploadSigningKeys(c.user, json.get(r, "signing_keys").?);
        _ = try c.s.uploadSignatures(json.get(r, "signatures").?);
    }

    /// Give `users` the key of `room`.
    pub fn share(c: Sdk, room: []const u8, to: []const []const u8) !void {
        const list = try strings(c.p.arena, to);
        const missing = try c.p.call(.{ .op = "missing_sessions", .m = c.m, .users = list });
        if (missing != .null) try c.send(missing);
        for ((try c.p.call(.{ .op = "share", .m = c.m, .room = room, .users = list, .strategy = "all" })).array.items) |r| try c.send(r);
    }

    /// The encrypted event for `content`, as the server would pass it on.
    pub fn say(c: Sdk, room: []const u8, id: []const u8, content: Value) !Value {
        const encrypted = try c.p.call(.{ .op = "encrypt", .m = c.m, .room = room, .type = "m.room.message", .content = content });
        return roomEvent(c.p.arena, c.user, room, id, encrypted);
    }

    p: *Peer,
    s: *Server,
    m: []const u8,
    user: []const u8,
    device: []const u8,

    pub fn init(p: *Peer, s: *Server, m: []const u8, user: []const u8, device: []const u8) !Sdk {
        _ = try p.call(.{ .op = "new", .m = m, .user = user, .device = device });
        return .{ .p = p, .s = s, .m = m, .user = user, .device = device };
    }

    /// One that asks for keys and answers such questions.
    pub fn gossiping(p: *Peer, s: *Server, m: []const u8, user: []const u8, device: []const u8) !Sdk {
        _ = try p.call(.{ .op = "new", .m = m, .user = user, .device = device, .gossip = true });
        return .{ .p = p, .s = s, .m = m, .user = user, .device = device };
    }

    pub fn pump(c: Sdk) !usize {
        var n: usize = 0;
        while (true) {
            const out = (try c.p.call(.{ .op = "outgoing", .m = c.m })).array.items;
            if (out.len == 0) return n;
            for (out) |r| try c.send(r);
            n += out.len;
            try testing.expect(n < 100);
        }
    }

    /// Read what the server has for this client.
    pub fn sync(c: Sdk, changed: []const []const u8) !Value {
        const a = c.p.arena;
        return c.p.call(.{
            .op = "sync",
            .m = c.m,
            .to_device = Value{ .array = .fromOwnedSlice(a, try c.s.take(c.user, c.device)) },
            .device_lists = .{ .changed = try strings(a, changed) },
            .counts = try c.s.count(c.user, c.device),
            .fallback = Value{ .array = .init(a) },
            .require = "untrusted",
        });
    }

    pub fn send(c: Sdk, r: Value) !void {
        const kind = json.string(r, "kind").?;
        const response = try c.s.answer(c.user, c.device, kind, json.get(r, "body").?);
        _ = try c.p.call(.{ .op = "sent", .m = c.m, .id = json.string(r, "id").?, .kind = kind, .response = response });
    }
};

/// A key of a made-up user, as `matrix_json.sign` wants it.
pub const Key = struct {
    pair: Ed25519.KeyPair,

    const Ed25519 = std.crypto.sign.Ed25519;

    pub fn init(seed: u8) Key {
        return .{ .pair = Ed25519.KeyPair.generateDeterministic(@splat(seed)) catch unreachable };
    }

    pub fn public(k: *const Key) [32]u8 {
        return k.pair.public_key.toBytes();
    }

    pub fn sign(k: *const Key, message: []const u8, out: *[64]u8) void {
        out.* = (k.pair.sign(message, null) catch unreachable).toBytes();
    }
};

/// A user with cross-signing keys and devices that exist only on the server.
pub const Person = struct {
    s: *Server,
    user: []const u8,
    /// Seeds of the keys: the master key has `keys`, the others the two after it.
    keys: u8,

    pub fn master(p: Person) Key {
        return .init(p.keys);
    }
    pub fn selfSigning(p: Person) Key {
        return .init(p.keys + 1);
    }
    pub fn userSigning(p: Person) Key {
        return .init(p.keys + 2);
    }

    /// Put the three cross-signing keys on the server.
    pub fn publish(p: Person) !void {
        const a = p.s.arena;
        const msk = p.master();
        for ([3]Key{ msk, p.selfSigning(), p.userSigning() }, [3][]const u8{ "master", "self_signing", "user_signing" }, &p.s.cross_signing, 0..) |k, usage, *map, i| {
            var v = try crossSigningKey(a, p.user, usage, &k);
            if (i != 0) try matrix_json.sign(a, &v, p.user, try keyName(a, &msk), &msk);
            try map.put(a, p.user, v);
        }
    }

    /// Put a device on the server whose ed25519 key is made from `seed`.
    pub fn device(p: Person, id: []const u8, seed: u8, cross_signed: bool) !void {
        const a = p.s.arena;
        var v = try deviceKeys(a, p.user, id, seed, &.{ "m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2" });
        const ssk = p.selfSigning();
        if (cross_signed) try matrix_json.sign(a, &v, p.user, try keyName(a, &ssk), &ssk);
        const entry = try p.s.devices.getOrPutValue(a, p.user, json.emptyObject());
        try entry.value_ptr.object.put(a, id, v);
    }

    /// A device whose keys have nothing to do with each other.
    pub fn deviceWith(p: Person, id: []const u8, seed: u8, curve25519: *const [32]u8) !void {
        const a = p.s.arena;
        const k: Key = .init(seed);
        var v = try deviceKeys(a, p.user, id, seed, &.{ "m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2" });
        const name = try a.print("curve25519:{s}", .{id});
        v.object.getPtr("keys").?.object.getPtr(name).?.* = .{ .string = try json.base64(a, 32, curve25519) };
        _ = v.object.orderedRemove("signatures");
        try matrix_json.sign(a, &v, p.user, try a.print("ed25519:{s}", .{id}), &k);
        try p.s.devices.getPtr(p.user).?.object.put(a, id, v);
    }

    /// Sign a device that is on the server already with our self-signing key.
    pub fn signDevice(p: Person, id: []const u8) !void {
        const a = p.s.arena;
        const ssk = p.selfSigning();
        const v = p.s.devices.getPtr(p.user).?.object.getPtr(id).?;
        v.* = try json.clone(a, v.*);
        try matrix_json.sign(a, v, p.user, try keyName(a, &ssk), &ssk);
    }

    /// Give a device made by `device` from `seed` one one-time key.
    pub fn oneTimeKey(p: Person, id: []const u8, seed: u8) !void {
        const a = p.s.arena;
        const k: Key = .init(seed);
        var v = try json.build(a, .{ .key = try json.base64(a, 32, &std.crypto.dh.X25519.recoverPublicKey(@splat(seed))) });
        try matrix_json.sign(a, &v, p.user, try a.print("ed25519:{s}", .{id}), &k);
        var one: std.json.ObjectMap = .empty;
        try one.put(a, "signed_curve25519:AAAAAQ", v);
        try p.s.one_time.put(a, try p.s.address(p.user, id), .{ .object = one });
    }

    pub fn removeDevice(p: Person, id: []const u8) void {
        _ = p.s.devices.getPtr(p.user).?.object.orderedRemove(id);
    }

    /// Sign `other`'s master key on the server with our user-signing key.
    pub fn signUser(p: Person, other: []const u8) !void {
        const a = p.s.arena;
        const usk = p.userSigning();
        const v = p.s.cross_signing[0].getPtr(other).?;
        v.* = try json.clone(a, v.*);
        try matrix_json.sign(a, v, p.user, try keyName(a, &usk), &usk);
    }
};

pub fn keyName(a: Allocator, k: *const Key) ![]u8 {
    return a.print("ed25519:{s}", .{&matrix_json.signing.encodeBase64(32, &k.public())});
}

pub fn crossSigningKey(a: Allocator, user: []const u8, usage: []const u8, k: *const Key) !Value {
    var keys: std.json.ObjectMap = .empty;
    try keys.put(a, try keyName(a, k), .{ .string = try json.base64(a, 32, &k.public()) });
    return json.build(a, .{ .user_id = user, .usage = try strings(a, &.{usage}), .keys = Value{ .object = keys } });
}

/// Signed device keys. The curve25519 key is made from `seed` too.
pub fn deviceKeys(a: Allocator, user: []const u8, id: []const u8, seed: u8, algorithms: []const []const u8) !Value {
    const k: Key = .init(seed);
    const curve = std.crypto.dh.X25519.recoverPublicKey(@splat(seed));
    var keys: std.json.ObjectMap = .empty;
    try keys.put(a, try a.print("curve25519:{s}", .{id}), .{ .string = try json.base64(a, 32, &curve) });
    try keys.put(a, try a.print("ed25519:{s}", .{id}), .{ .string = try json.base64(a, 32, &k.public()) });
    var v = try json.build(a, .{ .user_id = user, .device_id = id, .algorithms = try strings(a, algorithms), .keys = Value{ .object = keys } });
    try matrix_json.sign(a, &v, user, try a.print("ed25519:{s}", .{id}), &k);
    return v;
}

pub const strings = json.strings;

pub const alice: machine.Owner = .{ .user = "@alice:example.org", .device = "ALICEDEVICE" };
pub const t0: i64 = 1_800_000_000_000;

/// Our machine and its server.
pub const World = struct {
    arena: std.heap.ArenaAllocator,
    fixed: FixedIo,
    memory: store.MemoryStore,
    server: Server,
    m: machine.Machine,

    /// The machine has uploaded its keys and knows its own devices.
    pub fn init(w: *World) !void {
        w.arena = .init(testing.allocator);
        w.fixed = .init(2);
        w.memory = .init(testing.allocator);
        w.server = .{ .arena = w.arena.allocator() };
        try w.m.open(testing.allocator, w.fixed.io(), t0, w.memory.store(), alice);
        _ = try pump(&w.server, &w.m, w.fixed.io(), t0);
    }

    pub fn deinit(w: *World) void {
        w.m.deinit();
        w.memory.deinit();
        w.arena.deinit();
    }

    pub fn a(w: *World) std.mem.Allocator {
        return w.arena.allocator();
    }

    pub fn person(w: *World, user: []const u8, keys: u8) Person {
        return .{ .s = &w.server, .user = user, .keys = keys };
    }

    pub fn sync(w: *World, changed: []const []const u8, left: []const []const u8) !void {
        _ = try w.m.receiveSync(w.a(), w.fixed.io(), t0, .{ .devices_changed = changed, .devices_left = left, .next_batch = "s" });
    }

    pub fn outgoing(w: *World, now_ms: i64) ![]const request.Request {
        return w.m.outgoing(w.a(), w.fixed.io(), now_ms);
    }

    /// The users asked about now, in all waiting requests.
    pub fn asked(w: *World, now_ms: i64) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        for (try w.outgoing(now_ms)) |r| {
            try testing.expectEqualStrings("/_matrix/client/v3/keys/query", r.target);
            for (json.object(r.body, "device_keys").?.object.keys()) |u| try out.print(w.a(), "{s} ", .{u});
        }
        return out.items;
    }

    /// Say that `user` changed, and answer what the machine asks then.
    pub fn refresh(w: *World, user: []const u8) !machine.Completed {
        try w.sync(&.{user}, &.{});
        const r = try w.outgoing(t0);
        try testing.expectEqual(1, r.len);
        return w.m.completed(w.a(), w.fixed.io(), t0, &r[0].id, try w.server.query(alice.user, r[0].body));
    }

    pub fn trustOwn(w: *World) !void {
        var t: txn.Txn = undefined;
        t.begin(&w.m);
        defer t.end();
        try users.trustOwnIdentity(&t);
        try t.commit(.durable);
    }

    /// The machine reads what the server has for it.
    pub fn receive(w: *World, now_ms: i64) ![]const machine.ToDevice {
        const events = try w.server.take(alice.user, alice.device);
        return (try w.m.receiveSync(w.a(), w.fixed.io(), now_ms, .{ .to_device = events, .next_batch = "s" })).to_device;
    }

    pub fn pumpAll(w: *World) !void {
        return w.pumpAt(t0);
    }

    pub fn pumpAt(w: *World, now_ms: i64) !void {
        _ = try pump(&w.server, &w.m, w.fixed.io(), now_ms);
    }

    pub fn roomKey(w: *World, room: []const u8, session_id: []const u8, sender: []const u8) !room_key.Record {
        const bytes = try w.memory.store().get(w.a(), .inbound, try store.join(w.a(), &.{ room, session_id, sender }));
        return record.decode(room_key.Record, w.a(), bytes.?);
    }

    /// The number of stored entries in `table`.
    pub fn stored(w: *World, table: store.Table) !usize {
        return (try w.memory.store().scan(w.a(), table, "", null, 1000)).len;
    }
};

/// A second machine of this module, for what needs no foreign witness.
pub const Other = struct {
    w: *World,
    memory: store.MemoryStore,
    m: machine.Machine,

    pub fn init(o: *Other, w: *World, user: []const u8, device: []const u8) !void {
        o.w = w;
        o.memory = .init(testing.allocator);
        errdefer o.memory.deinit();
        try o.m.open(testing.allocator, w.fixed.io(), t0, o.memory.store(), .{ .user = user, .device = device });
        _ = try pump(&w.server, &o.m, w.fixed.io(), t0);
    }

    pub fn deinit(o: *Other) void {
        o.m.deinit();
        o.memory.deinit();
    }

    /// Read what the server has for it.
    pub fn sync(o: *Other) ![]const machine.ToDevice {
        const events = try o.w.server.take(o.m.user_id, o.m.device_id);
        return (try o.m.receiveSync(o.w.a(), o.w.fixed.io(), t0, .{ .to_device = events, .next_batch = "s" })).to_device;
    }
};

pub fn roomEvent(a: Allocator, sender: []const u8, room: []const u8, id: []const u8, content: Value) !Value {
    return json.build(a, .{ .type = "m.room.encrypted", .sender = sender, .room_id = room, .event_id = id, .origin_server_ts = t0, .content = content });
}

/// The SDK's `VerificationState` as our trust.
pub fn sdkTrust(state: Value) !machine.Trust {
    if (state == .string) return if (std.mem.eql(u8, state.string, "Verified")) .verified else error.UnknownState;
    const why = json.get(state, "Unverified") orelse return error.UnknownState;
    if (why == .object) return .unknown_device; // { "None": … }
    const names = [_][]const u8{ "UnsignedDevice", "VerificationViolation", "UnverifiedIdentity" };
    for (names, [_]machine.Trust{ .unsigned_device, .verification_violation, .unverified_user }) |n, t|
        if (std.mem.eql(u8, why.string, n)) return t;
    return error.UnknownState;
}

/// A device whose messages the test writes itself, right or wrong.
pub const Fake = struct {
    s: *Server,
    io: std.Io,
    user: []const u8,
    device: []const u8,
    account: olm.Account,
    session: olm.Session = undefined,

    pub fn init(f: *Fake, s: *Server, io: std.Io, user: []const u8, device: []const u8) !void {
        f.* = .{ .s = s, .io = io, .user = user, .device = device, .account = undefined };
        olm.Account.init(io, &f.account);
        const entry = try s.devices.getOrPutValue(s.arena, user, json.emptyObject());
        try entry.value_ptr.object.put(s.arena, device, try f.keys());
    }

    pub fn keys(f: *const Fake) !Value {
        const a = f.s.arena;
        var map: std.json.ObjectMap = .empty;
        try map.put(a, try a.print("curve25519:{s}", .{f.device}), .{ .string = try json.base64(a, 32, &f.account.curve25519Key()) });
        try map.put(a, try a.print("ed25519:{s}", .{f.device}), .{ .string = try json.base64(a, 32, &f.account.ed25519Key()) });
        var v = try json.build(a, .{
            .user_id = f.user,
            .device_id = f.device,
            .algorithms = try strings(a, &.{ "m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2" }),
            .keys = Value{ .object = map },
        });
        try matrix_json.sign(a, &v, f.user, try a.print("ed25519:{s}", .{f.device}), &f.account);
        return v;
    }

    /// Start a new session with a one-time key of alice's from the server.
    pub fn connect(f: *Fake) !void {
        const a = f.s.arena;
        const answer = try f.s.claim(try parse(a, "{\"one_time_keys\":{\"@alice:example.org\":{\"ALICEDEVICE\":\"signed_curve25519\"}}}"));
        const one = json.get(json.get(json.get(answer, "one_time_keys").?, alice.user).?, alice.device).?.object.values()[0];
        try olm.Session.initOutbound(&f.account, &try f.aliceKey("curve25519"), &json.key(one, "key").?, f.io, &f.session);
    }

    pub fn aliceKey(f: *const Fake, algorithm: []const u8) ![32]u8 {
        const listed = f.s.devices.get(alice.user).?.object.get(alice.device).?;
        return json.key(json.get(listed, "keys").?, try f.s.arena.print("{s}:{s}", .{ algorithm, alice.device })).?;
    }

    /// What an honest client puts into a message to alice.
    pub fn payload(f: *const Fake, event_type: []const u8, content: Value) !Value {
        const a = f.s.arena;
        return json.build(a, .{
            .type = event_type,
            .content = content,
            .sender = f.user,
            .recipient = alice.user,
            .recipient_keys = .{ .ed25519 = try json.base64(a, 32, &try f.aliceKey("ed25519")) },
            .keys = .{ .ed25519 = try json.base64(a, 32, &f.account.ed25519Key()) },
            .sender_device_keys = try f.keys(),
        });
    }

    /// The event that carries `text` to alice.
    pub fn seal(f: *Fake, text: []const u8) !Value {
        const a = f.s.arena;
        const message = try f.session.encrypt(a, text);
        var texts: std.json.ObjectMap = .empty;
        try texts.put(a, try json.base64(a, 32, &try f.aliceKey("curve25519")), try json.build(a, .{ .type = message.messageType(), .body = try message.toBase64(a) }));
        return json.build(a, .{ .type = "m.room.encrypted", .sender = f.user, .content = .{
            .algorithm = "m.olm.v1.curve25519-aes-sha2",
            .sender_key = try json.base64(a, 32, &f.account.curve25519Key()),
            .ciphertext = Value{ .object = texts },
        } });
    }

    pub fn send(f: *Fake, event_type: []const u8, content: Value) !void {
        try f.s.deliver(alice.user, alice.device, try f.seal(try json.text(f.s.arena, try f.payload(event_type, content))));
    }
};
