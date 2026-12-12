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
const request = @import("request.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const testing = std.testing;

/// `std.testing.io` with random bytes that are the same in every run.
pub const FixedIo = struct {
    prng: std.Random.ChaCha,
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
                const event = try json.build(a, .{ .sender = user, .type = json.string(owned, "event_type").?, .content = content });
                if (std.mem.eql(u8, d, "*")) {
                    if (s.devices.get(to)) |all| for (all.object.keys()) |each| try s.deliver(to, each, event);
                } else try s.deliver(to, d, event);
            };
            return json.emptyObject();
        }
        return error.NoSuchRequest;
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
    const body = if (r.kind == .to_device) try toDeviceBody(s.arena, r) else r.body;
    _ = try m.completed(s.arena, io, now_ms, &r.id, try s.answer(m.user_id, m.device_id, @tagName(r.kind), body));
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
    p: *Peer,
    s: *Server,
    m: []const u8,
    user: []const u8,
    device: []const u8,

    pub fn init(p: *Peer, s: *Server, m: []const u8, user: []const u8, device: []const u8) !Sdk {
        _ = try p.call(.{ .op = "new", .m = m, .user = user, .device = device });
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

pub fn strings(a: Allocator, items: []const []const u8) !Value {
    var out: std.json.Array = .init(a);
    for (items) |s| try out.append(.{ .string = s });
    return .{ .array = out };
}
