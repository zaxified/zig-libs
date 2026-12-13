// SPDX-License-Identifier: MIT

//! Alice writes to a room, Bob reads it. Built against the PUBLISHED module
//! (`@import("matrix-crypto")`) only. `Server` stands for the homeserver: a
//! client sends the same requests over HTTP and passes the answers back.

const std = @import("std");
const matrix_crypto = @import("matrix-crypto");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const room = "!room:example.org";

/// Just enough of a homeserver for two users with one device each.
const Server = struct {
    arena: Allocator,
    people: [2]Person,

    const Person = struct {
        user: []const u8,
        device: []const u8,
        keys: Value = .null,
        one_time_keys: std.json.ObjectMap = .empty,
        inbox: std.ArrayList(Value) = .empty,
    };

    fn answer(s: *Server, from: *Person, r: matrix_crypto.Request) !Value {
        const a = s.arena;
        const body = try copy(a, r.body);
        switch (r.kind) {
            .keys_upload => {
                if (body.object.get("device_keys")) |k| from.keys = k;
                if (body.object.get("one_time_keys")) |k| from.one_time_keys = k.object;
                return object(a, "one_time_key_counts", try object(a, "signed_curve25519", .{ .integer = @intCast(from.one_time_keys.count()) }));
            },
            .keys_query => {
                var found: Value = .{ .object = .empty };
                for (&s.people) |p| if (body.object.get("device_keys").?.object.contains(p.user))
                    try found.object.put(a, p.user, try object(a, p.device, p.keys));
                return object(a, "device_keys", found);
            },
            .keys_claim => {
                var found: Value = .{ .object = .empty };
                for (&s.people) |*p| if (body.object.get("one_time_keys").?.object.contains(p.user)) {
                    const k = p.one_time_keys.pop().?; // a key is given out once
                    try found.object.put(a, p.user, try object(a, p.device, try object(a, k.key, k.value)));
                };
                return object(a, "one_time_keys", found);
            },
            .to_device => {
                // The path is /_matrix/client/v3/sendToDevice/<type>/<id>.
                var path = std.mem.splitBackwardsScalar(u8, r.target, '/');
                _ = path.next();
                const event_type = try a.dupe(u8, path.next().?);
                for (&s.people) |*p| if (body.object.get("messages").?.object.get(p.user)) |by_device| {
                    var event = try object(a, "type", .{ .string = event_type });
                    try event.object.put(a, "sender", .{ .string = from.user });
                    try event.object.put(a, "content", by_device.object.get(p.device) orelse continue);
                    try p.inbox.append(a, event);
                };
                return .{ .object = .empty };
            },
            // What these two never ask for: cross-signing, verification in a room, the backup.
            .signing_keys_upload, .signatures_upload, .room_message, .backup_version, .backup_keys => return error.NotServed,
        }
    }
};

/// What a client does after every sync and before every message.
fn sendAll(arena: Allocator, io: std.Io, now_ms: i64, m: *matrix_crypto.Machine, server: *Server, me: *Server.Person) !void {
    for (try m.outgoing(arena, io, now_ms)) |r|
        _ = try m.completed(arena, io, now_ms, &r.id, try server.answer(me, r));
}

pub fn main(init: std.process.Init) !void {
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (gpa_state.deinit() == .leak) @panic("leak");
    const gpa = gpa_state.allocator();
    // Decrypted text lands here: a real client puts `wipealloc` under it.
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = init.io;
    const now_ms = std.Io.Clock.real.now(io).toMilliseconds();

    var server: Server = .{ .arena = arena, .people = .{
        .{ .user = "@alice:example.org", .device = "ALICEPHONE" },
        .{ .user = "@bob:example.org", .device = "BOBLAPTOP" },
    } };
    const on_alice = &server.people[0];
    const on_bob = &server.people[1];

    var alice_store: matrix_crypto.MemoryStore = .init(gpa);
    defer alice_store.deinit();
    var alice: matrix_crypto.Machine = undefined;
    try alice.open(gpa, io, now_ms, alice_store.store(), .{ .user = on_alice.user, .device = on_alice.device });
    defer alice.deinit();
    var bob_store: matrix_crypto.MemoryStore = .init(gpa);
    defer bob_store.deinit();
    var bob: matrix_crypto.Machine = undefined;
    try bob.open(gpa, io, now_ms, bob_store.store(), .{ .user = on_bob.user, .device = on_bob.device });
    defer bob.deinit();
    // Both publish their keys.
    try sendAll(arena, io, now_ms, &alice, &server, on_alice);
    try sendAll(arena, io, now_ms, &bob, &server, on_bob);

    // Alice gets the room's key to everybody in it. Bob has no cross-signing
    // identity here, so the default would leave his device out.
    const settings: matrix_crypto.RoomSettings = .{ .history_visibility = .shared, .recipients = .all_devices };
    while (true) {
        const p = try alice.prepareRoom(arena, io, now_ms, room, &.{ on_alice.user, on_bob.user }, settings);
        for (p.left_out) |l| std.debug.print("cannot read this: {s} {s} ({t})\n", .{ l.user, l.device orelse "", l.why });
        switch (p.state) {
            .ready => break,
            .send_outgoing => try sendAll(arena, io, now_ms, &alice, &server, on_alice),
            .blocked => return error.UserHasToDecide, // show `p.blocked`
        }
    }
    const content = try alice.encrypt(arena, now_ms, room, "m.room.message", try message(arena, "Hello Bob!"));

    // The server passes it on. Bob's sync brings the room key first.
    var event = try object(arena, "type", .{ .string = "m.room.encrypted" });
    try event.object.put(arena, "sender", .{ .string = on_alice.user });
    try event.object.put(arena, "event_id", .{ .string = "$1" });
    try event.object.put(arena, "origin_server_ts", .{ .integer = now_ms });
    try event.object.put(arena, "content", content);
    const synced = try bob.receiveSync(arena, io, now_ms, .{ .to_device = on_bob.inbox.items, .next_batch = "s1" });
    for (synced.to_device) |d| switch (d) {
        .room_key => |k| std.debug.print("got the key of {s} from {s}\n", .{ k.room, k.sender orelse "?" }),
        else => return error.Unexpected,
    };
    const read = try bob.decrypt(arena, room, event, .{});
    const text = read.event.object.get("content").?.object.get("body").?.string;
    std.debug.print("{s}: {s} ({t})\n", .{ read.event.object.get("sender").?.string, text, read.trust });
    if (!std.mem.eql(u8, text, "Hello Bob!")) return error.WrongText;
}

fn message(arena: Allocator, text: []const u8) !Value {
    var v = try object(arena, "msgtype", .{ .string = "m.text" });
    try v.object.put(arena, "body", .{ .string = text });
    return v;
}

fn object(arena: Allocator, name: []const u8, value: Value) !Value {
    var map: std.json.ObjectMap = .empty;
    try map.put(arena, name, value);
    return .{ .object = map };
}

/// As it would be after the way through HTTP.
fn copy(arena: Allocator, v: Value) !Value {
    const text = try std.json.Stringify.valueAlloc(arena, v, .{});
    return std.json.parseFromSliceLeaky(Value, arena, text, .{});
}
