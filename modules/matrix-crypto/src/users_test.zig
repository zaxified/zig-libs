// SPDX-License-Identifier: MIT

//! Whose devices are asked for and when, what an answer may change, and whether
//! matrix-sdk-crypto draws the same conclusions from the same answers.

const std = @import("std");
const matrix_json = @import("matrix-json");
const json = @import("json.zig");
const harness = @import("harness.zig");
const identity = @import("identity.zig");
const store = @import("store.zig");
const machine = @import("machine.zig");
const users = @import("users.zig");

const testing = std.testing;
const Value = std.json.Value;
const Machine = machine.Machine;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
const second = 1000;

const World = harness.World;

test "users are asked about when they are followed or change, until the server answers" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    const b = w.person(bob, 10);
    try b.device("D1", 20, false);
    try testing.expectEqualStrings("", try w.asked(t0)); // our own user was the first
    try testing.expect((try w.m.device(w.a(), alice.user, alice.device)).?.verified);

    try w.sync(&.{bob}, &.{}); // not followed
    try testing.expectEqualStrings("", try w.asked(t0));
    try w.m.trackUsers(&.{ bob, "bob", "", "#room:example.org", bob });
    const first = (try w.outgoing(t0))[0];
    try testing.expectEqualStrings("@bob:example.org ", try w.asked(t0));
    try testing.expectEqualStrings(&first.id, &(try w.outgoing(t0))[0].id);
    const answer = try w.server.query(alice.user, first.body);

    // He changes while we ask: the answer is used, and he is asked about again, not before.
    try w.sync(&.{bob}, &.{});
    try testing.expectEqual(1, (try w.outgoing(t0)).len);
    const done = try w.m.completed(w.a(), io, t0, &first.id, answer);
    try testing.expectEqualStrings(bob, done.changed_users[0]);
    try testing.expectEqual(1, (try w.m.devices(w.a(), bob)).len);
    try testing.expectEqual(t0, (try w.m.device(w.a(), bob, "D1")).?.first_seen_ms);
    const again = (try w.outgoing(t0))[0];
    try testing.expect(!std.mem.eql(u8, &first.id, &again.id));
    try testing.expectError(error.UnknownRequest, w.m.completed(w.a(), io, t0, &first.id, answer));
    // No answer: the same users in a new request, and a late answer to the old one is refused.
    try w.m.failed(&again.id, .retry);
    const third = (try w.outgoing(t0))[0];
    try testing.expectError(error.UnknownRequest, w.m.completed(w.a(), io, t0, &again.id, answer));
    try testing.expectError(error.MalformedResponse, w.m.completed(w.a(), io, t0, &third.id, .null));
    // After a restart he still has to be asked about.
    w.m.deinit();
    try w.m.open(testing.allocator, io, t0, w.memory.store(), alice);
    try testing.expectEqualStrings("@bob:example.org ", try w.asked(t0));
    const last = (try w.outgoing(t0))[0];
    try testing.expectEqual(0, (try w.m.completed(w.a(), io, t0 + 1, &last.id, answer)).changed_users.len);
    try testing.expectEqual(t0, (try w.m.device(w.a(), bob, "D1")).?.first_seen_ms);
    try testing.expectEqualStrings("", try w.asked(t0));

    // Who left is not asked about, also if he changed before.
    try w.sync(&.{bob}, &.{});
    try w.sync(&.{}, &.{bob});
    try testing.expectEqualStrings("", try w.asked(t0));
    try w.m.trackUsers(&.{bob});
    _ = try harness.pump(&w.server, &w.m, io, t0);
    // An answer that says nothing of identities, for a user who has none; then his device is gone.
    const bare = try json.build(w.a(), .{ .device_keys = json.get(answer, "device_keys").? });
    for ([_]Value{ bare, try json.build(w.a(), .{ .device_keys = try json.build(w.a(), .{ .@"@bob:example.org" = json.emptyObject() }) }) }, 0..) |says, n| {
        try w.sync(&.{bob}, &.{});
        const q = (try w.outgoing(t0))[0];
        try testing.expectEqual(n, (try w.m.completed(w.a(), io, t0, &q.id, says)).changed_users.len);
        try testing.expectEqual(1 - n, (try w.m.devices(w.a(), bob)).len);
    }
    _ = try w.refresh(bob);
    // He leaves our last room, then comes back: asked again. We cannot leave ourselves.
    try w.sync(&.{}, &.{ bob, alice.user });
    try w.sync(&.{ bob, alice.user }, &.{});
    try testing.expectEqualStrings("@alice:example.org ", try w.asked(t0));
    try testing.expectEqual(1, (try w.m.devices(w.a(), bob)).len); // not forgotten
    _ = try harness.pump(&w.server, &w.m, io, t0);
    try w.m.trackUsers(&.{bob});
    try testing.expectEqualStrings("@bob:example.org ", try w.asked(t0));
}

test "a user the server has no answer for is asked about less and less often" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    const carol = "@carol:down.example";
    try w.person(bob, 10).device("D1", 20, false);
    try w.m.trackUsers(&.{ bob, carol });
    var now: i64 = t0;
    for ([_]i64{ 15, 30, 60, 120, 240, 480, 900, 900 }) |wait| {
        const r = (try w.outgoing(now))[0];
        // Devices nobody asked about change nothing.
        var answer = try w.server.query(alice.user, r.body);
        try json.putNested(w.a(), &answer.object, "device_keys", "@mallory:example.org", w.server.devices.get(bob).?);
        _ = try w.m.completed(w.a(), io, now, &r.id, answer);
        try testing.expectEqual(0, (try w.m.devices(w.a(), "@mallory:example.org")).len);
        try testing.expectEqualStrings("", try w.asked(now + wait * second - 1));
        now += wait * second;
        try testing.expectEqualStrings("@carol:down.example ", try w.asked(now));
    }
    // The clock goes back: not for ever.
    _ = try w.m.completed(w.a(), io, now, &(try w.outgoing(now))[0].id, json.emptyObject());
    try testing.expectEqualStrings("@carol:down.example ", try w.asked(t0 - 3600 * second));
    // News of her: at once.
    _ = try w.m.completed(w.a(), io, now, &(try w.outgoing(now))[0].id, json.emptyObject());
    try testing.expectEqualStrings("", try w.asked(now));
    try w.sync(&.{carol}, &.{});
    try testing.expectEqualStrings("@carol:down.example ", try w.asked(now));
}

test "many users are asked about in requests of 250" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var members: [601][]const u8 = undefined;
    for (&members, 0..) |*m, i| m.* = try w.a().print("@u{d}:example.org", .{i});
    try w.m.trackUsers(&members);
    const r = try w.outgoing(t0);
    try testing.expectEqual(3, r.len);
    var seen: std.array_hash_map.String(void) = .empty;
    for (r, [_]usize{ 250, 250, 101 }) |q, n| {
        const listed = json.object(q.body, "device_keys").?.object;
        try testing.expectEqual(n, listed.count());
        for (listed.keys()) |u| try seen.put(w.a(), u, {});
    }
    try testing.expectEqual(601, seen.count());
    try testing.expectEqual(3, (try w.outgoing(t0)).len);
}

/// `v` with the member at `path` set to `to`, signatures as they were.
fn with(a: std.mem.Allocator, v: Value, path: []const []const u8, to: Value) !Value {
    var out = try json.clone(a, v);
    var at = &out;
    for (path[0 .. path.len - 1]) |p| at = at.object.getPtr(p).?;
    try at.object.put(a, path[path.len - 1], to);
    return out;
}

test "keys that are not what they say are refused, and the known ones stay" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const b = w.person(bob, 10);
    try b.publish();
    try b.device("D1", 20, true);
    try w.m.trackUsers(&.{bob});
    _ = try w.refresh(bob);
    const good = w.server.devices.get(bob).?.object.get("D1").?;
    const listed = &w.server.devices.getPtr(bob).?.object;
    const olm_only = [_][]const u8{"m.olm.v1.curve25519-aes-sha2"};
    const long: [256]u8 = @splat('d');
    const before = (try w.m.device(a, bob, "D1")).?;
    try testing.expect(before.cross_signed and !before.verified);

    const Case = struct { name: []const u8, keys: Value, why: identity.Refusal };
    for ([_]Case{
        .{ .name = "D1", .keys = try harness.deviceKeys(a, bob, "D1", 21, &olm_only), .why = .key_changed },
        .{ .name = "D1", .keys = try with(a, good, &.{"algorithms"}, try harness.strings(a, &olm_only)), .why = .bad_signature },
        .{ .name = "D1", .keys = try with(a, good, &.{"signatures"}, json.emptyObject()), .why = .bad_signature },
        .{ .name = "D1", .keys = .null, .why = .malformed },
        .{ .name = "D2", .keys = good, .why = .wrong_owner },
        .{ .name = "D2", .keys = try harness.deviceKeys(a, "@eve:example.org", "D2", 22, &olm_only), .why = .wrong_owner },
        .{ .name = "", .keys = try with(a, try with(a, good, &.{"device_id"}, .{ .string = "" }), &.{ "keys", "ed25519:" }, .{ .string = try json.base64(a, 32, &harness.Key.init(22).public()) }), .why = .malformed },
        .{ .name = &long, .keys = try harness.deviceKeys(a, bob, &long, 22, &olm_only), .why = .malformed },
        .{ .name = "D2", .keys = try with(a, try harness.deviceKeys(a, bob, "D2", 22, &olm_only), &.{ "keys", "ed25519:D2" }, .{ .string = "AAAA" }), .why = .malformed },
        .{ .name = "D2", .keys = try with(a, try harness.deviceKeys(a, bob, "D2", 22, &olm_only), &.{"unsigned"}, .{ .float = 0.5 }), .why = .malformed },
    }) |c| {
        listed.clearRetainingCapacity();
        try listed.put(a, "D1", good);
        try listed.put(a, c.name, c.keys);
        const r = try w.refresh(bob);
        try testing.expectEqual(1, r.refused.len);
        try testing.expectEqual(c.why, r.refused[0].why);
        try testing.expectEqualStrings(c.name, r.refused[0].key);
        try testing.expectEqualStrings(bob, r.refused[0].user);
        try testing.expectEqual(0, r.changed_users.len);
        try testing.expectEqualDeep(&[_]machine.Device{before}, try w.m.devices(a, bob));
    }

    // Cross-signing keys.
    const id_before = (try w.m.identity(bob)).?;
    try testing.expect(!id_before.verified); // we have no identity to say so
    const eve: harness.Key = .init(99);
    const other: harness.Person = .{ .s = &w.server, .user = bob, .keys = 30 };
    const CrossCase = struct { which: usize, keys: Value, why: identity.Refusal };
    const msk = w.server.cross_signing[0].get(bob).?;
    const ssk = w.server.cross_signing[1].get(bob).?;
    var two_names = try json.clone(a, msk);
    try two_names.object.getPtr("keys").?.object.put(a, try harness.keyName(a, &eve), .{ .string = try json.base64(a, 32, &eve.public()) });
    var misnamed = try harness.crossSigningKey(a, bob, "master", &eve);
    misnamed.object.getPtr("keys").?.object.values()[0] = .{ .string = try json.base64(a, 32, &other.master().public()) };
    for ([_]CrossCase{
        .{ .which = 0, .keys = try with(a, msk, &.{"user_id"}, .{ .string = "@eve:example.org" }), .why = .wrong_owner },
        .{ .which = 0, .keys = try with(a, msk, &.{"usage"}, try harness.strings(a, &.{ "master", "self_signing" })), .why = .malformed },
        .{ .which = 0, .keys = try with(a, msk, &.{"usage"}, try harness.strings(a, &.{"self_signing"})), .why = .malformed },
        .{ .which = 0, .keys = try with(a, msk, &.{"usage"}, .{ .string = "master" }), .why = .malformed },
        .{ .which = 0, .keys = two_names, .why = .malformed },
        .{ .which = 0, .keys = misnamed, .why = .malformed },
        // A new master key alone does not sign the old self-signing key.
        .{ .which = 1, .keys = try harness.crossSigningKey(a, bob, "self_signing", &eve), .why = .bad_signature },
        .{ .which = 1, .keys = try with(a, ssk, &.{"usage"}, try harness.strings(a, &.{"user_signing"})), .why = .malformed },
        .{ .which = 1, .keys = try with(a, ssk, &.{"extra"}, .{ .bool = true }), .why = .bad_signature },
        .{ .which = 1, .keys = .null, .why = .malformed },
    }) |c| {
        listed.clearRetainingCapacity();
        try listed.put(a, "D1", good);
        try b.publish();
        try w.server.cross_signing[c.which].put(a, bob, c.keys);
        const r = try w.refresh(bob);
        try testing.expectEqual(1, r.refused.len);
        try testing.expectEqual(0, r.changed_users.len);
        try testing.expectEqual(c.why, r.refused[0].why);
        try testing.expectEqualStrings(if (c.which == 0) "master" else "self_signing", r.refused[0].key);
        try testing.expectEqualDeep(id_before, (try w.m.identity(bob)).?);
    }
    // No identity in the answer: the known one stays.
    for (&w.server.cross_signing) |*map| _ = map.orderedRemove(bob);
    try testing.expectEqual(0, (try w.refresh(bob)).refused.len);
    try testing.expectEqualDeep(id_before, (try w.m.identity(bob)).?);

    // More devices than anybody has: the whole answer for him is dropped.
    for (0..users.max_devices - 1) |i| try listed.put(a, try a.print("X{d}", .{i}), .null);
    try testing.expectEqual(users.max_devices - 1, (try w.refresh(bob)).refused.len);
    try listed.put(a, "one more", .null);
    try testing.expectEqual(0, try w.stored(.dirty));
    const r = try w.refresh(bob);
    try testing.expectEqual(1, try w.stored(.dirty)); // so it is no answer, and he is asked about again
    try testing.expectEqual(.too_many_devices, r.refused[0].why);
    try testing.expectEqual(1, r.refused.len);
    try testing.expectEqual(1, (try w.m.devices(a, bob)).len);
}

test "a device that cannot have a message gets none" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const longest: [255]u8 = @splat('d');
    const both = try harness.strings(a, &.{ "m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2" });
    for ([_]struct { []const u8, Value, bool, bool }{
        .{ &longest, both, true, true },
        .{ "NOCURVE", both, false, false },
        .{ "NOOLM", try harness.strings(a, &.{"m.megolm.v1.aes-sha2"}), true, false },
        .{ "TEXT", .{ .string = "m.olm.v1.curve25519-aes-sha2" }, true, false },
        .{ "NUMBERS", try harness.parse(a, "[1,2]"), true, false },
        .{ "MIXED", try harness.parse(a, "[1,\"m.olm.v1.curve25519-aes-sha2\"]"), true, true },
    }, 20..) |c, seed| {
        const id, const algorithms, const curve, const can = c;
        const k: harness.Key = .init(@intCast(seed));
        var v = try harness.deviceKeys(a, bob, id, @intCast(seed), &.{});
        try v.object.put(a, "algorithms", algorithms);
        if (!curve) _ = v.object.getPtr("keys").?.object.orderedRemove(try a.print("curve25519:{s}", .{id}));
        _ = v.object.orderedRemove("signatures");
        try matrix_json.sign(a, &v, bob, try a.print("ed25519:{s}", .{id}), &k);
        try (try w.server.devices.getOrPutValue(a, bob, json.emptyObject())).value_ptr.object.put(a, id, v);
        if (seed == 20) {
            try w.m.trackUsers(&.{bob});
        } else {
            try w.sync(&.{bob}, &.{});
        }
        const q = for (try w.outgoing(t0)) |r| {
            if (r.kind == .keys_query) break r;
        } else unreachable;
        try testing.expectEqual(0, (try w.m.completed(a, io, t0, &q.id, try w.server.query(alice.user, q.body))).refused.len);
        try testing.expectEqual(curve, (try w.m.device(a, bob, id)).?.curve25519 != null);
        try testing.expectError(if (can) error.NoSession else error.UnsupportedDevice, w.m.sendToDevice(io, bob, id, "m.x", .null));
    }
}

test "another self-signing key, and a device signed by it" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const b = w.person(bob, 10);
    try b.publish();
    var keys = try harness.deviceKeys(a, bob, "D1", 20, &.{"m.olm.v1.curve25519-aes-sha2"});
    try keys.object.put(a, "unsigned", try json.build(a, .{ .device_display_name = "his phone" }));
    try (try w.server.devices.getOrPutValue(a, bob, json.emptyObject())).value_ptr.object.put(a, "D1", keys);
    try w.m.trackUsers(&.{bob});
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    const before = (try w.m.device(a, bob, "D1")).?;
    try testing.expect(!before.cross_signed);
    try testing.expectEqualStrings("his phone", before.display_name.?);
    try b.signDevice("D1");
    try w.sync(&.{bob}, &.{});
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0 + second);
    const signed = (try w.m.device(a, bob, "D1")).?;
    try testing.expect(signed.cross_signed);
    try testing.expectEqual(t0, signed.first_seen_ms);
    // His master key signs another one. It did not sign the device.
    const other: harness.Key = .init(99);
    const master = b.master();
    var ssk = try harness.crossSigningKey(a, bob, "self_signing", &other);
    try matrix_json.sign(a, &ssk, bob, try harness.keyName(a, &master), &master);
    try w.server.cross_signing[1].put(a, bob, ssk);
    try testing.expectEqual(1, (try w.refresh(bob)).changed_users.len);
    const now = (try w.m.identity(bob)).?;
    try testing.expectEqual(other.public(), now.self_signing_key);
    try testing.expect(!now.pin_violation);
    try testing.expect(!(try w.m.device(a, bob, "D1")).?.cross_signed);
}

test "what our identity vouched for while it was another one" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const me = w.person(alice.user, 50);
    const b = w.person(bob, 10);
    try me.publish();
    try b.publish();
    try b.device("D1", 20, true);
    _ = try w.refresh(alice.user);
    try testing.expectEqual(0, (try w.refresh(alice.user)).changed_users.len); // the same
    try w.m.importCrossSigning(w.fixed.io(), &.{ .master = @splat(50), .self_signing = @splat(51), .user_signing = @splat(52) });
    try w.pumpAll();
    var right: [3]Value = undefined;
    for (&right, w.server.cross_signing) |*v, map| v.* = try json.clone(a, map.get(alice.user).?);
    // The server shows another master key that has signed our user-signing key.
    const other: harness.Person = .{ .s = &w.server, .user = alice.user, .keys = 60 };
    try other.publish();
    const usk = me.userSigning();
    const master = other.master();
    var signed = try harness.crossSigningKey(a, alice.user, "user_signing", &usk);
    try matrix_json.sign(a, &signed, alice.user, try harness.keyName(a, &master), &master);
    try w.server.cross_signing[2].put(a, alice.user, signed);
    _ = try w.refresh(alice.user);
    try testing.expect(!(try w.m.identity(alice.user)).?.verified);
    try w.m.trackUsers(&.{bob});
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    try me.signUser(bob);
    _ = try w.refresh(bob);
    try testing.expect(!(try w.m.identity(bob)).?.verified);
    // Ours is back: bob is verified, and it is remembered that he was.
    for (&w.server.cross_signing, right) |*map, v| try map.put(a, alice.user, v);
    _ = try w.refresh(alice.user);
    try testing.expect((try w.m.identity(alice.user)).?.verified);
    try testing.expect((try w.m.identity(bob)).?.verified);
    // Not forgotten while it is true.
    try w.m.withdrawVerification(bob);
    try w.person(bob, 13).publish();
    _ = try w.refresh(bob);
    try testing.expect((try w.m.identity(bob)).?.verification_violation);
    try w.m.withdrawVerification(bob);
    try testing.expect(!(try w.m.identity(bob)).?.verification_violation);
}

test "our own identity is another one now" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const me = w.person(alice.user, 50);
    const b = w.person(bob, 10);
    try me.publish();
    try b.publish();
    try b.device("D1", 20, true);
    try me.signUser(bob);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    _ = try w.refresh(alice.user);
    try w.trustOwn();
    _ = try w.refresh(bob);
    try testing.expect((try w.m.identity(bob)).?.verified);
    // What the old one said of bob counts no more.
    try w.person(alice.user, 60).publish();
    const done = try w.refresh(alice.user);
    try testing.expectEqual(1, done.changed_users.len);
    try testing.expectEqualStrings(alice.user, done.changed_users[0]);
    const own = (try w.m.identity(alice.user)).?;
    try testing.expect(!own.verified and own.verification_violation);
    try testing.expect(!own.pin_violation); // only our user can say that it is right, and does so by verifying it
    try w.trustOwn();
    try testing.expect((try w.m.identity(alice.user)).?.verified);
    try testing.expect(!(try w.m.identity(bob)).?.verified);
    try testing.expect((try w.m.identity(bob)).?.verification_violation);
}

test "our own device keeps our keys, whatever the server lists" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const me = w.person(alice.user, 40);
    const real = (try w.m.device(a, alice.user, alice.device)).?;
    me.removeDevice(alice.device);
    _ = try w.refresh(alice.user);
    try testing.expectEqualDeep(real, (try w.m.device(a, alice.user, alice.device)).?);
    try me.device(alice.device, 41, false);
    const r = try w.refresh(alice.user);
    try testing.expectEqual(.key_changed, r.refused[0].why);
    try testing.expectEqualDeep(real, (try w.m.device(a, alice.user, alice.device)).?);
    try testing.expectError(error.UnknownDevice, w.m.setLocalTrust(alice.user, "NONE", .blacklisted));
    try w.m.setLocalTrust(alice.user, alice.device, .blacklisted);
    try testing.expect((try w.m.device(a, alice.user, alice.device)).?.verified);

    // The very first answer is a lie.
    var fresh: store.MemoryStore = .init(testing.allocator);
    defer fresh.deinit();
    var m: Machine = undefined;
    try m.open(testing.allocator, w.fixed.io(), t0, fresh.store(), alice);
    defer m.deinit();
    const out = try m.outgoing(a, w.fixed.io(), t0);
    const done = try m.completed(a, w.fixed.io(), t0, &out[1].id, try w.server.query(alice.user, out[1].body));
    try testing.expectEqual(.not_our_keys, done.refused[0].why);
    try testing.expectEqual(null, try m.device(a, alice.user, alice.device));
    // One of the two keys is ours, the other is not, or is missing.
    const ours = m.identityKeys();
    const stranger: harness.Key = .init(41);
    for (0..3) |n| {
        var v = try harness.deviceKeys(a, alice.user, alice.device, 41, &.{"m.olm.v1.curve25519-aes-sha2"});
        _ = v.object.orderedRemove("signatures");
        const keys = &v.object.getPtr("keys").?.object;
        const name = "ed25519:" ++ alice.device;
        if (n == 0) {
            try keys.put(a, "curve25519:" ++ alice.device, .{ .string = try json.base64(a, 32, &ours.curve25519) });
            try matrix_json.sign(a, &v, alice.user, name, &stranger);
        } else {
            if (n == 1) _ = keys.orderedRemove("curve25519:" ++ alice.device);
            try keys.put(a, name, .{ .string = try json.base64(a, 32, &ours.ed25519) });
            try matrix_json.sign(a, &v, alice.user, name, &m.account);
        }
        try w.server.devices.getPtr(alice.user).?.object.put(a, alice.device, v);
        _ = try m.receiveSync(a, w.fixed.io(), t0, .{ .devices_changed = &.{alice.user}, .next_batch = "s" });
        const q = for (try m.outgoing(a, w.fixed.io(), t0)) |r_| {
            if (r_.kind == .keys_query) break r_;
        } else unreachable;
        try testing.expectEqual(.not_our_keys, (try m.completed(a, w.fixed.io(), t0, &q.id, try w.server.query(alice.user, q.body))).refused[0].why);
        try testing.expectEqual(null, try m.device(a, alice.user, alice.device));
    }
}

test "running out of memory in an answer leaves the machine and the store as they were" {
    var fail_index: usize = 0;
    var done = false;
    while (!done) : (fail_index += 1) {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const b = w.person(bob, 10);
        try b.publish();
        try b.device("D1", 20, true);
        try w.m.trackUsers(&.{bob});
        const r = (try w.outgoing(t0))[0];
        const answer = try w.server.query(alice.user, r.body);
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
        w.m.gpa = failing.allocator();
        w.memory.gpa = failing.allocator();
        const result = w.m.completed(w.a(), w.fixed.io(), t0, &r.id, answer);
        w.m.gpa = testing.allocator;
        w.memory.gpa = testing.allocator;
        if (result) |_| {
            done = true;
            try testing.expectEqual(1, (try w.m.devices(w.a(), bob)).len);
            try testing.expectEqual(0, (try w.outgoing(t0)).len);
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(0, (try w.m.devices(w.a(), bob)).len);
            try testing.expectEqual(null, try w.m.identity(bob));
            try testing.expectEqualStrings(&r.id, &(try w.outgoing(t0))[0].id);
        }
    }
    try testing.expect(fail_index > 10);
}

/// Both clients are devices of alice and get the same answers: they must agree
/// about every device and identity of `user`.
fn expectAgreement(w: *World, peer: *harness.Peer, user: []const u8) !void {
    const a = w.a();
    const ids = (try peer.call(.{ .op = "devices", .m = "sdk", .user = user })).array.items;
    const ours = try w.m.devices(a, user);
    try testing.expectEqual(ids.len, ours.len);
    for (ours) |d| {
        const theirs = try peer.call(.{ .op = "device", .m = "sdk", .user = user, .device = d.id });
        try testing.expectEqual(d.ed25519, json.key(theirs, "ed25519").?);
        try testing.expectEqual(d.curve25519, json.key(theirs, "curve25519"));
        try testing.expectEqual(json.get(theirs, "cross_signed").?.bool, d.cross_signed);
        try testing.expectEqual(json.get(theirs, "blacklisted").?.bool, d.local_trust == .blacklisted);
        // Each client trusts itself without a signature.
        if (!std.mem.eql(u8, d.id, alice.device) and !std.mem.eql(u8, d.id, "SDKDEVICE"))
            try testing.expectEqual(json.get(theirs, "verified").?.bool, d.verified);
    }
    const theirs = try peer.call(.{ .op = "identity", .m = "sdk", .user = user });
    const i = try w.m.identity(user) orelse return testing.expectEqual(.null, theirs);
    try testing.expectEqual(json.get(theirs, "verified").?.bool, i.verified);
    try testing.expectEqual(json.get(theirs, "verification_violation").?.bool, i.verification_violation);
    if (json.get(theirs, "pin_violation")) |p| try testing.expectEqual(p.bool, i.pin_violation);
}

test "matrix-sdk-crypto sees the same devices, identities and violations in the same answers" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var peer: harness.Peer = try .init(a, "trust", @embedFile("testdata/trust.jsonl"));
    const sdk: harness.Sdk = try .init(&peer, &w.server, "sdk", alice.user, "SDKDEVICE");
    _ = try sdk.pump();
    _ = try peer.call(.{ .op = "track", .m = "sdk", .users = try harness.strings(a, &.{bob}) });
    const Step = struct {
        w: *World,
        peer: *harness.Peer,
        sdk: harness.Sdk,
        fn both(s: @This(), changed: []const []const u8) !void {
            try s.w.sync(changed, &.{});
            _ = try harness.pump(&s.w.server, &s.w.m, s.w.fixed.io(), t0);
            _ = try s.sdk.sync(changed);
            _ = try s.sdk.pump();
            for ([_][]const u8{ alice.user, bob }) |u| try expectAgreement(s.w, s.peer, u);
        }
        fn sdkDo(s: @This(), op: []const u8) !void {
            _ = try s.peer.call(.{ .op = op, .m = "sdk", .user = bob });
        }
    };
    const s: Step = .{ .w = &w, .peer = &peer, .sdk = sdk };
    const me = w.person(alice.user, 50);
    try me.publish();
    var b = w.person(bob, 10);
    try w.m.trackUsers(&.{bob});
    // Devices without an identity, then an identity that signed one of them.
    try b.device("D1", 20, false);
    try b.device("D2", 21, false);
    try s.both(&.{ alice.user, bob });
    try b.publish();
    try b.device("D1", 20, true);
    try s.both(&.{bob});
    try testing.expect((try w.m.device(a, bob, "D1")).?.cross_signed);
    try testing.expect(!(try w.m.identity(bob)).?.pin_violation);
    // A device goes, another comes, one changes its key, one lies about its name.
    b.removeDevice("D2");
    try b.device("D3", 22, true);
    try b.device("D1", 23, true);
    try s.both(&.{bob});
    try testing.expectEqual(w.server.devices.get(bob).?.object.count(), (try w.m.devices(a, bob)).len);
    try testing.expectEqual(harness.Key.init(20).public(), (try w.m.device(a, bob, "D1")).?.ed25519);
    try b.device("D1", 20, true);
    // Another identity for him: its self-signing key did not sign the devices yet.
    b.keys = 13;
    try b.publish();
    try s.both(&.{bob});
    try testing.expect((try w.m.identity(bob)).?.pin_violation);
    try testing.expect(!(try w.m.device(a, bob, "D1")).?.cross_signed);
    try w.m.pin(bob);
    try s.sdkDo("pin");
    try s.both(&.{bob});
    try testing.expect(!(try w.m.identity(bob)).?.pin_violation);
    // We verified him, but do not know our own identity for ours yet.
    try me.signUser(bob);
    try b.device("D1", 20, true);
    try s.both(&.{bob});
    try testing.expect(!(try w.m.identity(bob)).?.verified);
    const secret = struct {
        fn of(al: std.mem.Allocator, seed: u8) ![]u8 {
            return json.base64(al, 32, &@as([32]u8, @splat(seed)));
        }
    }.of;
    _ = try peer.call(.{ .op = "import_cross_signing", .m = "sdk", .master = try secret(a, 50), .self_signing = try secret(a, 51), .user_signing = try secret(a, 52) });
    try w.trustOwn();
    try s.both(&.{bob});
    try testing.expect((try w.m.identity(bob)).?.verified);
    try testing.expect((try w.m.device(a, bob, "D1")).?.verified);
    try testing.expect(!(try w.m.device(a, bob, "D3")).?.verified);
    // Local trust on top.
    for ([_]struct { []const u8, machine.LocalTrust }{ .{ "D1", .blacklisted }, .{ "D3", .verified } }) |c| {
        try w.m.setLocalTrust(bob, c[0], c[1]);
        _ = try peer.call(.{ .op = "local_trust", .m = "sdk", .user = bob, .device = c[0], .trust = @tagName(c[1]) });
    }
    try s.both(&.{});
    try testing.expect((try w.m.device(a, bob, "D3")).?.verified);
    // The verified user gets a new identity. Accepting it does not make it a verified one.
    b.keys = 16;
    try b.publish();
    try s.both(&.{bob});
    try testing.expect((try w.m.identity(bob)).?.verification_violation);
    try w.m.pin(bob);
    try s.sdkDo("pin");
    try s.both(&.{});
    try testing.expect((try w.m.identity(bob)).?.verification_violation);
    try w.m.withdrawVerification(bob);
    try s.sdkDo("withdraw");
    try s.both(&.{});
    const now = (try w.m.identity(bob)).?;
    try testing.expect(!now.verified and !now.verification_violation and !now.pin_violation);
    // We lose our own identity: everything that hung on it is unverified.
    try me.signUser(bob);
    try s.both(&.{bob});
    try testing.expect((try w.m.identity(bob)).?.verified);
    const new_me = w.person(alice.user, 60);
    try new_me.publish();
    try s.both(&.{alice.user});
    try testing.expect((try w.m.identity(alice.user)).?.verification_violation);
    try testing.expect((try w.m.identity(bob)).?.verification_violation);
    try peer.finish();
}
