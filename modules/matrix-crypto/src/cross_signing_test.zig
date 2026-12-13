// SPDX-License-Identifier: MIT

//! Our user's cross-signing keys: made here, taken from another client, given
//! to it, and the signatures made with them.

const std = @import("std");
const cross_signing = @import("cross_signing.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const request = @import("request.zig");

const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;

fn identityOf(w: *World, user: []const u8) !machine.Identity {
    return (try w.m.identity(user)) orelse error.NoIdentity;
}

/// The only request our machine has, which must be of `kind`.
fn only(w: *World, kind: request.Request.Kind) !request.Request {
    const out = try w.outgoing(t0);
    try testing.expectEqual(1, out.len);
    try testing.expectEqual(kind, out[0].kind);
    return out[0];
}

fn secret(w: *World, seed: *const ?[32]u8) !Value {
    return .{ .string = try json.base64(w.a(), 32, &seed.*.?) };
}

/// The private keys of a `harness.Person`.
fn seeds(keys: u8) machine.CrossSigningKeys {
    return .{ .master = @splat(keys), .self_signing = @splat(keys + 1), .user_signing = @splat(keys + 2) };
}

fn expectHeld(w: *World, master: bool, self_signing: bool, user_signing: bool) !void {
    try testing.expectEqual(machine.CrossSigningStatus{
        .master = master,
        .self_signing = self_signing,
        .user_signing = user_signing,
        .uploading = false,
    }, try w.m.crossSigningStatus());
}

test "matrix-sdk-crypto takes our cross-signing keys and signatures, and we take its" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "cross_signing", @embedFile("testdata/cross_signing.jsonl"));
    const second: harness.Sdk = try .init(&peer, &w.server, "second", alice.user, "SDKDEVICE");
    const b: harness.Sdk = try .init(&peer, &w.server, "bob", bob, "BOBDEVICE");
    _ = try second.pump();
    _ = try b.pump();
    try b.bootstrap();
    for ([_][]const u8{ "second", "bob" }) |m| _ = try peer.call(.{ .op = "track", .m = m, .users = try harness.strings(a, &.{ alice.user, bob }) });

    const View = struct {
        peer: *harness.Peer,
        /// What the client `m` thinks of the identity of `user`.
        fn is(v: @This(), m: []const u8, user: []const u8, name: []const u8) !bool {
            return json.get(try v.peer.call(.{ .op = "identity", .m = m, .user = user }), name).?.bool;
        }
        fn device(v: @This(), m: []const u8, user: []const u8, id: []const u8, name: []const u8) !bool {
            return json.get(try v.peer.call(.{ .op = "device", .m = m, .user = user, .device = id }), name).?.bool;
        }
    };
    const view: View = .{ .peer = &peer };

    // Ours first.
    try w.m.trackUsers(&.{bob});
    try w.sync(&.{alice.user}, &.{});
    try w.pumpAll();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    try expectHeld(&w, true, true, true);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    try testing.expect((try w.m.device(a, alice.user, alice.device)).?.cross_signed);
    for ([_]harness.Sdk{ second, b }) |c| {
        _ = try c.sync(&.{ alice.user, bob });
        _ = try c.pump();
        try testing.expect(try view.device(c.m, alice.user, alice.device, "cross_signed"));
    }

    // The private keys go to our second device, which signs itself with them.
    try testing.expect(!try view.is("second", alice.user, "verified"));
    var keys: machine.CrossSigningKeys = .{};
    defer keys.wipe();
    try w.m.exportCrossSigning(&keys);
    const taken = try peer.call(.{
        .op = "import_cross_signing",
        .m = "second",
        .master = try secret(&w, &keys.master),
        .self_signing = try secret(&w, &keys.self_signing),
        .user_signing = try secret(&w, &keys.user_signing),
    });
    for (taken.array.items) |has| try testing.expect(has.bool);
    try testing.expect(try view.is("second", alice.user, "verified"));
    try testing.expect(!(try w.m.device(a, alice.user, "SDKDEVICE")).?.cross_signed);
    const self_signed = try peer.call(.{ .op = "verify_device", .m = "second", .user = alice.user, .device = "SDKDEVICE" });
    _ = try w.server.answer(alice.user, "SDKDEVICE", "signatures", json.get(self_signed, "body").?);
    _ = try w.refresh(alice.user);
    try testing.expect((try w.m.device(a, alice.user, "SDKDEVICE")).?.verified);

    // We verify bob, and our second device knows it from the signature alone.
    try testing.expect(!(try identityOf(&w, bob)).verified);
    try w.m.verifyUser(io, bob, &(try identityOf(&w, bob)).master_key);
    try w.pumpAll();
    try testing.expect((try identityOf(&w, bob)).verified);
    try testing.expect((try w.m.device(a, bob, "BOBDEVICE")).?.verified);
    _ = try second.sync(&.{bob});
    _ = try second.pump();
    try testing.expect(try view.is("second", bob, "verified"));
    // He verifies us: the signature of his user-signing key is under our master key.
    try testing.expect(!try view.is("bob", alice.user, "verified"));
    const for_us = try peer.call(.{ .op = "verify_user", .m = "bob", .user = alice.user });
    _ = try w.server.answer(bob, "BOBDEVICE", "signatures", json.get(for_us, "body").?);
    _ = try b.sync(&.{alice.user});
    _ = try b.pump();
    try testing.expect(try view.is("bob", alice.user, "verified"));
    try testing.expect(try view.device("bob", alice.user, alice.device, "verified"));

    // We start over: both sides have to verify each other again, here as there.
    try w.m.bootstrapCrossSigning(io, .reset);
    try w.pumpAll();
    try testing.expect((try identityOf(&w, alice.user)).verified);
    try testing.expect((try w.m.device(a, alice.user, alice.device)).?.cross_signed);
    try testing.expect(!(try w.m.device(a, alice.user, "SDKDEVICE")).?.cross_signed);
    try testing.expect((try identityOf(&w, bob)).verification_violation);
    for ([_]harness.Sdk{ second, b }) |c| {
        _ = try c.sync(&.{ alice.user, bob });
        _ = try c.pump();
        try testing.expect(try view.is(c.m, alice.user, "verification_violation"));
    }
    try testing.expect(try view.is("second", bob, "verification_violation"));

    // The second device makes keys of its own, and we take them.
    const r = try peer.call(.{ .op = "bootstrap", .m = "second", .reset = true });
    _ = try w.server.answer(alice.user, "SDKDEVICE", "signing_keys_upload", json.get(r, "signing_keys").?);
    _ = try w.server.answer(alice.user, "SDKDEVICE", "signatures", json.get(r, "signatures").?);
    _ = try w.refresh(alice.user);
    try testing.expect((try identityOf(&w, alice.user)).verification_violation);
    try expectHeld(&w, false, false, false);
    try testing.expect((try w.m.device(a, alice.user, "SDKDEVICE")).?.cross_signed);
    const theirs = try peer.call(.{ .op = "export_cross_signing", .m = "second" });
    const given: machine.CrossSigningKeys = .{
        .master = json.key(theirs, "master").?,
        .self_signing = json.key(theirs, "self_signing").?,
        .user_signing = json.key(theirs, "user_signing").?,
    };
    try testing.expectError(error.WrongKeys, w.m.importCrossSigning(io, &keys));
    try w.m.importCrossSigning(io, &given);
    try w.pumpAll();
    try expectHeld(&w, true, true, true);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    try testing.expect((try w.m.device(a, alice.user, "SDKDEVICE")).?.verified);
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    try testing.expect(try view.device("second", alice.user, alice.device, "cross_signed"));
    try testing.expect(try view.device("second", alice.user, alice.device, "verified"));
    try peer.finish();
}

test "new keys are the identity when the server has them, not before" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    // Whether there is an identity is the server's to say, and it is asked again.
    try w.sync(&.{alice.user}, &.{});
    try testing.expectError(error.OwnIdentityUnknown, w.m.bootstrapCrossSigning(io, .missing));
    try w.pumpAll();
    try w.m.bootstrapCrossSigning(io, .missing);
    try testing.expect((try w.m.crossSigningStatus()).uploading);
    try testing.expect(!(try w.m.crossSigningStatus()).master);
    try testing.expectEqual(null, try w.m.identity(alice.user));
    const first = try only(&w, .signing_keys_upload);
    const text = try json.text(w.a(), first.body);
    // Somebody else's keys appear first: they do not make ours the identity.
    var other_first: World = undefined;
    try other_first.init();
    defer other_first.deinit();
    try other_first.m.bootstrapCrossSigning(io, .missing);
    const person = other_first.person(alice.user, 50);
    try person.publish();
    try other_first.sync(&.{alice.user}, &.{});
    for (try other_first.outgoing(t0)) |q| if (q.kind == .keys_query) try harness.send(&other_first.server, &other_first.m, io, t0, q);
    try testing.expectEqual(machine.CrossSigningStatus{ .master = false, .self_signing = false, .user_signing = false, .uploading = true }, try other_first.m.crossSigningStatus());
    try testing.expect(!(try identityOf(&other_first, alice.user)).verified);
    try other_first.pumpAll(); // and the user lets ours replace them
    try expectHeld(&other_first, true, true, true);
    // Again: nothing new, the same request.
    try w.m.bootstrapCrossSigning(io, .missing);
    try testing.expectEqualStrings(&first.id, &(try only(&w, .signing_keys_upload)).id);
    // Also when the server has to be asked about our user once more.
    try w.sync(&.{alice.user}, &.{});
    try w.m.bootstrapCrossSigning(io, .missing);
    for (try w.outgoing(t0)) |q| if (q.kind == .keys_query) try harness.send(&w.server, &w.m, io, t0, q);
    try testing.expectEqualStrings(&first.id, &(try only(&w, .signing_keys_upload)).id);
    // "Who are you?" is not "yes".
    const asks = try json.build(w.a(), .{ .flows = Value{ .array = .init(w.a()) }, .session = "x" });
    for ([_]Value{ asks, .null }) |no| try testing.expectError(error.MalformedResponse, w.m.completed(w.a(), io, t0, &first.id, no));
    // No answer, then a restart: the same keys in a new request.
    try w.m.failed(&first.id, .retry);
    const again = try only(&w, .signing_keys_upload);
    try testing.expect(!std.mem.eql(u8, &first.id, &again.id));
    try testing.expectEqualStrings(text, try json.text(w.a(), again.body));
    try testing.expectError(error.UnknownRequest, w.m.completed(w.a(), io, t0, &first.id, json.emptyObject()));
    w.m.deinit();
    try w.m.open(testing.allocator, io, t0, w.memory.store(), alice);
    const last = try only(&w, .signing_keys_upload);
    try testing.expectEqualStrings(text, try json.text(w.a(), last.body));
    // The user does not consent.
    try w.m.failed(&last.id, .refused);
    _ = try only(&w, .keys_query);
    try expectHeld(&w, false, false, false);
    try testing.expectEqual(null, try w.m.identity(alice.user));
    // Were they taken in an earlier try? The server has to say, and until then their master key stays.
    try testing.expectError(error.OwnIdentityUnknown, w.m.bootstrapCrossSigning(io, .missing));
    try testing.expectError(error.KeysWaiting, w.m.forgetMasterKey());
    try w.pumpAll();
    try testing.expectEqual(null, try w.memory.store().get(w.a(), .meta, "cross_signing_new"));
    try w.m.forgetMasterKey();
    // Then the user does: other keys.
    try w.m.bootstrapCrossSigning(io, .missing);
    try testing.expectError(error.KeysWaiting, w.m.forgetMasterKey());
    const other = try only(&w, .signing_keys_upload);
    try testing.expect(!std.mem.eql(u8, text, try json.text(w.a(), other.body)));
    const done = try w.m.completed(w.a(), io, t0, &other.id, try w.server.answer(alice.user, alice.device, "signing_keys_upload", other.body));
    try testing.expectEqualStrings(alice.user, done.changed_users[0]);
    try testing.expectError(error.UnknownRequest, w.m.completed(w.a(), io, t0, &other.id, json.emptyObject()));
    try testing.expectError(error.UnknownRequest, w.m.failed(&other.id, .retry));
    try testing.expect((try identityOf(&w, alice.user)).verified);
    try w.pumpAll();
    try expectHeld(&w, true, true, true);
    try testing.expect((try w.m.device(w.a(), alice.user, alice.device)).?.cross_signed);
    // Nothing to do any more.
    const before = w.m.generation;
    try w.m.bootstrapCrossSigning(io, .missing);
    try testing.expectEqual(before, w.m.generation);
}

test "the answer to an upload says nothing of the keys made after it" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    try w.m.bootstrapCrossSigning(io, .missing);
    const first = try only(&w, .signing_keys_upload);
    const late = try w.server.answer(alice.user, alice.device, "signing_keys_upload", first.body);
    try w.sync(&.{alice.user}, &.{}); // the server shows them before that answer comes
    for (try w.outgoing(t0)) |q| if (q.kind == .keys_query) try harness.send(&w.server, &w.m, io, t0, q);
    try expectHeld(&w, true, true, true);
    const before = (try identityOf(&w, alice.user)).master_key;
    try w.m.bootstrapCrossSigning(io, .reset);
    try testing.expectError(error.UnknownRequest, w.m.completed(w.a(), io, t0, &first.id, late));
    try testing.expectEqual(before, (try identityOf(&w, alice.user)).master_key);
    try testing.expect((try w.m.crossSigningStatus()).uploading);
}

test "the status is complete with all three keys" {
    for (0..8) |n| {
        const s: machine.CrossSigningStatus = .{ .master = n & 1 != 0, .self_signing = n & 2 != 0, .user_signing = n & 4 != 0, .uploading = false };
        try testing.expectEqual(n == 7, s.complete());
    }
}

test "without entropy no keys are made" {
    for ([_]machine.Machine.BootstrapWhen{ .missing, .reset }) |when| for (0..3) |draws| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const io = w.fixed.io();
        const before = w.m.generation;
        w.fixed.secure_draws = draws;
        try testing.expectError(error.EntropyUnavailable, w.m.bootstrapCrossSigning(io, when));
        try testing.expectEqual(before, w.m.generation);
        try testing.expectEqual(null, try w.memory.store().get(w.a(), .meta, "cross_signing_new"));
        try testing.expectEqual(0, (try w.outgoing(t0)).len);
        w.fixed.secure_draws = 3;
        try w.m.bootstrapCrossSigning(io, when);
        _ = try only(&w, .signing_keys_upload);
    };
}

test "the answer to the upload is lost: what the server shows decides" {
    for ([_]bool{ true, false }) |again| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const io = w.fixed.io();
        try w.m.bootstrapCrossSigning(io, .missing);
        const first = try only(&w, .signing_keys_upload);
        _ = try w.server.answer(alice.user, alice.device, "signing_keys_upload", first.body); // taken
        try w.m.failed(&first.id, .retry);
        const r = try only(&w, .signing_keys_upload);
        // The second time the user says no.
        if (!again) try w.m.failed(&r.id, .refused);
        try w.sync(&.{alice.user}, &.{});
        for (try w.outgoing(t0)) |q| if (q.kind == .keys_query) try harness.send(&w.server, &w.m, io, t0, q);
        try expectHeld(&w, true, true, true);
        try testing.expect((try identityOf(&w, alice.user)).verified);
        const held = w.m.generation;
        if (again) { // the late answer
            _ = try w.m.completed(w.a(), io, t0, &r.id, json.emptyObject());
            try testing.expectEqual(held, w.m.generation);
        }
        try w.pumpAll();
        try testing.expect((try w.m.device(w.a(), alice.user, alice.device)).?.cross_signed);
    }
}

test "keys the server may have are not replaced by others" {
    for ([_]bool{ true, false }) |refused| for ([_]bool{ true, false }) |taken| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.a();
        const io = w.fixed.io();
        const me = w.person(alice.user, 50);
        try me.publish();
        _ = try w.refresh(alice.user);
        try w.m.bootstrapCrossSigning(io, .reset);
        const first = try only(&w, .signing_keys_upload);
        if (taken) _ = try w.server.answer(alice.user, alice.device, "signing_keys_upload", first.body);
        try w.m.failed(&first.id, if (refused) .refused else .retry);
        // The user tries again at once, and gives up then.
        try w.m.bootstrapCrossSigning(io, .reset);
        const second = (try w.outgoing(t0))[0];
        try testing.expectEqualStrings(try json.text(a, first.body), try json.text(a, second.body));
        try w.m.failed(&second.id, .refused);
        try w.pumpAll(); // asks whose keys the server has
        try testing.expectEqual(null, try w.memory.store().get(a, .meta, "cross_signing_new"));
        try expectHeld(&w, taken, taken, taken);
        try testing.expectEqual(taken, (try identityOf(&w, alice.user)).verified);
        if (!taken) try testing.expectEqual(me.master().public(), (try identityOf(&w, alice.user)).master_key);
    };
    // Ours, but the rest of the answer is broken: no reason to drop them.
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    try w.m.bootstrapCrossSigning(io, .missing);
    const r = try only(&w, .signing_keys_upload);
    _ = try w.server.answer(alice.user, alice.device, "signing_keys_upload", r.body);
    const right = w.server.cross_signing[1].get(alice.user).?;
    try w.server.cross_signing[1].put(w.a(), alice.user, json.emptyObject());
    try w.m.failed(&r.id, .refused);
    try w.pumpAll();
    try expectHeld(&w, false, false, false);
    try w.server.cross_signing[1].put(w.a(), alice.user, right);
    _ = try w.refresh(alice.user);
    try w.pumpAll();
    try expectHeld(&w, true, true, true);
}

test "an answer from before the reset does not bring the old identity back" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const me = w.person(alice.user, 50);
    try me.publish();
    try w.sync(&.{alice.user}, &.{});
    const query = try only(&w, .keys_query);
    const old = try w.server.query(alice.user, query.body);
    try w.m.bootstrapCrossSigning(io, .reset);
    const upload = (try w.outgoing(t0))[0];
    try w.m.bootstrapCrossSigning(io, .reset); // the user is impatient: the same keys
    try testing.expectEqualStrings(try json.text(a, upload.body), try json.text(a, (try w.outgoing(t0))[0].body));
    try harness.send(&w.server, &w.m, io, t0, upload);
    const ours = (try identityOf(&w, alice.user)).master_key;
    try testing.expectEqual(ours, json.key(json.get(json.get(upload.body, "master_key").?, "keys").?, json.get(json.get(upload.body, "master_key").?, "keys").?.object.keys()[0]).?);
    try testing.expectEqual(0, (try w.m.completed(a, io, t0, &query.id, old)).changed_users.len);
    try testing.expectEqual(ours, (try identityOf(&w, alice.user)).master_key);
    try w.pumpAll();
    try testing.expectEqual(ours, (try identityOf(&w, alice.user)).master_key);
    try testing.expect((try identityOf(&w, alice.user)).verified);

    // Another identity appears in its place, and goes again.
    const mine = [3]Value{ w.server.cross_signing[0].get(alice.user).?, w.server.cross_signing[1].get(alice.user).?, w.server.cross_signing[2].get(alice.user).? };
    try me.publish();
    _ = try w.refresh(alice.user);
    const there = try identityOf(&w, alice.user);
    try testing.expect(!there.verified and there.verification_violation);
    try expectHeld(&w, false, false, false);
    var keys: machine.CrossSigningKeys = .{ .master = @splat(1) };
    try w.m.exportCrossSigning(&keys);
    try testing.expectEqual(machine.CrossSigningKeys{}, keys);
    try testing.expectError(error.IdentityExists, w.m.bootstrapCrossSigning(io, .missing));
    try testing.expectError(error.OwnIdentityNotVerified, w.m.verifyDevice(io, alice.device, &w.m.identityKeys().ed25519));
    for (mine, &w.server.cross_signing) |v, *map| try map.put(a, alice.user, v);
    _ = try w.refresh(alice.user);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    try expectHeld(&w, true, true, true);
}

test "private keys are taken if they are the right ones, and only the master key proves the identity" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const me = w.person(alice.user, 50);
    const all = seeds(50);
    try testing.expectError(error.OwnIdentityUnknown, w.m.importCrossSigning(io, &all));
    try me.publish();
    _ = try w.refresh(alice.user);
    try testing.expectError(error.IdentityExists, w.m.bootstrapCrossSigning(io, .missing));
    const before = w.m.generation;
    inline for (.{ "master", "self_signing", "user_signing" }) |name| {
        var wrong = all;
        @field(wrong, name) = @splat(99);
        try testing.expectError(error.WrongKeys, w.m.importCrossSigning(io, &wrong));
    }
    try testing.expectEqual(before, w.m.generation);
    try expectHeld(&w, false, false, false);

    // The server may have put these two under a master key of its own.
    try w.m.importCrossSigning(io, &.{ .self_signing = all.self_signing });
    try w.m.importCrossSigning(io, &.{ .user_signing = all.user_signing });
    try expectHeld(&w, false, true, true);
    try testing.expect(!(try identityOf(&w, alice.user)).verified);
    try testing.expectEqual(0, try w.stored(.outbox));
    try testing.expectError(error.IdentityExists, w.m.bootstrapCrossSigning(io, .missing));
    try w.m.importCrossSigning(io, &.{ .master = all.master });
    try expectHeld(&w, true, true, true);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    const r = try only(&w, .signatures_upload);
    try testing.expectEqualStrings("/_matrix/client/v3/keys/signatures/upload", r.target);
    try w.pumpAll();
    try testing.expect((try w.m.device(a, alice.user, alice.device)).?.cross_signed);
    // It is signed now: once is enough.
    try w.m.importCrossSigning(io, &all);
    try testing.expectEqual(0, try w.stored(.outbox));

    // Not a safe place for the master key: the others go on without it, also after a restart.
    try w.m.forgetMasterKey();
    w.m.deinit();
    try w.m.open(testing.allocator, io, t0, w.memory.store(), alice);
    try expectHeld(&w, false, true, true);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    var keys: machine.CrossSigningKeys = .{};
    try w.m.exportCrossSigning(&keys);
    try testing.expectEqual(machine.CrossSigningKeys{ .self_signing = all.self_signing, .user_signing = all.user_signing }, keys);
    try me.device("D2", 20, false);
    _ = try w.refresh(alice.user);
    const unsigned = w.server.devices.getPtr(alice.user).?.object.getPtr("D2").?;
    try unsigned.object.put(a, "unsigned", try json.build(a, .{ .device_display_name = "phone" }));
    _ = try w.refresh(alice.user);
    try w.m.verifyDevice(io, "D2", &harness.Key.init(20).public());
    // Our signature and nothing else that is not signed by it.
    const body = json.get(json.get((try only(&w, .signatures_upload)).body, alice.user).?, "D2").?;
    const signatures = json.get(json.get(body, "signatures").?, alice.user).?.object;
    try testing.expectEqual(1, signatures.count());
    try testing.expectEqualStrings(try harness.keyName(a, &me.selfSigning()), signatures.keys()[0]);
    try testing.expectEqual(null, json.get(body, "unsigned"));
    try w.pumpAll();
    try testing.expect((try w.m.device(a, alice.user, "D2")).?.verified);
}

test "what is verified is the key that was compared, with a key that may say so" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const me = w.person(alice.user, 50);
    var b = w.person(bob, 10);
    const his = b.master().public();
    const mine = me.master().public();
    try b.publish();
    try b.device("D1", 21, true);
    try me.device("D2", 20, false);
    const d2 = harness.Key.init(20).public();
    try testing.expectError(error.UnknownUser, w.m.verifyUser(io, bob, &his));
    try testing.expectError(error.UnknownUser, w.m.verifyUser(io, alice.user, &mine));
    try w.m.trackUsers(&.{bob});
    _ = try w.sync(&.{alice.user}, &.{});
    try w.pumpAll();
    try testing.expectError(error.MissingPrivateKey, w.m.verifyUser(io, bob, &his)); // we have no identity
    try testing.expectError(error.MissingPrivateKey, w.m.verifyDevice(io, "D2", &d2));
    try me.publish();
    _ = try w.refresh(alice.user);
    try testing.expectError(error.KeyChanged, w.m.verifyUser(io, bob, &mine));
    try testing.expectError(error.KeyChanged, w.m.verifyUser(io, alice.user, &his));
    try testing.expectError(error.KeyChanged, w.m.verifyDevice(io, "D2", &his));
    try testing.expectError(error.UnknownDevice, w.m.verifyDevice(io, "D3", &d2));
    try w.m.importCrossSigning(io, &.{ .self_signing = @splat(51), .user_signing = @splat(52) });
    try testing.expectError(error.OwnIdentityNotVerified, w.m.verifyUser(io, bob, &his));
    try testing.expectError(error.OwnIdentityNotVerified, w.m.verifyDevice(io, "D2", &d2));
    try testing.expectEqual(0, try w.stored(.outbox));

    // Our own, compared with another device: this one signs the master key, and is signed.
    try w.m.verifyUser(io, alice.user, &mine);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    const out = try w.outgoing(t0);
    try testing.expectEqual(2, out.len);
    const by_device = json.get(json.get(json.get(out[0].body, alice.user).?, &@import("matrix-json").signing.encodeBase64(32, &mine)).?, "signatures").?;
    try testing.expectEqualStrings("ed25519:ALICEDEVICE", json.get(by_device, alice.user).?.object.keys()[0]);
    try w.pumpAll();
    try testing.expect((try w.m.device(a, alice.user, alice.device)).?.cross_signed);

    // Bob. The request holds our signature and none of those that were there.
    try w.m.verifyUser(io, bob, &his);
    try testing.expect(!(try identityOf(&w, bob)).verified);
    const r = try only(&w, .signatures_upload);
    const signed = json.get(r.body, bob).?.object.values()[0];
    try testing.expectEqual(1, json.get(signed, "signatures").?.object.count());
    try testing.expectEqualStrings(try harness.keyName(a, &me.userSigning()), json.get(json.get(signed, "signatures").?, alice.user).?.object.keys()[0]);
    // The server says what it did not take.
    const no = try harness.parse(a,
        \\{"failures":{"@bob:example.org":{"HISKEY":{"errcode":"M_INVALID_SIGNATURE"}},"x":7}}
    );
    const told = try w.m.completed(a, io, t0, &r.id, no);
    try testing.expectEqual(1, told.refused.len);
    try testing.expectEqualStrings(bob, told.refused[0].user);
    try testing.expectEqualStrings("HISKEY", told.refused[0].key);
    try testing.expectEqual(.signature_refused, told.refused[0].why);
    try testing.expectEqualStrings("@bob:example.org ", try w.asked(t0));
    try w.pumpAll();
    // Not at all, then at last.
    try w.m.verifyUser(io, bob, &his);
    const second = try only(&w, .signatures_upload);
    try w.m.failed(&second.id, .retry);
    try testing.expectEqualStrings(&second.id, &(try only(&w, .signatures_upload)).id);
    try w.m.failed(&second.id, .refused);
    try testing.expectEqual(0, (try w.outgoing(t0)).len);
    try w.m.verifyUser(io, bob, &his);
    try w.pumpAll();
    try testing.expect((try identityOf(&w, bob)).verified);

    // Without the user-signing key nobody else can be verified.
    var other: harness.Other = undefined;
    try other.init(&w, alice.user, "THIRD");
    defer other.deinit();
    try other.m.trackUsers(&.{bob});
    _ = try harness.pump(&w.server, &other.m, io, t0);
    try other.m.importCrossSigning(io, &.{ .master = @splat(50) });
    try testing.expectError(error.MissingPrivateKey, other.m.verifyUser(io, bob, &his));
    try testing.expectError(error.MissingPrivateKey, other.m.verifyDevice(io, "D2", &d2));
}

test "a verified user with a new master key stays in violation until that key is verified or the user gives up" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const me = w.person(alice.user, 50);
    var b = w.person(bob, 10);
    try me.publish();
    try b.publish();
    try b.device("D1", 21, true);
    try w.m.trackUsers(&.{bob});
    try w.sync(&.{alice.user}, &.{});
    try w.pumpAll();
    try w.m.importCrossSigning(io, &seeds(50));
    const old = b.master().public();
    try w.m.verifyUser(io, bob, &old);
    try w.pumpAll();
    try testing.expect((try identityOf(&w, bob)).verified);
    const signed_old = json.get(w.server.cross_signing[0].get(bob).?, "signatures").?;

    const Check = struct {
        fn violated(world: *World) !void {
            const i = try identityOf(world, bob);
            try testing.expect(i.verification_violation and !i.verified);
            try testing.expect(!(try world.m.device(world.a(), bob, "D1")).?.verified);
            const p = try world.m.prepareRoom(world.a(), world.fixed.io(), t0, "!r:example.org", &.{bob}, .{ .history_visibility = .shared });
            try testing.expectEqual(.blocked, p.state);
        }
        /// Also after a restart.
        fn again(world: *World) !void {
            try violated(world);
            world.m.deinit();
            try world.m.open(testing.allocator, world.fixed.io(), t0, world.memory.store(), alice);
            try violated(world);
        }
    };
    // /keys/query shows another master key, then the same once more.
    b.keys = 13;
    try b.publish();
    try b.device("D1", 21, true);
    _ = try w.refresh(bob);
    try Check.again(&w);
    _ = try w.refresh(bob);
    try Check.again(&w);
    // /keys/query shows it with our signature for the old key.
    try w.server.cross_signing[0].getPtr(bob).?.object.put(a, "signatures", signed_old);
    _ = try w.refresh(bob);
    try Check.again(&w);
    const new = b.master().public();
    // `verifyUser` for the key that was compared before the change.
    try testing.expectError(error.KeyChanged, w.m.verifyUser(io, bob, &old));
    // The user takes note, but does not say that he need not be verified any more.
    try w.m.pin(bob);
    try Check.again(&w);
    // Our own keys once more, and our own identity.
    try w.m.importCrossSigning(io, &seeds(50));
    try w.m.verifyUser(io, alice.user, &me.master().public());
    try w.pumpAll();
    try Check.again(&w);
    // New keys of our own: the upload's answer, then what /keys/query shows.
    try w.m.bootstrapCrossSigning(io, .reset);
    const up = (try w.outgoing(t0))[0];
    try testing.expectEqual(.signing_keys_upload, up.kind);
    _ = try w.server.answer(alice.user, alice.device, "signing_keys_upload", up.body);
    try w.m.failed(&up.id, .retry); // lost
    try w.sync(&.{alice.user}, &.{});
    for (try w.outgoing(t0)) |q| if (q.kind == .keys_query) try harness.send(&w.server, &w.m, io, t0, q);
    try testing.expect((try identityOf(&w, alice.user)).verified);
    try w.pumpAll();
    try Check.again(&w);
    try w.m.bootstrapCrossSigning(io, .reset);
    try w.pumpAll();
    try Check.again(&w);
    // Somebody else's keys in the place of ours, and ours again.
    const mine = [3]Value{ w.server.cross_signing[0].get(alice.user).?, w.server.cross_signing[1].get(alice.user).?, w.server.cross_signing[2].get(alice.user).? };
    const other = w.person(alice.user, 60);
    try other.publish();
    try other.signUser(bob);
    _ = try w.refresh(alice.user);
    _ = try w.refresh(bob);
    try Check.again(&w);
    for (mine, &w.server.cross_signing) |v, *map| try map.put(a, alice.user, v);
    _ = try w.refresh(alice.user);
    try Check.again(&w);
    // Verified at last: not when we sign, and not when the server has it, but when it shows it.
    try w.m.verifyUser(io, bob, &new);
    try Check.again(&w);
    const r = try only(&w, .signatures_upload);
    _ = try w.m.completed(a, io, t0, &r.id, try w.server.answer(alice.user, alice.device, "signatures_upload", r.body));
    const taken = try identityOf(&w, bob);
    try testing.expect(taken.verification_violation and !taken.verified);
    try w.pumpAll();
    try testing.expect((try identityOf(&w, bob)).verified);
    try testing.expect(!(try identityOf(&w, bob)).verification_violation);
    // And once more: a new key, and the user gives up.
    b.keys = 16;
    try b.publish();
    try b.device("D1", 21, true);
    _ = try w.refresh(bob);
    try Check.again(&w);
    try w.m.withdrawVerification(bob);
    try testing.expect(!(try identityOf(&w, bob)).verification_violation);
    try testing.expect(!(try identityOf(&w, bob)).verified);
}

test "nobody is verified who has a device named like a cross-signing key" {
    const b64 = @import("matrix-json").signing.encodeBase64;
    for (0..3) |which| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const io = w.fixed.io();
        const me = w.person(alice.user, 50);
        const b = w.person(bob, 10);
        try me.publish();
        try b.publish();
        try b.device("D1", 21, true);
        try w.m.trackUsers(&.{bob});
        _ = try w.sync(&.{alice.user}, &.{});
        try w.pumpAll();
        try w.m.importCrossSigning(io, &seeds(50));
        try w.pumpAll();
        const p, const keys = if (which == 2) .{ me, [2]harness.Key{ me.master(), me.userSigning() } } else .{ b, [2]harness.Key{ b.master(), b.selfSigning() } };
        const name = b64(32, &keys[@min(which, 1)].public());
        // Signed by its owner it would be refused already: both signatures have one name.
        try p.device(&name, 30, false);
        _ = try w.refresh(p.user);
        try testing.expectError(error.DeviceNamedLikeKey, w.m.verifyUser(io, p.user, &p.master().public()));
        if (which == 2) try testing.expectError(error.DeviceNamedLikeKey, w.m.verifyDevice(io, &name, &harness.Key.init(30).public()));
        try testing.expectEqual(0, try w.stored(.outbox));
        p.removeDevice(&name);
        _ = try w.refresh(p.user);
        try w.m.verifyUser(io, p.user, &p.master().public());
    }
}

test "running out of memory with cross-signing keys leaves everything as it was" {
    const Step = enum { bootstrap, outgoing, uploaded, shown, import, verify, taken };
    for (std.enums.values(Step)) |step| {
        var fail_index: usize = 0;
        var done = false;
        while (!done) : (fail_index += 1) {
            var w: World = undefined;
            try w.init();
            defer w.deinit();
            const a = w.a();
            const io = w.fixed.io();
            const me = w.person(alice.user, 50);
            const b = w.person(bob, 10);
            try b.publish();
            try b.device("D1", 21, true);
            try w.m.trackUsers(&.{bob});
            try w.pumpAll();
            var id: request.RequestId = undefined;
            var answer: Value = json.emptyObject();
            switch (step) {
                .bootstrap => {},
                .outgoing => try w.m.bootstrapCrossSigning(io, .missing),
                .uploaded => {
                    try w.m.bootstrapCrossSigning(io, .missing);
                    id = (try only(&w, .signing_keys_upload)).id;
                },
                .shown => {
                    try w.m.bootstrapCrossSigning(io, .missing);
                    const r = try only(&w, .signing_keys_upload);
                    _ = try w.server.answer(alice.user, alice.device, "signing_keys_upload", r.body);
                    try w.sync(&.{alice.user}, &.{});
                    const q = (try w.outgoing(t0))[1];
                    id = q.id;
                    answer = try w.server.query(alice.user, q.body);
                },
                .import, .verify, .taken => {
                    try me.publish();
                    _ = try w.refresh(alice.user);
                    if (step != .import) {
                        try w.m.importCrossSigning(io, &seeds(50));
                        try w.pumpAll();
                    }
                    if (step == .taken) {
                        try w.m.verifyUser(io, bob, &b.master().public());
                        id = (try only(&w, .signatures_upload)).id;
                        answer = try harness.parse(a, "{\"failures\":{\"@bob:example.org\":{\"K\":{}}}}");
                    }
                },
            }
            const before = w.m.generation;
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            w.m.gpa = failing.allocator();
            w.memory.gpa = failing.allocator();
            const result: anyerror!void = switch (step) {
                .bootstrap => w.m.bootstrapCrossSigning(io, .missing),
                .outgoing => if (w.outgoing(t0)) |out| try testing.expectEqual(1, out.len) else |err| err,
                .uploaded, .shown, .taken => if (w.m.completed(a, io, t0, &id, answer)) |_| {} else |err| err,
                .import => w.m.importCrossSigning(io, &seeds(50)),
                .verify => w.m.verifyUser(io, bob, &b.master().public()),
            };
            w.m.gpa = testing.allocator;
            w.memory.gpa = testing.allocator;
            if (result) |_| {
                done = true;
                try testing.expectEqual(before + @intFromBool(step != .outgoing), w.m.generation);
                continue;
            } else |err| try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(before, w.m.generation);
            switch (step) { // the same once more
                .bootstrap => try w.m.bootstrapCrossSigning(io, .missing),
                .outgoing => _ = try only(&w, .signing_keys_upload),
                .uploaded, .shown, .taken => _ = try w.m.completed(a, io, t0, &id, answer),
                .import => try w.m.importCrossSigning(io, &seeds(50)),
                .verify => try w.m.verifyUser(io, bob, &b.master().public()),
            }
        }
        try testing.expect(fail_index > 3);
    }
}

test "running out of memory while asking about cross-signing keys changes nothing" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    const before = w.m.generation;
    inline for (.{ "status", "export", "forget" }) |what| {
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            w.m.gpa = failing.allocator();
            w.memory.gpa = failing.allocator();
            defer {
                w.m.gpa = testing.allocator;
                w.memory.gpa = testing.allocator;
            }
            var keys: machine.CrossSigningKeys = .{};
            const result = if (comptime std.mem.eql(u8, what, "status"))
                (if (w.m.crossSigningStatus()) |s| try testing.expect(s.complete()) else |err| err)
            else if (comptime std.mem.eql(u8, what, "export"))
                w.m.exportCrossSigning(&keys)
            else
                w.m.forgetMasterKey();
            if (result) |_| break else |err| try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(before, w.m.generation);
            try testing.expectEqual(machine.CrossSigningKeys{}, keys);
        }
        try testing.expect(fail_index > 1);
    }
    try testing.expectEqual(before + 1, w.m.generation);
}
