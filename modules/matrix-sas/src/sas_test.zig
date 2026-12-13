// SPDX-License-Identifier: MIT

//! Both devices in one process, and every refusal.

const std = @import("std");
const testing = std.testing;
const Value = std.json.Value;
const matrix_json = @import("matrix-json");
const sas = @import("sas.zig");
const emoji = @import("emoji.zig");

const Ephemeral = sas.Ephemeral;
const Established = sas.Established;

const alice: sas.Party = .{ .user_id = "@alice:example.com", .device_id = "AAAAAAAAAA" };
const bob: sas.Party = .{ .user_id = "@bob:example.com", .device_id = "BBBBBBBBBB" };
const alice_flow: sas.Flow = .{ .starter = alice, .accepter = bob, .transaction_id = "$1234567890", .we_are = .starter };
const bob_flow: sas.Flow = .{ .starter = alice, .accepter = bob, .transaction_id = "$1234567890", .we_are = .accepter };

const device_key: sas.Key = .{ .id = "ed25519:AAAAAAAAAA", .public = @splat(1) };
const master_key: sas.Key = .{ .id = "ed25519:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", .public = @splat(2) };

const Pair = struct {
    alice: Established,
    bob: Established,

    fn init(out: *Pair) !void {
        var a: Ephemeral = undefined;
        Ephemeral.generate(testing.io, &a);
        var b: Ephemeral = undefined;
        Ephemeral.generate(testing.io, &b);
        const a_public = a.public;
        const start: Value = .{ .bool = true };
        const text = try sas.commitment(testing.allocator, &b.public, start);
        try a.establishAsStarter(testing.allocator, &b.public, &text, start, &out.alice);
        try b.establishAsAccepter(&a_public, &out.bob);
    }
    fn deinit(p: *Pair) void {
        p.alice.deinit();
        p.bob.deinit();
    }
};

test "both devices show the same string and accept each other's MACs" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const ours = pair.alice.shortString(&alice_flow);
    try testing.expectEqual(ours, pair.bob.shortString(&bob_flow));

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const content = try pair.alice.macContent(arena.allocator(), &alice_flow, &.{ master_key, device_key });
    var verified: [3]bool = @splat(true);
    const unrelated: sas.Key = .{ .id = "ed25519:OTHER", .public = @splat(3) };
    try pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &.{ device_key, unrelated, master_key }, &verified);
    try testing.expectEqual([3]bool{ true, false, true }, verified);

    // Our own event sent back to us is not the other side's.
    try testing.expectError(error.MismatchedMac, pair.alice.verifyMacContent(testing.allocator, &alice_flow, content, &.{device_key}, verified[0..1]));
}

test "verifyMacContent: lists of different lengths are an error, in both directions, and nothing is written" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const content = try pair.alice.macContent(arena.allocator(), &alice_flow, &.{device_key});
    var verified: [2]bool = @splat(true);
    try testing.expectError(error.LengthMismatch, pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &.{device_key}, &verified));
    try testing.expectEqual([2]bool{ true, true }, verified);
    try testing.expectError(error.LengthMismatch, pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &.{ device_key, master_key }, verified[0..1]));
    try testing.expectEqual(true, verified[0]);
    try testing.expectError(error.LengthMismatch, pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &.{}, verified[0..1]));
}

test "every part of the flow is bound into the string and the MACs" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const content = try pair.alice.macContent(arena.allocator(), &alice_flow, &.{device_key});
    const string = pair.bob.shortString(&bob_flow);
    var flows: [6]sas.Flow = @splat(bob_flow);
    flows[0].starter.user_id = "@alicf:example.com";
    flows[1].starter.device_id = "AAAAAAAAAB";
    flows[2].accepter.user_id = "@boc:example.com";
    flows[3].accepter.device_id = "BBBBBBBBBC";
    flows[4].transaction_id = "$1234567891";
    flows[5] = .{ .starter = bob, .accepter = alice, .transaction_id = "$1234567890", .we_are = .accepter };
    for (flows) |flow| {
        try testing.expect(!std.mem.eql(u8, &string.bytes, &pair.bob.shortString(&flow).bytes));
        var verified = [1]bool{true};
        try testing.expectError(error.MismatchedMac, pair.bob.verifyMacContent(testing.allocator, &flow, content, &.{device_key}, &verified));
        try testing.expect(!verified[0]);
    }
}

test "verifyMacContent: a changed event verifies nothing" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const known = [_]sas.Key{ device_key, master_key };
    var verified: [2]bool = undefined;

    const Change = enum { key_removed, key_added, key_mac, list_mac, list_mac_short, key_mac_not_text, no_mac, no_keys, mac_not_object, keys_not_text, other_key };
    for (std.enums.values(Change)) |change| {
        var content = try pair.alice.macContent(a, &alice_flow, &known);
        const mac = &content.object.getPtr("mac").?.object;
        var held = known;
        const want: sas.VerifyError = switch (change) {
            .key_removed => blk: {
                _ = mac.orderedRemove(device_key.id);
                break :blk error.MismatchedMac;
            },
            .key_added => blk: {
                try mac.put(a, "ed25519:NEW", .{ .string = "AAAA" });
                break :blk error.MismatchedMac;
            },
            // The first key is right: its flag must fall back with the error.
            .key_mac => blk: {
                try mac.put(a, master_key.id, mac.get(device_key.id).?);
                break :blk error.MismatchedMac;
            },
            .list_mac => blk: {
                try content.object.put(a, "keys", mac.get(device_key.id).?);
                break :blk error.MismatchedMac;
            },
            .list_mac_short => blk: {
                try content.object.put(a, "keys", .{ .string = "AAAA" });
                break :blk error.MismatchedMac;
            },
            .key_mac_not_text => blk: {
                try mac.put(a, device_key.id, .null);
                break :blk error.Malformed;
            },
            .no_mac => blk: {
                _ = content.object.orderedRemove("mac");
                break :blk error.Malformed;
            },
            .no_keys => blk: {
                _ = content.object.orderedRemove("keys");
                break :blk error.Malformed;
            },
            .mac_not_object => blk: {
                try content.object.put(a, "mac", .null);
                break :blk error.Malformed;
            },
            .keys_not_text => blk: {
                try content.object.put(a, "keys", .null);
                break :blk error.Malformed;
            },
            .other_key => blk: {
                held[1].public[31] ^= 1;
                break :blk error.MismatchedMac;
            },
        };
        verified = @splat(true);
        try testing.expectError(want, pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &held, &verified));
        try testing.expectEqual([2]bool{ false, false }, verified);
    }
    try testing.expectError(error.Malformed, pair.bob.verifyMacContent(testing.allocator, &bob_flow, .null, &known, &verified));

    // Nothing we know: the MACs are right and still nothing is verified.
    const content = try pair.alice.macContent(a, &alice_flow, &known);
    const unknown: sas.Key = .{ .id = "ed25519:OTHER", .public = @splat(1) };
    try testing.expectError(error.NoKnownKey, pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &.{unknown}, verified[0..1]));
    const empty = try pair.alice.macContent(a, &alice_flow, &.{});
    try testing.expectError(error.NoKnownKey, pair.bob.verifyMacContent(testing.allocator, &bob_flow, empty, &known, &verified));
}

test "macContent keeps nothing of the caller's names" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var id = "ed25519:AAAAAAAAAA".*;
    const content = try pair.alice.macContent(arena.allocator(), &alice_flow, &.{.{ .id = &id, .public = device_key.public }});
    @memset(&id, 'x');
    try testing.expectEqualStrings(device_key.id, content.object.get("mac").?.object.keys()[0]);
}

test "one key ID for two keys is refused on both sides" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const twin: sas.Key = .{ .id = device_key.id, .public = master_key.public };
    try testing.expectError(error.AmbiguousKeyId, pair.alice.macContent(arena.allocator(), &alice_flow, &.{ device_key, twin }));
    const content = try pair.alice.macContent(arena.allocator(), &alice_flow, &.{device_key});
    var verified: [2]bool = @splat(true);
    try testing.expectError(error.AmbiguousKeyId, pair.bob.verifyMacContent(testing.allocator, &bob_flow, content, &.{ device_key, twin }, &verified));
    try testing.expectEqual([2]bool{ false, false }, verified);
}

test "the starter's exchange needs the commitment to the key and the whole start event" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = testing.allocator;
    const zero: [32]u8 = @splat(0);
    var start = try matrix_json.parse(arena.allocator(), "{\"method\":\"m.sas.v1\",\"from_device\":\"AAAAAAAAAA\"}", .{});
    const key: [32]u8 = [_]u8{9} ++ @as([31]u8, @splat(0));
    const text = try sas.commitment(gpa, &key, start);
    const establish = struct {
        fn establish(their_public: *const [32]u8, received: []const u8, content: Value) !void {
            var own: Ephemeral = undefined;
            Ephemeral.generate(testing.io, &own);
            var out: Established = undefined;
            defer testing.expectEqual(zero, own.secret) catch @panic("the secret survived");
            return own.establishAsStarter(testing.allocator, their_public, received, content, &out);
        }
    }.establish;
    try establish(&key, &text, start);
    try establish(&key, &text ++ "=", start);
    try testing.expectError(error.MismatchedCommitment, establish(&@splat(8), &text, start));
    var digest = matrix_json.signing.decodeBase64(32, &text).?;
    digest[31] ^= 1;
    const last_bit = matrix_json.signing.encodeBase64(32, &digest);
    for ([_][]const u8{ "", "AAAA", text[0..42], &last_bit }) |bad| {
        try testing.expectError(error.MismatchedCommitment, establish(&key, bad, start));
    }
    try start.object.put(arena.allocator(), "transaction_id", .{ .string = "x" });
    try testing.expectError(error.MismatchedCommitment, establish(&key, &text, start));
    try start.object.put(arena.allocator(), "transaction_id", .{ .float = 0.5 });
    try testing.expectError(error.NotAnInteger, establish(&key, &text, start));
}

test "establish uses the ephemeral secret up, also when the other key is refused" {
    const zero: [32]u8 = @splat(0);
    var out: Established = undefined;
    var a: Ephemeral = undefined;
    Ephemeral.generate(testing.io, &a);
    try testing.expect(!std.mem.eql(u8, &a.secret, &zero));
    // Small-order points: 0, 1, and one of order 8.
    var order8: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&order8, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    for ([_][32]u8{ zero, [_]u8{1} ++ @as([31]u8, @splat(0)), order8 }) |point| {
        Ephemeral.generate(testing.io, &a);
        try testing.expectError(error.NonContributoryKey, a.establishAsAccepter(&point, &out));
        try testing.expectEqual(zero, a.secret);
        try testing.expectEqual(zero, out.prk);
    }
    var b: Ephemeral = undefined;
    Ephemeral.generate(testing.io, &b);
    const base: [32]u8 = [_]u8{9} ++ @as([31]u8, @splat(0));
    try b.establishAsAccepter(&base, &out);
    try testing.expectEqual(zero, b.secret);
    try testing.expect(!std.mem.eql(u8, &out.prk, &zero));
    out.deinit();
    try testing.expectEqual(zero, out.prk);
    Ephemeral.generate(testing.io, &b);
    b.deinit();
    try testing.expectEqual(zero, b.secret);
    // A zero secret would be clamped to a known scalar: never used twice.
    try testing.expectError(error.AlreadyUsed, b.establishAsAccepter(&base, &out));
    try testing.expectEqual(zero, out.prk);
}

test "short strings: the ends of the ranges and the bit order" {
    const low: sas.ShortString = .{ .bytes = @splat(0) };
    try testing.expectEqual([3]u16{ 1000, 1000, 1000 }, low.decimals());
    try testing.expectEqual(@as([7]u6, @splat(0)), low.emojiIndices());
    const high: sas.ShortString = .{ .bytes = @splat(0xff) };
    try testing.expectEqual([3]u16{ 9191, 9191, 9191 }, high.decimals());
    try testing.expectEqual(@as([7]u6, @splat(63)), high.emojiIndices());
    // 000001 000010 000011 000100 000101 000110 000111 and six spare ones.
    const counting: sas.ShortString = .{ .bytes = .{ 0x04, 0x20, 0xc4, 0x14, 0x61, 0xff } };
    try testing.expectEqual([7]u6{ 1, 2, 3, 4, 5, 6, 7 }, counting.emojiIndices());
    try testing.expectEqualStrings("Cat", counting.emojis()[0].description);
    try testing.expectEqualStrings("🦁", counting.emojis()[1].symbol);
    try testing.expectEqualStrings("Dog", emoji.table[0].description);
    try testing.expectEqualStrings("Pin", emoji.table[63].description);
}

test "allocation failures leak nothing and verify nothing" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const run = struct {
        fn run(gpa: std.mem.Allocator, p: *const Pair) !void {
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const content = try p.alice.macContent(arena.allocator(), &alice_flow, &.{ device_key, master_key });
            var verified: [1]bool = undefined;
            try p.bob.verifyMacContent(gpa, &bob_flow, content, &.{device_key}, &verified);
            const base: [32]u8 = [_]u8{9} ++ @as([31]u8, @splat(0));
            const text = try sas.commitment(gpa, &base, content);
            var own: Ephemeral = undefined;
            Ephemeral.generate(testing.io, &own);
            var out: Established = undefined;
            try own.establishAsStarter(gpa, &base, &text, content, &out);
        }
    }.run;
    try testing.checkAllAllocationFailures(testing.allocator, run, .{&pair});
}
