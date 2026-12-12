// SPDX-License-Identifier: MIT

//! Two devices verify each other by comparing emoji, then the same pair by QR
//! code. Built against the PUBLISHED module (`@import("matrix-sas")`) only; a
//! client sends what is passed here directly as `m.key.verification.*` events.

const std = @import("std");
const matrix_sas = @import("matrix-sas");

pub fn main(init: std.process.Init) !void {
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (gpa_state.deinit() == .leak) @panic("leak");
    const gpa = gpa_state.allocator();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Alice's device sent the start event, Bob's accepts it.
    var start: std.json.ObjectMap = .empty;
    try start.put(arena, "method", .{ .string = "m.sas.v1" });
    try start.put(arena, "from_device", .{ .string = "ALICEPHONE" });
    const start_content: std.json.Value = .{ .object = start };
    const alice_flow: matrix_sas.Flow = .{
        .starter = .{ .user_id = "@alice:example.org", .device_id = "ALICEPHONE" },
        .accepter = .{ .user_id = "@bob:example.org", .device_id = "BOBLAPTOP" },
        .transaction_id = "$request-event-id",
        .we_are = .starter,
    };
    var bob_flow = alice_flow;
    bob_flow.we_are = .accepter;

    // Bob commits to his key before he sees Alice's.
    var bob_key: matrix_sas.Ephemeral = undefined;
    matrix_sas.Ephemeral.generate(init.io, &bob_key);
    const commitment = try matrix_sas.commitment(gpa, &bob_key.public, start_content);
    var alice_key: matrix_sas.Ephemeral = undefined;
    matrix_sas.Ephemeral.generate(init.io, &alice_key);
    const alice_public = alice_key.public;

    // The keys are exchanged; Alice's side checks that Bob's is the one he committed to.
    var alice: matrix_sas.Established = undefined;
    try alice_key.establishAsStarter(gpa, &bob_key.public, &commitment, start_content, &alice);
    defer alice.deinit();
    var bob: matrix_sas.Established = undefined;
    try bob_key.establishAsAccepter(&alice_public, &bob);
    defer bob.deinit();

    const shown = alice.shortString(&alice_flow);
    for (shown.emojis()) |e| std.debug.print("{s} {s}  ", .{ e.symbol, e.description });
    const numbers = shown.decimals();
    std.debug.print("\nor {d} {d} {d}\n", .{ numbers[0], numbers[1], numbers[2] });
    if (!std.meta.eql(shown, bob.shortString(&bob_flow))) return error.DevicesDisagree;

    // ⚠ Here a client waits for both users to say that the strings are the same.
    // Only then: Alice vouches for her device key, Bob checks it.
    const alice_device: matrix_sas.Key = .{ .id = "ed25519:ALICEPHONE", .public = @splat(0x11) };
    const content = try alice.macContent(arena, &alice_flow, &.{alice_device});
    var verified: [1]bool = undefined;
    try bob.verifyMacContent(gpa, &bob_flow, content, &.{alice_device}, &verified);
    std.debug.print("{s} verified: {}\n", .{ alice_device.id, verified[0] });

    // Had the server given Bob another key for that device, he would notice.
    const planted: matrix_sas.Key = .{ .id = alice_device.id, .public = @splat(0x22) };
    if (bob.verifyMacContent(gpa, &bob_flow, content, &.{planted}, &verified)) |_| {
        return error.PlantedKeyAccepted;
    } else |err| switch (err) {
        error.MismatchedMac => std.debug.print("planted key refused\n", .{}),
        else => return err,
    }

    // The QR way: Alice's screen shows this payload (module `qr` draws it), Bob scans it.
    var secret: [16]u8 = undefined;
    try init.io.randomSecure(&secret);
    const master: [32]u8 = [_]u8{0x58} ++ @as([31]u8, @splat(0x66));
    var buf: [256]u8 = undefined;
    const code = try (matrix_sas.QrPayload{
        .mode = .other_user,
        .flow_id = alice_flow.transaction_id,
        .first_key = master,
        .second_key = master,
        .secret = &secret,
    }).encode(&buf);
    const scanned = try matrix_sas.QrPayload.decode(code);
    std.debug.print("QR payload: {d} bytes, mode {t}, flow {s}\n", .{ code.len, scanned.mode, scanned.flow_id });
}
