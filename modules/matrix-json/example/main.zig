// SPDX-License-Identifier: MIT

//! What a Matrix client does with `matrix-json`: sign its device keys before
//! uploading them, check the device keys a server hands it, and take
//! identifiers apart. Built against the PUBLISHED module
//! (`@import("matrix-json")`) only.

const std = @import("std");
const matrix_json = @import("matrix-json");

const Ed25519 = std.crypto.sign.Ed25519;

/// A signer is anything with this `sign`; a client passes its `olm.Account`.
const Device = struct {
    pair: Ed25519.KeyPair,

    pub fn sign(device: *const Device, message: []const u8, out: *[64]u8) void {
        out.* = (device.pair.sign(message, null) catch unreachable).toBytes();
    }
};

pub fn main() !void {
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (gpa_state.deinit() == .leak) @panic("leak");
    const gpa = gpa_state.allocator();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A fixed seed keeps the output the same on every run; a client draws one.
    const device: Device = .{ .pair = try .generateDeterministic(@splat(7)) };
    const public_key = device.pair.public_key.toBytes();

    // Sign our own device keys. Spelling and member order do not matter:
    // the signature is over the canonical form.
    var keys = try matrix_json.parse(arena,
        \\{ "user_id": "@alice:example.com", "device_id": "JLAFKJWSCS",
        \\  "algorithms": ["m.megolm.v1.aes-sha2"], "unsigned": {"device_display_name": "phone"} }
    , .{});
    try matrix_json.sign(arena, &keys, "@alice:example.com", "ed25519:JLAFKJWSCS", &device);
    const upload = try matrix_json.canonical.toOwnedSlice(gpa, keys, .{});
    defer gpa.free(upload);
    std.debug.print("upload: {s}\n", .{upload});

    // The other side: parse what the server sent, then check it.
    const user = try matrix_json.UserId.parse("@alice:example.com");
    var received = try matrix_json.parse(arena, upload, .{});
    try matrix_json.verify(gpa, received, user.raw, "ed25519:JLAFKJWSCS", &public_key);
    std.debug.print("device keys of {s} on {s}: signature good\n", .{ user.localpart, user.server });

    // A server that changes a covered member is caught.
    try received.object.put(arena, "device_id", .{ .string = "EVILDEVICE" });
    if (matrix_json.verify(gpa, received, user.raw, "ed25519:JLAFKJWSCS", &public_key)) |_| {
        return error.ForgeryAccepted;
    } else |err| switch (err) {
        error.InvalidSignature => std.debug.print("changed device keys refused\n", .{}),
        else => return err,
    }

    // Two members of one name: which one was signed? Refused by default.
    if (matrix_json.parse(arena, "{\"a\":1,\"a\":2}", .{})) |_| {
        return error.AmbiguousDocumentAccepted;
    } else |err| switch (err) {
        error.DuplicateKey => std.debug.print("duplicate member refused\n", .{}),
        else => return err,
    }

    const avatar = try matrix_json.MxcUri.parse("mxc://example.com:8448/SEsfnsuifSDFSSEF");
    const server = try matrix_json.ServerName.parse(avatar.server);
    std.debug.print("media {s} from {s} port {?d}\n", .{ avatar.media_id, server.host, server.port });
}
