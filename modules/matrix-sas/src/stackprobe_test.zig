// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`, CONVENTIONS.md §2.1.1) of every
//! entry point that touches the ephemeral secret or the key derived from the
//! exchange. ReleaseFast only (`skipUnlessOptimized`).

const std = @import("std");
const sp = @import("testkit").stackprobe;
const sas = @import("sas.zig");

const P = sp.Probe(.{ .window = 64 * 1024 });

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const flow: sas.Flow = .{
    .starter = .{ .user_id = "@alice:example.com", .device_id = "AAAAAAAAAA" },
    .accepter = .{ .user_id = "@bob:example.com", .device_id = "BBBBBBBBBB" },
    .transaction_id = "probe",
    .we_are = .starter,
};
const keys = [_]sas.Key{.{ .id = "ed25519:AAAAAAAAAA", .public = @splat(1) }};

// Statics: what the test itself keeps on its frame would be found as residue.
var secret: [32]u8 = undefined;
var work: sas.Ephemeral = undefined;
var generated: sas.Ephemeral = undefined;
var peer: [32]u8 = undefined;
var shared: [32]u8 = undefined;
var mac_key: [32]u8 = undefined;
var established: sas.Established = undefined;
var out: sas.Established = undefined;
var arena_buf: [8192]u8 = undefined;
var content: std.json.Value = undefined;
var verified: [1]bool = undefined;

fn callGenerate() void {
    sas.Ephemeral.generate(std.testing.io, &generated);
}
fn callEstablish() void {
    @memcpy(&work.secret, &secret);
    work.establishAsAccepter(&peer, &out) catch unreachable;
}
fn callShortString() void {
    std.mem.doNotOptimizeAway(established.shortString(&flow));
}
fn callMacContent() void {
    var fba: std.heap.FixedBufferAllocator = .init(&arena_buf);
    std.mem.doNotOptimizeAway(established.macContent(fba.allocator(), &flow, &keys) catch unreachable);
}
fn callVerify() void {
    var fba: std.heap.FixedBufferAllocator = .init(&arena_buf);
    established.verifyMacContent(fba.allocator(), &flow, content, &keys, &verified) catch {};
}

test "STACKPROBE: no secret left under any entry point" {
    try sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("matrix-sas probe", &secret, .{});
    var base: [32]u8 = @splat(0);
    base[0] = 9;
    peer = std.crypto.dh.X25519.recoverPublicKey(base);
    shared = try std.crypto.dh.X25519.scalarmult(secret, peer);
    work.public = std.crypto.dh.X25519.recoverPublicKey(secret);
    callEstablish();
    established = out;
    HmacSha256.create(&mac_key, "MATRIX_KEY_VERIFICATION_MAC@alice:example.comAAAAAAAAAA@bob:example.comBBBBBBBBBBprobeed25519:AAAAAAAAAA\x01", &established.prk);

    callGenerate();
    _ = try P.run("Ephemeral.generate", callGenerate, .{}, &.{&generated.secret}, .{});
    _ = try P.run("Ephemeral.establish", callEstablish, .{}, &.{ &secret, &shared, &established.prk }, .{});
    _ = try P.run("shortString", callShortString, .{}, &.{&established.prk}, .{});
    _ = try P.run("macContent", callMacContent, .{}, &.{ &established.prk, &mac_key }, .{ .residue = false });
    var content_buf: [8192]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&content_buf);
    content = try established.macContent(fba.allocator(), &flow, &keys);
    _ = try P.run("verifyMacContent", callVerify, .{}, &.{ &established.prk, &mac_key }, .{ .residue = false });
}
