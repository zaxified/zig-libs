// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) of the "SL" (SLH-DSA-SHA2-128s)
//! paths that handle a secret: `slh.KeyPair.generate`, `toRawSecretKeyPlain`,
//! the secret-key file codec, `sealSecretKey`, `openSecretKey` and
//! `signDigest`. Needles: SK.seed, SK.prf, the 64-byte secret key, its wire and
//! base64 images and the password. ReleaseFast/ReleaseSmall only.
//!
//! scrypt's heap buffers are the path `sealSecretKey` shares with the Ed25519
//! keys; `stackprobe_test.zig` checks the allocator's backing store there.

const std = @import("std");
const m = @import("root.zig");
const slh = m.slh;
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{ .window = 256 * 1024 });

const password = "Sl-probe: 9fQz!7vKw#2mXd";
const salt: [m.salt_length]u8 = @splat(5);
const ops_limit: u64 = 1 << 15;
const mem_limit: usize = 1 << 16;

var heap: [1 << 20]u8 = undefined;
var fba: std.heap.FixedBufferAllocator = undefined;

fn gpa() std.mem.Allocator {
    fba = .init(&heap);
    return fba.allocator();
}

var kp: slh.KeyPair = undefined;
var opened: slh.KeyPair = undefined;
var raw: m.RawSecretKey = undefined;
var sealed: m.RawSecretKey = undefined;
var parsed: m.ParsedSecretKey = undefined;
var sig: slh.RawSignature = undefined;
var digest: [slh.digest_length]u8 = undefined;
var sk_image: [slh.secret_key_length]u8 = undefined;
var wire: [m.RawSecretKey.wire_length]u8 = undefined;
var b64: [std.base64.standard.Encoder.calcSize(m.RawSecretKey.wire_length)]u8 = undefined;
var text: [512]u8 = undefined;
var text_len: usize = 0;

fn generateW(io: std.Io) void {
    slh.KeyPair.generate(&opened, io);
}
fn toPlainW() void {
    kp.toRawSecretKeyPlain(&raw);
}
fn writeW() !void {
    var w: std.Io.Writer = .fixed(&text);
    try m.writeSecretKeyFile(&w, slh.default_secret_key_comment, &raw);
    text_len = w.end;
}
fn parseW() !void {
    try slh.parseSecretKeyFile(&parsed, text[0..text_len]);
}
fn sealW() !void {
    try slh.sealSecretKey(gpa(), &sealed, &kp, password, salt, ops_limit, mem_limit);
}
fn openW() !void {
    try slh.openSecretKey(gpa(), &opened, &sealed, password);
}
fn signW(io: std.Io) !void {
    try slh.signDigest(gpa(), io, &sig, &kp, digest, "timestamp:1700000000");
}

test "STACKPROBE: the SL paths leave no SK.seed, SK.prf or password on the dead stack" {
    try sp.skipUnlessOptimized();
    const io = std.testing.io;
    slh.KeyPair.generate(&kp, io);
    std.crypto.hash.sha2.Sha256.hash("minisign SL probe message", &digest, .{});
    kp.slh.toBytes(&sk_image);

    const seed: []const u8 = &kp.slh.seed;
    const prf: []const u8 = &kp.slh.prf;

    _ = try P.run("slh generate", generateW, .{io}, &.{ &opened.slh.seed, &opened.slh.prf }, .{});
    _ = try P.run("slh toRawSecretKeyPlain", toPlainW, .{}, &.{ seed, prf, &sk_image }, .{});

    raw.toBytes(&wire);
    _ = std.base64.standard.Encoder.encode(&b64, &wire);
    _ = try P.run("slh writeSecretKeyFile", writeW, .{}, &.{ seed, prf, &wire, &b64 }, .{});
    _ = try P.run("slh parseSecretKeyFile", parseW, .{}, &.{ seed, prf, &wire, &b64 }, .{});
    _ = try P.run("slh sealSecretKey", sealW, .{}, &.{ seed, prf, &sk_image, password }, .{});
    _ = try P.run("slh openSecretKey", openW, .{}, &.{ seed, prf, &sk_image, password }, .{});
    _ = try P.run("slh signDigest", signW, .{io}, &.{ seed, prf, &sk_image }, .{});

    // The calls did their work: the probe above measured real runs.
    try std.testing.expectEqualSlices(u8, &kp.slh.seed, &opened.slh.seed);
    const signed: slh.ParsedSignature = .{ .untrusted_comment = "", .signature = sig, .trusted_comment = "timestamp:1700000000" };
    try slh.verifyDigest(gpa(), kp.publicKey(), digest, &signed);
}
