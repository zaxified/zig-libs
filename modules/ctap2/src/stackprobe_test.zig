// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) of `clientpin.SharedSecret`, the
//! platform side's session key: `authenticate`, `encrypt` and `decryptToken`
//! for PIN/UV protocols one and two (coverage sweep 2026-11-26; the module had
//! no probe). The MAC and AES-CBC primitives below are `ctap2pin`'s, which
//! burn; these wrappers add no burn of their own, so the needles are the
//! check: the shared secret and the PIN token. `decryptToken` returns the
//! token by value (into the probe's call frame by shape): the shared secret
//! is its needle. ReleaseFast/ReleaseSmall only.

const std = @import("std");
const ctap2 = @import("root.zig");
const sp = @import("testkit").stackprobe;

const SharedSecret = ctap2.clientpin.SharedSecret;
const P = sp.Probe(.{ .window = 64 * 1024 });

var ss1: SharedSecret = undefined;
var ss2: SharedSecret = undefined;
var token: [32]u8 = undefined;
var enc1: [32]u8 = undefined;
var enc2: [48]u8 = undefined;
var prng: std.Random.DefaultPrng = .init(3);

fn authW(s: *const SharedSecret) ctap2.clientpin.Signature {
    return s.authenticate("ctap2 probe message");
}
fn encW(s: *const SharedSecret, dst: []u8) !void {
    return s.encrypt(prng.random(), dst, &token);
}
fn decTokW(s: *const SharedSecret, ct: []const u8) !ctap2.Token {
    return s.decryptToken(ct);
}

test "STACKPROBE: SharedSecret authenticate / encrypt / decryptToken leave no shared secret or PIN token on the dead stack" {
    try sp.skipUnlessOptimized();
    var h: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("ctap2 probe shared secret", &h, .{});
    ss1 = .{ .protocol = .one, .bytes = undefined, .platform_key = undefined };
    ss1.bytes = h;
    ss2 = .{ .protocol = .two, .bytes = undefined, .platform_key = undefined };
    ss2.bytes = h;
    std.crypto.hash.sha2.Sha256.hash("ctap2 probe pin token", &token, .{});
    const no_burn: sp.Expect = .{ .burn = false };

    _ = try P.run("SharedSecret.authenticate (one)", authW, .{&ss1}, &.{h[0..32]}, no_burn);
    _ = try P.run("SharedSecret.authenticate (two)", authW, .{&ss2}, &.{h[0..32]}, no_burn);
    _ = try P.run("SharedSecret.encrypt (one)", encW, .{ &ss1, @as([]u8, &enc1) }, &.{ h[0..32], &token }, no_burn);
    _ = try P.run("SharedSecret.encrypt (two)", encW, .{ &ss2, @as([]u8, &enc2) }, &.{ &h, &token }, no_burn);
    try ss1.encrypt(prng.random(), &enc1, &token);
    try ss2.encrypt(prng.random(), &enc2, &token);
    _ = try P.run("SharedSecret.decryptToken (one)", decTokW, .{ &ss1, @as([]const u8, &enc1) }, &.{h[0..32]}, no_burn);
    _ = try P.run("SharedSecret.decryptToken (two)", decTokW, .{ &ss2, @as([]const u8, &enc2) }, &.{&h}, no_burn);
}

// ── Client entry points (whole-module mutation run 2026-12-16) ──────────────
//
// `setPin`, `changePin`, `getPinToken` and `getPinUvAuthTokenUsingUv` copy the PIN into a padded block, hash
// it, draw an ECDH scalar and derive the shared secret, each in a local that is wiped on every exit. The
// needles are those locals' contents: the PIN, LEFT(SHA-256(PIN), 16), the full SHA-256 digest, the platform
// scalar and the shared secret. The authenticator is a fixed byte script (a stateless transport, so the probe's
// repeated calls all succeed); the random source repeats one scalar.

const Client = ctap2.clientpin.Client;
const framing = ctap2.framing;
const cbor = ctap2.cbor;
const ctap2pin = ctap2.ctap2pin;

const platform_scalar: [32]u8 = .{ 0x47, 0xbb, 0xb5, 0x64, 0x78, 0xbe, 0x49, 0x2d, 0xd1, 0xda, 0xb6, 0xa5, 0xea, 0x00, 0xd3, 0x7b, 0x17, 0x8a, 0x07, 0x83, 0x63, 0x65, 0x2d, 0x04, 0x02, 0x79, 0x7a, 0xaa, 0xa0, 0xdf, 0x60, 0x3f };
const auth_scalar: [32]u8 = .{ 0x4f, 0x4d, 0x86, 0xa2, 0xe5, 0x42, 0x3b, 0x2f, 0x3f, 0xf5, 0x75, 0x29, 0x16, 0x5e, 0xc6, 0xb6, 0xce, 0x75, 0x44, 0x58, 0x5b, 0xe1, 0x6e, 0x32, 0x42, 0xa6, 0x75, 0xbf, 0xb1, 0xeb, 0x68, 0x55 };

var key_msg: [160]u8 = undefined;
var key_msg_len: usize = 0;
var dummy_ctx: u8 = 0;

/// A transport answering every clientPIN request from a script keyed by the subCommand byte: the
/// authenticator's key (0x02), nothing (set/change PIN), an encrypted-token-shaped answer (token calls).
fn scriptedTransact(_: *anyopaque, request: []const u8, response: []u8) framing.TransportError!usize {
    const proto = request[3];
    switch (request[5]) {
        0x02 => {
            @memcpy(response[0..key_msg_len], key_msg[0..key_msg_len]);
            return key_msg_len;
        },
        0x05, 0x06, 0x09 => {
            const n: usize = if (proto == 2) 48 else 32;
            response[0] = 0x00;
            response[1] = 0xa1;
            response[2] = 0x02;
            response[3] = 0x58;
            response[4] = @intCast(n);
            @memset(response[5..][0..n], 0x5c);
            return 5 + n;
        },
        else => {
            response[0] = 0x00;
            return 1;
        },
    }
}

fn fixedFill(_: *u8, buf: []u8) void {
    for (buf, 0..) |*b, i| b.* = platform_scalar[i % 32];
}

fn setPinW(c: *const Client, pin: []const u8) !void {
    return c.setPin(pin);
}
fn changePinW(c: *const Client, cur: []const u8, new: []const u8) !void {
    return c.changePin(cur, new);
}
fn tokenW(c: *const Client, pin: []const u8) !ctap2.Token {
    return c.getPinToken(pin);
}
fn uvW(c: *const Client) !ctap2.Token {
    return c.getPinUvAuthTokenUsingUv(.{ .ga = true }, null);
}

var client_one: Client = undefined;
var client_two: Client = undefined;

fn clientSetup() !void {
    const auth_pub = try ctap2pin.publicKeyFromScalar(&auth_scalar);
    const cose = [_]cbor.MapEntry{
        .{ .key = cbor.Value.fromI64(1), .value = cbor.Value.fromI64(2) },
        .{ .key = cbor.Value.fromI64(3), .value = cbor.Value.fromI64(-25) },
        .{ .key = cbor.Value.fromI64(-1), .value = cbor.Value.fromI64(1) },
        .{ .key = cbor.Value.fromI64(-2), .value = .{ .bytes = &auth_pub.x } },
        .{ .key = cbor.Value.fromI64(-3), .value = .{ .bytes = &auth_pub.y } },
    };
    const outer = [_]cbor.MapEntry{.{ .key = .{ .uint = 1 }, .value = .{ .map = &cose } }};
    const gpa = std.heap.page_allocator; // global-alloc-ok: probe fixture kept off the test allocator so its frames never overlap the measured stack
    const body = try cbor.encode(gpa, .{ .map = &outer }, .{ .canonical = true });
    defer gpa.free(body);
    key_msg[0] = 0x00;
    @memcpy(key_msg[1..][0..body.len], body);
    key_msg_len = 1 + body.len;
    const rnd: std.Random = .init(&dummy_ctx, fixedFill);
    const tr: framing.Transport = .{ .ctx = &dummy_ctx, .transactFn = scriptedTransact };
    client_one = Client.init(gpa, tr, rnd, .one);
    client_two = Client.init(gpa, tr, rnd, .two);
}

test "STACKPROBE: Client.setPin leaves no PIN, scalar or shared secret on the dead stack" {
    try sp.skipUnlessOptimized();
    try clientSetup();
    const pin = "q7#Lm2$Xv9&Kp4!Z".*;
    const needles_only: sp.Expect = .{ .burn = false, .residue = false };
    inline for (.{ .one, .two }) |p| {
        var e: ctap2pin.Impl(p).Encaps = undefined;
        try ctap2pin.Impl(p).encapsulate(&e, &platform_scalar, try ctap2pin.publicKeyFromScalar(&auth_scalar));
        const c = if (p == .one) &client_one else &client_two;
        _ = try P.run("Client.setPin " ++ @tagName(p), setPinW, .{ c, @as([]const u8, &pin) }, &.{ &pin, &platform_scalar, &e.shared_secret }, needles_only);
    }
}

test "STACKPROBE: Client.changePin leaves no PIN, hash, scalar or shared secret on the dead stack" {
    try sp.skipUnlessOptimized();
    try clientSetup();
    const cur = "Zr5%Tb8@Hc3^Wn1*".*;
    const new = "q7#Lm2$Xv9&Kp4!Z".*;
    var full: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&cur, &full, .{});
    const needles_only: sp.Expect = .{ .burn = false, .residue = false };
    inline for (.{ .one, .two }) |p| {
        var e: ctap2pin.Impl(p).Encaps = undefined;
        try ctap2pin.Impl(p).encapsulate(&e, &platform_scalar, try ctap2pin.publicKeyFromScalar(&auth_scalar));
        const c = if (p == .one) &client_one else &client_two;
        _ = try P.run("Client.changePin " ++ @tagName(p), changePinW, .{ c, @as([]const u8, &cur), @as([]const u8, &new) }, &.{ &cur, &new, full[0..16], &full, &platform_scalar, &e.shared_secret }, needles_only);
    }
}

test "STACKPROBE: Client.getPinToken and getPinUvAuthTokenUsingUv leave no PIN, hash, scalar or shared secret on the dead stack" {
    try sp.skipUnlessOptimized();
    try clientSetup();
    const pin = "Zr5%Tb8@Hc3^Wn1*".*;
    var full: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&pin, &full, .{});
    const needles_only: sp.Expect = .{ .burn = false, .residue = false };
    inline for (.{ .one, .two }) |p| {
        var e: ctap2pin.Impl(p).Encaps = undefined;
        try ctap2pin.Impl(p).encapsulate(&e, &platform_scalar, try ctap2pin.publicKeyFromScalar(&auth_scalar));
        const c = if (p == .one) &client_one else &client_two;
        _ = try P.run("Client.getPinToken " ++ @tagName(p), tokenW, .{ c, @as([]const u8, &pin) }, &.{ &pin, full[0..16], &full, &platform_scalar, &e.shared_secret }, needles_only);
        _ = try P.run("Client.getPinUvAuthTokenUsingUv " ++ @tagName(p), uvW, .{c}, &.{ &platform_scalar, &e.shared_secret }, needles_only);
    }
}
