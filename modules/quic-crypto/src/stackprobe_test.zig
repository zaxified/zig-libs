// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) for every secret-touching entry
//! point: Initial secrets, packet-key derivation and key update (one-shot
//! per epoch) and the per-packet work (AEAD seal/open, header-protection
//! masks). ReleaseFast only (`skipUnlessOptimized`, a runtime skip, so the
//! body is type-checked in every mode). Generic entry points go through
//! non-generic wrappers that fix the suite; the wrappers hold no secret by
//! value.

const std = @import("std");
const sp = @import("testkit").stackprobe;
const aesgcm = @import("aesgcm");
const burn = @import("burn.zig");
const initial = @import("initial.zig");
const keyschedule = @import("keyschedule.zig");
const headerprot = @import("headerprot.zig");
const protection = @import("protection.zig");
const suite = @import("suite.zig");

const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const Gcm = protection.Protection(aesgcm.Aes128Gcm);
const Chacha = protection.Protection(std.crypto.aead.chacha_poly.ChaCha20Poly1305);
const Keys16 = keyschedule.PacketKeys(16);
const Keys32 = keyschedule.PacketKeys(32);
const Ku = keyschedule.KeyUpdate(Hkdf, 32);

const P = sp.Probe(.{ .window = 64 * 1024 });

var secret: [32]u8 = undefined;
var key16: [16]u8 = undefined;
var key32: [32]u8 = undefined;
var iv: [12]u8 = undefined;
var dcid: [8]u8 = undefined;
var sample: [16]u8 = undefined;
var isec: initial.InitialSecrets = undefined;
var k16: Keys16 = undefined;
var k32: Keys32 = undefined;
var ku: Ku = undefined;
var pt: [120]u8 = undefined;
var ct: [120 + 16]u8 = undefined;
var back: [120]u8 = undefined;
var hdr: [22]u8 = undefined;

fn fill() void {
    std.crypto.hash.sha2.Sha256.hash("quic-crypto probe secret", &secret, .{});
    std.crypto.hash.sha2.Sha256.hash("quic-crypto probe key", &key32, .{});
    @memcpy(&key16, key32[0..16]);
    @memcpy(&iv, secret[0..12]);
    @memcpy(&dcid, secret[12..20]);
    @memcpy(&sample, secret[16..32]); // public sample must not overlap any key under test
    @memset(&pt, 0x5a);
    @memset(&hdr, 0xc3);
}

fn initWrap(o: *initial.InitialSecrets, d: []const u8) void {
    initial.deriveInitialSecrets(o, d);
}
fn initV2Wrap(o: *initial.InitialSecrets, d: []const u8) void {
    initial.deriveInitialSecretsFor(.v2, o, d);
}
fn keys16Wrap(o: *Keys16, s: *const [32]u8) void {
    keyschedule.derivePacketKeys(Hkdf, 16, o, s);
}
fn keys32V2Wrap(o: *Keys32, s: *const [32]u8) void {
    keyschedule.derivePacketKeysFor(.v2, Hkdf, 32, o, s);
}
fn advanceWrap(o: *Ku, s: *const [32]u8) void {
    keyschedule.advanceKeys(Hkdf, 32, o, s);
}
fn advanceV2Wrap(o: *Ku, s: *const [32]u8) void {
    keyschedule.advanceKeysFor(.v2, Hkdf, 32, o, s);
}
var mask_out: headerprot.Mask = undefined;
fn maskAes(k: []const u8, s: [16]u8) void {
    mask_out = headerprot.computeMaskAes(k, s) catch unreachable; // the probe passes 16 or 32 octets
}
fn maskChacha(k: []const u8, s: [16]u8) void {
    mask_out = headerprot.computeMaskChaCha20(k, s) catch unreachable; // the probe passes 32 octets
}
fn gcmSeal(k: *const [16]u8, p: []const u8, o: []u8) !usize {
    return Gcm.seal(k, iv, 7, &hdr, p, o);
}
fn gcmOpen(k: *const [16]u8, c: []const u8, o: []u8) !usize {
    return Gcm.open(k, iv, 7, &hdr, c, o);
}
fn chachaSeal(k: *const [32]u8, p: []const u8, o: []u8) !usize {
    return Chacha.seal(k, iv, 7, &hdr, p, o);
}
fn chachaOpen(k: *const [32]u8, c: []const u8, o: []u8) !usize {
    return Chacha.open(k, iv, 7, &hdr, c, o);
}

test "STACKPROBE: key derivation and key update leave no secret residue" {
    try sp.skipUnlessOptimized();
    fill();

    _ = try P.run("deriveInitialSecrets", initWrap, .{ &isec, &dcid }, &.{std.mem.asBytes(&isec)}, .{});
    _ = try P.run("deriveInitialSecretsFor v2", initV2Wrap, .{ &isec, &dcid }, &.{std.mem.asBytes(&isec)}, .{});
    _ = try P.run("derivePacketKeys", keys16Wrap, .{ &k16, &secret }, &.{ &secret, std.mem.asBytes(&k16) }, .{});
    _ = try P.run("derivePacketKeysFor v2 32", keys32V2Wrap, .{ &k32, &secret }, &.{ &secret, std.mem.asBytes(&k32) }, .{});
    _ = try P.run("advanceKeys", advanceWrap, .{ &ku, &secret }, &.{ &secret, std.mem.asBytes(&ku) }, .{});
    _ = try P.run("advanceKeysFor v2", advanceV2Wrap, .{ &ku, &secret }, &.{ &secret, std.mem.asBytes(&ku) }, .{});
}

test "STACKPROBE: per-packet AEAD and header-protection masks leave no key residue" {
    try sp.skipUnlessOptimized();
    fill();

    _ = try P.run("Protection(Aes128Gcm).seal", gcmSeal, .{ &key16, &pt, &ct }, &.{&key16}, .{});
    const n1 = try gcmSeal(&key16, &pt, &ct);
    _ = try P.run("Protection(Aes128Gcm).open", gcmOpen, .{ &key16, ct[0..n1], &back }, &.{&key16}, .{});
    _ = try P.run("Protection(ChaCha20Poly1305).seal", chachaSeal, .{ &key32, &pt, &ct }, &.{&key32}, .{});
    const n2 = try chachaSeal(&key32, &pt, &ct);
    _ = try P.run("Protection(ChaCha20Poly1305).open", chachaOpen, .{ &key32, ct[0..n2], &back }, &.{&key32}, .{});

    _ = try P.run("computeMaskAes 128", maskAes, .{ @as([]const u8, &key16), sample }, &.{&key16}, .{});
    _ = try P.run("computeMaskAes 256", maskAes, .{ @as([]const u8, &key32), sample }, &.{&key32}, .{});
    _ = try P.run("computeMaskChaCha20", maskChacha, .{ @as([]const u8, &key32), sample }, &.{&key32}, .{});
}

var kd_gcm: Gcm.Keyed = undefined;
var kd_chacha: Chacha.Keyed = undefined;
fn kdGcmSeal(p: []const u8, o: []u8) !usize {
    return kd_gcm.seal(7, &hdr, p, o);
}
fn kdGcmOpen(c: []const u8, o: []u8) !usize {
    return kd_gcm.open(7, &hdr, c, o);
}
fn kdChachaSeal(p: []const u8, o: []u8) !usize {
    return kd_chacha.seal(7, &hdr, p, o);
}
fn kdChachaOpen(c: []const u8, o: []u8) !usize {
    return kd_chacha.open(7, &hdr, c, o);
}

test "mutation 2026-11-25: STACKPROBE: Keyed seal/open leave no key residue on the dead stack" {
    try sp.skipUnlessOptimized();
    fill();
    // The Keyed objects are globals (init in place); the key schedule lives
    // there, only the per-packet frames must be burned.
    Gcm.Keyed.initInto(&kd_gcm, &key16, iv);
    Chacha.Keyed.initInto(&kd_chacha, &key32, iv);
    defer kd_gcm.wipe();
    defer kd_chacha.wipe();

    _ = try P.run("Keyed(Aes128Gcm).seal", kdGcmSeal, .{ &pt, &ct }, &.{&key16}, .{});
    const n1 = try kdGcmSeal(&pt, &ct);
    _ = try P.run("Keyed(Aes128Gcm).open", kdGcmOpen, .{ ct[0..n1], &back }, &.{&key16}, .{});
    _ = try P.run("Keyed(ChaCha20Poly1305).seal", kdChachaSeal, .{ &pt, &ct }, &.{&key32}, .{});
    const n2 = try kdChachaSeal(&pt, &ct);
    _ = try P.run("Keyed(ChaCha20Poly1305).open", kdChachaOpen, .{ ct[0..n2], &back }, &.{&key32}, .{});
}

fn kdGcmInit(k: *const [16]u8) void {
    Gcm.Keyed.initInto(&kd_gcm, k, iv);
}
fn kdChachaInit(k: *const [32]u8) void {
    Chacha.Keyed.initInto(&kd_chacha, k, iv);
}

// Coverage sweep 2026-11-26: `Keyed.initInto` expands the key schedule in place; no
// copy of the key or of the expanded schedule (AES round keys, GHASH key) may
// stay in its frames. It carries no burn (it writes only into `out`).
test "STACKPROBE: Keyed.initInto leaves no key or key-schedule bytes on the dead stack" {
    try sp.skipUnlessOptimized();
    fill();
    Gcm.Keyed.initInto(&kd_gcm, &key16, iv);
    const gcm_state = std.mem.toBytes(kd_gcm.state);
    defer kd_gcm.wipe();
    defer kd_chacha.wipe();
    _ = try P.run("Keyed(Aes128Gcm).initInto", kdGcmInit, .{&key16}, &.{ &key16, &gcm_state }, .{ .burn = false });
    _ = try P.run("Keyed(ChaCha20Poly1305).initInto", kdChachaInit, .{&key32}, &.{&key32}, .{ .burn = false });
}

// ── the run-time suite and the keyed header-protection key ─────────────────

/// `HeaderKey.mask` for AES burns 256 octets, less than the default probe
/// takes for a burn.
const Pmask = sp.Probe(.{ .window = 64 * 1024, .min_burn = 256 });

var secret48: [48]u8 = undefined;
var ratchet: [48]u8 = undefined;
var rt_keys: suite.Keys = undefined;
var rt_next: suite.PacketKey = undefined;
var hk: headerprot.HeaderKey = undefined;

fn rtInit(s: suite.Suite, sec: []const u8) void {
    rt_keys.initInto(s, .v1, sec) catch unreachable; // the probe passes the suite's length
}
fn rtNext(s: suite.Suite, sec: []u8) void {
    rt_next.initNext(s, .v1, sec) catch unreachable; // the probe passes the suite's length
}
fn rtSeal(p: []const u8, o: []u8) !usize {
    return rt_keys.packet.seal(7, &hdr, p, o);
}
fn rtOpen(c: []const u8, o: []u8) !usize {
    return rt_keys.packet.open(7, &hdr, c, o);
}
fn rtMask(s: *const [16]u8) void {
    mask_out = rt_keys.header.mask(s);
}
fn hkAes(k: []const u8) void {
    hk.initAes(k) catch unreachable; // the probe passes 16 or 32 octets
}
fn hkChacha(k: []const u8) void {
    hk.initChaCha20(k) catch unreachable; // the probe passes 32 octets
}

test "STACKPROBE: HeaderKey init leaves no key or schedule on the dead stack" {
    try sp.skipUnlessOptimized();
    fill();
    defer hk.wipe();
    hkAes(&key16);
    const image16 = std.mem.toBytes(hk);
    _ = try P.run("HeaderKey.initAes 128", hkAes, .{@as([]const u8, &key16)}, &.{ &key16, &image16 }, .{});
    hkAes(&key32);
    const image32 = std.mem.toBytes(hk);
    _ = try P.run("HeaderKey.initAes 256", hkAes, .{@as([]const u8, &key32)}, &.{ &key32, &image32 }, .{});
    _ = try Pmask.run("HeaderKey.initChaCha20", hkChacha, .{@as([]const u8, &key32)}, &.{&key32}, .{});
}

test "STACKPROBE: Keys, PacketKey and HeaderKey.mask leave no secret on the dead stack, every suite" {
    try sp.skipUnlessOptimized();
    fill();
    std.crypto.hash.sha2.Sha384.hash("quic-crypto probe secret, SHA-384", &secret48, .{});
    defer rt_keys.wipe();
    defer rt_next.wipe();
    inline for (comptime std.enums.values(suite.Suite)) |s| {
        const sec = secret48[0..comptime s.secretLength()];
        const name = @tagName(s);
        // Everything derived from the secret is a needle: key, hp, the
        // expanded schedules, the next secret and its key.
        rtInit(s, sec);
        const image = std.mem.toBytes(rt_keys);
        const key_length = if (s == .aes_128_gcm_sha256) 16 else 32;
        const H = if (s == .aes_256_gcm_sha384) std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384) else Hkdf;
        const key = std.crypto.tls.hkdfExpandLabel(H, sec.*, "quic key", "", key_length);
        const hp = std.crypto.tls.hkdfExpandLabel(H, sec.*, "quic hp", "", key_length);
        _ = try P.run("Keys.initInto " ++ name, rtInit, .{ s, @as([]const u8, sec) }, &.{ sec, &image, &key, &hp }, .{});

        ratchet = secret48;
        rtNext(s, ratchet[0..sec.len]);
        const next_secret = ratchet;
        const next_image = std.mem.toBytes(rt_next);
        // The probe calls more than once and each call steps the ratchet; the
        // needles are those of the first step.
        ratchet = secret48;
        _ = try P.run("PacketKey.initNext " ++ name, rtNext, .{ s, @as([]u8, ratchet[0..sec.len]) }, &.{ sec, next_secret[0..sec.len], &next_image }, .{});

        _ = try P.run("PacketKey.seal " ++ name, rtSeal, .{ &pt, &ct }, &.{ &key, &image }, .{});
        const n = try rtSeal(&pt, &ct);
        _ = try P.run("PacketKey.open " ++ name, rtOpen, .{ ct[0..n], &back }, &.{ &key, &image }, .{});
        _ = try Pmask.run("HeaderKey.mask " ++ name, rtMask, .{&sample}, &.{ &hp, &image }, .{});
    }
}

/// An AEAD that leaves its key in a frame between `burn.keyed_burn` and `burn.packet_burn` deep, and
/// does nothing else.
const Deep = struct {
    pub const key_length = 32;
    pub const nonce_length = 12;
    pub const tag_length = 16;
    const depth = burn.keyed_burn + (burn.packet_burn -| burn.keyed_burn) / 3;

    noinline fn leave(key: *const [32]u8) void {
        var frame: [depth / 32][32]u8 = undefined;
        for (&frame) |*x| x.* = key.*;
        std.mem.doNotOptimizeAway(&frame);
    }
    pub fn encrypt(_: []u8, tag: *[16]u8, _: []const u8, _: []const u8, _: [12]u8, key: [32]u8) void {
        tag.* = @splat(0);
        leave(&key);
    }
    pub fn decrypt(_: []u8, _: []const u8, _: [16]u8, _: []const u8, _: [12]u8, key: [32]u8) error{AuthenticationFailed}!void {
        leave(&key);
    }
};
var kd_deep: protection.Protection(Deep).Keyed = undefined;
fn deepSeal(p: []const u8, o: []u8) !usize {
    return kd_deep.seal(7, &hdr, p, o);
}
fn deepOpen(c: []const u8, o: []u8) !usize {
    return kd_deep.open(7, &hdr, c, o);
}

test "STACKPROBE: Keyed over an AEAD that was not measured clears packet_burn" {
    try sp.skipUnlessOptimized();
    if (burn.packet_burn <= burn.keyed_burn) return error.SkipZigTest;
    fill();
    protection.Protection(Deep).Keyed.initInto(&kd_deep, &key32, iv);
    defer kd_deep.wipe();
    _ = try P.run("Keyed(Deep).seal", deepSeal, .{ &pt, &ct }, &.{&key32}, .{});
    _ = try P.run("Keyed(Deep).open", deepOpen, .{ &ct, &back }, &.{&key32}, .{});
}
