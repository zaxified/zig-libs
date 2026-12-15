// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) of the key-management and content
//! encryption primitives the older probes do not call: `alg.dirCek`,
//! `alg.rsaOaepWrap` / `rsaOaepUnwrap`, `alg.gcmkwWrap` / `gcmkwUnwrap`,
//! `enc.encrypt` / `enc.decrypt` (AES-GCM and AES-CBC-HMAC) and
//! `enc.cbc_hmac.encrypt` / `decrypt`. Residue below each burn; needles: the
//! CEK, the KEK, the RSA primes, the plaintext. ReleaseFast/ReleaseSmall only.
//! Coverage sweep 2026-11-26.

const std = @import("std");
const hexLit = @import("testkit").hex.literal;
const jwe = @import("root.zig");
const rsa = @import("rsa");
const sp = @import("testkit").stackprobe;

const alg = jwe.alg;
const enc = jwe.enc;
const P = sp.Probe(.{ .window = 512 * 1024, .max_windows = 1 << 17 });

// rsa's own 2048-bit KAT key (public in this repository).
const kat_p = hexLit("cd91a6496cfb79576c073ddea09edc423deebdaa3b103017d00572ebb61b1a05b9e7340239fd8019790b76ec74233842f786d620f80362ca455e6c0b26859db9e5c50d71c551759ffd2ef2facc98c10d6c2e8e0662a5d25a0d847c4fc54a062fc4bb75c552ae1cdef197916cd81c4dd102f314a8a4eb8c73c5c6b3e85c40a11d");
const kat_q = hexLit("c9c4dbb594569066caaaadbf5be98990357e0ea3d3619601b2155bac8ed96b28d6eec9578163dd3b08e0132a0f91a99c98a139b3e7b016f7e83dfe6e18d97b4448dccab617a3ac3aa6aa1359c3f5396473f4b0b20038252ae1d77e8cdf1fce2a9f4ea3208269f79d516e7b9a22e2fe4b4dad87621173348f896e2303cae5b59f");
const kat_e = [_]u8{ 0x01, 0x00, 0x01 };

var sk: rsa.SecretKey = undefined;
var cek: [64]u8 = undefined;
var kek: [32]u8 = undefined;
var shared: [32]u8 = undefined;
var cek_out: [64]u8 = undefined;
var wrapped: [512]u8 = undefined;
var wrapped_len: usize = 0;
var tag: [16]u8 = undefined;
var tag64: [32]u8 = undefined;
var pt: [48]u8 = undefined;
var ct: [64]u8 = undefined;
var pt_out: [64]u8 = undefined;
var ct_len: usize = 0;
var prng: std.Random.DefaultPrng = .init(5);
const iv12 = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
const iv16 = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

fn oaepWrapW(pk: rsa.PublicKey, out: []u8) !void {
    _ = try alg.rsaOaepWrap(pk, .sha256, .{ .csprng = prng.random() }, cek[0..32], out);
}
fn oaepUnwrapW(k: *const rsa.SecretKey, out: []u8) !void {
    _ = try alg.rsaOaepUnwrap(k, .sha256, wrapped[0..wrapped_len], out);
}
fn gcmkwWrapW(out: []u8, t: *[16]u8) !void {
    _ = try alg.gcmkwWrap(&kek, iv12, cek[0..32], out, t);
}
fn gcmkwUnwrapW(out: []u8) !void {
    _ = try alg.gcmkwUnwrap(&kek, iv12, tag, wrapped[0..32], out);
}
fn encGcmW(out: []u8, t: []u8) !void {
    _ = try enc.encrypt(.A256GCM, cek[0..32], &iv12, "aad", &pt, out, t);
}
fn decGcmW(out: []u8) !void {
    _ = try enc.decrypt(.A256GCM, cek[0..32], &iv12, "aad", ct[0..pt.len], &tag, out);
}
fn encCbcW(out: []u8, t: []u8) !void {
    _ = try enc.encrypt(.@"A128CBC-HS256", cek[0..32], &iv16, "aad", &pt, out, t);
}
fn decCbcW(out: []u8) !void {
    _ = try enc.decrypt(.@"A128CBC-HS256", cek[0..32], &iv16, "aad", ct[0..ct_len], tag64[0..16], out);
}
fn cbcEncW(out: []u8, t: []u8) !void {
    _ = try enc.cbc_hmac.encrypt(.@"A256CBC-HS512", cek[0..64], &iv16, "aad", &pt, out, t);
}
fn cbcDecW(out: []u8) !void {
    _ = try enc.cbc_hmac.decrypt(.@"A256CBC-HS512", cek[0..64], &iv16, "aad", ct[0..ct_len], tag64[0..32], out);
}

test "STACKPROBE: jwe key-management and content-encryption primitives leave no key or plaintext on the dead stack" {
    try sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha512.hash("jwe probe3 cek", &cek, .{});
    std.crypto.hash.sha2.Sha256.hash("jwe probe3 kek", &kek, .{});
    std.crypto.hash.sha2.Sha256.hash("jwe probe3 shared", &shared, .{});
    var ph: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("jwe probe3 plaintext", &ph, .{});
    pt = ph[0..48].*;
    try rsa.SecretKey.fromPrimes(&sk, &kat_p, &kat_q, &kat_e);
    defer sk.deinit();
    const pk = sk.publicKey();
    var p_le = kat_p;
    std.mem.reverse(u8, &p_le);
    var q_le = kat_q;
    std.mem.reverse(u8, &q_le);

    // `dirCek` is a length check and a copy (no burn by design): the needles are the check.
    _ = try P.run("alg.dirCek", alg.dirCek, .{ @as([]const u8, &shared), 32, @as([]u8, &cek_out) }, &.{ &shared, cek_out[0..32] }, .{ .burn = false });

    _ = try P.run("alg.rsaOaepWrap", oaepWrapW, .{ pk, @as([]u8, &wrapped) }, &.{cek[0..32]}, .{});
    wrapped_len = (try alg.rsaOaepWrap(pk, .sha256, .{ .csprng = prng.random() }, cek[0..32], &wrapped)).len;
    _ = try P.run("alg.rsaOaepUnwrap", oaepUnwrapW, .{ &sk, @as([]u8, &cek_out) }, &.{ cek[0..32], &kat_p, &kat_q, &p_le, &q_le }, .{});

    _ = try P.run("alg.gcmkwWrap", gcmkwWrapW, .{ @as([]u8, &wrapped), &tag }, &.{ cek[0..32], &kek }, .{});
    _ = try alg.gcmkwWrap(&kek, iv12, cek[0..32], &wrapped, &tag);
    _ = try P.run("alg.gcmkwUnwrap", gcmkwUnwrapW, .{@as([]u8, &cek_out)}, &.{ cek[0..32], &kek }, .{});

    _ = try P.run("enc.encrypt A256GCM", encGcmW, .{ @as([]u8, &ct), @as([]u8, &tag) }, &.{ cek[0..32], &pt }, .{});
    _ = try enc.encrypt(.A256GCM, cek[0..32], &iv12, "aad", &pt, &ct, &tag);
    _ = try P.run("enc.decrypt A256GCM", decGcmW, .{@as([]u8, &pt_out)}, &.{ cek[0..32], &pt }, .{});

    _ = try P.run("enc.encrypt A128CBC-HS256", encCbcW, .{ @as([]u8, &ct), tag64[0..16] }, &.{ cek[0..32], &pt }, .{});
    ct_len = try enc.encrypt(.@"A128CBC-HS256", cek[0..32], &iv16, "aad", &pt, &ct, tag64[0..16]);
    _ = try P.run("enc.decrypt A128CBC-HS256", decCbcW, .{@as([]u8, &pt_out)}, &.{ cek[0..32], &pt }, .{});

    _ = try P.run("enc.cbc_hmac.encrypt A256CBC-HS512", cbcEncW, .{ @as([]u8, &ct), tag64[0..32] }, &.{ &cek, &pt }, .{});
    ct_len = try enc.cbc_hmac.encrypt(.@"A256CBC-HS512", &cek, &iv16, "aad", &pt, &ct, tag64[0..32]);
    _ = try P.run("enc.cbc_hmac.decrypt A256CBC-HS512", cbcDecW, .{@as([]u8, &pt_out)}, &.{ &cek, &pt }, .{});
}

// ── JSON / compact entry points that draw or unwrap a CEK (2026-12-15) ─────────────
// `encryptJsonRecipients` had no burn of its own: the shared CEK stayed 2887 B below the
// call in ReleaseFast (mutation campaign, mutant "cek_buf wipe"). The CEK is the first
// draw of a seeded generator, so a second generator with the same seed gives the needle.
//
// Generator trap (measured 2026-12-15, a first version reported a false leak): the probed function must
// NOT seed the generator itself. `DefaultCsprng.init` builds its first ChaCha block on the caller's stack,
// and that block is the CEK, so a re-seed inside the probed function plants the needle at ~600 B depth in
// every entry point (a control that only re-seeds shows it). Hence the state is copied global-to-global
// (`json_gen = json_gen0`), which leaves no temporary on the stack.

const page = std.heap.page_allocator; // global-alloc-ok: the probed entry points run on the probe worker; testing.allocator is not usable there and the heap is not what the probe measures
const kek_a: [16]u8 = .{ 0x11, 0x92, 0x23, 0xb4, 0x45, 0xd6, 0x67, 0xf8, 0x09, 0x9a, 0x2b, 0xbc, 0x4d, 0xde, 0x6f, 0xe0 };
const kek_b: [16]u8 = .{ 0x71, 0x02, 0x93, 0x24, 0xb5, 0x46, 0xd7, 0x68, 0xf9, 0x0a, 0x9b, 0x2c, 0xbd, 0x4e, 0xdf, 0x60 };
var json_cek: [16]u8 = undefined;
var json_doc: []u8 = &.{};
var json_compact: []u8 = &.{};

const json_seed: [32]u8 = .{ 0x5a, 0x13, 0xc7, 0x88, 0x21, 0xfe, 0x40, 0x9d, 0x6b, 0x02, 0xb3, 0x7e, 0x15, 0xa8, 0xd4, 0x39, 0xe6, 0x50, 0x0c, 0x97, 0x2f, 0xc1, 0x74, 0x8a, 0x3d, 0xf2, 0x66, 0x1b, 0xb9, 0x04, 0xcd, 0x72 };
var json_gen0: std.Random.DefaultCsprng = undefined;
var json_gen: std.Random.DefaultCsprng = undefined;
/// The same generator state at every call (a global-to-global copy, no key schedule on the stack).
fn jsonEntropy() jwe.Entropy {
    json_gen = json_gen0;
    return .{ .fixed_for_test = json_gen.random() };
}
fn recipientsW(form: jwe.JsonForm) !void {
    const recipients = [_]jwe.JsonRecipient{
        .{ .key_alg = .A128KW, .key = .{ .symmetric = &kek_a } },
        .{ .key_alg = .A128KW, .key = .{ .symmetric = &kek_b } },
    };
    const one = [_]jwe.JsonRecipient{recipients[0]};
    const d = try jwe.encryptJsonRecipients(page, form, .A128GCM, if (form == .general) &recipients else &one, "plain", jsonEntropy(), .{});
    page.free(d);
}
fn encryptJsonW() !void {
    const d = try jwe.encryptJson(page, .flattened, .A128KW, .A128GCM, .{ .symmetric = &kek_a }, "plain", jsonEntropy(), .{});
    page.free(d);
}
fn encryptCompactW() !void {
    const d = try jwe.encryptCompact(page, .A128KW, .A128GCM, .{ .symmetric = &kek_a }, "plain", "", jsonEntropy(), .{});
    page.free(d);
}
fn decryptCompactW() !void {
    const d = try jwe.decryptCompact(page, .{ .symmetric = &kek_a }, json_compact, .{});
    page.free(d);
}
fn decryptJsonW() !void {
    const d = try jwe.decryptJson(page, .{ .symmetric = &kek_a }, json_doc, .{});
    page.free(d);
}

fn controlEntropyW() !void {
    const e = jsonEntropy();
    std.mem.doNotOptimizeAway(&e);
}
fn controlNothingW() !void {}

test "STACKPROBE: jwe encrypt / decrypt entry points leave no CEK on the dead stack" {
    try sp.skipUnlessOptimized();
    // The CEK of every call below: the first 16 octets of the seeded generator (RFC 7516 §5.1 step 2: random CEK).
    json_gen0 = std.Random.DefaultCsprng.init(json_seed);
    var g = json_gen0;
    g.random().bytes(&json_cek);

    json_compact = try jwe.encryptCompact(page, .A128KW, .A128GCM, .{ .symmetric = &kek_a }, "plain", "", jsonEntropy(), .{});
    defer page.free(json_compact);
    json_doc = try jwe.encryptJson(page, .flattened, .A128KW, .A128GCM, .{ .symmetric = &kek_a }, "plain", jsonEntropy(), .{});
    defer page.free(json_doc);

    const needles: []const []const u8 = &.{ &json_cek, &kek_a, &kek_b };
    var bad: usize = 0;
    if (P.run("CONTROL entropy only", controlEntropyW, .{}, needles, .{ .burn = false })) |_| {} else |_| bad += 100;
    if (P.run("CONTROL nothing", controlNothingW, .{}, needles, .{ .burn = false })) |_| {} else |_| bad += 100;
    if (P.run("encryptJsonRecipients general, two A128KW recipients", recipientsW, .{jwe.JsonForm.general}, needles, .{})) |_| {} else |_| bad += 1;
    if (P.run("encryptJsonRecipients flattened, one A128KW recipient", recipientsW, .{jwe.JsonForm.flattened}, needles, .{})) |_| {} else |_| bad += 1;
    if (P.run("encryptJson flattened A128KW", encryptJsonW, .{}, needles, .{})) |_| {} else |_| bad += 1;
    if (P.run("encryptCompact A128KW", encryptCompactW, .{}, needles, .{})) |_| {} else |_| bad += 1;
    if (P.run("decryptCompact A128KW", decryptCompactW, .{}, needles, .{})) |_| {} else |_| bad += 1;
    if (P.run("decryptJson A128KW", decryptJsonW, .{}, needles, .{})) |_| {} else |_| bad += 1;
    try std.testing.expectEqual(@as(usize, 0), bad);
}
