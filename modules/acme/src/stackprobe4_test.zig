// SPDX-License-Identifier: MIT

//! Dead-stack probes (`testkit.stackprobe`) for the ML-DSA certificate-key
//! entry points, whose burns (`burn.mldsa_key_burn`, `burn.mldsa_sign_burn`)
//! were borrowed from `jwt` until this file measured them in this module
//! (2026-12-05): `MlDsaKeyPair.publicKey`, `x509.csrDer`,
//! `x509.generateMlDsaKeyPair`, `x509.mlDsaPrivateKeyFromPem` and
//! `Manager.checkPair` over ML-DSA-44/65/87. The window (3 MiB) is larger than
//! the deepest burn (1600 KiB). ReleaseFast / ReleaseSmall only.

const std = @import("std");
const x509 = @import("x509.zig");
const Manager = @import("Manager.zig");
const jws = @import("jws.zig");
const mldsa = @import("mldsa.zig");
const burn = @import("burn.zig");
const signing_ca = @import("signing_ca_test.zig");
const keycodec = @import("keycodec");
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{ .window = 3 * 1024 * 1024, .repeats = 1, .verbose = false });

var heap_buf: [1024 * 1024]u8 = undefined;
var heap_fba: std.heap.FixedBufferAllocator = undefined;
var kp: x509.MlDsaKeyPair = undefined;
var pk_buf: [x509.MlDsaKeyPair.max_public_len]u8 = undefined;

const domains: []const []const u8 = &.{"a.example"};

var cur_seed: [32]u8 = undefined;
var fake_vtable: std.Io.VTable = undefined;

fn fakeRandomSecure(_: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
    @memcpy(buffer, cur_seed[0..buffer.len]);
}

fn fakeSwapCancelProtection(_: ?*anyopaque, _: std.Io.CancelProtection) std.Io.CancelProtection {
    return .unblocked;
}

fn fakeIo() std.Io {
    fake_vtable = std.Io.failing.vtable.*;
    fake_vtable.randomSecure = fakeRandomSecure;
    fake_vtable.swapCancelProtection = fakeSwapCancelProtection;
    return .{ .userdata = null, .vtable = &fake_vtable };
}

fn publicKeyP(k: *const x509.MlDsaKeyPair, out: *[x509.MlDsaKeyPair.max_public_len]u8) usize {
    return k.publicKey(out).len;
}

fn csrP(gpa: std.mem.Allocator, k: *const x509.MlDsaKeyPair, names: []const []const u8) x509.CsrError![]u8 {
    return x509.csrDer(gpa, k, names);
}

fn fromPemP(out: *x509.MlDsaKeyPair, text: []const u8) x509.KeyPemError!void {
    return x509.mlDsaPrivateKeyFromPem(out, text);
}

const CheckRet = @typeInfo(@TypeOf(Manager.checkPair)).@"fn".return_type.?;

fn checkPairP(a: std.mem.Allocator, chain: []const u8, key: []const u8, anchors: []const []const u8) CheckRet {
    return Manager.checkPair(a, domains, chain, key, 1768000000, anchors);
}

test "STACKPROBE: ML-DSA certificate-key entry points leave no seed residue" {
    try sp.skipUnlessOptimized();
    const io = fakeIo();
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }) |set| {
        const name = @tagName(set);
        std.crypto.hash.sha2.Sha256.hash("acme probe4 seed " ++ name, &cur_seed, .{});
        kp = .{ .set = set, .seed = cur_seed };
        const secrets = &[_][]const u8{&cur_seed};

        _ = try P.run("MlDsaKeyPair.publicKey " ++ name, publicKeyP, .{ &kp, &pk_buf }, secrets, .{});

        heap_fba = .init(&heap_buf);
        const gpa = heap_fba.allocator();
        _ = try P.run("x509.csrDer " ++ name, csrP, .{ gpa, &kp, domains }, secrets, .{});

        var minted: x509.MlDsaKeyPair = undefined;
        _ = try P.run("x509.generateMlDsaKeyPair " ++ name, x509.generateMlDsaKeyPair, .{ &minted, set, io }, secrets, .{});

        // PEM reading: the key text is the input, the seed is derived from it.
        heap_fba = .init(&heap_buf);
        const pem = try x509.mlDsaPrivateKeyToPem(gpa, &kp);
        var loaded: x509.MlDsaKeyPair = undefined;
        _ = try P.run("x509.mlDsaPrivateKeyFromPem " ++ name, fromPemP, .{ &loaded, pem }, secrets, .{});

        // checkPair sits above every burn: needles only.
        var ca = try signing_ca.SigningCa.init(gpa, 7, 1735689600, 2051222400);
        const csr = try x509.csrDer(gpa, &kp, domains);
        const chain = try ca.issue(gpa, csr, 1767225600, 1769817600);
        const anchors: []const []const u8 = &.{ca.ca_der};
        _ = try P.run("Manager.checkPair " ++ name, checkPairP, .{ gpa, chain, pem, anchors }, secrets, .{ .burn = false, .residue = false });
    }
}

test "STACKPROBE: ML-DSA both-form PEM (seed + expanded key) leaves no residue" {
    try sp.skipUnlessOptimized();
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }) |set| {
        const name = @tagName(set);
        std.crypto.hash.sha2.Sha256.hash("acme probe4 both " ++ name, &cur_seed, .{});
        const keys = set.Impl().newKeyFromSeed(&cur_seed);
        var sk = keys.sk.toBytes();
        // OpenSSL's `both` form: the reader also derives the expanded key
        // from the seed and compares (`bothMatches`), the deepest frames of
        // the three forms.
        var buf: [keycodec.max_private_der_len * 2]u8 = undefined;
        const pem = try keycodec.writePrivateKeyPem(&buf, .{
            .algorithm = switch (set) {
                .ml_dsa_44 => .ml_dsa_44,
                .ml_dsa_65 => .ml_dsa_65,
                .ml_dsa_87 => .ml_dsa_87,
            },
            .encoding = .pkcs8,
            .secret = &cur_seed,
            .expanded = &sk,
            .pq_form = .both,
        });
        const secrets = &[_][]const u8{ &cur_seed, &sk };
        var loaded: x509.MlDsaKeyPair = undefined;
        _ = try P.run("x509.mlDsaPrivateKeyFromPem both " ++ name, fromPemP, .{ &loaded, pem }, secrets, .{});
        try std.testing.expectEqualSlices(u8, &cur_seed, &loaded.seed);
    }
}

// ── the account key: where its work runs, and how deep it goes ──────────────

/// How far a call of `f` reaches down the stack, whatever it leaves there.
fn depthOf(comptime label: []const u8, comptime f: anytype, args: std.meta.ArgsTuple(@TypeOf(f))) !usize {
    const r = try P.run(label, f, args, &.{}, .{ .burn = false, .residue = false });
    if (r.dirty_depth == 0) return error.ProbeSawNothing;
    return r.dirty_depth;
}

fn jwsSignP(gpa: std.mem.Allocator, key: *const jws.AnyKeyPair) jws.SignError![]u8 {
    return jws.sign(gpa, key, "{\"a\":1}", .{ .nonce = "nonce-1", .url = "https://ca.example/acme/order", .kid = "https://ca.example/acct/1" });
}

fn jwsSignSeedP(gpa: std.mem.Allocator, key: *const x509.MlDsaKeyPair) jws.SignError![]u8 {
    return jws.sign(gpa, key, "{\"a\":1}", .{ .nonce = "nonce-1", .url = "https://ca.example/acme/order" });
}

var any_key: jws.AnyKeyPair = undefined;
var sig_buf: [x509.MlDsaKeyPair.max_signature_len]u8 = undefined;
var expanded_buf: [8192]u8 = undefined;

test "STACKPROBE: ML-DSA depth without the burn fits the burn and the own thread's stack" {
    try sp.skipUnlessOptimized();
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }) |set| {
        const name = @tagName(set);
        std.crypto.hash.sha2.Sha256.hash("acme probe4 depth " ++ name, &cur_seed, .{});
        const Impl = set.Impl();
        const sk_len = Impl.SecretKey.encoded_length;
        expanded_buf[0..sk_len].* = Impl.newKeyFromSeed(&cur_seed).sk.toBytes();
        const Ops = mldsa.Ops(set);
        const key = @max(
            try depthOf("publicKey " ++ name, Ops.publicKey, .{ &cur_seed, pk_buf[0..Impl.PublicKey.encoded_length] }),
            try depthOf("bothMatches " ++ name, Ops.bothMatches, .{ &cur_seed, expanded_buf[0..sk_len] }),
        );
        const sign = try depthOf("sign " ++ name, Ops.sign, .{ &cur_seed, "message", sig_buf[0..Impl.Signature.encoded_length] });
        // ReleaseFast 2026-12-25, key / sign: 263583 / 225279 B (44),
        // 363071 / 366959 B (65), 592735 / 599471 B (87).
        const key_burn = @field(burn.mldsa_key_burn, name);
        const sign_burn = @field(burn.mldsa_sign_burn, name);
        const stack = mldsa.stackSize(set);
        errdefer std.debug.print("{s} ({t}): key {d} B of burn {d}, sign {d} B of burn {d}, thread stack {d}\n", .{ name, @import("builtin").mode, key, key_burn, sign, sign_burn, stack });
        try std.testing.expect(key <= key_burn and sign <= sign_burn);
        try std.testing.expect(@max(key_burn, sign_burn) + 1024 * 1024 <= stack);
    }
}

test "STACKPROBE: signing with an ML-DSA account key leaves no seed residue, on its own thread's stack or the caller's" {
    try sp.skipUnlessOptimized();
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }) |set| {
        const name = @tagName(set);
        std.crypto.hash.sha2.Sha256.hash("acme probe4 account " ++ name, &cur_seed, .{});
        const secrets = &[_][]const u8{&cur_seed};
        // What runs on the thread, called here so that the probe sees its stack.
        const Own = struct {
            fn public(seed: *const [mldsa.seed_len]u8, out: *[mldsa.publicLen(set)]u8) void {
                mldsa.publicBurned(set, seed, out);
            }
            fn sign(seed: *const [mldsa.seed_len]u8, msg: []const u8, out: *[mldsa.signatureLen(set)]u8) error{SigningFailed}!void {
                return mldsa.signBurned(set, seed, msg, out);
            }
        };
        _ = try P.run("mldsa.publicBurned " ++ name, Own.public, .{ &cur_seed, pk_buf[0..mldsa.publicLen(set)] }, secrets, .{});
        _ = try P.run("mldsa.signBurned " ++ name, Own.sign, .{ &cur_seed, "message", sig_buf[0..mldsa.signatureLen(set)] }, secrets, .{});

        // The caller's side: no seed, and none of the depth.
        kp = .{ .set = set, .seed = cur_seed };
        try jws.anyFromMlDsa(&any_key, &kp);
        heap_fba = .init(&heap_buf);
        const gpa = heap_fba.allocator();
        // ReleaseFast 2026-12-25: 33023 and 35935 B, the same for the three sets.
        const a = try P.run("jws.sign " ++ name, jwsSignP, .{ gpa, &any_key }, secrets, .{ .burn = false, .residue = false });
        const b = try P.run("jws.sign seed form " ++ name, jwsSignSeedP, .{ gpa, &kp }, secrets, .{ .burn = false, .residue = false });
        try std.testing.expect(@max(a.dirty_depth, b.dirty_depth) <= 128 * 1024);
    }
}
