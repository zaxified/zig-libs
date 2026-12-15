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
