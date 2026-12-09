// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) of the KEM-facing entry points
//! under the post-quantum suites (draft-ietf-mls-pq-ciphersuites-08,
//! `suite.pq_supported`). `burn.kem_burn` and `burn.group_burn` were sized
//! on the DHKEM suites (2026-10-09); ML-KEM and the hybrids reach deeper,
//! so this measures them under the same residue rule: the external key pair
//! (§8), both halves of the external init (§8.3), `DecryptWithLabel` /
//! `EncryptWithLabel` (§5.1.3) and a whole `Group.fromWelcome`. The
//! private keys (the KEM seeds), the plaintext and the derived secrets are
//! the needles, and so is the whole expanded key pair (`PqKem.KeyPair.inner`,
//! review R2). ReleaseFast/ReleaseSmall only. 2026-12-09.

const std = @import("std");
const mls = @import("root.zig");
const sp = @import("testkit").stackprobe;
const crypto = mls.crypto;
const ks = mls.keyschedule;
const suite = mls.suite;
const keypackage = mls.keypackage;
const framing = mls.framing;
const gpa = std.heap.page_allocator; // global-alloc-ok: heap buffers are not on the stack under measurement; page_allocator keeps the probe's allocations out of the leak check's bookkeeping frames

const P = sp.Probe(.{ .window = 512 * 1024, .max_windows = 1 << 18 });

/// The smallest and the largest of each KEM family.
const probed = .{
    suite.Mls128XWingAes128GcmSha256Ed25519,
    suite.Mls128MlKem768P256Aes128GcmSha256P256,
    suite.Mls192MlKem1024P384Aes256GcmSha384P384,
    suite.Mls192MlKem1024Aes256GcmSha384P384,
    // The ML-DSA suites: fromWelcome verifies ML-DSA signatures, whose
    // frames reach below `group_burn` (`suite.MlDsa.verify_burn`).
    suite.Mls128XWingChaCha20Poly1305Sha384MlDsa44,
    suite.Mls256MlKem1024Aes256GcmSha384MlDsa87,
};

fn Fixture(comptime S: type) type {
    return struct {
        var secret: [S.Nh]u8 = undefined;
        var ext_kp: S.Kem.KeyPair = undefined;
        var ei: ks.ExternalInit(S) = undefined;
        var out: [S.Nh]u8 = undefined;
        var pt: [48]u8 = undefined;
        var ct: [48 + S.Aead.tag_length]u8 = undefined;
        var dec: [48]u8 = undefined;
        var enc: S.Kem.EncappedKey = undefined;
        var io: std.Io = undefined;
        var welcome_params: mls.group.Group(S).WelcomeParams = undefined;
        var init_priv: [S.Kem.Nsk]u8 = undefined;
        var enc_priv: [S.Kem.Nsk]u8 = undefined;
        var joined: mls.group.Group(S) = undefined;

        fn extKpW(s: *const [S.Nh]u8, o: *S.Kem.KeyPair) void {
            ks.externalKeyPair(S, s, o);
        }
        fn extSendW(pk: *const S.Kem.PublicKey, o: *ks.ExternalInit(S)) !void {
            return ks.externalInitSender(S, pk.*, io, o);
        }
        fn extRecvW(kp: *const S.Kem.KeyPair, o: *[S.Nh]u8) !void {
            return ks.externalInitReceiver(S, ei.kem_output, kp, o);
        }
        fn decW(kp: *const S.Kem.KeyPair) !void {
            return crypto.DecryptWithLabel(S, enc, kp, "probe label", "probe ctx", &ct, &dec);
        }
        fn encW(pk: *const S.Kem.PublicKey) !void {
            var c: [48 + S.Aead.tag_length]u8 = undefined;
            _ = try crypto.EncryptWithLabel(S, pk.*, io, "probe label", "probe ctx", &pt, &c);
        }
        fn welcomeW(p: *const mls.group.Group(S).WelcomeParams) !void {
            // The previous run's group is leaked on purpose (page allocator,
            // short-lived process): freeing would wipe into the region.
            return mls.group.Group(S).fromWelcome(gpa, p.*, &joined);
        }

        fn client(name: []const u8, seed: u8, sig: *S.Sig.KeyPair, ip: *[S.Kem.Nsk]u8, ep: *[S.Kem.Nsk]u8) !struct { msg: []u8, kp: keypackage.KeyPackage } {
            sig.* = try S.Sig.KeyPair.generateDeterministic(@splat(seed));
            var ikp: S.Kem.KeyPair = undefined;
            S.Kem.deriveKeyPair(&ikp, &@as([S.Kem.Nsk]u8, @splat(seed +% 64)));
            var ekp: S.Kem.KeyPair = undefined;
            S.Kem.deriveKeyPair(&ekp, &@as([S.Kem.Nsk]u8, @splat(seed +% 128)));
            ip.* = ikp.secret_key;
            ep.* = ekp.secret_key;
            const kp = try keypackage.create(S, gpa, .{
                .signature_key_pair = sig,
                .init_key = ikp.public_key,
                .encryption_key = ekp.public_key,
                .credential = .{ .basic = name },
                .capabilities = .{
                    .versions = &.{1},
                    .cipher_suites = &.{@backingInt(S.id)},
                    .extensions = &.{},
                    .proposals = &.{},
                    .credentials = &.{1},
                },
                .lifetime = .{ .not_before = 0, .not_after = std.math.maxInt(u64) },
            });
            const msg: framing.MLSMessage = .{ .key_package = kp };
            return .{ .msg = try msg.encodeAlloc(gpa), .kp = kp };
        }

        fn run(the_io: std.Io) !void {
            io = the_io;
            std.crypto.hash.sha2.Sha256.hash("mls pq probe secret", secret[0..32], .{});
            if (S.Nh > 32) std.crypto.hash.sha2.Sha256.hash("mls pq probe secret 2", secret[S.Nh - 32 ..][0..32], .{});
            std.crypto.hash.sha2.Sha256.hash("mls pq probe pt", pt[0..32], .{});
            @memcpy(pt[32..], pt[0..16]);
            const name = @tagName(S.id);

            _ = try P.run(name ++ " externalKeyPair", extKpW, .{ &secret, &ext_kp }, &.{ &secret, &ext_kp.secret_key, std.mem.asBytes(&ext_kp.inner) }, .{});
            ks.externalKeyPair(S, &secret, &ext_kp);
            _ = try P.run(name ++ " externalInitSender", extSendW, .{ &ext_kp.public_key, &ei }, &.{}, .{});
            try ks.externalInitSender(S, ext_kp.public_key, io, &ei);
            _ = try P.run(name ++ " externalInitReceiver", extRecvW, .{ &ext_kp, &out }, &.{ &ext_kp.secret_key, &ei.init_secret, std.mem.asBytes(&ext_kp.inner) }, .{});
            try std.testing.expectEqualSlices(u8, &ei.init_secret, &out);

            enc = try crypto.EncryptWithLabel(S, ext_kp.public_key, io, "probe label", "probe ctx", &pt, &ct);
            _ = try P.run(name ++ " DecryptWithLabel", decW, .{&ext_kp}, &.{ &ext_kp.secret_key, &pt, std.mem.asBytes(&ext_kp.inner) }, .{});
            try std.testing.expectEqualSlices(u8, &pt, &dec);
            _ = try P.run(name ++ " EncryptWithLabel", encW, .{&ext_kp.public_key}, &.{&pt}, .{});

            // A two-member group; bob's join is the measured call.
            var a_sig: S.Sig.KeyPair = undefined;
            var a_ip: [S.Kem.Nsk]u8 = undefined;
            var a_ep: [S.Kem.Nsk]u8 = undefined;
            const a_cl = try client("alice", 61, &a_sig, &a_ip, &a_ep);
            var b_sig: S.Sig.KeyPair = undefined;
            const b_cl = try client("bob", 62, &b_sig, &init_priv, &enc_priv);
            const G = mls.group.Group(S);
            var a: G = undefined;
            try G.create(gpa, .{ .io = io, .group_id = "pq-probe", .key_package_msg = a_cl.msg, .encryption_priv = &a_ep }, &a);
            const c = try a.createCommit(gpa, .{ .io = io, .signature_key_pair = &a_sig, .proposals = &.{.{ .by_value = .{ .add = b_cl.kp } }} });
            welcome_params = .{ .welcome_msg = c.welcome.?, .key_package_msg = b_cl.msg, .init_priv = &init_priv, .encryption_priv = &enc_priv };
            _ = try P.run(name ++ " Group.fromWelcome", welcomeW, .{&welcome_params}, &.{ &init_priv, &enc_priv }, .{});
        }
    };
}

test "STACKPROBE: PQ suites' KEM entry points and fromWelcome leave no secret below their burns" {
    try sp.skipUnlessOptimized();
    var th: std.Io.Threaded = .init(gpa, .{});
    defer th.deinit();
    inline for (probed) |S| try Fixture(S).run(th.io());
}
