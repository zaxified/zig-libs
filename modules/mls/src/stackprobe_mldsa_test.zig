// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) of the ML-DSA suites
//! (`0x0020`-`0x0022`, `suite.MlDsa`). std's ML-DSA wipes nothing (measured
//! 2026-12-09: keygen leaves more than a whole secret key on the dead stack,
//! every signature the whole rho'), so `suite.MlDsa` runs it one frame down
//! under `keygen_burn`/`sign_burn`/`verify_burn`. This proves those burns
//! reach std's deepest frame: the residue rule over the whole call, and as
//! needles the seed, the secret key's own fields, the signature's mask seed
//! rho' (recomputed here from FIPS 204 Algorithm 7: with the public
//! signature it gives s1) and mu. Probed: keygen through
//! `CipherSuite.signatureKeyPair` (the path the module uses), the adapter's
//! `KeyPair.sign` (deterministic and hedged), `SignWithLabel` (§5.1.2, under
//! the module's `kem_burn` on top), and `Signature.verify`.
//! ReleaseFast/ReleaseSmall only.

const std = @import("std");
const mls = @import("root.zig");
const sp = @import("testkit").stackprobe;
const suite = mls.suite;
const crypto = mls.crypto;
const gpa = std.heap.page_allocator; // global-alloc-ok: the key pairs are heap values so no copy sits on the probe's stack

/// Deeper than the largest burn (ML-DSA-87 keygen, 1 MiB).
const P = sp.Probe(.{ .window = 1536 * 1024, .max_windows = 1 << 18 });

const probed = .{
    suite.Mls128XWingChaCha20Poly1305Sha384MlDsa44,
    suite.Mls192MlKem768Aes256GcmSha384MlDsa65,
    suite.Mls256MlKem1024Aes256GcmSha384MlDsa87,
};

fn shake(comptime n: usize, parts: []const []const u8) [n]u8 {
    var h = std.crypto.hash.sha3.Shake256.init(.{});
    for (parts) |p| h.update(p);
    var out: [n]u8 = undefined;
    h.squeeze(&out);
    return out;
}

fn Fixture(comptime S: type) type {
    return struct {
        const msg = "mls ml-dsa probe message";
        var seed: [32]u8 = undefined;
        var sig: S.Sig.Signature = undefined;
        var ok: bool = false;

        fn keygenW(s: *const [32]u8, o: *S.Sig.KeyPair) !void {
            return S.signatureKeyPair(s, o);
        }
        fn signW(kp: *const S.Sig.KeyPair, noise: ?*const [32]u8) void {
            sig = kp.sign(msg, if (noise) |n| n.* else null) catch unreachable;
        }
        fn signLabelW(kp: *const S.Sig.KeyPair) !void {
            sig = try crypto.SignWithLabel(S, kp, "probe label", "probe content");
        }
        fn verifyW(pk: *const S.Sig.PublicKey) void {
            ok = if (sig.verify(msg, pk.*)) true else |_| false;
        }

        fn run() !void {
            const name = @tagName(S.id);
            std.crypto.hash.sha2.Sha256.hash("mls ml-dsa probe seed", &seed, .{});
            const kp = try gpa.create(S.Sig.KeyPair);
            defer gpa.destroy(kp);
            const sk = &kp.secret_key;

            // Keygen. The pair is the output: every secret field is a needle.
            _ = try P.run(name ++ " signatureKeyPair (keygen)", keygenW, .{ &seed, kp }, &.{
                &seed,                       &sk.key,
                std.mem.asBytes(&sk.s1),     std.mem.asBytes(&sk.s2),
                std.mem.asBytes(&sk.t0),     std.mem.asBytes(&sk.s1_hat),
                std.mem.asBytes(&sk.s2_hat), std.mem.asBytes(&sk.t0_hat),
            }, .{});

            // FIPS 204 Algorithm 7 for the empty context: mu = H(tr || 0 || 0
            // || M), rho' = H(K || rnd || mu).
            const mu = shake(64, &.{ &sk.tr, &.{ 0, 0 }, msg });
            const zero: [32]u8 = @splat(0);
            const rho_det = shake(64, &.{ &sk.key, &zero, &mu });
            var noise: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash("mls ml-dsa probe noise", &noise, .{});
            const rho_hedged = shake(64, &.{ &sk.key, &noise, &mu });
            const key_needles = [_][]const u8{
                &sk.key,                     std.mem.asBytes(&sk.s1_hat),
                std.mem.asBytes(&sk.s2_hat), std.mem.asBytes(&sk.t0_hat),
                std.mem.asBytes(&sk.s1),     std.mem.asBytes(&sk.s2),
            };

            _ = try P.run(name ++ " KeyPair.sign (deterministic)", signW, .{ kp, null }, &(key_needles ++ [_][]const u8{ &rho_det, &mu }), .{});
            // `noise` itself is not a needle: the `std.crypto.sign` shape
            // takes it by value, so the caller's argument copy sits above
            // any burn (found here 2026-12-09). It is not key material: rnd
            // without K gives nothing, and with it the hedged signature is
            // as strong as the deterministic one. mls passes none.
            _ = try P.run(name ++ " KeyPair.sign (hedged)", signW, .{ kp, &noise }, &(key_needles ++ [_][]const u8{ &rho_hedged, &mu }), .{});
            // SignWithLabel signs SignContent (RFC 9420 §5.1.2): the label
            // "MLS 1.0 " ++ label and the content, each with a one-byte
            // varint length (both under 64 bytes).
            const label = "MLS 1.0 probe label";
            const content = "probe content";
            const sign_content = [_]u8{label.len} ++ label.* ++ [_]u8{content.len} ++ content.*;
            const mu_l = shake(64, &.{ &sk.tr, &.{ 0, 0 }, &sign_content });
            const rho_l = shake(64, &.{ &sk.key, &zero, &mu_l });
            _ = try P.run(name ++ " SignWithLabel", signLabelW, .{kp}, &(key_needles ++ [_][]const u8{ &rho_l, &mu_l }), .{});
            // The needles are the ones the signature used: it verifies.
            try sig.verify(&sign_content, kp.public_key);

            sig = try kp.sign(msg, null);
            _ = try P.run(name ++ " Signature.verify", verifyW, .{&kp.public_key}, &.{}, .{});
            try std.testing.expect(ok);
            S.wipeSignatureKeyPair(kp);
        }
    };
}

test "STACKPROBE: ML-DSA suites' keygen, sign and verify leave no secret below their burns" {
    try sp.skipUnlessOptimized();
    inline for (probed) |S| try Fixture(S).run();
}
