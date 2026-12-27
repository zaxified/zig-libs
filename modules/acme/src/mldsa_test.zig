// SPDX-License-Identifier: MIT

//! ML-DSA account keys at the JWS layer: the published examples of RFC 9964
//! Appendix A.1, the AKP JWK, and what the verifier refuses.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const jws = @import("jws.zig");
const mldsa = @import("mldsa.zig");
const ownstack = @import("ownstack.zig");
const x509 = @import("x509.zig");
const rfc = @import("testdata/rfc9964.zig");

const sets = .{ jws.MlDsa44, jws.MlDsa65, jws.MlDsa87 };
const algs = [_]jws.Alg{ .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 };
const zero_seed: [32]u8 = @splat(0);
const gpa = testing.allocator;

/// The three parts of a compact JWS as a flattened one.
fn flattened(compact: []const u8) ![]u8 {
    var it = std.mem.splitScalar(u8, compact, '.');
    return gpa.print("{{\"protected\":\"{s}\",\"payload\":\"{s}\",\"signature\":\"{s}\"}}", .{ it.next().?, it.next().?, it.next().? });
}

const Flat = struct { protected: []const u8, payload: []const u8, signature: []const u8 };

test "RFC 9964 A.1: the all-zero seed gives the published `pub`, JWK and thumbprint" {
    inline for (sets, algs, rfc.examples) |E, alg, ex| {
        var kp: E.KeyPair = undefined;
        try E.KeyPair.generateDeterministicInto(&kp, &zero_seed);
        const want = try gpa.print("{{\"alg\":\"{s}\",\"kty\":\"AKP\",\"pub\":\"{s}\"}}", .{ ex.alg, ex.pub_b64 });
        defer gpa.free(want);
        var buf: [jws.max_canonical_jwk_len]u8 = undefined;
        try testing.expectEqualStrings(want, try jws.canonicalJwk(&buf, kp.public_key));
        try testing.expectEqualStrings(want, try jws.canonicalJwk(&buf, jws.publicOfPair(&kp)));
        var short: [40]u8 = undefined;
        try testing.expectError(error.NoSpaceLeft, jws.canonicalJwk(&short, kp.public_key));
        // `kid` of the examples is the RFC 7638 thumbprint over alg, kty, pub.
        try testing.expectEqualStrings(ex.kid, &jws.thumbprintBase64(kp.public_key));
        try testing.expectEqualStrings(ex.alg, alg.name());
        try testing.expectEqual(alg, jws.Alg.fromName(ex.alg).?);
    }
    // The buffer constant is exact for the longest key.
    try testing.expectEqual(jws.max_canonical_jwk_len, "{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"\"}".len + rfc.examples[2].pub_b64.len);
}

test "RFC 9964 A.1: the published signatures verify, and are what this module signs with the published key" {
    inline for (sets, algs, rfc.examples) |E, alg, ex| {
        var kp: E.KeyPair = undefined;
        try E.KeyPair.generateDeterministicInto(&kp, &zero_seed);
        const key = jws.publicOfPair(&kp);
        const text = try flattened(ex.jws);
        defer gpa.free(text);
        var v = try jws.verifyFlattenedAny(gpa, text, key);
        defer v.deinit();
        try testing.expectEqual(alg, v.alg);
        try testing.expectEqualStrings(ex.kid, v.kid.?);
        try testing.expect(std.mem.startsWith(u8, v.payload, "It\xe2\x80\x99s a dangerous business, Frodo"));

        // Any other payload octet, or signature octet, is refused.
        var it = std.mem.splitScalar(u8, ex.jws, '.');
        const first = it.next().?.len;
        const second = it.next().?.len;
        for ([_]usize{ "{\"protected\":\"".len + first + "\",\"payload\":\"".len + 4, text.len - 40 }) |at| {
            const old = text[at];
            defer text[at] = old;
            text[at] = if (old == 'A') 'B' else 'A';
            try testing.expectError(error.BadSignature, jws.verifyFlattenedAny(gpa, text, key));
        }

        var sig: [E.signature_length]u8 = undefined;
        try kp.sign(ex.jws[0 .. first + 1 + second], &sig);
        const sig_b64 = try jws.base64UrlEncodeAlloc(gpa, &sig);
        defer gpa.free(sig_b64);
        try testing.expectEqualStrings(ex.jws[first + second + 2 ..], sig_b64);
    }
}

test "ML-DSA JWS: sign -> verifyFlattenedAny with jwk and with kid; the seed is in neither the JWS nor its header" {
    inline for (sets, algs) |E, alg| {
        var seed: [32]u8 = undefined;
        for (&seed, 0..) |*b, i| b.* = @intCast(i * 7 + 3);
        var kp: E.KeyPair = undefined;
        try E.KeyPair.generateDeterministicInto(&kp, &seed);
        var any: jws.AnyKeyPair = undefined;
        const cert_form: x509.MlDsaKeyPair = .{ .set = E.set, .seed = seed };
        try jws.anyFromMlDsa(&any, &cert_form);
        try testing.expect(any.publicKey().eql(jws.publicOfPair(&kp)));

        const seed_b64 = try jws.base64UrlEncodeAlloc(gpa, &seed);
        defer gpa.free(seed_b64);
        // All three pair types make the same JWS (deterministic signing).
        var first: ?[]u8 = null;
        defer if (first) |f| gpa.free(f);
        inline for (.{ &kp, &any, &cert_form }) |key| {
            const out = try jws.sign(gpa, key, "{\"a\":1}", .{ .nonce = "n-1", .url = "https://ca.example/x" });
            if (first) |f| {
                defer gpa.free(out);
                try testing.expectEqualStrings(f, out);
            } else first = out;
        }
        {
            var v = try jws.verifyFlattenedAny(gpa, first.?, null);
            defer v.deinit();
            try testing.expectEqual(alg, v.alg);
            try testing.expect(v.jwk_key.?.eql(any.publicKey()));
            try testing.expectEqualStrings("n-1", v.nonce);
            try testing.expectEqualStrings("{\"a\":1}", v.payload);
        }
        const flat = try std.json.parseFromSlice(Flat, gpa, first.?, .{});
        defer flat.deinit();
        const head = try jws.base64UrlDecodeAlloc(gpa, flat.value.protected);
        defer gpa.free(head);
        try testing.expect(std.mem.find(u8, head, "\"jwk\":{\"alg\":\"") != null);
        for ([_][]const u8{ "priv", seed_b64, &seed }) |secret| {
            try testing.expect(std.mem.find(u8, head, secret) == null);
            try testing.expect(std.mem.find(u8, first.?, secret) == null);
        }

        const by_kid = try jws.sign(gpa, &kp, "", .{ .nonce = "n-2", .url = "https://ca.example/x", .kid = "https://ca.example/acct/1" });
        defer gpa.free(by_kid);
        var v = try jws.verifyFlattenedAny(gpa, by_kid, any.publicKey());
        defer v.deinit();
        try testing.expectEqualStrings("https://ca.example/acct/1", v.kid.?);
        try testing.expect(v.jwk_key == null);
    }
}

/// A flattened JWS over `head`, signed with `kp` (whatever `head` claims).
fn signedOver(kp: *const jws.MlDsa44.KeyPair, head: []const u8) ![]u8 {
    const p = try jws.base64UrlEncodeAlloc(gpa, head);
    defer gpa.free(p);
    const input = try std.mem.concat(gpa, u8, &.{ p, "." });
    defer gpa.free(input);
    var sig: [jws.MlDsa44.signature_length]u8 = undefined;
    try kp.sign(input, &sig);
    const s = try jws.base64UrlEncodeAlloc(gpa, &sig);
    defer gpa.free(s);
    return gpa.print("{{\"protected\":\"{s}\",\"payload\":\"\",\"signature\":\"{s}\"}}", .{ p, s });
}

test "ML-DSA JWS: a validly signed one whose AKP JWK is wrong is refused by name" {
    var kp: jws.MlDsa44.KeyPair = undefined;
    try jws.MlDsa44.KeyPair.generateDeterministicInto(&kp, &zero_seed);
    const pub44 = rfc.examples[0].pub_b64;
    const pub65 = rfc.examples[1].pub_b64;
    const Case = struct { []const u8, ?jws.VerifyError };
    const cases = [_]Case{
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\",\"pub\":\"" ++ pub44 ++ "\"}}", null },
        // The JWK's own `alg` is required (RFC 9964 §3) and is the header's.
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"kty\":\"AKP\",\"pub\":\"" ++ pub44 ++ "\"}}", error.UnsupportedJws },
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"pub\":\"" ++ pub44 ++ "\"}}", error.UnsupportedJws },
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"EC\",\"pub\":\"" ++ pub44 ++ "\"}}", error.UnsupportedJws },
        // A secret in a public header.
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\",\"priv\":\"AA\",\"pub\":\"" ++ pub44 ++ "\"}}", error.MalformedJws },
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\"}}", error.MalformedJws },
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\",\"pub\":\"" ++ pub65 ++ "\"}}", error.MalformedJws },
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\",\"pub\":\"" ++ pub44[0 .. pub44.len - 4] ++ "\"}}", error.MalformedJws },
        .{ "{\"alg\":\"ML-DSA-44\",\"jwk\":{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\",\"pub\":\"" ++ pub44[0 .. pub44.len - 1] ++ "=\"}}", error.MalformedJws },
        // A signature of another set's length, under that set's name or none.
        .{ "{\"alg\":\"ML-DSA-65\",\"jwk\":{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"pub\":\"" ++ pub65 ++ "\"}}", error.MalformedJws },
        // The length is judged before the JWK is looked at.
        .{ "{\"alg\":\"ML-DSA-65\",\"jwk\":{\"alg\":\"ML-DSA-65\",\"kty\":\"EC\",\"pub\":\"" ++ pub65 ++ "\"}}", error.MalformedJws },
        .{ "{\"alg\":\"ES256\",\"kid\":\"k\"}", error.MalformedJws },
        .{ "{\"alg\":\"ML-DSA-45\",\"kid\":\"k\"}", error.MalformedJws },
        .{ "{\"alg\":\"ml-dsa-44\",\"kid\":\"k\"}", error.MalformedJws },
    };
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const text = try signedOver(&kp, case[0]);
        defer gpa.free(text);
        if (case[1]) |want| {
            try testing.expectError(want, jws.verifyFlattenedAny(gpa, text, null));
        } else {
            var v = try jws.verifyFlattenedAny(gpa, text, null);
            v.deinit();
        }
    }

    // Under a key the caller holds: another set or kind cannot verify it.
    const text = try signedOver(&kp, "{\"alg\":\"ML-DSA-44\",\"kid\":\"k\"}");
    defer gpa.free(text);
    var ml65: jws.MlDsa65.KeyPair = undefined;
    try jws.MlDsa65.KeyPair.generateDeterministicInto(&ml65, &zero_seed);
    var ec: jws.KeyPair = undefined;
    try jws.KeyPair.generateDeterministicInto(&ec, &@as([32]u8, @splat(9)));
    try testing.expectError(error.UnsupportedJws, jws.verifyFlattenedAny(gpa, text, jws.publicOfPair(&ml65)));
    try testing.expectError(error.UnsupportedJws, jws.verifyFlattenedAny(gpa, text, jws.publicOfPair(&ec)));
    var v = try jws.verifyFlattenedAny(gpa, text, jws.publicOfPair(&kp));
    v.deinit();
}

test "ML-DSA key authorization: token, dot, the AKP thumbprint" {
    var kp: jws.MlDsa65.KeyPair = undefined;
    try jws.MlDsa65.KeyPair.generateDeterministicInto(&kp, &zero_seed);
    var buf: [jws.max_key_authorization_len]u8 = undefined;
    const ka = try jws.keyAuthorization(&buf, "tok_-1", kp.public_key);
    try testing.expectEqualStrings("tok_-1." ++ "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM", ka);
}

test "Alg: the ML-DSA rows" {
    inline for (sets, algs) |E, alg| {
        try testing.expectEqual(E.set, alg.mlDsa().?);
        try testing.expectEqual(@as(?usize, E.signature_length), alg.sigLen());
        try testing.expect(!alg.isEc());
        try testing.expect(alg.crv() == null and alg.coordLen() == null);
        try testing.expectEqual(alg, jws.algOf(E.KeyPair));
        try testing.expectEqual(alg, jws.algOf(E.PublicKey));
    }
    for ([_]jws.Alg{ .es256, .es384, .es512, .rs256 }) |alg| try testing.expect(alg.mlDsa() == null);
    try testing.expectEqual(@as(?jws.Alg, null), jws.Alg.fromName("ML-DSA-45"));
}

test "ML-DSA key PEM as an account key: the same text as a certificate key of that seed, and back" {
    inline for (sets, algs) |E, alg| {
        var any: jws.AnyKeyPair = undefined;
        try jws.generateAnyKeyPair(&any, alg, testing.io);
        const pem = try x509.ecPrivateKeyToPem(gpa, &any);
        defer gpa.free(pem);
        const cert_form: x509.MlDsaKeyPair = .{ .set = E.set, .seed = @field(any, @tagName(alg)).seed };
        const same = try x509.mlDsaPrivateKeyToPem(gpa, &cert_form);
        defer gpa.free(same);
        try testing.expectEqualStrings(same, pem);
        var back: jws.AnyKeyPair = undefined;
        try x509.privateKeyFromPem(&back, gpa, pem);
        try testing.expectEqual(alg, back.alg());
        try testing.expect(back.publicKey().eql(any.publicKey()));
    }
}

test "onOwnStack: a stack no address space can hold is OutOfMemory, and nothing ran" {
    if (builtin.single_threaded or builtin.os.tag != .linux or builtin.link_libc or @bitSizeOf(usize) != 64) return error.SkipZigTest;
    const Job = struct {
        fn run(flag: *bool) void {
            flag.* = true;
        }
    };
    var ran = false;
    try testing.expectError(error.OutOfMemory, ownstack.onOwnStack(1 << 50, void, Job.run, .{&ran}));
    try testing.expect(!ran);
    try ownstack.onOwnStack(256 * 1024, void, Job.run, .{&ran});
    try testing.expect(ran);
}

test "onOwnStack: the thread's stack keeps 512 KiB free in every build mode" {
    // Unoptimized frames are deeper than the measured (ReleaseFast) ones. A stack
    // too small ends in a segmentation fault here, not in a failed check.
    if (builtin.single_threaded) return error.SkipZigTest;
    inline for (sets) |E| {
        const Job = struct {
            fn run(out: *[E.signature_length]u8, pk: *[E.PublicKey.encoded_length]u8) error{SigningFailed}!void {
                mldsa.publicBurned(E.set, &zero_seed, pk);
                try mldsa.signBurned(E.set, &zero_seed, "m", out);
            }
        };
        var sig: [E.signature_length]u8 = undefined;
        var pk: [E.PublicKey.encoded_length]u8 = undefined;
        const r = try ownstack.onOwnStack(comptime mldsa.stackSize(E.set) - 512 * 1024, error{SigningFailed}!void, Job.run, .{ &sig, &pk });
        try r;
        try mldsa.verify(E.set, &pk, &sig, "m");
    }
}

test "ML-DSA public keys compare by their bytes" {
    var a: jws.MlDsa44.KeyPair = undefined;
    var b: jws.MlDsa44.KeyPair = undefined;
    try jws.MlDsa44.KeyPair.generateDeterministicInto(&a, &zero_seed);
    try jws.MlDsa44.KeyPair.generateDeterministicInto(&b, &@as([32]u8, @splat(7)));
    try testing.expect(jws.publicOfPair(&a).eql(jws.publicOfPair(&a)));
    try testing.expect(!jws.publicOfPair(&a).eql(jws.publicOfPair(&b)));
}

test "a `both` form key with no thread to check it is ThreadUnavailable, not a malformed key" {
    const keycodec = @import("keycodec");
    const Impl = x509.MlDsa.ml_dsa_44.Impl();
    const keys = Impl.newKeyFromSeed(&zero_seed);
    const sk = keys.sk.toBytes();
    var buf: [keycodec.max_private_der_len * 2]u8 = undefined;
    const pem = try keycodec.writePrivateKeyPem(&buf, .{
        .algorithm = .ml_dsa_44,
        .encoding = .pkcs8,
        .secret = &zero_seed,
        .expanded = &sk,
        .pq_form = .both,
    });
    var any: jws.AnyKeyPair = undefined;
    try x509.privateKeyFromPem(&any, gpa, pem);
    defer ownstack.test_refuse_threads = false;
    ownstack.test_refuse_threads = true;
    try testing.expectError(error.ThreadUnavailable, x509.privateKeyFromPem(&any, gpa, pem));
}
