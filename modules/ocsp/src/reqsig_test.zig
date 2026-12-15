// SPDX-License-Identifier: MIT
//! Signed requests (RFC 6960 §4.1.2, `optionalSignature` + `requestorName`), 2026-12-14.
//!
//! External oracle: requests `openssl ocsp -signer -signkey -reqout` (OpenSSL 3.5.5) signed with an
//! RSA-2048, a P-256 and a P-384 requestor key, frozen in `goldens.zig` (`signed_req_*`), recipe in
//! `tools/gen_signed_request_goldens.sh`. They are parsed and verified here; for RSA (deterministic
//! PKCS#1 v1.5) `buildRequest` with the same key reproduces OpenSSL's bytes exactly; for ECDSA the
//! `tbsRequest` is identical and the signature verifies. The other direction (openssl accepts what we
//! sign) is part 2 of the same script; it needs the `openssl` binary, so the suite does not run it.

const std = @import("std");
const testing = std.testing;
const ocsp = @import("root.zig");
const g = @import("goldens.zig");
const rsa = @import("rsa");
const fz = @import("fuzz_test.zig");
const fuzzseed = @import("testkit").fuzz;

const Builder = ocsp.der_writer.Builder;
const StdP384Pair = std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair;

const oid_sha256_rsa = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
const oid_ecdsa_sha256 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };

const Kind = enum { rsa, p256, p384 };
const kinds = [_]Kind{ .rsa, .p256, .p384 };

fn openssl(k: Kind) []const u8 {
    return switch (k) {
        .rsa => &g.signed_req_rsa_openssl_der,
        .p256 => &g.signed_req_p256_openssl_der,
        .p384 => &g.signed_req_p384_openssl_der,
    };
}

fn certOf(k: Kind) []const u8 {
    return switch (k) {
        .rsa => &g.signed_req_rsa_cert_der,
        .p256 => &g.signed_req_p256_cert_der,
        .p384 => &g.signed_req_p384_cert_der,
    };
}

const ca: []const u8 = &g.signed_req_ca_der;
const leaf: []const u8 = &g.signed_req_leaf_der;

/// The private keys of the goldens' requestors, as `createResponse` / `buildRequest` take them.
const Keys = struct {
    rsa_key: rsa.SecretKey = undefined,
    p384_pair: StdP384Pair = undefined,

    fn init(self: *Keys) !void {
        try rsa.SecretKey.fromDer(&self.rsa_key, &g.signed_req_rsa_key_der);
        try ocsp.p384PairFromScalar(&self.p384_pair, &g.signed_req_p384_scalar);
    }

    fn deinit(self: *Keys) void {
        self.rsa_key.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.p384_pair));
    }

    fn signing(self: *const Keys, k: Kind) ocsp.SigningKey {
        return switch (k) {
            .rsa => .{ .rsa = .{ .key = &self.rsa_key } },
            .p256 => .{ .ecdsa_p256 = &g.signed_req_p256_scalar },
            .p384 => .{ .ecdsa_p384 = &self.p384_pair },
        };
    }
};

fn offsetIn(whole: []const u8, part: []const u8) usize {
    return @intFromPtr(part.ptr) - @intFromPtr(whole.ptr);
}

test "openssl-signed requests: requestor name, algorithm, embedded certificate, CertID" {
    inline for (kinds) |k| {
        const req = try ocsp.parseRequest(openssl(k));
        const rn = req.requestor_name.?;
        try testing.expect(rn == .directory_name);
        try testing.expect(std.mem.indexOf(u8, rn.directory_name, "Test Requestor " ++ @tagName(k)) != null);
        const sig = req.signature.?;
        const want_oid: []const u8 = if (k == .rsa) &oid_sha256_rsa else &oid_ecdsa_sha256;
        try testing.expectEqualSlices(u8, want_oid, sig.sig_alg_oid);
        var certs = sig.certIterator();
        try testing.expectEqualSlices(u8, certOf(k), (try certs.next()).?);
        try testing.expectEqual(@as(?[]const u8, null), try certs.next());
        var ids = req.iterator();
        const id = (try ids.next()).?;
        try testing.expect(id.namesIssuer(ca));
        try testing.expectEqualSlices(u8, &.{ 0x40, 0x01 }, id.serial);
        try testing.expectEqual(@as(?ocsp.CertId, null), try ids.next());
        try testing.expectEqual(@as(?[]const u8, null), req.nonce);
        // The signed region is the tbsRequest TLV, straight after the outer header.
        try testing.expectEqual(@as(u8, 0x30), sig.tbs_request[0]);
        try ocsp.verifyRequestSignature(req, certOf(k));
    }
}

test "openssl-signed requests: another certificate, the CA, junk, an unsigned request" {
    inline for (kinds) |k| {
        const req = try ocsp.parseRequest(openssl(k));
        inline for (kinds) |other| {
            if (other != k) try testing.expectError(error.RequestorMismatch, ocsp.verifyRequestSignature(req, certOf(other)));
        }
        try testing.expectError(error.RequestorMismatch, ocsp.verifyRequestSignature(req, ca));
        try testing.expectError(error.Malformed, ocsp.verifyRequestSignature(req, "not a certificate"));
    }
    const gpa = testing.allocator;
    const unsigned = try ocsp.buildRequest(gpa, leaf, ca, .{ .hash = .sha256 });
    defer gpa.free(unsigned);
    const req = try ocsp.parseRequest(unsigned);
    try testing.expectEqual(@as(?ocsp.RequestorName, null), req.requestor_name);
    try testing.expect(req.signature == null);
    try testing.expectError(error.Unsigned, ocsp.verifyRequestSignature(req, certOf(.rsa)));
}

/// Every byte of the signed `tbsRequest`, the signature algorithm and the signature value, two bit
/// positions each (all eight on the cheap P-256 verify): the flipped request is refused by the
/// parser or by `verifyRequestSignature`, never accepted. Bytes outside (the embedded
/// certificates) are only held to "no panic".
fn flipSweep(k: Kind) !void {
    const gpa = testing.allocator;
    const orig = openssl(k);
    const req = try ocsp.parseRequest(orig);
    const sig = req.signature.?;
    const tbs_at = offsetIn(orig, sig.tbs_request);
    const sig_at = offsetIn(orig, sig.signature);
    const alg_at = offsetIn(orig, sig.sig_alg_oid);
    const copy = try gpa.dupe(u8, orig);
    defer gpa.free(copy);
    var refused: usize = 0;
    for (0..orig.len) |i| {
        const covered = (i >= tbs_at and i < tbs_at + sig.tbs_request.len) or
            (i >= sig_at and i < sig_at + sig.signature.len) or
            (i >= alg_at and i < alg_at + sig.sig_alg_oid.len);
        const bits: usize = if (k == .p256 and covered) 8 else 2;
        for (0..bits) |j| {
            const bit: u3 = @intCast(if (bits == 8) j else (i + j * 3) % 8);
            copy[i] ^= @as(u8, 1) << bit;
            defer copy[i] = orig[i];
            const parsed = ocsp.parseRequest(copy) catch {
                refused += 1;
                continue;
            };
            if (ocsp.verifyRequestSignature(parsed, certOf(k))) |_| {
                if (covered) {
                    std.debug.print("{t}: flip of byte {d} bit {d} accepted\n", .{ k, i, bit });
                    return error.FlippedRequestAccepted;
                }
            } else |_| refused += 1;
        }
    }
    try testing.expect(refused > 2 * (sig.tbs_request.len + sig.signature.len));
}

test "flip sweep: openssl RSA request" {
    try flipSweep(.rsa);
}

test "flip sweep: openssl P-256 request" {
    try flipSweep(.p256);
}

test "flip sweep: openssl P-384 request" {
    try flipSweep(.p384);
}

test "truncations and trailing bytes of a signed request are Malformed" {
    const gpa = testing.allocator;
    inline for (kinds) |k| {
        const orig = openssl(k);
        for (0..orig.len) |n| try testing.expectError(error.Malformed, ocsp.parseRequest(orig[0..n]));
        const extra = try gpa.alloc(u8, orig.len + 1);
        defer gpa.free(extra);
        @memcpy(extra[0..orig.len], orig);
        extra[orig.len] = 0;
        try testing.expectError(error.Malformed, ocsp.parseRequest(extra));
    }
}

test "buildRequest with a signer: RSA is OpenSSL's bytes, ECDSA has OpenSSL's tbsRequest" {
    const gpa = testing.allocator;
    var keys: Keys = .{};
    try keys.init();
    defer keys.deinit();
    for ([_]Kind{ .rsa, .p256 }) |k| {
        const mine = try ocsp.buildRequest(gpa, leaf, ca, .{
            .hash = .sha256,
            .signer = .{ .key = keys.signing(k), .cert_der = certOf(k) },
        });
        defer gpa.free(mine);
        const theirs = try ocsp.parseRequest(openssl(k));
        const req = try ocsp.parseRequest(mine);
        try testing.expectEqualSlices(u8, theirs.signature.?.tbs_request, req.signature.?.tbs_request);
        try testing.expectEqualSlices(u8, theirs.signature.?.sig_alg_oid, req.signature.?.sig_alg_oid);
        try ocsp.verifyRequestSignature(req, certOf(k));
        if (k == .rsa) try testing.expectEqualSlices(u8, openssl(k), mine); // PKCS#1 v1.5 is deterministic
    }
    // P-384 signs with SHA-384 (OpenSSL's CLI picked SHA-256), so only the tbsRequest is shared.
    const mine = try ocsp.buildRequest(gpa, leaf, ca, .{
        .hash = .sha256,
        .signer = .{ .key = keys.signing(.p384), .cert_der = certOf(.p384) },
    });
    defer gpa.free(mine);
    const req = try ocsp.parseRequest(mine);
    try testing.expectEqualSlices(u8, (try ocsp.parseRequest(openssl(.p384))).signature.?.tbs_request, req.signature.?.tbs_request);
    try ocsp.verifyRequestSignature(req, certOf(.p384));
    try testing.expectEqualSlices(u8, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 }, req.signature.?.sig_alg_oid);
}

test "buildRequest with a signer: nonce, several CertIDs, certificates to embed" {
    const gpa = testing.allocator;
    var keys: Keys = .{};
    try keys.init();
    defer keys.deinit();
    const pairs = [_]ocsp.CertPair{
        .{ .subject_cert_der = leaf, .issuer_cert_der = ca },
        .{ .subject_cert_der = certOf(.p256), .issuer_cert_der = ca },
    };
    const extra = [_][]const u8{ ca, certOf(.rsa) };
    const cases = [_]struct { embed_signer: bool, extra: []const []const u8, want_certs: usize }{
        .{ .embed_signer = true, .extra = &.{}, .want_certs = 1 },
        .{ .embed_signer = false, .extra = &.{}, .want_certs = 0 },
        .{ .embed_signer = true, .extra = &extra, .want_certs = 3 },
        .{ .embed_signer = false, .extra = &extra, .want_certs = 2 },
    };
    for (cases) |c| {
        const bytes = try ocsp.buildRequests(gpa, &pairs, .{
            .hash = .sha256,
            .nonce = "0123456789abcdef",
            .signer = .{
                .key = keys.signing(.p256),
                .cert_der = certOf(.p256),
                .embed_signer = c.embed_signer,
                .extra_certs = c.extra,
            },
        });
        defer gpa.free(bytes);
        const req = try ocsp.parseRequest(bytes);
        try testing.expectEqualStrings("0123456789abcdef", req.nonce.?);
        var ids = req.iterator();
        _ = (try ids.next()).?;
        _ = (try ids.next()).?;
        try testing.expectEqual(@as(?ocsp.CertId, null), try ids.next());
        var certs = req.signature.?.certIterator();
        var n: usize = 0;
        while (try certs.next()) |_| n += 1;
        try testing.expectEqual(c.want_certs, n);
        try ocsp.verifyRequestSignature(req, certOf(.p256));
    }
    // A certificate that does not decode is refused when building, not signed over.
    try testing.expectError(error.Malformed, ocsp.buildRequest(gpa, leaf, ca, .{
        .signer = .{ .key = keys.signing(.p256), .cert_der = "junk" },
    }));
    try testing.expectError(error.Malformed, ocsp.buildRequest(gpa, leaf, ca, .{
        .signer = .{ .key = keys.signing(.p256), .cert_der = certOf(.p256), .extra_certs = &.{"junk"} },
    }));
}

test "a key that is not the certificate's: wrong type is unsupported, wrong curve is an invalid signature" {
    const gpa = testing.allocator;
    var keys: Keys = .{};
    try keys.init();
    defer keys.deinit();
    const Case = struct { sign: Kind, cert: Kind, err: anyerror };
    const cases = [_]Case{
        .{ .sign = .rsa, .cert = .p256, .err = error.UnsupportedSignatureAlgorithm },
        .{ .sign = .p256, .cert = .rsa, .err = error.UnsupportedSignatureAlgorithm },
        .{ .sign = .p256, .cert = .p384, .err = error.SignatureInvalid },
        .{ .sign = .p384, .cert = .p256, .err = error.SignatureInvalid },
    };
    for (cases) |c| {
        const bytes = try ocsp.buildRequest(gpa, leaf, ca, .{
            .signer = .{ .key = keys.signing(c.sign), .cert_der = certOf(c.cert) },
        });
        defer gpa.free(bytes);
        try testing.expectError(c.err, ocsp.verifyRequestSignature(try ocsp.parseRequest(bytes), certOf(c.cert)));
    }
}

// ── Ed25519: no external oracle (OpenSSL's CLI has no digest-less request signing we recorded) ──

fn edName(b: Builder, cn: []const u8) ![]const u8 {
    const cn_oid = [_]u8{ 0x55, 0x04, 0x03 };
    return b.seq(&.{try b.set(&.{try b.seq(&.{ try b.oid(&cn_oid), try b.utf8String(cn) })})});
}

fn edCert(arena: std.mem.Allocator, pk: [32]u8, cn: []const u8) ![]const u8 {
    const b: Builder = .{ .a = arena };
    const id_ed25519 = [_]u8{ 0x2b, 0x65, 0x70 };
    const name = try edName(b, cn);
    const sig_alg = try b.seq(&.{try b.oid(&id_ed25519)});
    const validity = try b.seq(&.{ try b.tlv(0x17, "200101000000Z"), try b.tlv(0x17, "400101000000Z") });
    const spki = try b.seq(&.{ sig_alg, try b.bitString(&pk) });
    const tbs = try b.seq(&.{ try b.explicit(0, try b.integerU64(2)), try b.integerU64(7), sig_alg, name, validity, name, spki });
    return b.seq(&.{ tbs, sig_alg, try b.bitString(&@as([64]u8, @splat(0))) });
}

test "Ed25519 requestor: sign, verify, a flipped byte of the tbsRequest or the signature is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x5d));
    const cert = try edCert(arena.allocator(), kp.public_key.toBytes(), "Test Requestor ed25519");
    const bytes = try ocsp.buildRequest(testing.allocator, leaf, ca, .{
        .hash = .sha256,
        .signer = .{ .key = .{ .ed25519 = &kp }, .cert_der = cert },
    });
    defer testing.allocator.free(bytes);
    const req = try ocsp.parseRequest(bytes);
    try ocsp.verifyRequestSignature(req, cert);
    try testing.expectError(error.RequestorMismatch, ocsp.verifyRequestSignature(req, certOf(.p256)));
    const sig = req.signature.?;
    const tbs_at = offsetIn(bytes, sig.tbs_request);
    const sig_at = offsetIn(bytes, sig.signature);
    const copy = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(copy);
    for (0..bytes.len) |i| {
        const covered = (i >= tbs_at and i < tbs_at + sig.tbs_request.len) or (i >= sig_at and i < sig_at + sig.signature.len);
        if (!covered) continue;
        for (0..8) |bit| {
            copy[i] ^= @as(u8, 1) << @intCast(bit);
            defer copy[i] = bytes[i];
            const parsed = ocsp.parseRequest(copy) catch continue;
            try testing.expect(std.meta.isError(ocsp.verifyRequestSignature(parsed, cert)));
        }
    }
}

// ── hand-built shapes ──

/// A signed request whose pieces are chosen by the test: `requestor` is a whole GeneralName TLV,
/// `signature_seq_tail` goes after the signature value inside `Signature`.
fn handBuilt(b: Builder, requestor: ?[]const u8, alg_oid: []const u8, unused_bits: u8, sig: []const u8, tail: []const u8) ![]const u8 {
    const cert_id = try b.seq(&.{
        try b.seq(&.{ try b.oid(&.{ 0x2b, 0x0e, 0x03, 0x02, 0x1a }), try b.null() }),
        try b.octetString(&@as([20]u8, @splat(1))),
        try b.octetString(&@as([20]u8, @splat(2))),
        try b.integerU64(1),
    });
    const list = try b.seq(&.{try b.seq(&.{cert_id})});
    const tbs = if (requestor) |rn| try b.seq(&.{ try b.explicit(1, rn), list }) else try b.seq(&.{list});
    const sig_bits = try b.tlv(0x03, try std.mem.concat(b.a, u8, &.{ &.{unused_bits}, sig }));
    const alg = try b.seq(&.{ try b.oid(alg_oid), try b.null() });
    const signature = try b.seq(&.{ alg, sig_bits, tail });
    return b.seq(&.{ tbs, try b.explicit(0, signature) });
}

test "hand-built signed requests: other GeneralName, malformed Signature shapes, unknown algorithm" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b: Builder = .{ .a = arena.allocator() };
    const p256_req = try ocsp.parseRequest(openssl(.p256));
    const dir_name = try b.explicit(4, p256_req.requestor_name.?.directory_name);
    const garbage: [8]u8 = @splat(0xaa);

    // A requestor that is not a directoryName is kept raw and never matches a certificate.
    const dns = try b.tlv(0x82, "ocsp.example");
    const with_dns = try ocsp.parseRequest(try handBuilt(b, dns, &oid_ecdsa_sha256, 0, &garbage, &.{}));
    try testing.expect(with_dns.requestor_name.? == .other);
    try testing.expectEqualSlices(u8, dns, with_dns.requestor_name.?.other);
    try testing.expectError(error.RequestorMismatch, ocsp.verifyRequestSignature(with_dns, certOf(.p256)));

    // No requestorName: the signature alone is checked (a garbage one fails; the algorithm decides how).
    const nameless = try ocsp.parseRequest(try handBuilt(b, null, &oid_ecdsa_sha256, 0, &garbage, &.{}));
    try testing.expectEqual(@as(?ocsp.RequestorName, null), nameless.requestor_name);
    try testing.expectError(error.SignatureInvalid, ocsp.verifyRequestSignature(nameless, certOf(.p256)));

    // Right name, garbage DER signature; unknown algorithm; RSA algorithm under an EC key.
    const named = try ocsp.parseRequest(try handBuilt(b, dir_name, &oid_ecdsa_sha256, 0, &garbage, &.{}));
    try testing.expectError(error.SignatureInvalid, ocsp.verifyRequestSignature(named, certOf(.p256)));
    const unknown = try ocsp.parseRequest(try handBuilt(b, dir_name, &.{ 0x2a, 0x03 }, 0, &garbage, &.{}));
    try testing.expectError(error.UnsupportedSignatureAlgorithm, ocsp.verifyRequestSignature(unknown, certOf(.p256)));
    const rsa_on_ec = try ocsp.parseRequest(try handBuilt(b, dir_name, &oid_sha256_rsa, 0, &garbage, &.{}));
    try testing.expectError(error.UnsupportedSignatureAlgorithm, ocsp.verifyRequestSignature(rsa_on_ec, certOf(.p256)));

    // Structure: unused bits, an empty BIT STRING, junk after the certs, a non-SEQUENCE certificate.
    try testing.expectError(error.Malformed, ocsp.parseRequest(try handBuilt(b, dir_name, &oid_ecdsa_sha256, 1, &garbage, &.{})));
    try testing.expectError(error.Malformed, ocsp.parseRequest(try handBuilt(b, dir_name, &oid_ecdsa_sha256, 0, &garbage, &.{ 0x05, 0x00 })));
    const bad_cert = try b.explicit(0, try b.seq(&.{try b.integerU64(1)}));
    try testing.expectError(error.Malformed, ocsp.parseRequest(try handBuilt(b, dir_name, &oid_ecdsa_sha256, 0, &garbage, bad_cert)));
    const two_in_ctx = try b.explicit(0, try b.seq(&.{}));
    const empty_certs = try ocsp.parseRequest(try handBuilt(b, dir_name, &oid_ecdsa_sha256, 0, &garbage, two_in_ctx));
    var it = empty_certs.signature.?.certIterator();
    try testing.expectEqual(@as(?[]const u8, null), try it.next());
    // requestorName: a [4] that holds something other than one Name.
    try testing.expectError(error.Malformed, ocsp.parseRequest(try handBuilt(b, try b.explicit(4, &.{ 0x05, 0x00 }), &oid_ecdsa_sha256, 0, &garbage, &.{})));
    // A malformed signature algorithm parameter (not NULL): the response parser's rule applies here too.
    const odd_params = try b.seq(&.{
        try b.seq(&.{ try b.oid(&oid_ecdsa_sha256), try b.octetString("x") }),
        try b.bitString(&garbage),
    });
    const tbs = (try ocsp.parseRequest(openssl(.p256))).signature.?.tbs_request;
    try testing.expectError(error.Malformed, ocsp.parseRequest(try b.seq(&.{ tbs, try b.explicit(0, odd_params) })));
}

test "the unsigned request's bytes do not depend on the signer field" {
    const gpa = testing.allocator;
    const a = try ocsp.buildRequest(gpa, leaf, ca, .{ .hash = .sha256, .nonce = "n" });
    defer gpa.free(a);
    const b = try ocsp.buildRequest(gpa, leaf, ca, .{ .hash = .sha256, .nonce = "n", .signer = null });
    defer gpa.free(b);
    try testing.expectEqualSlices(u8, a, b);
    // SEQUENCE { tbsRequest } and nothing else: no optionalSignature after it.
    const req = try ocsp.parseRequest(a);
    try testing.expect(req.signature == null and req.requestor_name == null);
}

// ── a received Signature, one deviation from its shape at a time ──
//
// Expected: every row is Malformed because RFC 6960 §4.1.1/§4.1.2 and X.690 DER give the tag
// (`[0]` optionalSignature, SEQUENCE Signature, SEQUENCE AlgorithmIdentifier, OBJECT IDENTIFIER,
// BIT STRING, `[0]` certs, SEQUENCE OF Certificate) and the exact closing length of each element;
// the control row, the same bytes without the deviation, parses.

const Shape = struct {
    sig_tag: u8 = 0xa0,
    seq_tag: u8 = 0x30,
    alg_tag: u8 = 0x30,
    oid_tag: u8 = 0x06,
    bits_tag: u8 = 0x03,
    /// BIT STRING content, the unused-bits octet first.
    bits: []const u8 = &.{ 0, 1, 2, 3 },
    certs_tag: u8 = 0xa0,
    list_tag: u8 = 0x30,
    /// Bytes after the certificate list inside `certs [0]`.
    after_list: []const u8 = &.{},
    /// Bytes after `certs [0]` inside `Signature`.
    after_ctx: []const u8 = &.{},
    /// Bytes after `Signature` inside `optionalSignature [0]`.
    after_seq: []const u8 = &.{},
    /// Bytes after `optionalSignature [0]` inside the OCSPRequest.
    after_sig: []const u8 = &.{},
};

fn shaped(b: Builder, s: Shape) ![]const u8 {
    const tbs = (try ocsp.parseRequest(openssl(.p256))).signature.?.tbs_request;
    const alg = try b.tlv(s.alg_tag, try b.cat(&.{ try b.tlv(s.oid_tag, &oid_ecdsa_sha256), try b.null() }));
    const bits = try b.tlv(s.bits_tag, s.bits);
    const list = try b.tlv(s.list_tag, certOf(.p256));
    const ctx = try b.tlv(s.certs_tag, try b.cat(&.{ list, s.after_list }));
    const sig_seq = try b.tlv(s.seq_tag, try b.cat(&.{ alg, bits, ctx, s.after_ctx }));
    const optional = try b.tlv(s.sig_tag, try b.cat(&.{ sig_seq, s.after_seq }));
    return b.seq(&.{ tbs, optional, s.after_sig });
}

test "a received Signature is held to its shape: every tag, every closing length, the BIT STRING" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b: Builder = .{ .a = arena.allocator() };
    const junk = [_]u8{ 0x05, 0x00 }; // a well-formed TLV (NULL) that has no place there

    const control = try ocsp.parseRequest(try shaped(b, .{}));
    var it = control.signature.?.certIterator();
    try testing.expectEqualSlices(u8, certOf(.p256), (try it.next()).?);
    try testing.expectEqual(@as(?[]const u8, null), try it.next());

    const deviations = [_]Shape{
        .{ .sig_tag = 0xa1 },
        .{ .after_sig = &junk },
        .{ .seq_tag = 0x31 },
        .{ .after_seq = &junk },
        .{ .alg_tag = 0x31 },
        .{ .oid_tag = 0x04 },
        .{ .bits_tag = 0x04 },
        .{ .bits = &.{} }, // no unused-bits octet at all
        .{ .certs_tag = 0xa1 },
        .{ .after_ctx = &junk },
        .{ .list_tag = 0x31 },
        .{ .after_list = &junk },
    };
    for (deviations) |s| try testing.expectError(error.Malformed, ocsp.parseRequest(try shaped(b, s)));
}

test "requestorName is held to its shape: one GeneralName in [1], one Name in [4]" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b: Builder = .{ .a = arena.allocator() };
    const base = try ocsp.parseRequest(openssl(.p256));
    const name = base.requestor_name.?.directory_name;
    const list = try b.tlv(0x30, base.requests);
    const junk = [_]u8{ 0x05, 0x00 };

    const control = try ocsp.parseRequest(try b.seq(&.{try b.seq(&.{ try b.explicit(1, try b.explicit(4, name)), list })}));
    try testing.expectEqualSlices(u8, name, control.requestor_name.?.directory_name);

    const extra_in_1 = try b.explicit(1, try b.cat(&.{ try b.explicit(4, name), &junk }));
    try testing.expectError(error.Malformed, ocsp.parseRequest(try b.seq(&.{try b.seq(&.{ extra_in_1, list })})));
    const extra_in_4 = try b.explicit(1, try b.tlv(0xa4, try b.cat(&.{ name, &junk })));
    try testing.expectError(error.Malformed, ocsp.parseRequest(try b.seq(&.{try b.seq(&.{ extra_in_4, list })})));
}

test "verifyRequestSignature: a signer key that is not a point on its curve is InvalidSignerKey" {
    const gpa = testing.allocator;
    const req = try ocsp.parseRequest(openssl(.p384));
    try ocsp.verifyRequestSignature(req, certOf(.p384)); // control: the genuine certificate
    const cert = try gpa.dupe(u8, certOf(.p384));
    defer gpa.free(cert);
    // SubjectPublicKeyInfo BIT STRING of a P-384 key: 03 62 00 04 X(48) Y(48); flip the last bit of Y.
    const at = std.mem.find(u8, cert, &.{ 0x03, 0x62, 0x00, 0x04 }).?;
    cert[at + 3 + 96] ^= 1;
    try testing.expectError(error.InvalidSignerKey, ocsp.verifyRequestSignature(req, cert));
}

// ── fuzz: parseRequest + verifyRequestSignature over damaged signed requests ──

const ReqMark = fz.Marker(enum { empty, rejected, parsed, signed, verified, refused });

const req_seeds = [_][]const u8{
    fuzzseed.seed(&g.signed_req_rsa_openssl_der),
    fuzzseed.seed(&g.signed_req_p256_openssl_der),
    fuzzseed.seed(&g.signed_req_p384_openssl_der),
    fuzzseed.seedHex(""),
    fuzzseed.seedHex("3000"), // an OCSPRequest with no tbsRequest
    fuzzseed.seedHex("3005300030003000"), // junk after an empty tbsRequest
    fuzzseed.seedHex("300aa0083006300406023000"), // optionalSignature without a Signature body
};

/// `parseRequest` over arbitrary bytes or a damaged corpus request, then every certificate and
/// CertID it names, then the signature against each genuine requestor certificate. Invariant: a
/// request that verifies carries exactly the genuine `tbsRequest` of that requestor.
fn reqHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [2048]u8 = undefined;
    const corpus: []const []const u8 = if (S == fz.fuzz_driver.Rng) &req_seeds else &.{};
    const len = fz.drawInput(S, src, &buf, corpus);
    if (len == 0) ReqMark.mark(.empty);
    const req = ocsp.parseRequest(buf[0..len]) catch {
        ReqMark.mark(.rejected);
        return;
    };
    ReqMark.mark(.parsed);
    var ids = req.iterator();
    while (try ids.next()) |_| {}
    const sig = req.signature orelse return;
    ReqMark.mark(.signed);
    var certs = sig.certIterator();
    while (try certs.next()) |_| {}
    inline for (kinds) |k| {
        if (ocsp.verifyRequestSignature(req, certOf(k))) |_| {
            ReqMark.mark(.verified);
            const genuine = (try ocsp.parseRequest(openssl(k))).signature.?.tbs_request;
            try testing.expectEqualSlices(u8, genuine, sig.tbs_request);
        } else |_| ReqMark.mark(.refused);
    }
}

fn fuzzRequest(_: void, smith: *std.testing.Smith) !void {
    try reqHarness(std.testing.Smith, smith, testing.allocator);
}

test "fuzz: signed requests never panic and only the genuine ones verify" {
    try testing.fuzz({}, fuzzRequest, .{ .corpus = &req_seeds });
}

test "fuzz driver: OCSP_FUZZ (request)" {
    try fz.fuzz_driver.run(reqHarness, .{ .prefix = "OCSP_FUZZ", .name = "request" });
}

test "fuzz harness: 400 seeds of signed requests in every test run, and they get everywhere" {
    try ReqMark.reach(reqHarness, "ocsp-request", 400);
}
