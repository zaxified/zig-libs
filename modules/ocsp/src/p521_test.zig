// SPDX-License-Identifier: MIT
//! ECDSA P-521: responses and a signed request that OpenSSL 3.5.5 made and verified itself, and
//! this module's own P-521 signatures.
//!
//! Recipe (run once in a scratch directory; the keys were throwaway):
//!
//! ```sh
//! openssl ecparam -name secp521r1 -genkey -noout -out ca.key
//! openssl req -x509 -new -key ca.key -sha512 -days 3650 -subj "/CN=Test P-521 CA" -out ca.pem \
//!     -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
//! # leaf1 (P-256 key, serial 0x1001) and resp (P-521 key, serial 0x2001, extendedKeyUsage=OCSPSigning),
//! # both signed by the CA with -sha512. index.txt lists 1001 as V. resp.key.bin: the raw scalar.
//! openssl ocsp -issuer ca.pem -cert leaf1.pem -no_nonce -reqout req1.der
//! openssl ocsp -index index.txt -rsigner ca.pem   -rkey ca.key   -CA ca.pem -reqin req1.der \
//!     -respout direct512.der -rmd sha512 -ndays 3650
//! openssl ocsp -index index.txt -rsigner ca.pem   -rkey ca.key   -CA ca.pem -reqin req1.der \
//!     -respout direct256.der -rmd sha256 -ndays 3650 -resp_key_id
//! openssl ocsp -index index.txt -rsigner resp.pem -rkey resp.key -CA ca.pem -reqin req1.der \
//!     -respout deleg384.der -rmd sha384 -ndays 3650
//! openssl ocsp -issuer ca.pem -cert leaf1.pem -no_nonce -signer resp.pem -signkey resp.key -reqout sreq.der
//! ```
//!
//! `openssl ocsp -respin <r>.der -issuer ca.pem -cert leaf1.pem -CAfile ca.pem -text` printed "Response
//! verify OK", status good, and ecdsa-with-SHA512 / SHA256 / SHA384 for the three.

const std = @import("std");
const testing = std.testing;
const ocsp = @import("root.zig");
const Pair = @import("p521").EcdsaP521Sha512.KeyPair;

const ca = @embedFile("testdata/p521/ca.der");
const leaf1 = @embedFile("testdata/p521/leaf1.der");
const resp_cert = @embedFile("testdata/p521/resp.der");
const resp_key = @embedFile("testdata/p521/resp.key.bin");
const direct512 = @embedFile("testdata/p521/direct512.der");
const direct256 = @embedFile("testdata/p521/direct256.der");
const deleg384 = @embedFile("testdata/p521/deleg384.der");
const signed_request = @embedFile("testdata/p521/sreq.der");

/// thisUpdate of the three responses (Dec 14 14:11:25 2026 GMT) + 1 h.
const now: i64 = 1797257485 + 3600;

fn pair(out: *Pair) !void {
    return Pair.fromSecretKeyInto(out, &.{ .bytes = resp_key[0..66].* });
}

test "P-521: OpenSSL's direct and delegated responses verify, with SHA-512, SHA-256 and SHA-384" {
    for ([_][]const u8{ direct512, direct256, deleg384 }, [_]bool{ false, false, true }) |der, delegated| {
        const v = try ocsp.verify(try ocsp.parseResponse(der), ca, leaf1, .{ .now_unix = now });
        try testing.expect(v.status == .good);
        try testing.expectEqual(delegated, v.delegated);
    }
}

test "P-521: a changed response is SignatureInvalid" {
    var bad: [direct512.len]u8 = direct512.*;
    bad[std.mem.find(u8, &bad, "20261214").? + 7] = '5'; // a date inside tbsResponseData
    try testing.expectError(error.SignatureInvalid, ocsp.verify(try ocsp.parseResponse(&bad), ca, leaf1, .{ .now_unix = now }));
}

test "P-521: OpenSSL's signed request verifies; the same request signed here has its tbsRequest and verifies" {
    const gpa = testing.allocator;
    const theirs = try ocsp.parseRequest(signed_request);
    try ocsp.verifyRequestSignature(theirs, resp_cert);
    var bad: [signed_request.len]u8 = signed_request.*;
    const tbs = theirs.signature.?.tbs_request;
    bad[@intFromPtr(tbs.ptr) - @intFromPtr(signed_request) + tbs.len - 1] ^= 1; // the serial's last bit
    try testing.expectError(error.SignatureInvalid, ocsp.verifyRequestSignature(try ocsp.parseRequest(&bad), resp_cert));

    var kp: Pair = undefined;
    try pair(&kp);
    const der = try ocsp.buildRequest(gpa, leaf1, ca, .{ .hash = .sha1, .signer = .{ .key = .{ .ecdsa_p521 = &kp }, .cert_der = resp_cert } });
    defer gpa.free(der);
    const ours = try ocsp.parseRequest(der);
    try testing.expectEqualSlices(u8, tbs, ours.signature.?.tbs_request);
    try ocsp.verifyRequestSignature(ours, resp_cert);
}

test "P-521: a response created by a delegated P-521 responder verifies" {
    const gpa = testing.allocator;
    var it = (try ocsp.parseRequest(signed_request)).iterator();
    const id = (try it.next()).?;
    var kp: Pair = undefined;
    try pair(&kp);
    const der = try ocsp.createResponse(gpa, &.{.{
        .issuer_cert_der = ca,
        .serial = id.serial,
        .status = .good,
        .this_update_unix = now,
        .next_update_unix = now + 86400,
        .hash = .sha1,
    }}, .{ .ecdsa_p521 = &kp }, .{ .responder_cert_der = resp_cert, .produced_at_unix = now, .embed_certs = &.{resp_cert} });
    defer gpa.free(der);
    const v = try ocsp.verify(try ocsp.parseResponse(der), ca, leaf1, .{ .now_unix = now + 60 });
    try testing.expect(v.status == .good and v.delegated);
    var bad = try gpa.dupe(u8, der);
    defer gpa.free(bad);
    bad[std.mem.find(u8, bad, "Z").? - 1] ^= 1; // the last digit of producedAt
    try testing.expectError(error.SignatureInvalid, ocsp.verify(try ocsp.parseResponse(bad), ca, leaf1, .{ .now_unix = now + 60 }));
}

test "P-521: a signer key that is not on the curve is InvalidSignerKey; a signature that is not DER is SignatureInvalid" {
    const gpa = testing.allocator;
    const theirs = try ocsp.parseRequest(signed_request);
    try ocsp.verifyRequestSignature(theirs, resp_cert); // control
    const cert = try gpa.dupe(u8, resp_cert);
    defer gpa.free(cert);
    // SubjectPublicKeyInfo BIT STRING of a P-521 key: 03 81 86 00 04 X(66) Y(66); flip the last bit of Y.
    const at = std.mem.find(u8, cert, &.{ 0x03, 0x81, 0x86, 0x00, 0x04 }).?;
    cert[at + 4 + 132] ^= 1;
    try testing.expectError(error.InvalidSignerKey, ocsp.verifyRequestSignature(theirs, cert));

    var bad: [signed_request.len]u8 = signed_request.*;
    const sig = theirs.signature.?.signature;
    bad[@intFromPtr(sig.ptr) - @intFromPtr(signed_request)] = 0x31; // the DER SEQUENCE becomes a SET
    try testing.expectError(error.SignatureInvalid, ocsp.verifyRequestSignature(try ocsp.parseRequest(&bad), resp_cert));
}
