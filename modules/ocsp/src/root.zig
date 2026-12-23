// SPDX-License-Identifier: MIT
//! ocsp — RFC 6960 Online Certificate Status Protocol: build an OCSPRequest,
//! and (the security core) parse + cryptographically VERIFY an OCSPResponse and
//! extract a certificate's revocation status. The intended consumer is the P2
//! production HTTPS server's OCSP-stapling path — it fetches a signed OCSP
//! response for its own certificate and staples it into the TLS handshake, and
//! a client validates the stapled response before trusting the connection.
//!
//! ## What this module does
//!
//! - `buildRequest` — construct a DER `OCSPRequest` for a (subject, issuer)
//!   certificate pair: a single `CertID` = { hashAlgorithm (SHA-1 or SHA-256),
//!   issuerNameHash = H(issuer subject DN DER), issuerKeyHash = H(issuer
//!   subjectPublicKey BIT STRING value), serialNumber }, with an optional
//!   `id-pkix-ocsp-nonce` extension.
//! - `parseResponse` — bounds-checked, allocation-free DER decode of an
//!   `OCSPResponse` into views over the caller's buffer: response status, and
//!   for a successful `id-pkix-ocsp-basic` response the `tbsResponseData`,
//!   responderID, producedAt, the `SingleResponse` list, the responder
//!   signature + algorithm, any embedded responder certs, and a response nonce.
//! - `verify` — THE security-critical operation. Given a parsed response, the
//!   issuer certificate and the subject certificate, it establishes: (1) the
//!   responder is authorized (either the issuing CA itself, matched by name or
//!   key hash, OR a delegated responder cert carried in the response, directly
//!   signed by the issuer and bearing the id-kp-OCSPSigning EKU — RFC 6960
//!   §4.2.2.2); (2) the `tbsResponseData` signature verifies under the
//!   responder's key (RSA PKCS#1 v1.5 SHA-1/256/384/512, or ECDSA on P-256,
//!   P-384 or P-521 with SHA-256/384/512); (3) the `CertID` in the matched `SingleResponse` recomputes
//!   exactly to the subject cert (issuerNameHash/issuerKeyHash/serial) so the
//!   response actually applies to it; (4) `thisUpdate <= now <= nextUpdate`
//!   (caller-supplied `now_unix`, never a system clock; a configurable max-age
//!   bounds a missing nextUpdate); (5) a request nonce, if one was sent,
//!   matches. It returns a structured `Verdict` (good / revoked{time,reason} /
//!   unknown, responder identity, validity window) or a typed failure.
//!
//! - `parseRequest` / `createResponse` / `errorResponse` — the responder side
//!   (a private CA's OCSP responder): decode an `OCSPRequest`, build and sign a
//!   successful `OCSPResponse` (RSA, ECDSA P-256/P-384/P-521, Ed25519) for the
//!   certificates it names, or the fixed error response.
//!
//! - Signed requests (RFC 6960 §4.1.2): `RequestOptions.signer` signs a request
//!   (requestorName = the signer certificate's subject, as OpenSSL's
//!   `OCSP_request_sign`); `parseRequest` exposes `requestor_name` and `signature`;
//!   `verifyRequestSignature` checks the signature under a given certificate.
//!   Whether that certificate is trusted (its chain) is the caller's decision.
//!
//! ## Defensive DER posture
//!
//! A stapled OCSP response is fully attacker-influenceable (a MITM supplies it
//! in the handshake), and the delegated-responder certificate inside it is too.
//! Every byte decoded here goes through `x509.extensions.parseElement` — the
//! sibling x509 module's bounds-SAFE wrapper around
//! `std.crypto.Certificate.der.Element.parse`, which pre/post-validates every
//! offset so a malformed length yields a catchable error instead of a process
//! abort. This module NEVER calls `std.crypto.Certificate.parse` on untrusted
//! input (its extension-walk can panic on hostile DER in Zig 0.16); it walks
//! certificate structure itself with the same bounded reader. Trailing garbage
//! is rejected, all lengths are bounded, and every failure mode is a typed
//! error — the module fails closed.
//!
//! ## Reuse
//!
//! DER *decoding* primitives (`parseElement`, the `der.Element`/`Tag` types)
//! and the EKU walk (`extensions.findExtensions`/`iterate`/`parseExtKeyUsage`
//! + `extensions.Purpose`) are reused from the sibling `x509` module — but the
//! id-kp-OCSPSigning DECISION is local and stricter than `extensions.hasPurpose`
//! (which also honours `anyExtendedKeyUsage`); see `hasOcspSigningEku`. No
//! second ASN.1 reader is written here. Responder-signature
//! verification reuses `rsa.verifyPkcs1v15` and `p256.sign.ecdsaVerify`; Ed25519 uses std. Only the
//! narrow cert-structure walk (locating subject DN / SPKI / serial / validity /
//! tbs / signature) is local, because x509's equivalent (`chain.parseShape`) is
//! private; it is built on the same bounded `parseElement`.
//!
//! ## Deferred (out of scope by design)
//!
//! - OCSP *stapling* wire integration (embedding/reading the response in the
//!   TLS `status_request` extension) — that is the TLS server's job; this is
//!   the response library it calls.
//! - CRL-based revocation (a separate mechanism/module).
//! - Full path building for the delegated responder beyond the single
//!   issuer→responder link RFC 6960 §4.2.2.2 requires (the responder MUST be
//!   directly issued by the CA that issued the certificate in question).
//! - ECDSA on curves other than P-256/P-384/P-521.
//!
//! Provenance: clean-room from RFC 6960 (a public IETF specification). Built on
//! this repo's `x509` (DER reader + EKU), `rsa` (RFC 8017 PKCS#1) and `p256`
//! (ECDSA-P256) and `p521` modules, and `std.crypto.sign.ecdsa` for P-384 and the
//! non-SHA-256 P-256 pairings, `std.crypto.sign.Ed25519` for Ed25519. See SPEC.md / README.md.

const std = @import("std");
const x509 = @import("x509");
const rsa = @import("rsa");
const p256 = @import("p256");
const p384 = @import("p384");
const p521 = @import("p521");
const datefmt = @import("datefmt");
const burn = @import("burn.zig");

const ext = x509.extensions;
const der = std.crypto.Certificate.der;
const Element = der.Element;

const Sha1 = std.crypto.hash.Sha1;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// The DER encoder `buildRequest` and the test fixtures use — `rsa`'s shared
/// `der_writer` (kept under this name for `ocspcache`'s fixture generators).
pub const der_writer = rsa.der_writer;
const Builder = der_writer.Builder;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "RFC 6960 OCSP — build an OCSP request and cryptographically verify an OCSP response, for TLS OCSP-stapling.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure request-build + response-verify logic; no I/O, no wire framing
    .concurrency = .reentrant, // no shared/global state; value-in / value-out
    .model_after = "RFC 6960 (OCSP); built on x509 (DER + EKU), rsa (PKCS#1), p256 (ECDSA)",
    .deps = .{ "x509", "rsa", "p256", "p384", "p521", "datefmt" },
};

// ── OID content octets (tag/length stripped) ────────────────────────────────

const oid_ocsp_basic = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 }; // 1.3.6.1.5.5.7.48.1.1
const oid_ocsp_nonce = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02 }; // 1.3.6.1.5.5.7.48.1.2

const oid_sha1 = [_]u8{ 0x2b, 0x0e, 0x03, 0x02, 0x1a }; // 1.3.14.3.2.26
const oid_sha256 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 }; // 2.16.840.1.101.3.4.2.1
const oid_sha384 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
const oid_sha512 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

const oid_rsa_encryption = x509.safe.oid_rsa_encryption;
const oid_ec_public_key = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 }; // 1.2.840.10045.2.1

const oid_sha1_rsa = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05 };
const oid_sha256_rsa = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
const oid_sha384_rsa = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c };
const oid_sha512_rsa = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d };
const oid_ed25519 = [_]u8{ 0x2b, 0x65, 0x70 }; // 1.3.101.112 (id-Ed25519: key and signature algorithm)
const oid_ecdsa_sha256 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 }; // 1.2.840.10045.4.3.2
const oid_ecdsa_sha384 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 }; // 1.2.840.10045.4.3.3
const oid_ecdsa_sha512 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04 }; // 1.2.840.10045.4.3.4
// SPKI namedCurve parameters (RFC 5480 §2.1.1.1).
const oid_prime256v1 = x509.safe.oid_prime256v1;
const oid_secp384r1 = x509.safe.oid_secp384r1;
const oid_secp521r1 = x509.safe.oid_secp521r1;

// ── low-level bounded DER reader (all on x509's parseElement) ────────────────

const Malformed = error{Malformed};

fn el(bytes: []const u8, index: u32) Malformed!Element {
    const e = ext.parseElement(bytes, index) catch return error.Malformed;
    try wantMinimalLength(bytes, index, e);
    return e;
}

/// DER (X.690 §10.1) admits exactly one length encoding per length: the short
/// form for 0..127, and otherwise the long form with the fewest possible
/// octets. BER's other spellings — a long form where the short form fits, a
/// leading zero, the indefinite form — are not DER and must not be accepted.
///
/// ⚠ Checked here, in the one place every element is parsed, rather than at
/// call sites: the sweep that found this class found it at ONE offset (the
/// two-octet `05 00` NULL parameters, whose length octet flipped to the
/// indefinite form and still verified `good`), and a call-site fix would have
/// closed exactly that offset while leaving every other element spellable two
/// ways. A verifier's decision must not depend on which of several encodings
/// of the same value it was handed.
fn wantMinimalLength(bytes: []const u8, start: u32, e: Element) Malformed!void {
    if (start + 1 >= bytes.len) return error.Malformed;
    const first = bytes[start + 1];
    const header_len = e.slice.start - start;
    const content_len = e.slice.end - e.slice.start;

    if (content_len <= 127) {
        // Short form, and it must BE the short form. `0x80` is the indefinite
        // form, which `parseElement` accepts and which also yields a two-octet
        // header and empty content — so comparing header lengths alone lets it
        // through. This is the octet the sweep caught: `05 00` became `05 80`
        // and the response still verified `good`.
        if (first != content_len) return error.Malformed;
        return;
    }
    var n: u32 = 0;
    var v = content_len;
    while (v != 0) : (v >>= 8) n += 1;
    if (first != 0x80 | @as(u8, @intCast(n))) return error.Malformed;
    if (header_len != 2 + n) return error.Malformed;
}

/// Raw identifier octet — for context-specific/unnamed tags where the `Tag`
/// enum has no variant (`[0]` = 0x80/0xa0, ENUMERATED = 0x0a, …), mirroring the
/// `@bitCast` idiom x509's own extension walk uses.
fn rawTag(e: Element) u8 {
    return @as(u8, @bitCast(e.identifier));
}

/// The element's FULL identifier octet must equal `want` — class bits,
/// constructed bit and tag number, not just the tag number.
///
/// ⚠ `e.identifier.tag` is the low five bits alone, so `!= .sequence` accepts a
/// SEQUENCE encoded as PRIMITIVE (`0x10`), as APPLICATION class (`0x70`) or as
/// PRIVATE class (`0xb0`). Measured: sweeping all eight bit positions of every
/// octet of a response, **bits 5, 6 and 7 of every identifier octet outside the
/// signed region flipped freely and the response still verified `good`**. DER
/// gives each type exactly one encoding; a verifier that accepts three is not
/// deciding on the bytes it was given.
fn wantTag(e: Element, want: u8) Malformed!void {
    if (rawTag(e) != want) return error.Malformed;
}

const TAG_SEQUENCE: u8 = 0x30;
const TAG_OCTETSTRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_BITSTRING: u8 = 0x03;
const TAG_INTEGER: u8 = 0x02;
const TAG_NULL: u8 = 0x05;

/// The child ending at `child_end` must be the LAST thing inside a container
/// whose content ends at `container_end` — i.e. the container closes exactly.
///
/// ⚠ Nothing checked this, and it is why a single-byte edit to a container's
/// LENGTH octet left a response still verifying `good`. Measured before the
/// fix, one bit flipped per offset over a whole response: **14 of 848 edits
/// survived**, and eight of them were exactly this — the two-octet lengths of
/// the `[0] EXPLICIT`, the `ResponseBytes` SEQUENCE, the `response` OCTET
/// STRING, the `BasicOCSPResponse` SEQUENCE and the `certs` wrapper. All of
/// those octets sit OUTSIDE `tbsResponseData`, so the signature cannot object:
/// only the parser can, and it did not. The response was not byte-unique,
/// which is not the property a verifier's own fuzz harness asserted it had.
fn closes(child_end: u32, container_end: u32) Malformed!void {
    if (child_end != container_end) return error.Malformed;
}

/// An `AlgorithmIdentifier`'s `parameters` must be absent or the ASN.1 NULL
/// `05 00` (RFC 4055 §2.1 for the RSA OIDs this module accepts). Unchecked,
/// the two NULL octets were free-floating: flipping either left the response
/// verifying `good`, twice over (the response's own signatureAlgorithm and the
/// delegate certificate's).
fn checkAlgParams(bytes: []const u8, alg_seq: Element, oid: Element) Malformed!void {
    if (oid.slice.end == alg_seq.slice.end) return; // absent — allowed
    const params = try el(bytes, oid.slice.end);
    try closes(params.slice.end, alg_seq.slice.end);
    try wantTag(params, TAG_NULL);
    if (params.slice.end != params.slice.start) return error.Malformed; // NULL is empty
}

fn contentOf(bytes: []const u8, e: Element) []const u8 {
    return bytes[e.slice.start..e.slice.end];
}

/// Full TLV bytes of an element that begins at `start` (`parse` returns only
/// the content slice; the TLV runs from the index passed to `parse` to the
/// content end).
fn tlvOf(bytes: []const u8, start: u32, e: Element) []const u8 {
    return bytes[start..e.slice.end];
}

// ── hashing ─────────────────────────────────────────────────────────────────

const HashAlgo = enum { sha1, sha256, sha384, sha512 };

fn hashAlgoFromOid(oid: []const u8) ?HashAlgo {
    if (std.mem.eql(u8, oid, &oid_sha1)) return .sha1;
    if (std.mem.eql(u8, oid, &oid_sha256)) return .sha256;
    if (std.mem.eql(u8, oid, &oid_sha384)) return .sha384;
    if (std.mem.eql(u8, oid, &oid_sha512)) return .sha512;
    return null;
}

/// Digest `data` with `algo` into `out`, returning the written prefix.
fn digest(algo: HashAlgo, data: []const u8, out: *[64]u8) []const u8 {
    switch (algo) {
        .sha1 => {
            Sha1.hash(data, out[0..Sha1.digest_length], .{});
            return out[0..Sha1.digest_length];
        },
        .sha256 => {
            Sha256.hash(data, out[0..Sha256.digest_length], .{});
            return out[0..Sha256.digest_length];
        },
        .sha384 => {
            Sha384.hash(data, out[0..Sha384.digest_length], .{});
            return out[0..Sha384.digest_length];
        },
        .sha512 => {
            Sha512.hash(data, out[0..Sha512.digest_length], .{});
            return out[0..Sha512.digest_length];
        },
    }
}

// ── certificate structure walk (local, bounded, no Certificate.parse) ───────

/// The key type of a certificate's SPKI. EC keys are split by named curve
/// (RFC 5480): the curve, not the signature OID, decides the verifier, and a
/// signature OID never says which curve signed.
const PubKeyAlgo = enum { rsa, ec_p256, ec_p384, ec_p521, ed25519, other };

/// The certificate fields OCSP needs, as views over the input DER. Produced by
/// `parseCert` with the bounds-safe reader — never `std.crypto.Certificate.parse`.
const CertView = struct {
    tbs: []const u8, // tbsCertificate TLV — the signed message
    serial: []const u8, // serialNumber INTEGER content
    issuer_name: []const u8, // issuer Name TLV (full SEQUENCE)
    subject_name: []const u8, // subject Name TLV (full SEQUENCE)
    not_before_unix: i64,
    not_after_unix: i64,
    spki: []const u8, // subjectPublicKeyInfo TLV (feed to rsa.PublicKey.fromDer)
    pub_key_bits: []const u8, // subjectPublicKey BIT STRING value (unused-bits octet stripped)
    pub_key_algo: PubKeyAlgo,
    sig_alg_oid: []const u8, // outer signatureAlgorithm OID content
    signature: []const u8, // signatureValue BIT STRING value (unused-bits octet stripped)
};

/// `params` is the AlgorithmIdentifier's parameters content (an OID for EC's
/// namedCurve), or null when absent. An EC key without a named curve, or on a
/// curve other than P-256/P-384/P-521, is `.other` — refused later as unsupported.
fn classifyPubKey(oid: []const u8, params: ?[]const u8) PubKeyAlgo {
    if (std.mem.eql(u8, oid, &oid_rsa_encryption)) return .rsa;
    if (std.mem.eql(u8, oid, &oid_ed25519)) return .ed25519; // RFC 8410: parameters MUST be absent
    if (std.mem.eql(u8, oid, &oid_ec_public_key)) {
        const curve = params orelse return .other;
        if (std.mem.eql(u8, curve, &oid_prime256v1)) return .ec_p256;
        if (std.mem.eql(u8, curve, &oid_secp384r1)) return .ec_p384;
        if (std.mem.eql(u8, curve, &oid_secp521r1)) return .ec_p521;
    }
    return .other;
}

fn parseCert(bytes: []const u8) Malformed!CertView {
    const cert = try el(bytes, 0);
    try wantTag(cert, TAG_SEQUENCE);
    const tbs_start = cert.slice.start;
    const tbs = try el(bytes, tbs_start);
    try wantTag(tbs, TAG_SEQUENCE);

    // version [0] EXPLICIT optional, then serialNumber INTEGER.
    var pos = tbs.slice.start;
    var first = try el(bytes, pos);
    if (rawTag(first) == 0xa0) {
        pos = first.slice.end;
        first = try el(bytes, pos);
    }
    const serial = first;
    try wantTag(serial, TAG_INTEGER);

    const sig_alg_seq = try el(bytes, serial.slice.end);
    const issuer_start = sig_alg_seq.slice.end;
    const issuer = try el(bytes, issuer_start);
    try wantTag(issuer, TAG_SEQUENCE);

    const validity = try el(bytes, issuer.slice.end);
    try wantTag(validity, TAG_SEQUENCE);
    const nb_start = validity.slice.start;
    const nb = try el(bytes, nb_start);
    const na_start = nb.slice.end;
    const na = try el(bytes, na_start);
    const not_before = try parseCertTime(bytes, nb);
    const not_after = try parseCertTime(bytes, na);

    const subject_start = validity.slice.end;
    const subject = try el(bytes, subject_start);
    try wantTag(subject, TAG_SEQUENCE);

    const spki_start = subject.slice.end;
    const spki = try el(bytes, spki_start);
    try wantTag(spki, TAG_SEQUENCE);
    const alg_seq = try el(bytes, spki.slice.start);
    try wantTag(alg_seq, TAG_SEQUENCE);
    const alg_oid = try el(bytes, alg_seq.slice.start);
    try wantTag(alg_oid, TAG_OID);
    // namedCurve OID, when the parameters are one (EC); RSA's NULL is not.
    const curve: ?[]const u8 = blk: {
        if (alg_oid.slice.end == alg_seq.slice.end) break :blk null;
        const params = try el(bytes, alg_oid.slice.end);
        try closes(params.slice.end, alg_seq.slice.end);
        if (rawTag(params) != TAG_OID) break :blk null;
        break :blk contentOf(bytes, params);
    };
    const pub_algo = classifyPubKey(contentOf(bytes, alg_oid), curve);
    const spk = try el(bytes, alg_seq.slice.end);
    try wantTag(spk, TAG_BITSTRING);
    const spk_content = contentOf(bytes, spk);
    if (spk_content.len < 1) return error.Malformed; // at least the unused-bits octet
    // subjectPublicKey value = BIT STRING content minus the leading unused-bits
    // octet (public keys are byte-aligned, so it is 0). This is exactly what
    // RFC 6960's issuerKeyHash digests and what SEC1 EC keys need.
    const pub_key_bits = spk_content[1..];

    // Outer signatureAlgorithm + signatureValue (siblings of tbsCertificate).
    const outer_alg = try el(bytes, tbs.slice.end);
    try wantTag(outer_alg, TAG_SEQUENCE);
    // RFC 5280 §4.1.1.2: signatureAlgorithm "MUST contain the same algorithm
    // identifier as the signature field in the sequence tbsCertificate". Only
    // the inner copy is under the issuer's signature, so the outer one is held
    // to it byte for byte. Unchecked, the outer copy's `05 00` NULL parameters
    // were free: all 16 single-bit flips of the two octets left a delegated
    // response verifying `good`.
    if (!std.mem.eql(u8, tlvOf(bytes, serial.slice.end, sig_alg_seq), tlvOf(bytes, tbs.slice.end, outer_alg)))
        return error.Malformed;
    const outer_oid = try el(bytes, outer_alg.slice.start);
    try wantTag(outer_oid, TAG_OID);
    const sig_val = try el(bytes, outer_alg.slice.end);
    try wantTag(sig_val, TAG_BITSTRING);
    const sig_content = contentOf(bytes, sig_val);
    if (sig_content.len < 1) return error.Malformed;
    // X.690 §8.6.2.3 / DER: the initial octet counts the unused bits in the
    // final octet, and a signature is a whole number of octets, so it must be
    // zero. It was never read: flipping it left the response verifying `good`,
    // twice over. The octet is outside `tbsResponseData`, so the signature
    // cannot object to it either.
    if (sig_content[0] != 0) return error.Malformed;

    return .{
        .tbs = tlvOf(bytes, tbs_start, tbs),
        .serial = contentOf(bytes, serial),
        .issuer_name = tlvOf(bytes, issuer_start, issuer),
        .subject_name = tlvOf(bytes, subject_start, subject),
        .not_before_unix = not_before,
        .not_after_unix = not_after,
        .spki = tlvOf(bytes, spki_start, spki),
        .pub_key_bits = pub_key_bits,
        .pub_key_algo = pub_algo,
        .sig_alg_oid = contentOf(bytes, outer_oid),
        .signature = sig_content[1..],
    };
}

// ── time parsing (no system clock; pure text → unix seconds) ────────────────

fn digit(c: u8) Malformed!i64 {
    if (c < '0' or c > '9') return error.Malformed;
    return @as(i64, c - '0');
}

fn num(s: []const u8) Malformed!i64 {
    var acc: i64 = 0;
    for (s) |c| acc = acc * 10 + try digit(c);
    return acc;
}

/// `datefmt.ymdToEpochDay` for the parsed digit fields (year 0..9999, month and
/// day 0..99, never validated here: `ocsp` has always accepted them). A month
/// past 14 wraps within the year as it always did (`(month + 9) % 12`).
fn daysFromCivil(year: i64, month: i64, day: i64) i64 {
    const m: i64 = if (month <= 14) month else @mod(month + 9, 12) + 3;
    return datefmt.ymdToEpochDay(@intCast(year), @intCast(m), @intCast(day));
}

fn ymdhmsToUnix(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) i64 {
    return daysFromCivil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
}

/// Parse an X.509 `Validity` time element (UTCTime `YYMMDDHHMMSSZ` or
/// GeneralizedTime `YYYYMMDDHHMMSSZ`) to unix seconds. UTCTime's 2-digit year
/// uses the RFC 5280 sliding window (00–49 ⇒ 20xx, 50–99 ⇒ 19xx).
fn parseCertTime(bytes: []const u8, e: Element) Malformed!i64 {
    const s = contentOf(bytes, e);
    switch (e.identifier.tag) {
        .utc_time => {
            if (s.len < 13 or s[12] != 'Z') return error.Malformed;
            const yy = try num(s[0..2]);
            const year: i64 = if (yy < 50) 2000 + yy else 1900 + yy;
            return ymdhmsToUnix(year, try num(s[2..4]), try num(s[4..6]), try num(s[6..8]), try num(s[8..10]), try num(s[10..12]));
        },
        .generalized_time => return parseGeneralizedTime(s),
        else => return error.Malformed,
    }
}

/// Parse a bare `GeneralizedTime` content string `YYYYMMDDHHMMSSZ` to unix
/// seconds (the only form RFC 6960 uses for producedAt/thisUpdate/nextUpdate).
fn parseGeneralizedTime(s: []const u8) Malformed!i64 {
    if (s.len < 15 or s[14] != 'Z') return error.Malformed;
    return ymdhmsToUnix(try num(s[0..4]), try num(s[4..6]), try num(s[6..8]), try num(s[8..10]), try num(s[10..12]), try num(s[12..14]));
}

// ════════════════════════════════════════════════════════════════════════════
// Request building
// ════════════════════════════════════════════════════════════════════════════

pub const RequestHashAlgo = enum {
    sha1,
    sha256,

    fn oid(self: RequestHashAlgo) []const u8 {
        return switch (self) {
            .sha1 => &oid_sha1,
            .sha256 => &oid_sha256,
        };
    }
    fn hash(self: RequestHashAlgo) HashAlgo {
        return switch (self) {
            .sha1 => .sha1,
            .sha256 => .sha256,
        };
    }
};

pub const RequestOptions = struct {
    /// CertID hash algorithm. SHA-1 is the classic OCSP profile default (still
    /// what most responders key on); SHA-256 is also offered.
    hash: RequestHashAlgo = .sha1,
    /// Optional `id-pkix-ocsp-nonce` value. Keep it and pass the same bytes to
    /// `verify`'s `expected_nonce` to bind request↔response.
    nonce: ?[]const u8 = null,
    /// Sign the request (RFC 6960 §4.1.2 `optionalSignature`, the shape of
    /// OpenSSL's `OCSP_request_sign` / `openssl ocsp -signer`). Null: no
    /// signature, and the bytes are exactly those of an unsigned request.
    signer: ?RequestSigner = null,
};

/// Who signs a request and how. The `requestorName` is the subject name of
/// `cert_der` as a `directoryName`, as OpenSSL sets it.
pub const RequestSigner = struct {
    /// The signature algorithm follows from the key, as in `createResponse`.
    key: SigningKey,
    /// The signer's certificate (DER): its subject is the `requestorName`.
    /// Its public key must be the one of `key`; that is not checked here (as
    /// in `createResponse`), a mismatch fails the verifier.
    cert_der: []const u8,
    /// Put `cert_der` into the signature's `certs` (OpenSSL's default;
    /// `OCSP_NOCERTS` leaves it out).
    embed_signer: bool = true,
    /// Further certificates to carry in `certs`, after the signer's
    /// (`openssl ocsp -sign_other`).
    extra_certs: []const []const u8 = &.{},
};

pub const BuildRequestError = error{ Malformed, OutOfMemory };

/// Build a DER `OCSPRequest` (no optional signature) asking for the status of
/// `subject_cert_der`, whose issuer is `issuer_cert_der`. The returned bytes
/// are owned by `gpa`.
pub fn buildRequest(
    gpa: std.mem.Allocator,
    subject_cert_der: []const u8,
    issuer_cert_der: []const u8,
    opts: RequestOptions,
) BuildRequestError![]u8 {
    const one = [_]CertPair{.{ .subject_cert_der = subject_cert_der, .issuer_cert_der = issuer_cert_der }};
    return buildRequestImpl(gpa, &one, opts);
}

/// A certificate and its issuer, both DER: one question for `buildRequests`
/// or one lookup for `verifyMany`.
pub const CertPair = struct {
    subject_cert_der: []const u8,
    issuer_cert_der: []const u8,
};

/// Build one DER `OCSPRequest` whose `requestList` carries one `Request` per
/// entry of `certs`, in order (RFC 6960 §4.1.1; the `ParseResponseForCert`-per-
/// certificate shape of Go, a multi-id request in OpenSSL). One `opts.hash`
/// and one optional nonce cover the whole request. An empty `certs` is
/// `error.Malformed` (the `requestList` must name at least one certificate).
/// The bytes are owned by `gpa`. `buildRequest` is the one-entry case and its
/// output is unchanged.
pub fn buildRequests(
    gpa: std.mem.Allocator,
    certs: []const CertPair,
    opts: RequestOptions,
) BuildRequestError![]u8 {
    return buildRequestImpl(gpa, certs, opts);
}

fn buildRequestImpl(
    gpa: std.mem.Allocator,
    certs: []const CertPair,
    opts: RequestOptions,
) BuildRequestError![]u8 {
    if (certs.len == 0) return error.Malformed;

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const b: Builder = .{ .a = arena.allocator() };

    const alg_id = try b.seq(&.{ try b.oid(opts.hash.oid()), try b.null() });
    var requests = std.ArrayList([]const u8).empty;
    for (certs) |pair| {
        const subject = try parseCert(pair.subject_cert_der);
        const issuer = try parseCert(pair.issuer_cert_der);
        var name_buf: [64]u8 = undefined;
        var key_buf: [64]u8 = undefined;
        const name_hash = digest(opts.hash.hash(), issuer.subject_name, &name_buf);
        const key_hash = digest(opts.hash.hash(), issuer.pub_key_bits, &key_buf);
        const cert_id = try b.seq(&.{
            alg_id,
            try b.octetString(name_hash),
            try b.octetString(key_hash),
            try b.integerRaw(subject.serial),
        });
        try requests.append(b.a, try b.seq(&.{cert_id}));
    }
    const request_list = try b.seq(requests.items);

    var tbs_parts: [3][]const u8 = undefined;
    var n: usize = 0;
    if (opts.signer) |sg| {
        const cert = try parseCert(sg.cert_der);
        // requestorName [1] EXPLICIT GeneralName, directoryName [4] EXPLICIT Name.
        tbs_parts[n] = try b.explicit(1, try b.explicit(4, cert.subject_name));
        n += 1;
    }
    tbs_parts[n] = request_list;
    n += 1;
    if (opts.nonce) |nonce| {
        // Nonce ::= OCTET STRING; extnValue wraps its DER, so the value is an
        // OCTET STRING nested inside the extnValue OCTET STRING.
        const nonce_ext = try b.seq(&.{
            try b.oid(&oid_ocsp_nonce),
            try b.octetString(try b.octetString(nonce)),
        });
        tbs_parts[n] = try b.explicit(2, try b.seq(&.{nonce_ext})); // requestExtensions [2]
        n += 1;
    }
    const tbs_request = try b.seq(tbs_parts[0..n]);
    if (opts.signer) |sg| {
        const signed = try signMessage(b, sg.key, tbs_request);
        var sig_certs = std.ArrayList([]const u8).empty;
        if (sg.embed_signer) try sig_certs.append(b.a, sg.cert_der);
        for (sg.extra_certs) |c| {
            _ = try parseCert(c);
            try sig_certs.append(b.a, c);
        }
        const signature = if (sig_certs.items.len == 0)
            try b.seq(&.{ signed.alg, signed.value })
        else
            try b.seq(&.{ signed.alg, signed.value, try b.explicit(0, try b.seq(sig_certs.items)) });
        return gpa.dupe(u8, try b.seq(&.{ tbs_request, try b.explicit(0, signature) }));
    }
    const ocsp_request = try b.seq(&.{tbs_request});
    return gpa.dupe(u8, ocsp_request);
}

// ════════════════════════════════════════════════════════════════════════════
// Request parsing (responder side)
// ════════════════════════════════════════════════════════════════════════════

/// A decoded `OCSPRequest` (RFC 6960 §4.1.1), views into the caller's buffer.
/// `requestorName` and the optional signature are decoded and exposed
/// (`requestor_name`, `signature`; Go's `ocsp.ParseRequest` skips both);
/// `verifyRequestSignature` checks the signature. Per-`Request` extensions are
/// skipped.
pub const Request = struct {
    /// Content of the `requestList` SEQUENCE OF `Request`.
    requests: []const u8,
    /// Buffer `requests` indexes into (the whole `OCSPRequest`).
    source: []const u8,
    /// The request's `id-pkix-ocsp-nonce` value, if present; echo it into
    /// `ResponseOptions.nonce`.
    nonce: ?[]const u8,
    /// `requestorName`, if the request carries one.
    requestor_name: ?RequestorName = null,
    /// `optionalSignature`, if the request is signed.
    signature: ?RequestSignature = null,

    /// The `CertID`s in request order.
    pub fn iterator(self: Request) CertIdIterator {
        return .{
            .source = self.source,
            .pos = @intCast(@intFromPtr(self.requests.ptr) - @intFromPtr(self.source.ptr)),
            .end = @intCast(@intFromPtr(self.requests.ptr) - @intFromPtr(self.source.ptr) + self.requests.len),
        };
    }
};

/// A request's `requestorName` (a `GeneralName`). OpenSSL sets and expects
/// a `directoryName`; any other choice is kept as its raw TLV.
pub const RequestorName = union(enum) {
    /// The `Name` TLV (a full SEQUENCE) of a `directoryName [4]`.
    directory_name: []const u8,
    /// The whole `GeneralName` TLV of another choice (dNSName, URI, ...).
    other: []const u8,
};

/// A request's `Signature` (RFC 6960 §4.1.2), views into the request buffer.
/// Chain validation of the requestor's certificate is NOT done here or by
/// `verifyRequestSignature`: whether the signer is trusted is the caller's
/// decision (OpenSSL's `OCSP_request_verify` builds a chain; this module
/// leaves that to the `x509` validator or the caller's own allow-list).
pub const RequestSignature = struct {
    /// The `tbsRequest` TLV, exactly the bytes the signature covers.
    tbs_request: []const u8,
    /// `signatureAlgorithm` OID content octets.
    sig_alg_oid: []const u8,
    /// `signature` BIT STRING value (unused-bits octet stripped).
    signature: []const u8,
    /// `certs [0]` SEQUENCE-OF-Certificate content, if present.
    certs: ?[]const u8,

    /// The embedded certificates (DER, each a SEQUENCE TLV), in order.
    pub fn certIterator(self: RequestSignature) CertIterator {
        return .{ .rest = self.certs orelse &.{} };
    }
};

pub const CertIterator = struct {
    rest: []const u8,

    /// The next certificate, null after the last; `error.Malformed` on a bad encoding.
    pub fn next(self: *CertIterator) ParseError!?[]const u8 {
        if (self.rest.len == 0) return null;
        const e = try el(self.rest, 0);
        try wantTag(e, TAG_SEQUENCE);
        const cert = self.rest[0..e.slice.end];
        self.rest = self.rest[e.slice.end..];
        return cert;
    }
};

/// One `CertID` of a request: which certificate (of which issuer) is asked
/// about. All slices are views into the request buffer.
pub const CertId = struct {
    /// `hashAlgorithm` OID content octets.
    hash_oid: []const u8,
    issuer_name_hash: []const u8,
    issuer_key_hash: []const u8,
    /// `serialNumber` INTEGER content octets (two's complement, as in the certificate).
    serial: []const u8,

    /// True when the hashes are those of `issuer_cert_der` under this CertID's
    /// hash algorithm (SHA-1/256/384/512); false for another issuer, an
    /// unknown hash algorithm or an unparsable issuer.
    pub fn namesIssuer(self: CertId, issuer_cert_der: []const u8) bool {
        const algo = hashAlgoFromOid(self.hash_oid) orelse return false;
        const issuer = parseCert(issuer_cert_der) catch return false;
        var nb: [64]u8 = undefined;
        var kb: [64]u8 = undefined;
        return std.mem.eql(u8, self.issuer_name_hash, digest(algo, issuer.subject_name, &nb)) and
            std.mem.eql(u8, self.issuer_key_hash, digest(algo, issuer.pub_key_bits, &kb));
    }
};

pub const CertIdIterator = struct {
    source: []const u8,
    pos: u32,
    end: u32,

    /// The next `CertID`, null after the last; `error.Malformed` on a bad encoding.
    pub fn next(self: *CertIdIterator) ParseError!?CertId {
        if (self.pos >= self.end) return null;
        const bytes = self.source;
        const req = try el(bytes, self.pos);
        try wantTag(req, TAG_SEQUENCE);
        self.pos = req.slice.end;
        if (req.slice.end > self.end) return error.Malformed;
        const cert_id = try el(bytes, req.slice.start);
        try wantTag(cert_id, TAG_SEQUENCE);
        const alg_seq = try el(bytes, cert_id.slice.start);
        try wantTag(alg_seq, TAG_SEQUENCE);
        const alg_oid = try el(bytes, alg_seq.slice.start);
        try wantTag(alg_oid, TAG_OID);
        try checkAlgParams(bytes, alg_seq, alg_oid);
        const name_hash = try el(bytes, alg_seq.slice.end);
        try wantTag(name_hash, TAG_OCTETSTRING);
        const key_hash = try el(bytes, name_hash.slice.end);
        try wantTag(key_hash, TAG_OCTETSTRING);
        const serial = try el(bytes, key_hash.slice.end);
        try wantTag(serial, TAG_INTEGER);
        try closes(serial.slice.end, cert_id.slice.end);
        // singleRequestExtensions [0] EXPLICIT, optional: nothing else may follow the CertID.
        if (cert_id.slice.end < req.slice.end) {
            const sx = try el(bytes, cert_id.slice.end);
            try wantTag(sx, 0xa0);
            try closes(sx.slice.end, req.slice.end);
        }
        return .{
            .hash_oid = contentOf(bytes, alg_oid),
            .issuer_name_hash = contentOf(bytes, name_hash),
            .issuer_key_hash = contentOf(bytes, key_hash),
            .serial = contentOf(bytes, serial),
        };
    }
};

/// Bounds-checked, allocation-free decode of an `OCSPRequest` (a responder's
/// input; Go's `ParseRequest`, OpenSSL's `d2i_OCSP_REQUEST`). Rejects trailing
/// garbage, an empty `requestList` and every non-DER encoding the response
/// parser rejects; the request's `CertID`s are decoded on iteration.
pub fn parseRequest(bytes: []const u8) ParseError!Request {
    const outer = try el(bytes, 0);
    try wantTag(outer, TAG_SEQUENCE);
    if (outer.slice.end != bytes.len) return error.Malformed;
    const tbs = try el(bytes, outer.slice.start);
    try wantTag(tbs, TAG_SEQUENCE);
    // optionalSignature [0] EXPLICIT Signature, the only thing after tbsRequest.
    var signature: ?RequestSignature = null;
    if (tbs.slice.end < outer.slice.end) {
        const sig = try el(bytes, tbs.slice.end);
        try wantTag(sig, 0xa0);
        try closes(sig.slice.end, outer.slice.end);
        signature = try parseRequestSignature(bytes, sig, tlvOf(bytes, outer.slice.start, tbs));
    }
    var pos = tbs.slice.start;
    var e = try el(bytes, pos);
    if (rawTag(e) == 0xa0) { // version [0] EXPLICIT INTEGER DEFAULT v1
        const v = try el(bytes, e.slice.start);
        try wantTag(v, TAG_INTEGER);
        try closes(v.slice.end, e.slice.end);
        pos = e.slice.end;
        e = try el(bytes, pos);
    }
    var requestor_name: ?RequestorName = null;
    if (rawTag(e) == 0xa1) { // requestorName [1] EXPLICIT GeneralName
        const gn = try el(bytes, e.slice.start);
        try closes(gn.slice.end, e.slice.end);
        if (rawTag(gn) == 0xa4) { // directoryName [4] EXPLICIT Name
            const name = try el(bytes, gn.slice.start);
            try wantTag(name, TAG_SEQUENCE);
            try closes(name.slice.end, gn.slice.end);
            requestor_name = .{ .directory_name = tlvOf(bytes, gn.slice.start, name) };
        } else {
            requestor_name = .{ .other = tlvOf(bytes, e.slice.start, gn) };
        }
        pos = e.slice.end;
        e = try el(bytes, pos);
    }
    try wantTag(e, TAG_SEQUENCE); // requestList
    if (e.slice.start == e.slice.end) return error.Malformed;
    var nonce: ?[]const u8 = null;
    if (e.slice.end < tbs.slice.end) {
        const rx = try el(bytes, e.slice.end);
        try wantTag(rx, 0xa2); // requestExtensions [2] EXPLICIT
        try closes(rx.slice.end, tbs.slice.end);
        const exts_seq = try el(bytes, rx.slice.start);
        try wantTag(exts_seq, TAG_SEQUENCE);
        try closes(exts_seq.slice.end, rx.slice.end);
        nonce = try findNonce(bytes, exts_seq);
    }
    const req: Request = .{
        .requests = contentOf(bytes, e),
        .source = bytes,
        .nonce = nonce,
        .requestor_name = requestor_name,
        .signature = signature,
    };
    // Validate every CertID up front, so a caller's iteration cannot meet a malformed one half-way.
    var it = req.iterator();
    while (try it.next()) |_| {}
    return req;
}

/// `Signature ::= SEQUENCE { signatureAlgorithm, signature BIT STRING,
/// certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }` inside `sig`
/// (`optionalSignature [0]`), held to the same strictness as a response's.
fn parseRequestSignature(bytes: []const u8, sig: Element, tbs_request: []const u8) Malformed!RequestSignature {
    const seq = try el(bytes, sig.slice.start);
    try wantTag(seq, TAG_SEQUENCE);
    try closes(seq.slice.end, sig.slice.end);
    const alg = try el(bytes, seq.slice.start);
    try wantTag(alg, TAG_SEQUENCE);
    const oid = try el(bytes, alg.slice.start);
    try wantTag(oid, TAG_OID);
    try checkAlgParams(bytes, alg, oid);
    const val = try el(bytes, alg.slice.end);
    try wantTag(val, TAG_BITSTRING);
    const content = contentOf(bytes, val);
    if (content.len < 1 or content[0] != 0) return error.Malformed; // whole octets only
    var certs: ?[]const u8 = null;
    if (val.slice.end < seq.slice.end) {
        const ctx = try el(bytes, val.slice.end);
        try wantTag(ctx, 0xa0);
        try closes(ctx.slice.end, seq.slice.end);
        const list = try el(bytes, ctx.slice.start);
        try wantTag(list, TAG_SEQUENCE);
        try closes(list.slice.end, ctx.slice.end);
        certs = contentOf(bytes, list);
    }
    const out: RequestSignature = .{
        .tbs_request = tbs_request,
        .sig_alg_oid = contentOf(bytes, oid),
        .signature = content[1..],
        .certs = certs,
    };
    var it = out.certIterator(); // every embedded certificate is at least a SEQUENCE
    while (try it.next()) |_| {}
    return out;
}

pub const RequestVerifyError = error{
    /// The request carries no `optionalSignature`.
    Unsigned,
    /// The signer certificate does not decode.
    Malformed,
    /// `requestorName` is present and is not the signer certificate's subject
    /// as a `directoryName`.
    RequestorMismatch,
    /// The signature algorithm is not supported, or does not fit the key type.
    UnsupportedSignatureAlgorithm,
    /// The signer certificate's public key could not be loaded.
    InvalidSignerKey,
    /// The signature does not verify over the `tbsRequest`.
    SignatureInvalid,
};

/// Check the signature of a request (RFC 6960 §4.1.2; OpenSSL's
/// `OCSP_request_verify` without its chain building) under the public key of
/// `signer_cert_der`, with the algorithms `verify` accepts for responses (RSA
/// PKCS#1 v1.5 SHA-1/256/384/512, ECDSA P-256/P-384/P-521 with SHA-256/384/512,
/// Ed25519). When the request names a requestor, that name must be the
/// certificate's subject.
///
/// This decides nothing about trust: pick `signer_cert_der` from
/// `Request.signature.?.certIterator()` (match its subject to `requestor_name`)
/// or from your own table, and validate that certificate to a CA you trust
/// (the `x509` chain validator) yourself. A signature that verifies under an
/// untrusted certificate proves nothing.
pub fn verifyRequestSignature(request: Request, signer_cert_der: []const u8) RequestVerifyError!void {
    const sig = request.signature orelse return error.Unsigned;
    const cert = parseCert(signer_cert_der) catch return error.Malformed;
    if (request.requestor_name) |rn| switch (rn) {
        .directory_name => |name| if (!std.mem.eql(u8, name, cert.subject_name)) return error.RequestorMismatch,
        .other => return error.RequestorMismatch,
    };
    verifySignature(cert.pub_key_algo, cert.spki, cert.pub_key_bits, sig.sig_alg_oid, sig.tbs_request, sig.signature) catch |e| switch (e) {
        error.UnsupportedSignatureAlgorithm => return error.UnsupportedSignatureAlgorithm,
        error.InvalidResponderKey => return error.InvalidSignerKey,
        else => return error.SignatureInvalid,
    };
}

// ════════════════════════════════════════════════════════════════════════════
// Response creation (responder side)
// ════════════════════════════════════════════════════════════════════════════

/// The key a response is signed with; the signature algorithm follows from it
/// (RFC 6960 §4.2.1 / RFC 5758 / RFC 8410): RSA PKCS#1 v1.5 with `hash`,
/// ECDSA P-256 with SHA-256 (RFC 6979 deterministic), ECDSA P-384 with SHA-384
/// (RFC 6979 deterministic), ECDSA P-521 with SHA-512 (RFC 6979 deterministic), Ed25519.
pub const SigningKey = union(enum) {
    rsa: struct {
        key: *const rsa.SecretKey,
        hash: enum { sha256, sha384, sha512 } = .sha256,
    },
    /// The 32-byte P-256 private scalar.
    ecdsa_p256: *const [32]u8,
    /// std's type, signed with the `p384` module. Build it with
    /// `p384PairFromScalar`, not with std's `KeyPair.fromSecretKey` or
    /// `generate`: those multiply the base point by the secret in your own
    /// program, where std's code can branch on it.
    ecdsa_p384: *const StdP384.KeyPair,
    /// The `p521` module's key pair (`KeyPair.fromSecretKeyInto`).
    ecdsa_p521: *const p521.EcdsaP521Sha512.KeyPair,
    ed25519: *const std.crypto.sign.Ed25519.KeyPair,
};

const StdP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const StdEd25519 = std.crypto.sign.Ed25519;
const EcdsaP384 = p384.EcdsaP384Sha384;

/// The std P-384 key pair of the big-endian private scalar `scalar`, its
/// public point computed by the `p384` module (see `SigningKey.ecdsa_p384`).
/// `error.InvalidKey` for a scalar outside [1, n - 1]; `out` is then zeroed.
pub fn p384PairFromScalar(out: *StdP384.KeyPair, scalar: *const [48]u8) error{InvalidKey}!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    var sk: EcdsaP384.SecretKey = .{ .bytes = scalar.* };
    defer std.crypto.secureZero(u8, &sk.bytes);
    var pair: EcdsaP384.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    EcdsaP384.KeyPair.fromSecretKeyInto(&pair, &sk) catch return error.InvalidKey;
    const sec1 = pair.public_key.toUncompressedSec1();
    std.valgrind.memcheck.makeMemDefined(&sec1); // ctgrind: the public key is public
    out.public_key = StdP384.PublicKey.fromSec1(&sec1) catch return error.InvalidKey;
    out.secret_key.bytes = scalar.*;
}

/// One `SingleResponse` to create: the status of one certificate.
pub const ResponseEntry = struct {
    /// Certificate of the issuing CA (DER); its subject name and public key
    /// give the `CertID` hashes.
    issuer_cert_der: []const u8,
    /// Serial number of the certificate: INTEGER content octets, as
    /// `CertId.serial` carries them.
    serial: []const u8,
    status: CertStatus,
    this_update_unix: i64,
    /// Absent: "newer information is available at any time" (RFC 6960 §2.4).
    next_update_unix: ?i64 = null,
    /// `CertID` hash algorithm; answer with what the request asked for (Go and
    /// OpenSSL echo the request's; default SHA-1, the classic profile).
    hash: RequestHashAlgo = .sha1,
};

pub const ResponderIdKind = enum { by_name, by_key };

pub const ResponseOptions = struct {
    /// The responder's certificate (DER): the issuing CA's own, or a delegate
    /// carrying id-kp-OCSPSigning. Its subject name or key hash is the
    /// `ResponderID`; its key must be the `SigningKey`'s.
    responder_cert_der: []const u8,
    /// OpenSSL's default is the name (`OCSP_RESPID_KEY` selects the key hash);
    /// Go's `CreateResponse` uses the key hash. Both are verified alike.
    responder_id: ResponderIdKind = .by_name,
    produced_at_unix: i64,
    /// The request's nonce (`Request.nonce`), echoed in `responseExtensions`.
    nonce: ?[]const u8 = null,
    /// Certificates to carry in `certs` (a delegated responder's certificate;
    /// OpenSSL embeds the signer unless `OCSP_NOCERTS`, Go embeds
    /// `template.Certificate`). Empty: none.
    embed_certs: []const []const u8 = &.{},
};

pub const CreateResponseError = error{
    /// An input certificate does not decode, no entries, a time outside
    /// years 0..9999, or a signing key that fails.
    Malformed,
    OutOfMemory,
};

/// A fixed error `OCSPResponse` (RFC 6960 §2.3: no `responseBytes`), e.g.
/// `.malformed_request`, `.try_later`, `.unauthorized` — Go's
/// `ocsp.MalformedRequestErrorResponse` and friends. `.successful` is not an
/// error response (`successful` without `responseBytes` is malformed).
pub fn errorResponse(status: ResponseStatus) error{NotAnError}![5]u8 {
    if (status == .successful) return error.NotAnError;
    return .{ 0x30, 0x03, 0x0a, 0x01, @backingInt(status) };
}

/// Create and sign a successful `OCSPResponse` answering `entries` (one
/// `SingleResponse` each, in order) — Go's `ocsp.CreateResponse`, OpenSSL's
/// `OCSP_basic_sign`. `verify` accepts the result for an entry's certificate
/// when the responder is the issuer or a delegate it signed. The bytes are
/// owned by `gpa`.
// secret-api-ok: SigningKey is a union of BORROWED pointers (a by-value copy copies a pointer, never key bytes)
pub fn createResponse(
    gpa: std.mem.Allocator,
    entries: []const ResponseEntry,
    key: SigningKey,
    opts: ResponseOptions,
) CreateResponseError![]u8 {
    if (entries.len == 0) return error.Malformed;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const b: Builder = .{ .a = arena.allocator() };

    var singles = std.ArrayList([]const u8).empty;
    for (entries) |ent| {
        const issuer = try parseCert(ent.issuer_cert_der);
        if (ent.serial.len == 0) return error.Malformed;
        var name_buf: [64]u8 = undefined;
        var key_buf: [64]u8 = undefined;
        const name_hash = digest(ent.hash.hash(), issuer.subject_name, &name_buf);
        const key_hash = digest(ent.hash.hash(), issuer.pub_key_bits, &key_buf);
        const cert_id = try b.seq(&.{
            try b.seq(&.{ try b.oid(ent.hash.oid()), try b.null() }),
            try b.octetString(name_hash),
            try b.octetString(key_hash),
            try b.integerRaw(ent.serial),
        });
        const status_der = switch (ent.status) {
            .good => try b.implicitPrimitive(0, &.{}),
            .unknown => try b.implicitPrimitive(2, &.{}),
            .revoked => |r| blk: {
                var tb: [15]u8 = undefined;
                const info = if (r.reason) |code|
                    try std.mem.concat(b.a, u8, &.{ try b.generalizedTime(try formatGeneralizedTime(r.revocation_time_unix, &tb)), try b.explicit(0, try b.enumerated(code)) })
                else
                    try b.generalizedTime(try formatGeneralizedTime(r.revocation_time_unix, &tb));
                break :blk try b.tlv(0xa1, info); // revoked [1] IMPLICIT RevokedInfo
            },
        };
        var tb1: [15]u8 = undefined;
        var tb2: [15]u8 = undefined;
        const this_update = try b.generalizedTime(try formatGeneralizedTime(ent.this_update_unix, &tb1));
        const single = if (ent.next_update_unix) |nu|
            try b.seq(&.{ cert_id, status_der, this_update, try b.explicit(0, try b.generalizedTime(try formatGeneralizedTime(nu, &tb2))) })
        else
            try b.seq(&.{ cert_id, status_der, this_update });
        try singles.append(b.a, single);
    }

    const responder = try parseCert(opts.responder_cert_der);
    const responder_id = switch (opts.responder_id) {
        .by_name => try b.explicit(1, responder.subject_name),
        .by_key => blk: {
            var kh: [20]u8 = undefined;
            Sha1.hash(responder.pub_key_bits, &kh, .{});
            break :blk try b.explicit(2, try b.octetString(&kh));
        },
    };
    var pb: [15]u8 = undefined;
    var rd_parts = std.ArrayList([]const u8).empty;
    try rd_parts.append(b.a, responder_id);
    try rd_parts.append(b.a, try b.generalizedTime(try formatGeneralizedTime(opts.produced_at_unix, &pb)));
    try rd_parts.append(b.a, try b.seq(singles.items));
    if (opts.nonce) |n| {
        const nonce_ext = try b.seq(&.{
            try b.oid(&oid_ocsp_nonce),
            try b.octetString(try b.octetString(n)),
        });
        try rd_parts.append(b.a, try b.explicit(1, try b.seq(&.{nonce_ext}))); // responseExtensions [1]
    }
    const tbs = try b.seq(rd_parts.items);

    const signed = try signMessage(b, key, tbs);
    const sig_alg = signed.alg;
    const sigval = signed.value;

    var bor_parts = std.ArrayList([]const u8).empty;
    try bor_parts.appendSlice(b.a, &.{ tbs, sig_alg, sigval });
    if (opts.embed_certs.len != 0) {
        for (opts.embed_certs) |c| _ = try parseCert(c);
        try bor_parts.append(b.a, try b.explicit(0, try b.seq(opts.embed_certs)));
    }
    const bor = try b.seq(bor_parts.items);
    const response_bytes = try b.seq(&.{ try b.oid(&oid_ocsp_basic), try b.octetString(bor) });
    const ocsp_response = try b.seq(&.{
        try b.enumerated(0), // successful
        try b.explicit(0, response_bytes),
    });
    return gpa.dupe(u8, ocsp_response);
}

/// A signature as it sits in a `BasicOCSPResponse` or an `OCSPRequest`'s
/// `Signature`: the `AlgorithmIdentifier` and the `BIT STRING`, both DER.
const SignedParts = struct { alg: []const u8, value: []const u8 };

/// Sign `msg` (a `tbsResponseData` or a `tbsRequest`) with `key`; the one place
/// that touches the secret, so a response and a request go through the same
/// burn and wipe handling.
// secret-api-ok: SigningKey is a union of BORROWED pointers (a by-value copy copies a pointer, never key bytes)
fn signMessage(b: Builder, key: SigningKey, tbs: []const u8) CreateResponseError!SignedParts {
    var sig_alg: []const u8 = undefined;
    var sigval: []const u8 = undefined;
    switch (key) {
        .rsa => |k| {
            var out: [rsa.max_modulus_len]u8 = undefined;
            const sig = switch (k.hash) {
                .sha256 => rsa.signPkcs1v15(k.key, Sha256, tbs, &out),
                .sha384 => rsa.signPkcs1v15(k.key, Sha384, tbs, &out),
                .sha512 => rsa.signPkcs1v15(k.key, Sha512, tbs, &out),
            } catch return error.Malformed;
            sigval = try b.bitString(sig);
            const oid = switch (k.hash) {
                .sha256 => &oid_sha256_rsa,
                .sha384 => &oid_sha384_rsa,
                .sha512 => &oid_sha512_rsa,
            };
            sig_alg = try b.seq(&.{ try b.oid(oid), try b.null() });
        },
        .ecdsa_p256 => |sk| {
            const rs = p256.sign.ecdsaSignDeterministic(sk, tbs) catch return error.Malformed;
            var buf: [p256.sign.der_max_len]u8 = undefined;
            sigval = try b.bitString(p256.sign.rawToDer(rs, &buf));
            sig_alg = try b.seq(&.{try b.oid(&oid_ecdsa_sha256)});
        },
        .ecdsa_p384 => |kp| {
            var sk: EcdsaP384.SecretKey = .{ .bytes = kp.secret_key.bytes };
            defer std.crypto.secureZero(u8, &sk.bytes);
            var sig: EcdsaP384.Signature = undefined;
            EcdsaP384.signWithSecretKey(&sig, &sk, tbs, null) catch return error.Malformed;
            var buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
            sigval = try b.bitString(sig.toDer(&buf));
            sig_alg = try b.seq(&.{try b.oid(&oid_ecdsa_sha384)});
        },
        .ecdsa_p521 => |kp| {
            const E = p521.EcdsaP521Sha512;
            var h: [Sha512.digest_length]u8 = undefined;
            Sha512.hash(tbs, &h, .{});
            var sig: E.Signature = undefined;
            E.KeyPair.signPrehashedInto(&sig, kp, &h, null) catch return error.Malformed;
            var buf: [E.Signature.der_encoded_length_max]u8 = undefined;
            sigval = try b.bitString(sig.toDer(&buf));
            sig_alg = try b.seq(&.{try b.oid(&oid_ecdsa_sha512)});
        },
        .ed25519 => |kp| {
            var sig: [StdEd25519.Signature.encoded_length]u8 = undefined;
            try burn.run(burn.ed25519_burn, error{Malformed}!void, signEd25519, .{ &sig, kp, tbs });
            sigval = try b.bitString(&sig);
            sig_alg = try b.seq(&.{try b.oid(&oid_ed25519)});
        },
    }
    return .{ .alg = sig_alg, .value = sigval };
}

/// std's Ed25519 signature of `msg`, run under `burn.run`: std leaves the
/// expanded key and the nonce in its frames. Copies `kp` into the call (std
/// takes the key pair by value), which the same burn covers.
fn signEd25519(out: *[StdEd25519.Signature.encoded_length]u8, kp: *const StdEd25519.KeyPair, msg: []const u8) error{Malformed}!void {
    const sig = kp.sign(msg, null) catch return error.Malformed;
    out.* = sig.toBytes(); // public
}

/// `YYYYMMDDHHMMSSZ` for a unix time (years 0..9999 only, the GeneralizedTime
/// range RFC 6960 allows and the parser reads back).
fn formatGeneralizedTime(unix: i64, buf: *[15]u8) error{Malformed}![]const u8 {
    const p = datefmt.unixToParts(unix);
    if (p.year < 0 or p.year > 9999) return error.Malformed;
    _ = std.fmt.bufPrint(buf, "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{ @as(u32, @intCast(p.year)), p.month, p.day, p.hour, p.minute, p.second }) catch return error.Malformed;
    return buf;
}

// ════════════════════════════════════════════════════════════════════════════
// Response parsing
// ════════════════════════════════════════════════════════════════════════════

pub const ResponseStatus = enum(u8) {
    successful = 0,
    malformed_request = 1,
    internal_error = 2,
    try_later = 3,
    sig_required = 5,
    unauthorized = 6,
    _,
};

/// Responder identity from the response's `ResponderID` CHOICE.
pub const Responder = union(enum) {
    /// `byName [1]` — the full `Name` SEQUENCE TLV.
    by_name: []const u8,
    /// `byKey [2]` — a `KeyHash` (SHA-1 of the responder's public key).
    by_key: []const u8,
};

/// A decoded `id-pkix-ocsp-basic` `BasicOCSPResponse`. All slices are views
/// into the buffer passed to `parseResponse`, which the caller must keep alive.
pub const Basic = struct {
    /// `tbsResponseData` TLV — exactly the bytes the responder signature covers.
    tbs_response_data: []const u8,
    responder: Responder,
    produced_at_unix: i64,
    /// `SingleResponse` SEQUENCE-OF content bytes (iterated during `verify`).
    responses: []const u8,
    /// Buffer the response slices index into (the whole `OCSPResponse` DER).
    source: []const u8,
    sig_alg_oid: []const u8,
    /// `signature` BIT STRING value (unused-bits octet stripped).
    signature: []const u8,
    /// `certs [0]` SEQUENCE-OF-Certificate content, if present (delegated
    /// responder cert chain).
    certs: ?[]const u8,
    /// Response `id-pkix-ocsp-nonce` value, if present.
    nonce: ?[]const u8,
};

pub const Response = struct {
    status: ResponseStatus,
    /// Present iff `status == .successful` and the response is `id-pkix-ocsp-basic`.
    basic: ?Basic,
};

pub const ParseError = error{Malformed};

/// Bounds-checked DER decode of an `OCSPResponse`. Never allocates, never
/// panics on malformed input, rejects trailing garbage past the outer SEQUENCE.
pub fn parseResponse(bytes: []const u8) ParseError!Response {
    const outer = try el(bytes, 0);
    try wantTag(outer, TAG_SEQUENCE);
    if (outer.slice.end != bytes.len) return error.Malformed; // no trailing garbage

    const status_elem = try el(bytes, outer.slice.start);
    if (rawTag(status_elem) != 0x0a) return error.Malformed; // ENUMERATED
    const status_bytes = contentOf(bytes, status_elem);
    if (status_bytes.len != 1) return error.Malformed;
    const status: ResponseStatus = @fromBackingInt(@intCast(status_bytes[0]));

    if (status != .successful) return .{ .status = status, .basic = null };

    // responseBytes [0] EXPLICIT ResponseBytes.
    if (status_elem.slice.end >= outer.slice.end) return error.Malformed;
    const rb_ctx = try el(bytes, status_elem.slice.end);
    if (rawTag(rb_ctx) != 0xa0) return error.Malformed;
    const rb = try el(bytes, rb_ctx.slice.start); // ResponseBytes SEQUENCE
    try wantTag(rb, TAG_SEQUENCE);
    try closes(rb.slice.end, rb_ctx.slice.end); // [0] EXPLICIT holds exactly one
    try closes(rb_ctx.slice.end, outer.slice.end);
    const resp_type = try el(bytes, rb.slice.start);
    try wantTag(resp_type, TAG_OID);
    const resp_octet = try el(bytes, resp_type.slice.end);
    try wantTag(resp_octet, TAG_OCTETSTRING);
    try closes(resp_octet.slice.end, rb.slice.end);

    if (!std.mem.eql(u8, contentOf(bytes, resp_type), &oid_ocsp_basic)) {
        // Successful but a response type we do not decode (fail closed at verify).
        return .{ .status = status, .basic = null };
    }

    const basic = try parseBasic(bytes, resp_octet);
    return .{ .status = status, .basic = basic };
}

fn parseBasic(bytes: []const u8, resp_octet: Element) Malformed!Basic {
    // resp_octet content = BasicOCSPResponse SEQUENCE.
    const bor = try el(bytes, resp_octet.slice.start);
    try wantTag(bor, TAG_SEQUENCE);
    try closes(bor.slice.end, resp_octet.slice.end);

    const tbs_start = bor.slice.start;
    const tbs = try el(bytes, tbs_start); // ResponseData
    try wantTag(tbs, TAG_SEQUENCE);

    const sig_alg = try el(bytes, tbs.slice.end); // signatureAlgorithm
    try wantTag(sig_alg, TAG_SEQUENCE);
    const sig_alg_oid = try el(bytes, sig_alg.slice.start);
    try wantTag(sig_alg_oid, TAG_OID);
    try checkAlgParams(bytes, sig_alg, sig_alg_oid);

    const sig_val = try el(bytes, sig_alg.slice.end); // signature BIT STRING
    try wantTag(sig_val, TAG_BITSTRING);
    const sig_content = contentOf(bytes, sig_val);
    if (sig_content.len < 1) return error.Malformed;
    // X.690 §8.6.2.3 / DER: the initial octet counts the unused bits in the
    // final octet, and a signature is a whole number of octets, so it must be
    // zero. It was never read: flipping it left the response verifying `good`,
    // twice over. The octet is outside `tbsResponseData`, so the signature
    // cannot object to it either.
    if (sig_content[0] != 0) return error.Malformed;

    // certs [0] EXPLICIT SEQUENCE OF Certificate, optional.
    var certs: ?[]const u8 = null;
    if (sig_val.slice.end < bor.slice.end) {
        const certs_ctx = try el(bytes, sig_val.slice.end);
        if (rawTag(certs_ctx) == 0xa0) {
            const certs_seq = try el(bytes, certs_ctx.slice.start);
            try wantTag(certs_seq, TAG_SEQUENCE);
            try closes(certs_seq.slice.end, certs_ctx.slice.end);
            try closes(certs_ctx.slice.end, bor.slice.end);
            certs = contentOf(bytes, certs_seq);
        }
    }

    // ── ResponseData fields ──
    var pos = tbs.slice.start;
    var e = try el(bytes, pos);
    if (rawTag(e) == 0xa0) { // version [0] EXPLICIT, skip
        pos = e.slice.end;
        e = try el(bytes, pos);
    }
    const responder: Responder = switch (rawTag(e)) {
        0xa1 => .{ .by_name = tlvOf(bytes, e.slice.start, try el(bytes, e.slice.start)) },
        0xa2 => blk: {
            const kh = try el(bytes, e.slice.start);
            try wantTag(kh, TAG_OCTETSTRING);
            break :blk .{ .by_key = contentOf(bytes, kh) };
        },
        else => return error.Malformed,
    };

    const produced = try el(bytes, e.slice.end);
    const produced_at = try parseGeneralizedTime(contentOf(bytes, produced));

    const responses_seq = try el(bytes, produced.slice.end);
    try wantTag(responses_seq, TAG_SEQUENCE);

    // responseExtensions [1] EXPLICIT, optional — scan for the nonce.
    var nonce: ?[]const u8 = null;
    if (responses_seq.slice.end < tbs.slice.end) {
        const re_ctx = try el(bytes, responses_seq.slice.end);
        if (rawTag(re_ctx) == 0xa1) {
            const re_seq = try el(bytes, re_ctx.slice.start);
            try wantTag(re_seq, TAG_SEQUENCE);
            nonce = try findNonce(bytes, re_seq);
        }
    }

    return .{
        .tbs_response_data = tlvOf(bytes, tbs_start, tbs),
        .responder = responder,
        .produced_at_unix = produced_at,
        .responses = contentOf(bytes, responses_seq),
        .source = bytes,
        .sig_alg_oid = contentOf(bytes, sig_alg_oid),
        .signature = sig_content[1..],
        .certs = certs,
        .nonce = nonce,
    };
}

/// Walk an `Extensions` SEQUENCE, returning the `id-pkix-ocsp-nonce` value
/// (the inner OCTET STRING content), or null.
fn findNonce(bytes: []const u8, exts_seq: Element) Malformed!?[]const u8 {
    var pos = exts_seq.slice.start;
    while (pos < exts_seq.slice.end) {
        const extn = try el(bytes, pos);
        try wantTag(extn, TAG_SEQUENCE);
        pos = extn.slice.end;
        const oid_elem = try el(bytes, extn.slice.start);
        try wantTag(oid_elem, TAG_OID);
        var after = try el(bytes, oid_elem.slice.end);
        if (after.identifier.tag == .boolean) after = try el(bytes, after.slice.end); // skip critical
        try wantTag(after, TAG_OCTETSTRING);
        if (std.mem.eql(u8, contentOf(bytes, oid_elem), &oid_ocsp_nonce)) {
            // extnValue OCTET STRING wraps the DER of Nonce (itself an OCTET STRING).
            const inner = try el(bytes, after.slice.start);
            try wantTag(inner, TAG_OCTETSTRING);
            return contentOf(bytes, inner);
        }
    }
    return null;
}

// ════════════════════════════════════════════════════════════════════════════
// Verification — the security core
// ════════════════════════════════════════════════════════════════════════════

pub const CertStatus = union(enum) {
    good,
    revoked: struct {
        revocation_time_unix: i64,
        /// `CRLReason` code, if the response carried one (RFC 5280 §5.3.1).
        reason: ?u8,
    },
    unknown,
};

pub const Verdict = struct {
    status: CertStatus,
    responder: Responder,
    /// Whether a delegated responder cert (vs the issuing CA directly) signed.
    delegated: bool,
    this_update_unix: i64,
    next_update_unix: ?i64,
    produced_at_unix: i64,
};

pub const VerifyOptions = struct {
    /// Current time in unix seconds — supplied by the caller, NEVER read from a
    /// system clock here.
    now_unix: i64,
    /// Maximum age (seconds) accepted for a response whose `nextUpdate` is
    /// absent: reject if `now > thisUpdate + max_age_seconds`.
    max_age_seconds: i64 = 24 * 60 * 60,
    /// If set, the response MUST carry a matching nonce (RFC 6960 §4.4.1) —
    /// pass the same bytes given to `buildRequest`. Fails closed if the
    /// response omits the nonce.
    expected_nonce: ?[]const u8 = null,
};

pub const VerifyError = error{
    /// `responseStatus` was not `successful`.
    UnsuccessfulResponse,
    /// Successful response but not `id-pkix-ocsp-basic`, or structurally invalid.
    UnsupportedResponseType,
    /// The response, issuer cert, or a responder cert failed bounds-safe decode.
    Malformed,
    /// `subject_cert_der`'s `issuer` Name is not `issuer_cert_der`'s `subject`
    /// Name — the two certificates are not a chain, so no CertID computed from
    /// this issuer can be an answer *about this subject*.
    IssuerMismatch,
    /// No authorized responder: neither the issuer (by name/key) nor a
    /// delegated cert that is issuer-signed.
    UntrustedResponder,
    /// The delegated responder cert lacks the id-kp-OCSPSigning EKU.
    ResponderMissingOcspSigning,
    /// The delegated responder cert is outside its validity window at `now`.
    ResponderCertExpired,
    /// The `tbsResponseData` signature did not verify under the responder key.
    SignatureInvalid,
    /// Responder signature or key algorithm is not supported.
    UnsupportedSignatureAlgorithm,
    /// The issuer/responder public key could not be loaded.
    InvalidResponderKey,
    /// No SingleResponse's CertID recomputes to the subject certificate.
    CertIdMismatch,
    /// `now > nextUpdate` (or `> thisUpdate + max_age` when nextUpdate absent).
    ResponseStale,
    /// `now < thisUpdate`.
    ResponseNotYetValid,
    /// Expected a nonce the response did not carry / did not match.
    NonceMismatch,
};

/// Verify a parsed OCSP response and return the subject certificate's status.
///
/// `issuer_cert_der` is the trusted issuer of `subject_cert_der` (both DER);
/// that claim is *checked*, not assumed — a pair that is not a chain is
/// `error.IssuerMismatch`.
/// The order of checks is security-significant: the responder is authorized and
/// the `tbsResponseData` signature is verified BEFORE any SingleResponse
/// content is trusted; the CertID binding then confirms the response applies to
/// the subject cert; freshness and nonce are checked last.
pub fn verify(
    response: Response,
    issuer_cert_der: []const u8,
    subject_cert_der: []const u8,
    opts: VerifyOptions,
) VerifyError!Verdict {
    if (response.status != .successful) return error.UnsuccessfulResponse;
    const basic = response.basic orelse return error.UnsupportedResponseType;

    const issuer = parseCert(issuer_cert_der) catch return error.Malformed;
    const subject = parseCert(subject_cert_der) catch return error.Malformed;

    // ── 0. The subject↔issuer link ──
    // A `CertID` (RFC 6960 §4.1.1) names a certificate by
    // (issuerNameHash, issuerKeyHash, serialNumber) — it carries no field that
    // identifies the subject certificate on its own. `certIdBinds` therefore
    // binds those hashes to the issuer the CALLER supplied and the serial to
    // the subject the CALLER supplied. If that pair is not actually a chain,
    // the (issuer, serial) the response answers for is a *different*
    // certificate than `subject_cert_der`, and the verdict below would be a
    // confident statement about that other certificate. Reject up front.
    //
    // The comparison is byte-exact over the DER-encoded Name TLVs, i.e. no
    // RFC 5280 §7.1 name canonicalization: two Names that are semantically
    // equal but not byte-identical are refused. That direction is fail-closed
    // (a real chain built by a conforming CA re-encodes the issuer Name
    // verbatim, which is also what the CertID's issuerNameHash requires), so
    // strictness here can only reject, never accept.
    if (!std.mem.eql(u8, subject.issuer_name, issuer.subject_name)) return error.IssuerMismatch;

    // ── 1-3. Authorized responder, signature, nonce ──
    const delegated = try authorize(basic, issuer, opts);

    // ── 4. Find the SingleResponse whose CertID binds to the subject cert ──
    const single = try findMatchingSingle(basic, issuer, subject.serial) orelse
        return error.CertIdMismatch;

    return finishVerdict(basic, single, delegated, opts);
}

/// Steps 1-3 of `verify`: resolve the authorized responder key, verify the
/// signature over `tbsResponseData`, check the nonce. Returns whether a
/// delegated responder certificate (not the issuer itself) signed.
fn authorize(basic: Basic, issuer: CertView, opts: VerifyOptions) VerifyError!bool {
    // ── 1. Resolve the authorized responder key ──
    var responder_algo: PubKeyAlgo = undefined;
    var responder_spki: []const u8 = undefined;
    var responder_bits: []const u8 = undefined;
    var delegated = false;

    if (responderMatches(basic.responder, issuer)) {
        responder_algo = issuer.pub_key_algo;
        responder_spki = issuer.spki;
        responder_bits = issuer.pub_key_bits;
    } else {
        const delegate = try resolveDelegate(basic, issuer, opts.now_unix);
        responder_algo = delegate.pub_key_algo;
        responder_spki = delegate.spki;
        responder_bits = delegate.pub_key_bits;
        delegated = true;
    }

    // ── 2. Verify the responder signature over tbsResponseData ──
    try verifySignature(
        responder_algo,
        responder_spki,
        responder_bits,
        basic.sig_alg_oid,
        basic.tbs_response_data,
        basic.signature,
    );

    // ── 3. Nonce binding (before trusting per-cert content is fine; signature
    //       already authenticated the whole tbs incl. the nonce) ──
    if (opts.expected_nonce) |want| {
        const got = basic.nonce orelse return error.NonceMismatch;
        if (!constEql(want, got)) return error.NonceMismatch;
    }
    return delegated;
}

/// Step 5 of `verify`: freshness of the matched SingleResponse, then the verdict.
fn finishVerdict(basic: Basic, single: SingleResult, delegated: bool, opts: VerifyOptions) VerifyError!Verdict {
    if (opts.now_unix < single.this_update_unix) return error.ResponseNotYetValid;
    if (single.next_update_unix) |nu| {
        if (opts.now_unix > nu) return error.ResponseStale;
    } else if (opts.now_unix > single.this_update_unix +| opts.max_age_seconds) { // saturating: a caller bound of maxInt(i64) means "never stale"
        return error.ResponseStale;
    }

    return .{
        .status = single.status,
        .responder = basic.responder,
        .delegated = delegated,
        .this_update_unix = single.this_update_unix,
        .next_update_unix = single.next_update_unix,
        .produced_at_unix = basic.produced_at_unix,
    };
}

/// What `verifyMany` found for one `CertPair`.
pub const CertOutcome = union(enum) {
    /// The response answers for this certificate (authorized, signed, fresh).
    verdict: Verdict,
    /// The response is valid but no `SingleResponse` names this certificate
    /// (`verify` reports the same case as `error.CertIdMismatch`).
    absent,
    /// This pair could not be answered: any `VerifyError` except
    /// `CertIdMismatch` (e.g. `IssuerMismatch`, `UntrustedResponder` when the
    /// responder is not authorized for THIS pair's issuer, `ResponseStale`
    /// for this certificate's SingleResponse, `NonceMismatch`).
    failed: VerifyError,
};

pub const VerifyManyError = error{
    /// `responseStatus` was not `successful`.
    UnsuccessfulResponse,
    /// Successful response but not `id-pkix-ocsp-basic`.
    UnsupportedResponseType,
    /// `out.len != queries.len`.
    LengthMismatch,
};

/// Look up several certificates in one response: `out[i]` is the outcome for
/// `queries[i]`, exactly what `verify(response, queries[i].issuer_cert_der,
/// queries[i].subject_cert_der, opts)` would decide (a `Verdict`, or its error
/// as `.failed`, or `.absent` for `error.CertIdMismatch`), but consecutive
/// queries sharing an issuer authorize the responder and check the signature
/// once. Each pair is judged on its own: a pair whose issuer the responder is
/// not authorized for, a stale entry or a non-chain pair fails alone and does
/// not affect the others. No allocation; the caller owns `out`.
pub fn verifyMany(
    response: Response,
    queries: []const CertPair,
    out: []CertOutcome,
    opts: VerifyOptions,
) VerifyManyError!void {
    if (out.len != queries.len) return error.LengthMismatch;
    if (response.status != .successful) return error.UnsuccessfulResponse;
    const basic = response.basic orelse return error.UnsupportedResponseType;

    // The last authorization, reused while the issuer bytes stay the same.
    var last_issuer: ?[]const u8 = null;
    var last_auth: VerifyError!bool = false;

    for (queries, out) |q, *slot| {
        slot.* = verifyOneOf(basic, q, opts, &last_issuer, &last_auth);
    }
}

fn verifyOneOf(
    basic: Basic,
    q: CertPair,
    opts: VerifyOptions,
    last_issuer: *?[]const u8,
    last_auth: *VerifyError!bool,
) CertOutcome {
    const issuer = parseCert(q.issuer_cert_der) catch return .{ .failed = error.Malformed };
    const subject = parseCert(q.subject_cert_der) catch return .{ .failed = error.Malformed };
    if (!std.mem.eql(u8, subject.issuer_name, issuer.subject_name)) return .{ .failed = error.IssuerMismatch };

    const reuse = if (last_issuer.*) |li| std.mem.eql(u8, li, q.issuer_cert_der) else false;
    if (!reuse) {
        last_auth.* = authorize(basic, issuer, opts);
        last_issuer.* = q.issuer_cert_der;
    }
    const delegated = last_auth.* catch |e| return .{ .failed = e };

    const single = (findMatchingSingle(basic, issuer, subject.serial) catch |e|
        return .{ .failed = e }) orelse return .absent;
    const v = finishVerdict(basic, single, delegated, opts) catch |e| return .{ .failed = e };
    return .{ .verdict = v };
}

/// Constant-time equality for the nonce comparison (defense against a timing
/// oracle on the nonce, cheap and harmless elsewhere).
fn constEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

/// Does the ResponderID name/key-hash the issuing CA itself?
fn responderMatches(responder: Responder, issuer: CertView) bool {
    switch (responder) {
        .by_name => |name| return std.mem.eql(u8, name, issuer.subject_name),
        .by_key => |kh| {
            var buf: [64]u8 = undefined;
            const h = digest(.sha1, issuer.pub_key_bits, &buf);
            return std.mem.eql(u8, kh, h);
        },
    }
}

/// Locate + authorize a delegated responder cert from `basic.certs`: it must
/// match the ResponderID, be directly signed by the issuer, carry the
/// id-kp-OCSPSigning EKU, and be valid at `now` (RFC 6960 §4.2.2.2).
fn resolveDelegate(basic: Basic, issuer: CertView, now_unix: i64) VerifyError!CertView {
    const certs = basic.certs orelse return error.UntrustedResponder;
    const bytes = basic.source;
    var pos: u32 = @intCast(@intFromPtr(certs.ptr) - @intFromPtr(bytes.ptr));
    const end: u32 = pos + @as(u32, @intCast(certs.len));

    while (pos < end) {
        const cert_elem = el(bytes, pos) catch return error.Malformed;
        try wantTag(cert_elem, TAG_SEQUENCE);
        const cert_der = bytes[pos..cert_elem.slice.end];
        pos = cert_elem.slice.end;

        const cand = parseCert(cert_der) catch return error.Malformed;
        if (!candidateMatchesResponder(cand, basic.responder)) continue;

        // Directly signed by the issuer (the only chaining RFC 6960 requires).
        verifySignature(
            issuer.pub_key_algo,
            issuer.spki,
            issuer.pub_key_bits,
            cand.sig_alg_oid,
            cand.tbs,
            cand.signature,
        ) catch |e| switch (e) {
            error.SignatureInvalid => return error.UntrustedResponder,
            else => return e,
        };

        // id-kp-OCSPSigning EKU specifically -- anyEKU does NOT authorize an
        // OCSP responder (RFC 6960 §4.2.2.2); see `hasOcspSigningEku`.
        if (!try hasOcspSigningEku(cert_der)) return error.ResponderMissingOcspSigning;

        // Validity window.
        if (now_unix < cand.not_before_unix or now_unix > cand.not_after_unix)
            return error.ResponderCertExpired;

        return cand;
    }
    return error.UntrustedResponder;
}

fn candidateMatchesResponder(cand: CertView, responder: Responder) bool {
    switch (responder) {
        .by_name => |name| return std.mem.eql(u8, name, cand.subject_name),
        .by_key => |kh| {
            var buf: [64]u8 = undefined;
            const h = digest(.sha1, cand.pub_key_bits, &buf);
            return std.mem.eql(u8, kh, h);
        },
    }
}

/// Does `cert_der` carry extKeyUsage listing id-kp-OCSPSigning **specifically**?
///
/// Deliberately NOT `ext.hasPurpose(…, .ocsp_signing)`: that shared helper also
/// answers true for `anyExtendedKeyUsage` (2.5.29.37.0), which is the right
/// permissive reading for the purposes `x509`'s chain validator asks about but
/// is forbidden here. RFC 6960 §4.2.2.2 requires the delegated responder's
/// certificate to contain the `id-kp-OCSPSigning` value, and the CA/Browser
/// Forum Baseline Requirements forbid anyEKU in this role for a concrete
/// reason: a CA that has ever issued an anyEKU leaf would otherwise have handed
/// that leaf's holder a revocation oracle for its ENTIRE hierarchy — it could
/// sign "good" for any certificate that CA issued. So the strictness is local
/// to `ocsp`; `hasPurpose`'s own semantics are correct for its other callers
/// and are left alone (see `x509/src/chain.zig`, which documents relying on
/// exactly that behaviour).
///
/// Still uses `x509`'s bounds-safe extension/EKU walk — the only thing that
/// differs is which purposes count.
fn hasOcspSigningEku(cert_der: []const u8) VerifyError!bool {
    const cert: std.crypto.Certificate = .{ .buffer = cert_der, .index = 0 };
    const slice = (ext.findExtensions(cert) catch return error.Malformed) orelse return false;
    var it = ext.iterate(slice, cert);
    while (it.next() catch return error.Malformed) |entry| {
        if (entry.id == .ext_key_usage) {
            var eku = ext.parseExtKeyUsage(entry.value) catch return error.Malformed;
            while (eku.next() catch return error.Malformed) |purpose| {
                if (purpose.known == .ocsp_signing) return true;
            }
            return false;
        }
    }
    return false;
}

const SingleResult = struct {
    status: CertStatus,
    this_update_unix: i64,
    next_update_unix: ?i64,
};

/// The issuer's `(nameHash, keyHash)` under one `HashAlgo`, computed once and
/// reused for every `SingleResponse` in a walk that uses that algorithm.
const IssuerDigests = struct {
    name_buf: [64]u8 = undefined,
    key_buf: [64]u8 = undefined,
    name_len: u8 = 0,
    key_len: u8 = 0,

    fn name(self: *const IssuerDigests) []const u8 {
        return self.name_buf[0..self.name_len];
    }
    fn key(self: *const IssuerDigests) []const u8 {
        return self.key_buf[0..self.key_len];
    }
};

/// Lazily-populated per-`HashAlgo` cache: a malicious or merely large
/// `BasicOCSPResponse` may bundle many `SingleResponse`s before the one that
/// matches, and RFC 6960 puts no constraint on every entry using the same
/// hash algorithm — so this caches by algorithm rather than assuming there is
/// only one, and still costs at most one digest pair per *distinct* algorithm
/// actually seen, instead of one pair per response.
const DigestCache = struct {
    slots: [std.enums.values(HashAlgo).len]?IssuerDigests = @splat(null),

    fn get(self: *DigestCache, algo: HashAlgo, issuer: CertView) *const IssuerDigests {
        const i = @backingInt(algo);
        if (self.slots[i] == null) {
            var d: IssuerDigests = .{};
            const n = digest(algo, issuer.subject_name, &d.name_buf);
            d.name_len = @intCast(n.len);
            const k = digest(algo, issuer.pub_key_bits, &d.key_buf);
            d.key_len = @intCast(k.len);
            self.slots[i] = d;
        }
        return &self.slots[i].?;
    }
};

/// Iterate SingleResponses, returning the first whose CertID recomputes to the
/// subject cert. Recomputes issuerNameHash/issuerKeyHash with the algorithm
/// named in each CertID, so a SHA-1 or SHA-256 CertID both bind correctly.
fn findMatchingSingle(basic: Basic, issuer: CertView, subject_serial: []const u8) VerifyError!?SingleResult {
    const bytes = basic.source;
    var pos: u32 = @intCast(@intFromPtr(basic.responses.ptr) - @intFromPtr(bytes.ptr));
    const end: u32 = pos + @as(u32, @intCast(basic.responses.len));
    var digests: DigestCache = .{};

    while (pos < end) {
        const single = el(bytes, pos) catch return error.Malformed;
        try wantTag(single, TAG_SEQUENCE);
        pos = single.slice.end;

        const cert_id = el(bytes, single.slice.start) catch return error.Malformed;
        try wantTag(cert_id, TAG_SEQUENCE);

        if (!(certIdBinds(&digests, bytes, cert_id, issuer, subject_serial) catch return error.Malformed))
            continue;

        return try parseSingleTail(bytes, single, cert_id);
    }
    return null;
}

/// CertID = SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serial }.
/// Compares against the issuer hashes for this CertID's algorithm, computing
/// them (via `digests`) at most once per algorithm for the whole walk.
fn certIdBinds(digests: *DigestCache, bytes: []const u8, cert_id: Element, issuer: CertView, subject_serial: []const u8) Malformed!bool {
    const alg_seq = try el(bytes, cert_id.slice.start);
    try wantTag(alg_seq, TAG_SEQUENCE);
    const alg_oid = try el(bytes, alg_seq.slice.start);
    try wantTag(alg_oid, TAG_OID);
    const algo = hashAlgoFromOid(contentOf(bytes, alg_oid)) orelse return false;

    const name_hash = try el(bytes, alg_seq.slice.end);
    try wantTag(name_hash, TAG_OCTETSTRING);
    const key_hash = try el(bytes, name_hash.slice.end);
    try wantTag(key_hash, TAG_OCTETSTRING);
    const serial = try el(bytes, key_hash.slice.end);
    try wantTag(serial, TAG_INTEGER);

    const want = digests.get(algo, issuer);

    return std.mem.eql(u8, contentOf(bytes, name_hash), want.name()) and
        std.mem.eql(u8, contentOf(bytes, key_hash), want.key()) and
        std.mem.eql(u8, contentOf(bytes, serial), subject_serial);
}

/// Parse certStatus + thisUpdate + optional nextUpdate of a SingleResponse
/// (its certID has already been read as `cert_id`).
fn parseSingleTail(bytes: []const u8, single: Element, cert_id: Element) VerifyError!SingleResult {
    const status_elem = el(bytes, cert_id.slice.end) catch return error.Malformed;
    const status: CertStatus = switch (rawTag(status_elem)) {
        0x80 => .good, // good [0] IMPLICIT NULL
        0xa1 => try parseRevoked(bytes, status_elem), // revoked [1] IMPLICIT RevokedInfo
        0x82 => .unknown, // unknown [2] IMPLICIT UnknownInfo
        else => return error.Malformed,
    };

    const this_update = el(bytes, status_elem.slice.end) catch return error.Malformed;
    const this_update_unix = parseGeneralizedTime(contentOf(bytes, this_update)) catch return error.Malformed;

    var next_update_unix: ?i64 = null;
    if (this_update.slice.end < single.slice.end) {
        const nxt = el(bytes, this_update.slice.end) catch return error.Malformed;
        if (rawTag(nxt) == 0xa0) { // nextUpdate [0] EXPLICIT GeneralizedTime
            const gt = el(bytes, nxt.slice.start) catch return error.Malformed;
            next_update_unix = parseGeneralizedTime(contentOf(bytes, gt)) catch return error.Malformed;
        }
    }

    return .{
        .status = status,
        .this_update_unix = this_update_unix,
        .next_update_unix = next_update_unix,
    };
}

fn parseRevoked(bytes: []const u8, revoked: Element) VerifyError!CertStatus {
    // RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
    //                            revocationReason [0] EXPLICIT CRLReason OPTIONAL }
    const rt = el(bytes, revoked.slice.start) catch return error.Malformed;
    const rt_unix = parseGeneralizedTime(contentOf(bytes, rt)) catch return error.Malformed;
    var reason: ?u8 = null;
    if (rt.slice.end < revoked.slice.end) {
        const rc_ctx = el(bytes, rt.slice.end) catch return error.Malformed;
        if (rawTag(rc_ctx) == 0xa0) {
            const rc = el(bytes, rc_ctx.slice.start) catch return error.Malformed;
            const rc_bytes = contentOf(bytes, rc);
            if (rc_bytes.len == 1) reason = rc_bytes[0];
        }
    }
    return .{ .revoked = .{ .revocation_time_unix = rt_unix, .reason = reason } };
}

// ── responder signature verification ────────────────────────────────────────

const SigScheme = enum { rsa_sha1, rsa_sha256, rsa_sha384, rsa_sha512, ecdsa_sha256, ecdsa_sha384, ecdsa_sha512, ed25519 };

fn sigSchemeFromOid(oid: []const u8) ?SigScheme {
    if (std.mem.eql(u8, oid, &oid_sha256_rsa)) return .rsa_sha256;
    if (std.mem.eql(u8, oid, &oid_sha384_rsa)) return .rsa_sha384;
    if (std.mem.eql(u8, oid, &oid_sha512_rsa)) return .rsa_sha512;
    if (std.mem.eql(u8, oid, &oid_sha1_rsa)) return .rsa_sha1;
    if (std.mem.eql(u8, oid, &oid_ecdsa_sha256)) return .ecdsa_sha256;
    if (std.mem.eql(u8, oid, &oid_ecdsa_sha384)) return .ecdsa_sha384;
    if (std.mem.eql(u8, oid, &oid_ecdsa_sha512)) return .ecdsa_sha512;
    if (std.mem.eql(u8, oid, &oid_ed25519)) return .ed25519;
    return null;
}

/// Verify `signature` over `msg` under the responder key (`spki` for RSA,
/// SEC1 `key_bits` for ECDSA), dispatching on the signatureAlgorithm OID.
fn verifySignature(
    algo: PubKeyAlgo,
    spki: []const u8,
    key_bits: []const u8,
    sig_alg_oid: []const u8,
    msg: []const u8,
    signature: []const u8,
) VerifyError!void {
    const scheme = sigSchemeFromOid(sig_alg_oid) orelse return error.UnsupportedSignatureAlgorithm;
    switch (scheme) {
        .ed25519 => {
            // The key and the algorithm must agree (RFC 8410): an Ed25519
            // signature OID under any other key type, or any other signature
            // OID under an Ed25519 key, is refused (the latter below).
            if (algo != .ed25519) return error.UnsupportedSignatureAlgorithm;
            const Ed = std.crypto.sign.Ed25519;
            if (key_bits.len != Ed.PublicKey.encoded_length or signature.len != Ed.Signature.encoded_length)
                return error.SignatureInvalid;
            const pk = Ed.PublicKey.fromBytes(key_bits[0..Ed.PublicKey.encoded_length].*) catch return error.InvalidResponderKey;
            Ed.Signature.fromBytes(signature[0..Ed.Signature.encoded_length].*).verify(msg, pk) catch return error.SignatureInvalid;
        },
        .rsa_sha1, .rsa_sha256, .rsa_sha384, .rsa_sha512 => {
            if (algo != .rsa) return error.UnsupportedSignatureAlgorithm;
            const pk = rsa.PublicKey.fromDer(spki) catch return error.InvalidResponderKey;
            const ok = switch (scheme) {
                .rsa_sha1 => rsa.verifyPkcs1v15(pk, Sha1, msg, signature),
                .rsa_sha256 => rsa.verifyPkcs1v15(pk, Sha256, msg, signature),
                .rsa_sha384 => rsa.verifyPkcs1v15(pk, Sha384, msg, signature),
                .rsa_sha512 => rsa.verifyPkcs1v15(pk, Sha512, msg, signature),
                else => unreachable,
            };
            ok catch return error.SignatureInvalid;
        },
        .ecdsa_sha256, .ecdsa_sha384, .ecdsa_sha512 => switch (algo) {
            // P-256 with SHA-256 keeps the sibling `p256` verifier it has
            // always used; every other curve/hash pair goes to std's generic
            // ECDSA. Any hash with any curve is legal (RFC 5758 §3.2); ECC
            // CAs sign OCSP with P-384/SHA-384 (the gap closed 2026-09-30).
            .ec_p256 => switch (scheme) {
                .ecdsa_sha256 => {
                    const rs = ecdsaDerToRs(signature) orelse return error.SignatureInvalid;
                    if (!p256.sign.ecdsaVerify(key_bits, msg, rs)) return error.SignatureInvalid;
                },
                .ecdsa_sha384 => try stdEcdsaVerify(std.crypto.ecc.P256, Sha384, key_bits, msg, signature),
                .ecdsa_sha512 => try stdEcdsaVerify(std.crypto.ecc.P256, Sha512, key_bits, msg, signature),
                else => unreachable,
            },
            .ec_p384 => switch (scheme) {
                .ecdsa_sha256 => try stdEcdsaVerify(std.crypto.ecc.P384, Sha256, key_bits, msg, signature),
                .ecdsa_sha384 => try stdEcdsaVerify(std.crypto.ecc.P384, Sha384, key_bits, msg, signature),
                .ecdsa_sha512 => try stdEcdsaVerify(std.crypto.ecc.P384, Sha512, key_bits, msg, signature),
                else => unreachable,
            },
            .ec_p521 => switch (scheme) { // std has no P-521
                .ecdsa_sha256 => try p521Verify(Sha256, key_bits, msg, signature),
                .ecdsa_sha384 => try p521Verify(Sha384, key_bits, msg, signature),
                .ecdsa_sha512 => try p521Verify(Sha512, key_bits, msg, signature),
                else => unreachable,
            },
            .rsa, .ed25519, .other => return error.UnsupportedSignatureAlgorithm,
        },
    }
}

/// ECDSA over `Curve` with `Hash` via `std.crypto.sign.ecdsa`. The DER
/// signature goes through `p256.sign.derToRawN`, never std's `Signature.fromDer`:
/// that one accepts a negative INTEGER shorter than the scalar and a
/// redundant leading zero, the malleable encodings this module already
/// removed once (see `ecdsaDerToRs`).
fn stdEcdsaVerify(comptime Curve: type, comptime Hash: type, key_bits: []const u8, msg: []const u8, sig_der: []const u8) VerifyError!void {
    const E = std.crypto.sign.ecdsa.Ecdsa(Curve, Hash);
    const n = Curve.scalar.encoded_length;
    const pk = E.PublicKey.fromSec1(key_bits) catch return error.InvalidResponderKey;
    const raw = p256.sign.derToRawN(n, sig_der) orelse return error.SignatureInvalid;
    const sig = E.Signature.fromBytes(raw);
    sig.verify(msg, pk) catch return error.SignatureInvalid;
}

/// ECDSA over P-521 with `Hash` (the `p521` module; its `fromDer` is strict).
fn p521Verify(comptime Hash: type, key_bits: []const u8, msg: []const u8, sig_der: []const u8) VerifyError!void {
    const E = p521.Ecdsa(Hash);
    const pk = E.PublicKey.fromSec1(key_bits) catch return error.InvalidResponderKey;
    const sig = E.Signature.fromDer(sig_der) catch return error.SignatureInvalid;
    sig.verify(msg, pk) catch return error.SignatureInvalid;
}

/// Decode a DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` into a
/// fixed 64-byte `r || s` big-endian buffer. Any malformed shape yields null
/// (⇒ signature invalid).
///
/// This used to be a local parser. It was replaced by `p256.sign.derToRaw`
/// because the local one accepted encodings DER forbids — most concretely a
/// SEQUENCE whose declared length runs past `s` (Wycheproof tcId 23), since it
/// checked that the SEQUENCE ended at the buffer end but never that `s` ended
/// at the SEQUENCE end. It also stripped every leading zero of an INTEGER
/// rather than exactly the sign octet, and read a negative INTEGER as a
/// positive magnitude. Each of those turns one signature into many accepted
/// encodings. The replacement is anchored on 484 Wycheproof vectors.
fn ecdsaDerToRs(sig: []const u8) ?[64]u8 {
    return p256.sign.derToRaw(sig);
}

test "ECDSA DER: encodings that DER forbids are rejected (Wycheproof rows)" {
    // Regression pins for the shapes the previous local parser let through.
    // All four carry the SAME otherwise-valid r and s as Wycheproof's tcId 1,
    // so nothing here is rejected for being a bad signature — only for being a
    // bad encoding.
    const cases = [_]struct { tc: u32, why: []const u8, hex: []const u8 }{
        .{
            .tc = 23,
            .why = "SEQUENCE length covers two extra 0x00 bytes after s",
            .hex = "304702202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18" ++
                "022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db0000",
        },
        .{
            .tc = 25,
            .why = "0x00 bytes appended after the SEQUENCE",
            .hex = "304502202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18" ++
                "022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db0000",
        },
        .{
            .tc = 9,
            .why = "non-minimal long-form length on the SEQUENCE",
            .hex = "3082004502202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18" ++
                "022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db",
        },
        .{
            .tc = 6,
            .why = "s omits the 0x00 sign octet, so it decodes as negative",
            .hex = "304402202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18" ++
                "0220b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db",
        },
    };
    for (cases) |c| {
        var buf: [128]u8 = undefined;
        const sig_der = std.fmt.hexToBytes(&buf, c.hex) catch unreachable;
        if (ecdsaDerToRs(sig_der) != null) {
            std.debug.print("accepted malformed DER (Wycheproof tcId {d}): {s}\n", .{ c.tc, c.why });
            return error.MalformedDerAccepted;
        }
    }

    // Positive control: the well-formed encoding of the same signature decodes.
    var ok_buf: [128]u8 = undefined;
    const ok_der = std.fmt.hexToBytes(&ok_buf, "304502202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18" ++
        "022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db") catch unreachable;
    try std.testing.expect(ecdsaDerToRs(ok_der) != null);
}

test {
    _ = @import("ocsp_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("goldens.zig");
    _ = @import("p384_test.zig");
    _ = @import("p521_test.zig");
    _ = @import("responder_test.zig");
    _ = @import("reqsig_test.zig");
}

test "derToRawN: P-384-sized encodings DER forbids are refused" {
    // Built around one valid 48-byte (r, s): r = 0x01 ‖ 0x00*47, s = 0x7f*48.
    const r = [_]u8{0x01} ++ @as([47]u8, @splat(0));
    const s = @as([48]u8, @splat(0x7f));
    const good = [_]u8{ 0x30, 2 + 48 + 2 + 48, 0x02, 48 } ++ r ++ [_]u8{ 0x02, 48 } ++ s;
    const raw = p256.sign.derToRawN(48, &good).?;
    try std.testing.expectEqualSlices(u8, &(r ++ s), &raw);
    // A high-bit r needs its sign octet: with it, accepted; without, negative.
    const hi = [_]u8{0x80} ++ @as([47]u8, @splat(0));
    const with_pad = [_]u8{ 0x30, 2 + 49 + 2 + 48, 0x02, 49, 0x00 } ++ hi ++ [_]u8{ 0x02, 48 } ++ s;
    try std.testing.expect(p256.sign.derToRawN(48, &with_pad) != null);
    const negative = [_]u8{ 0x30, 2 + 48 + 2 + 48, 0x02, 48 } ++ hi ++ [_]u8{ 0x02, 48 } ++ s;
    try std.testing.expect(p256.sign.derToRawN(48, &negative) == null);
    // A SHORT negative r — what std's `Signature.fromDer` lets through.
    const short_neg = [_]u8{ 0x30, 2 + 1 + 2 + 48, 0x02, 1, 0x81, 0x02, 48 } ++ s;
    try std.testing.expect(p256.sign.derToRawN(48, &short_neg) == null);
    // A redundant leading zero on a short r (non-minimal) — also std-accepted.
    const nonmin = [_]u8{ 0x30, 2 + 2 + 2 + 48, 0x02, 2, 0x00, 0x01, 0x02, 48 } ++ s;
    try std.testing.expect(p256.sign.derToRawN(48, &nonmin) == null);
    // Trailing byte after the SEQUENCE, and inside it.
    const after = good ++ [_]u8{0x00};
    try std.testing.expect(p256.sign.derToRawN(48, &after) == null);
    var inside = [_]u8{ 0x30, 2 + 48 + 2 + 48 + 1, 0x02, 48 } ++ r ++ [_]u8{ 0x02, 48 } ++ s ++ [_]u8{0x00};
    try std.testing.expect(p256.sign.derToRawN(48, &inside) == null);
    // A 49-byte magnitude does not fit the scalar.
    const too_long = [_]u8{ 0x30, 2 + 49 + 2 + 48, 0x02, 49, 0x01 } ++ r ++ [_]u8{ 0x02, 48 } ++ s;
    try std.testing.expect(p256.sign.derToRawN(48, &too_long) == null);
    // A non-minimal long-form length for a short body.
    const long_form = [_]u8{ 0x30, 0x81, 2 + 48 + 2 + 48, 0x02, 48 } ++ r ++ [_]u8{ 0x02, 48 } ++ s;
    try std.testing.expect(p256.sign.derToRawN(48, &long_form) == null);
    inside[1] = 0; // silence "never mutated"
}

fn testUtc(s: []const u8) Malformed!i64 {
    var buf: [32]u8 = undefined;
    buf[0] = 0x17;
    buf[1] = @intCast(s.len);
    @memcpy(buf[2..][0..s.len], s);
    const bytes = buf[0 .. 2 + s.len];
    return parseCertTime(bytes, try el(bytes, 0));
}

test "time parsing: field order, the 1950..2049 window, the terminator, every digit" {
    const eq = std.testing.expectEqual;
    // 2025-02-15 13:45:27 UTC: every field different, none interchangeable.
    try eq(@as(i64, 1739627127), try testUtc("250215134527Z"));
    try eq(@as(i64, 1739627127), try parseGeneralizedTime("20250215134527Z"));
    // The RFC 5280 window: 49 is 2049, 50 is 1950.
    try eq(@as(i64, 2524607999), try testUtc("491231235959Z"));
    try eq(@as(i64, -631152000), try testUtc("500101000000Z"));
    // Digits 0 and 9 in every position are digits; ':' (the byte after '9') is not.
    try eq(@as(i64, 1757408949), try parseGeneralizedTime("20250909090909Z"));
    try std.testing.expectError(error.Malformed, parseGeneralizedTime("2025:215134527Z"));
    try std.testing.expectError(error.Malformed, parseGeneralizedTime("2025021513452:Z"));
    try std.testing.expectError(error.Malformed, parseGeneralizedTime("/0250215134527Z"));
    // The terminator and the lengths.
    try std.testing.expectError(error.Malformed, testUtc("250215134527X"));
    try std.testing.expectError(error.Malformed, testUtc("25021513452Z"));
    try std.testing.expectError(error.Malformed, parseGeneralizedTime("20250215134527X"));
    try std.testing.expectError(error.Malformed, parseGeneralizedTime("2025021513452Z"));
    // Not a time type at all.
    const not_time = "\x04\x0d250215134527Z";
    try std.testing.expectError(error.Malformed, parseCertTime(not_time, try el(not_time, 0)));
}

test "daysFromCivil: a month past 14 wraps within the year, as it always did" {
    const eq = std.testing.expectEqual;
    try eq(daysFromCivil(2025, 3, 1), daysFromCivil(2025, 15, 1));
    try eq(daysFromCivil(2025, 12, 31) + 1, daysFromCivil(2026, 1, 1));
    try eq(@as(i64, 1740787200), ymdhmsToUnix(2025, 3, 1, 0, 0, 0));
}

test "an input of 4 GiB or more is Malformed before any octet is read" {
    if (@sizeOf(usize) <= 4) return error.SkipZigTest;
    // The walkers keep positions as `u32`; a longer input never reaches them,
    // because no element may end past 4 GiB and the outer one must end at
    // `bytes.len`. Only the header is real: a SEQUENCE claiming 2^32 - 1 content octets,
    // whose end does not fit a `u32` although it is inside the slice.
    var header = [_]u8{ 0x30, 0x84, 0xff, 0xff, 0xff, 0xff };
    const huge = @as([*]const u8, &header)[0 .. @as(usize, std.math.maxInt(u32)) + 16];
    try std.testing.expectError(error.Malformed, parseResponse(huge));
    try std.testing.expectError(error.Malformed, parseRequest(huge));
}
