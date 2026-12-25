// SPDX-License-Identifier: MIT

//! Test-only certificate authority for the mock ACME CA: signs a leaf certificate for the public key and the
//! names of a CSR (`SigningCa.issue`), under a fixed-seed ECDSA P-256 CA key, so the `Manager`'s full path runs
//! against it (the issued chain's leaf carries the key the Manager just minted, which `checkPair` requires and a
//! canned chain never does). A minimal DER writer, deterministic (std's deterministic ECDSA), no randomness.

const std = @import("std");
const x509 = @import("x509.zig");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Allocator = std.mem.Allocator;
const testkit = @import("testkit");

const oid_ecdsa_sha256 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
const oid_ec_public_key = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
const oid_prime256v1 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
const oid_cn = [_]u8{ 0x55, 0x04, 0x03 };

/// An arena-backed DER writer.
const Der = struct {
    a: Allocator,

    fn tlv(d: Der, tag: u8, parts: []const []const u8) ![]u8 {
        return testkit.der.tlv(d.a, tag, parts);
    }

    fn seq(d: Der, parts: []const []const u8) ![]u8 {
        return d.tlv(0x30, parts);
    }

    fn oid(d: Der, content: []const u8) ![]u8 {
        return d.tlv(0x06, &.{content});
    }

    fn int(d: Der, v: u32) ![]u8 {
        var be: [5]u8 = undefined;
        be[0] = 0;
        std.mem.writeInt(u32, be[1..5], v, .big);
        var i: usize = 0;
        while (i < 4 and be[i] == 0 and be[i + 1] & 0x80 == 0) i += 1;
        return d.tlv(0x02, &.{be[i..]});
    }

    fn name(d: Der, cn: []const u8) ![]u8 {
        const atv = try d.seq(&.{ try d.oid(&oid_cn), try d.tlv(0x0c, &.{cn}) });
        return d.seq(&.{try d.tlv(0x31, &.{atv})});
    }

    fn utcTime(d: Der, unix: i64) ![]u8 {
        const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(unix) };
        const yd = es.getEpochDay().calculateYearDay();
        const md = yd.calculateMonthDay();
        const ds = es.getDaySeconds();
        var buf: [13]u8 = undefined;
        const s = try std.mem.print(&buf, "{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
            @as(u32, yd.year) % 100,
            md.month.numeric(),
            md.day_index + 1,
            ds.getHoursIntoDay(),
            ds.getMinutesIntoHour(),
            ds.getSecondsIntoMinute(),
        });
        return d.tlv(0x17, &.{s});
    }

    fn generalizedTime(d: Der, unix: i64) ![]u8 {
        const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(unix) };
        const yd = es.getEpochDay().calculateYearDay();
        const md = yd.calculateMonthDay();
        const ds = es.getDaySeconds();
        var buf: [15]u8 = undefined;
        const s = try std.mem.print(&buf, "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
            @as(u32, yd.year),
            md.month.numeric(),
            md.day_index + 1,
            ds.getHoursIntoDay(),
            ds.getMinutesIntoHour(),
            ds.getSecondsIntoMinute(),
        });
        return d.tlv(0x18, &.{s});
    }

    fn extension(d: Der, ext_oid: []const u8, critical: bool, value: []const u8) ![]u8 {
        const octets = try d.tlv(0x04, &.{value});
        if (critical) return d.seq(&.{ try d.oid(ext_oid), try d.tlv(0x01, &.{&.{0xff}}), octets });
        return d.seq(&.{ try d.oid(ext_oid), octets });
    }

    /// `tbs` signed under `kp`: the Certificate SEQUENCE.
    fn signed(d: Der, kp: Ecdsa.KeyPair, tbs: []const u8) ![]u8 {
        const sig = try kp.sign(tbs, null);
        var der_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const sig_der = sig.toDer(&der_buf);
        const alg = try d.seq(&.{try d.oid(&oid_ecdsa_sha256)});
        return d.seq(&.{ tbs, alg, try d.tlv(0x03, &.{ &.{0x00}, sig_der }) });
    }
};

/// Where to find the SubjectPublicKeyInfo of a CSR: `CertificationRequest ::= SEQ { info SEQ { version, subject, spki ... } }`.
fn csrSpki(csr: []const u8) ![]const u8 {
    const Elem = struct { start: usize, end: usize, hdr: usize };
    const read = struct {
        fn f(buf: []const u8, at: usize) !Elem {
            if (at + 2 > buf.len) return error.Malformed;
            var len: usize = buf[at + 1];
            var hdr: usize = 2;
            if (len & 0x80 != 0) {
                const n = len & 0x7f;
                if (n == 0 or n > 2 or at + 2 + n > buf.len) return error.Malformed;
                len = 0;
                for (buf[at + 2 ..][0..n]) |b| len = (len << 8) | b;
                hdr = 2 + n;
            }
            if (at + hdr + len > buf.len) return error.Malformed;
            return .{ .start = at + hdr, .end = at + hdr + len, .hdr = at };
        }
    }.f;
    const outer = try read(csr, 0);
    const info = try read(csr, outer.start);
    const version = try read(csr, info.start);
    const subject = try read(csr, version.end);
    const spki = try read(csr, subject.end);
    return csr[spki.hdr..spki.end];
}

pub const SigningCa = struct {
    kp: Ecdsa.KeyPair,
    /// The CA certificate (self-signed), DER and PEM (gpa-owned).
    ca_der: []u8,
    ca_pem: []u8,
    /// SHA-1 of the CA public key point: the leaves' authorityKeyIdentifier (ARI's CertID needs one).
    key_id: [20]u8,
    next_serial: u32 = 0x1000,
    /// Set: the leaves carry an Authority Information Access extension with this OCSP responder URL.
    ocsp_url: ?[]const u8 = null,
    /// The serial of the leaf `issue` signed last.
    last_serial: u32 = 0,

    pub fn init(gpa: Allocator, seed_byte: u8, not_before: i64, not_after: i64) !SigningCa {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const d: Der = .{ .a = arena_state.allocator() };
        const kp = try Ecdsa.KeyPair.generateDeterministic(@splat(seed_byte));
        const sec1 = kp.public_key.toUncompressedSec1();
        var key_id: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(&sec1, &key_id, .{});

        const spki = try spkiOf(d, &sec1);
        const ca_name = try d.name("acme mock CA");
        const bc = try d.extension(&.{ 0x55, 0x1d, 0x13 }, true, try d.seq(&.{try d.tlv(0x01, &.{&.{0xff}})}));
        const ku = try d.extension(&.{ 0x55, 0x1d, 0x0f }, true, try d.tlv(0x03, &.{&.{ 0x02, 0x04 }})); // keyCertSign
        const ski = try d.extension(&.{ 0x55, 0x1d, 0x0e }, false, try d.tlv(0x04, &.{&key_id}));
        const tbs = try d.seq(&.{
            try d.tlv(0xa0, &.{try d.int(2)}),
            try d.int(1),
            try d.seq(&.{try d.oid(&oid_ecdsa_sha256)}),
            ca_name,
            try d.seq(&.{ try d.utcTime(not_before), try d.utcTime(not_after) }),
            ca_name,
            spki,
            try d.tlv(0xa3, &.{try d.seq(&.{ bc, ku, ski })}),
        });
        const cert = try d.signed(kp, tbs);
        const ca_der = try gpa.dupe(u8, cert);
        errdefer gpa.free(ca_der);
        return .{ .kp = kp, .ca_der = ca_der, .ca_pem = try x509.pemEncode(gpa, "CERTIFICATE", cert), .key_id = key_id };
    }

    pub fn deinit(ca: *SigningCa, gpa: Allocator) void {
        gpa.free(ca.ca_der);
        gpa.free(ca.ca_pem);
        ca.* = undefined;
    }

    /// A leaf for the key and the dNSName SANs of `csr_der` (already verified by the caller), valid for
    /// `not_before .. not_after`; the PEM of the leaf followed by the CA certificate, gpa-owned.
    pub fn issue(ca: *SigningCa, gpa: Allocator, csr_der: []const u8, not_before: i64, not_after: i64) ![]u8 {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const d: Der = .{ .a = arena_state.allocator() };
        var parsed = try x509.parseCsrAnyKey(gpa, csr_der); // any key: the leaf copies the CSR's SPKI
        defer parsed.deinit();
        if (parsed.sans.len == 0) return error.NoNames;

        var names: std.ArrayList([]const u8) = .empty;
        for (parsed.sans) |s| try names.append(d.a, try d.tlv(0x82, &.{s})); // dNSName [2]
        const san = try d.extension(&.{ 0x55, 0x1d, 0x11 }, false, try d.seq(names.items));
        const bc = try d.extension(&.{ 0x55, 0x1d, 0x13 }, true, try d.seq(&.{}));
        const ku = try d.extension(&.{ 0x55, 0x1d, 0x0f }, true, try d.tlv(0x03, &.{&.{ 0x07, 0x80 }})); // digitalSignature
        const eku = try d.extension(&.{ 0x55, 0x1d, 0x25 }, false, try d.seq(&.{try d.oid(&.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 })}));
        const aki = try d.extension(&.{ 0x55, 0x1d, 0x23 }, false, try d.seq(&.{try d.tlv(0x80, &.{&ca.key_id})}));
        const serial = ca.next_serial;
        ca.next_serial += 1;
        ca.last_serial = serial;
        var exts: std.ArrayList([]const u8) = .empty;
        try exts.appendSlice(d.a, &.{ bc, ku, eku, san, aki });
        if (ca.ocsp_url) |url| {
            const ad = try d.seq(&.{ try d.oid(&.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01 }), try d.tlv(0x86, &.{url}) });
            try exts.append(d.a, try d.extension(&.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 }, false, try d.seq(&.{ad})));
        }
        const tbs = try d.seq(&.{
            try d.tlv(0xa0, &.{try d.int(2)}),
            try d.int(serial),
            try d.seq(&.{try d.oid(&oid_ecdsa_sha256)}),
            try d.name("acme mock CA"),
            try d.seq(&.{ try d.utcTime(not_before), try d.utcTime(not_after) }),
            try d.name(parsed.sans[0]),
            try csrSpkiCopy(d, csr_der),
            try d.tlv(0xa3, &.{try d.seq(exts.items)}),
        });
        const leaf = try d.signed(ca.kp, tbs);
        const leaf_pem = try x509.pemEncode(gpa, "CERTIFICATE", leaf);
        defer gpa.free(leaf_pem);
        return std.mem.concat(gpa, u8, &.{ leaf_pem, ca.ca_pem });
    }
};

pub const OcspStatus = union(enum) { good, revoked: i64 };

/// A DER `OCSPResponse` (successful) for the certificate with `serial` this CA signed, signed by the CA itself
/// (responder id by key hash), with the given validity window; `next_update` null leaves the field out.
pub fn ocspResponse(ca: *const SigningCa, gpa: Allocator, serial: u32, status: OcspStatus, this_update: i64, next_update: ?i64) ![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const d: Der = .{ .a = arena_state.allocator() };
    var name_hash: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(try d.name("acme mock CA"), &name_hash, .{});
    const cert_id = try d.seq(&.{
        try d.seq(&.{ try d.oid(&.{ 0x2b, 0x0e, 0x03, 0x02, 0x1a }), &.{ 0x05, 0x00 } }),
        try d.tlv(0x04, &.{&name_hash}),
        try d.tlv(0x04, &.{&ca.key_id}),
        try d.int(serial),
    });
    const cert_status: []const u8 = switch (status) {
        .good => &.{ 0x80, 0x00 },
        .revoked => |at| try d.tlv(0xa1, &.{try d.generalizedTime(at)}),
    };
    const single = try d.seq(&.{
        cert_id,
        cert_status,
        try d.generalizedTime(this_update),
        if (next_update) |nu| try d.tlv(0xa0, &.{try d.generalizedTime(nu)}) else &.{},
    });
    const tbs = try d.seq(&.{
        try d.tlv(0xa2, &.{try d.tlv(0x04, &.{&ca.key_id})}), // responderID byKey
        try d.generalizedTime(this_update),
        try d.seq(&.{single}),
    });
    const basic = try d.signed(ca.kp, tbs);
    const response_bytes = try d.seq(&.{
        try d.oid(&.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 }),
        try d.tlv(0x04, &.{basic}),
    });
    return gpa.dupe(u8, try d.seq(&.{ try d.tlv(0x0a, &.{&.{0x00}}), try d.tlv(0xa0, &.{response_bytes}) }));
}

fn csrSpkiCopy(d: Der, csr_der: []const u8) ![]u8 {
    return d.a.dupe(u8, try csrSpki(csr_der));
}

fn spkiOf(d: Der, sec1: *const [65]u8) ![]u8 {
    const alg = try d.seq(&.{ try d.oid(&oid_ec_public_key), try d.oid(&oid_prime256v1) });
    return d.seq(&.{ alg, try d.tlv(0x03, &.{ &.{0x00}, sec1 }) });
}

test "SigningCa: a leaf for a CSR verifies under the CA and carries the CSR's key and names" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const jws = @import("jws.zig");
    var key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&key, &@as([32]u8, @splat(9)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    const csr = try x509.csrDer(gpa, &key, &.{ "a.example", "www.a.example" });
    defer gpa.free(csr);

    var ca = try SigningCa.init(gpa, 7, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    const chain = try ca.issue(gpa, csr, 1767225600, 1769817600);
    defer gpa.free(chain);

    // Two certificates; the leaf parses and its signature verifies under the CA key.
    const leaf_der = try x509.pemDecode(gpa, "CERTIFICATE", chain);
    defer gpa.free(leaf_der);
    const cert: std.crypto.Certificate = .{ .buffer = leaf_der, .index = 0 };
    const parsed = try cert.parse();
    try testing.expectEqualStrings("a.example", parsed.commonName());
    const ca_cert: std.crypto.Certificate = .{ .buffer = ca.ca_der, .index = 0 };
    try parsed.verify(try ca_cert.parse(), 1768000000);
    // The leaf's key is the CSR's.
    var csr_parsed = try x509.parseCsrAny(gpa, csr);
    defer csr_parsed.deinit();
    try testing.expectEqualSlices(u8, &csr_parsed.public_key.es256.toUncompressedSec1(), parsed.pubKey());
    try testing.expect(std.mem.count(u8, chain, "BEGIN CERTIFICATE") == 2);
}

test "SigningCa + checkPair: an ML-DSA leaf (no network) is accepted for its own key and refused for another" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const Manager = @import("Manager.zig");
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }) |set| {
        var kp: x509.MlDsaKeyPair = .{ .set = set, .seed = @splat(0x21) };
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
        const csr = try x509.csrDer(gpa, &kp, &.{"a.example"});
        defer gpa.free(csr);
        var ca = try SigningCa.init(gpa, 7, 1735689600, 2051222400);
        defer ca.deinit(gpa);
        const chain = try ca.issue(gpa, csr, 1767225600, 1769817600);
        defer gpa.free(chain);
        const pem = try x509.mlDsaPrivateKeyToPem(gpa, &kp);
        defer gpa.free(pem);
        const v = try Manager.checkPair(gpa, &.{"a.example"}, chain, pem, 1768000000, &.{ca.ca_der});
        try testing.expectEqual(@as(i64, 1769817600), v.not_after);
        var other: x509.MlDsaKeyPair = .{ .set = set, .seed = @splat(0x22) };
        const other_pem = try x509.mlDsaPrivateKeyToPem(gpa, &other);
        defer gpa.free(other_pem);
        try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, &.{"a.example"}, chain, other_pem, 1768000000, &.{ca.ca_der}));
    }
}

/// `leaf_der` with its SubjectPublicKeyInfo AlgorithmIdentifier replaced by `new_alg` (a finished
/// DER element); the key bits and every length above the SPKI stay consistent, and `ca` signs the
/// result again, so the chain still verifies.
fn withSpkiAlg(d: Der, ca: *const SigningCa, leaf_der: []const u8, new_alg: []const u8) ![]u8 {
    const E = std.crypto.Certificate.der.Element;
    const cert = try E.parse(leaf_der, 0);
    const tbs = try E.parse(leaf_der, cert.slice.start);
    var at = tbs.slice.start;
    for (0..6) |_| at = (try E.parse(leaf_der, at)).slice.end; // version .. subject
    const spki = try E.parse(leaf_der, at);
    const alg = try E.parse(leaf_der, spki.slice.start);
    const new_spki = try d.seq(&.{ new_alg, leaf_der[alg.slice.end..spki.slice.end] });
    const new_tbs = try d.seq(&.{ leaf_der[tbs.slice.start..at], new_spki, leaf_der[spki.slice.end..tbs.slice.end] });
    return d.signed(ca.kp, new_tbs);
}

fn pemChain(gpa: Allocator, leaf_der: []const u8, ca_pem: []const u8) ![]u8 {
    const leaf_pem = try x509.pemEncode(gpa, "CERTIFICATE", leaf_der);
    defer gpa.free(leaf_pem);
    return std.mem.concat(gpa, u8, &.{ leaf_pem, ca_pem });
}

test "checkPair: a leaf whose SPKI names another OID, or carries parameters, is not the ML-DSA key's leaf (delta audit 2026-12-04)" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const Manager = @import("Manager.zig");
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const d: Der = .{ .a = arena_state.allocator() };

    var kp: x509.MlDsaKeyPair = .{ .set = .ml_dsa_65, .seed = @splat(0x23) };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const csr = try x509.csrDer(gpa, &kp, &.{"a.example"});
    defer gpa.free(csr);
    var ca = try SigningCa.init(gpa, 9, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    const chain = try ca.issue(gpa, csr, 1767225600, 1769817600);
    defer gpa.free(chain);
    const leaf_der = try x509.pemDecode(gpa, "CERTIFICATE", chain); // the first block: the leaf
    defer gpa.free(leaf_der);
    const key_pem = try x509.mlDsaPrivateKeyToPem(gpa, &kp);
    defer gpa.free(key_pem);
    const t: i64 = 1768000000;

    const oid65 = try d.oid(x509.mlDsaOid(.ml_dsa_65));
    // Sanity: the rebuilt and re-signed, otherwise unchanged leaf is accepted for its key.
    const same_pem = try pemChain(gpa, try withSpkiAlg(d, &ca, leaf_der, try d.seq(&.{oid65})), ca.ca_pem);
    defer gpa.free(same_pem);
    _ = try Manager.checkPair(gpa, &.{"a.example"}, same_pem, key_pem, t, &.{ca.ca_der});

    // The ML-DSA-44 OID over ML-DSA-65 key bits, and the right OID with NULL parameters.
    const bad_algs = [_][]u8{
        try d.seq(&.{try d.oid(x509.mlDsaOid(.ml_dsa_44))}),
        try d.seq(&.{ oid65, try d.tlv(0x05, &.{}) }),
    };
    // The second one is refused as a certificate already: ML-DSA has no parameters.
    for (bad_algs, [_]anyerror{ error.KeyMismatch, error.MalformedChain }, 0..) |alg, want, i| {
        errdefer std.debug.print("bad alg {d}\n", .{i});
        const bad_pem = try pemChain(gpa, try withSpkiAlg(d, &ca, leaf_der, alg), ca.ca_pem);
        defer gpa.free(bad_pem);
        try testing.expectError(want, Manager.checkPair(gpa, &.{"a.example"}, bad_pem, key_pem, t, &.{ca.ca_der}));
    }
}

test "ML-DSA-44 CSR: byte-exact golden, which `openssl req -verify` (3.5.5) accepted" {
    const testing = std.testing;
    const gpa = testing.allocator;
    var kp: x509.MlDsaKeyPair = .{ .set = .ml_dsa_44, .seed = @splat(0x21) };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const csr = try x509.csrDer(gpa, &kp, &.{"a.example"});
    defer gpa.free(csr);
    const pem = try x509.pemEncode(gpa, "CERTIFICATE REQUEST", csr);
    defer gpa.free(pem);
    try testing.expectEqualStrings(@import("testdata/mldsa44_csr.zig").pem, pem);
    // And the module's own reader takes the golden back, signature included.
    var parsed = try x509.parseCsrAnyKey(gpa, csr);
    defer parsed.deinit();
    try testing.expectEqual(x509.MlDsa.ml_dsa_44, parsed.key.ml_dsa.set);
    try testing.expectEqual(@as(usize, 1), parsed.sans.len);
}
