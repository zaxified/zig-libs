// SPDX-License-Identifier: MIT

//! The one thing this module changes about std's TLS client: how the chain a
//! server sends is judged against the caller's CA bundle.
//!
//! std 0.16 walks the chain link by link with `Certificate.Parsed.verify`,
//! which checks the issuer name, the validity period and the signature --
//! never basicConstraints, pathLenConstraint or keyUsage (ziglang/zig #35877,
//! open since 2026-06-21). Whoever holds one valid certificate for any name
//! can sign a leaf for any other name with its key and put it in front of
//! its own chain: every link verifies, and std's client talks to the
//! impostor. It also parses each peer certificate with std's element parser,
//! which reads out of bounds on malformed DER (`x509` SPEC, `safe.zig`).
//!
//! Here the whole chain is collected first, every certificate is proven
//! well-formed by `x509.safe` before anything parses it, and the decision is
//! `x509.verifyChain` -- RFC 5280 §6.1 path validation (basicConstraints,
//! keyUsage, pathLen, nameConstraints) plus extKeyUsage serverAuth on the
//! leaf. The hostname stays std's `verifyHostName`, done by the caller on the
//! leaf exactly as before.

const std = @import("std");
const sha2 = @import("sha2");
const builtin = @import("builtin");
const x509 = @import("x509");
const testkit = @import("testkit");
const Certificate = std.crypto.Certificate;
const VerifiedPath = @import("session.zig").VerifiedPath;

/// Tests only: how many times certificates' signatures were verified
/// (`verifyPathWith`, `verifySelfSigned`). An offer of a session with a path
/// record must not add to it.
pub var signature_checks: if (builtin.is_test) std.atomic.Value(usize) else void = if (builtin.is_test) .init(0) else {};

/// The most certificates a server's Certificate message may carry. Real
/// chains are 2-4; `x509.Options.max_intermediates` (8) plus the leaf and a
/// stray anchor fit.
pub const max_chain_len = 10;

/// Stack room for `x509.verifyChain`'s bookkeeping (the built path and its
/// candidate lists -- a few hundred bytes for a real chain).
const scratch_len = 16 * 1024;

pub const Error = error{
    /// The chain does not lead to the bundle under RFC 5280, or a
    /// certificate in it is malformed.
    TlsCertificateNotVerified,
};

/// Refuse a certificate std's parser must not see (see the file header).
pub fn checkWellFormed(der: []const u8) Error!void {
    if (der.len > x509.safe.max_certificate_len) return error.TlsCertificateNotVerified;
    // Not `validateCertificate` alone: std's parser also descends into
    // fixed field positions whatever their constructed bit, and std's RSA
    // verify reads the key inside the subjectPublicKey BIT STRING unchecked
    // (x509 2026-10-10). `validateForStdParse` covers both.
    x509.safe.validateForStdParse(der) catch return error.TlsCertificateNotVerified;
}

/// Verify `chain` (leaf first, as the server sent it, each one already
/// through `checkWellFormed`) against `bundle` at `now_sec`.
pub fn verifyAgainstBundle(chain: []const []const u8, bundle: *const Certificate.Bundle, now_sec: i64) Error!void {
    _ = try verifyPath(chain, bundle, now_sec, null);
}

/// `.ca = .self_signed`: the leaf `der` is signed by its own key and valid at
/// `now_sec`. `parsed` is std's reading of it, null when std's parser does not
/// know it. `x509.verifyParsedLink` checks issuer name, validity window and
/// signature, by the rules a chain is checked with; a leaf std cannot read is checked the
/// same way by `x509` when it is ML-DSA (RFC 9881, 2026-12-09; std's parser
/// refuses the OID), and refused otherwise (RSASSA-PSS, SLH-DSA).
/// `noinline`: ML-DSA verification needs a large frame (see `Client.init`).
pub noinline fn verifySelfSigned(der: []const u8, parsed: ?Certificate.Parsed, now_sec: i64) !void {
    if (builtin.is_test) _ = signature_checks.fetchAdd(1, .monotonic);
    if (parsed) |p| return x509.verifyParsedLink(p, p, now_sec);
    x509.chain.verifyMlDsaLink(der, der, now_sec) catch |e| return switch (e) {
        error.CertificateExpired => error.CertificateExpired,
        error.CertificateNotYetValid => error.CertificateNotYetValid,
        else => error.TlsCertificateNotVerified,
    };
}

/// The most certificates a verified path holds: the chain and an anchor.
pub const max_path_len = max_chain_len + 1;

/// `verifyAgainstBundle` that also returns the path it verified (Go
/// `ConnectionState.VerifiedChains`, one chain): leaf first, the bundle's
/// anchor last, each a slice of `chain` or of `bundle.bytes` (valid while
/// those are, so copy under the bundle's lock). With `path_out` null only
/// the verdict.
pub fn verifyPath(chain: []const []const u8, bundle: *const Certificate.Bundle, now_sec: i64, path_out: ?*[max_path_len][]const u8) Error![]const []const u8 {
    return verifyPathWith(chain, bundle, &.{}, now_sec, path_out);
}

/// The most `extra` anchors `verifyPathWith` takes (`Client.Options.anchors`).
pub const max_extra_anchors = 16;

/// `verifyPath` with `extra` trust anchors (DER) next to the bundle's: the
/// roots std's `Bundle` cannot hold -- it drops, without a word, every
/// certificate std's parser does not read, an ML-DSA or SLH-DSA root among
/// them (`Bundle.parseCert`, `CertificateHasUnrecognizedObjectId`).
/// `x509.verifyChain` reads them with its own bounded walk and verifies
/// those algorithms. At most `max_extra_anchors`. `noinline`: the client
/// calls it from four places, and inlined each copy brought `x509.verifyChain`'s
/// frames into `Client.init`'s (ReleaseFast stack probe, 2026-12-03).
pub noinline fn verifyPathWith(chain: []const []const u8, bundle: *const Certificate.Bundle, extra: []const []const u8, now_sec: i64, path_out: ?*[max_path_len][]const u8) Error![]const []const u8 {
    if (builtin.is_test) _ = signature_checks.fetchAdd(1, .monotonic);
    if (chain.len == 0 or chain.len > max_chain_len) return error.TlsCertificateNotVerified;
    if (extra.len > max_extra_anchors) return error.TlsCertificateNotVerified;
    // Trust anchors: the bundle's certificate for every issuer name the chain
    // mentions. `Bundle` keys one certificate per subject, which is all a
    // path can end in. Then the caller's extra anchors, all of them: x509
    // matches them by name.
    var anchors: [max_chain_len + max_extra_anchors][]const u8 = undefined;
    var n: usize = 0;
    for (chain) |der| {
        // x509's walk, not std's parser: std refuses a certificate whose own
        // signature is RSASSA-PSS, which x509.verifyChain checks.
        const issuer = (x509.chain.certSerialAndIssuer(der) catch return error.TlsCertificateNotVerified).issuer;
        const at = bundle.find(issuer) orelse continue;
        const anchor = anchorDer(bundle, at) orelse continue;
        for (anchors[0..n]) |a| {
            if (a.ptr == anchor.ptr) break;
        } else {
            anchors[n] = anchor;
            n += 1;
        }
    }
    for (extra) |a| {
        anchors[n] = a;
        n += 1;
    }
    if (n == 0) return error.TlsCertificateNotVerified;

    var scratch: [scratch_len]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    // An option whose answer may change while the certificates do not (a CRL,
    // say) must be asked in `recordedPath` too: a resumption comes by there.
    const opts: x509.Options = .{ .now_sec = now_sec, .required_eku = .server_auth };
    const out = path_out orelse {
        _ = x509.verifyChain(fba.allocator(), chain, anchors[0..n], opts) catch return error.TlsCertificateNotVerified;
        return &.{};
    };
    var vp = x509.verifyChainPath(fba.allocator(), chain, anchors[0..n], opts) catch return error.TlsCertificateNotVerified;
    defer vp.deinit(fba.allocator());
    if (vp.certs.len > out.len) return error.TlsCertificateNotVerified;
    for (vp.certs, out[0..vp.certs.len]) |c, *o| o.* = c;
    return out[0..vp.certs.len];
}

/// What `recordedPath` needs of `path`, along which `chain` was verified
/// (`verifyPathWith`: slices of `chain`, then the anchor). No record (`len` 0)
/// for a path that is an anchor alone.
pub fn recordPath(chain: []const []const u8, path: []const []const u8) VerifiedPath {
    if (path.len < 2 or path.len - 1 > max_chain_len) return .{};
    const last = path.len - 1;
    var rec = recordValidity(path) orelse return .{};
    for (path[0..last], rec.idx[0..last]) |der, *i| i.* = indexIn(chain, der) orelse return .{};
    rec.anchor_len = std.math.cast(u32, path[last].len) orelse return .{};
    sha2.Sha256.hash(path[last], &rec.anchor_sha256, .{});
    rec.len = @intCast(last);
    return rec;
}

/// `recordPath` for a leaf that `verifySelfSigned` took.
pub fn recordSelfSigned(leaf: []const u8) VerifiedPath {
    var rec = recordValidity(&.{leaf}) orelse return .{};
    rec.idx[0] = 0;
    rec.len = 1;
    return rec;
}

/// The seconds every certificate of `path` is valid at, in a record with
/// nothing else. Null: a certificate that cannot be read.
fn recordValidity(path: []const []const u8) ?VerifiedPath {
    var rec: VerifiedPath = .{ .valid_from_s = std.math.minInt(i64), .valid_until_s = std.math.maxInt(i64) };
    for (path) |der| {
        const v = x509.chain.certValidity(der) catch return null;
        rec.valid_from_s = @max(rec.valid_from_s, std.math.cast(i64, v.not_before) orelse std.math.maxInt(i64));
        rec.valid_until_s = @min(rec.valid_until_s, std.math.cast(i64, v.not_after) orelse std.math.maxInt(i64));
    }
    return rec;
}

/// The place of `der`, one of `chain`'s own slices, in `chain`.
pub fn indexIn(chain: []const []const u8, der: []const u8) ?u8 {
    for (chain, 0..) |c, i| if (c.ptr == der.ptr and c.len == der.len) return @intCast(i);
    return null;
}

/// Whether `now_sec` is inside the validity of every certificate recorded.
pub fn recordValidAt(rec: *const VerifiedPath, now_sec: i64) bool {
    return rec.len != 0 and rec.valid_from_s <= now_sec and now_sec <= rec.valid_until_s;
}

/// The path of `rec`, made for `chain`, if it is still valid at `now_sec`:
/// everything `verifyPathWith` judges of a path is a function of the path's own
/// octets, but for two things. The clock must be inside the validity of every
/// certificate, and the trust anchor still be one of the caller's -- the same
/// certificate, not one of the same name and key, which may have other dates
/// and constraints. (Go asks the same of a cached session:
/// `anyValidVerifiedChain`.) No signature is verified. Null says nothing about
/// the chain: `verifyPathWith` then has the verdict, and may know another path.
pub fn recordedPath(chain: []const []const u8, rec: *const VerifiedPath, bundle: *const Certificate.Bundle, extra: []const []const u8, now_sec: i64, out: *[max_path_len][]const u8) ?[]const []const u8 {
    if (!recordValidAt(rec, now_sec)) return null;
    if (rec.len > max_chain_len) return null;
    for (rec.idx[0..rec.len], out[0..rec.len]) |i, *der| {
        if (i >= chain.len) return null;
        der.* = chain[i];
    }
    out[rec.len] = recordedAnchor(out[rec.len - 1], rec, bundle, extra) orelse return null;
    return out[0 .. rec.len + 1];
}

/// The trust anchor of `rec` among the caller's: where `verifyPathWith` looks
/// for the issuer of `last`, then the extra ones.
fn recordedAnchor(last: []const u8, rec: *const VerifiedPath, bundle: *const Certificate.Bundle, extra: []const []const u8) ?[]const u8 {
    const issuer = (x509.chain.certSerialAndIssuer(last) catch return null).issuer;
    if (bundle.find(issuer)) |at| if (anchorDer(bundle, at)) |der| if (isAnchor(rec, der)) return der;
    for (extra) |der| if (isAnchor(rec, der)) return der;
    return null;
}

fn isAnchor(rec: *const VerifiedPath, der: []const u8) bool {
    if (der.len != rec.anchor_len) return false;
    var digest: [32]u8 = undefined;
    sha2.Sha256.hash(der, &digest, .{});
    return std.mem.eql(u8, &digest, &rec.anchor_sha256);
}

/// The whole DER of the bundle certificate starting at `at`. The bundle's
/// bytes came from the caller's trust store and were parsed by std when it
/// was loaded; the length is still read with a check against the buffer.
fn anchorDer(bundle: *const Certificate.Bundle, at: u32) ?[]const u8 {
    const bytes = bundle.bytes.items;
    if (at + 2 > bytes.len) return null;
    var i: usize = at + 1;
    const first = bytes[i];
    i += 1;
    var len: usize = first;
    if (first & 0x80 != 0) {
        const k = first & 0x7f;
        if (k == 0 or k > 4 or i + k > bytes.len) return null;
        len = 0;
        for (bytes[i..][0..k]) |b| len = (len << 8) | b;
        i += k;
    }
    if (i + len > bytes.len) return null;
    return bytes[at .. i + len];
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn pemToDer(pem: []const u8, out: []u8) ![]const u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const a = (std.mem.find(u8, pem, begin) orelse return error.NoPem) + begin.len;
    const b = std.mem.findPos(u8, pem, a, "-----END CERTIFICATE-----") orelse return error.NoPem;
    return out[0..try std.base64.standard.decoderWithIgnore(" \t\r\n").decode(out, pem[a..b])];
}

/// A bundle holding the test root, loaded the way a consumer loads one.
fn rootBundle(gpa: std.mem.Allocator) !Certificate.Bundle {
    var bundle: Certificate.Bundle = .empty;
    errdefer bundle.deinit(gpa);
    var buf: [4096]u8 = undefined;
    const der = try pemToDer(@embedFile("testdata/root.pem"), &buf);
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, 0);
    return bundle;
}

// Fixed "now" inside every fixture's validity window (2026-09-25).
const now: i64 = 1_790_300_000;

const Chain = struct {
    bufs: [4][4096]u8 = undefined,
    ders: [4][]const u8 = undefined,
    fn of(c: *Chain, pems: []const []const u8) ![]const []const u8 {
        for (pems, 0..) |p, i| {
            c.ders[i] = try pemToDer(p, &c.bufs[i]);
            try checkWellFormed(c.ders[i]);
        }
        return c.ders[0..pems.len];
    }
};

test "an honest chain (leaf, intermediate) verifies against its root" {
    var bundle = try rootBundle(testing.allocator);
    defer bundle.deinit(testing.allocator);
    var c: Chain = .{};
    try verifyAgainstBundle(try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") }), &bundle, now);
}

test "a leaf signed by another leaf's key is refused (ziglang/zig #35877)" {
    // forged.pem: CN/SAN victim.example.test, issuer = leaf.pem's subject,
    // signed with leaf.pem's key. Every link verifies; leaf.pem is CA:FALSE.
    var bundle = try rootBundle(testing.allocator);
    defer bundle.deinit(testing.allocator);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/forged.pem"), @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    // std's own per-link check accepts every link -- the hole this closes.
    for (chain[0 .. chain.len - 1], chain[1..]) |sub, iss| {
        const s = try (Certificate{ .buffer = sub, .index = 0 }).parse();
        const i = try (Certificate{ .buffer = iss, .index = 0 }).parse();
        try s.verify(i, now);
    }
    try testing.expectError(error.TlsCertificateNotVerified, verifyAgainstBundle(chain, &bundle, now));
}

test "a leaf restricted to clientAuth is no server" {
    var bundle = try rootBundle(testing.allocator);
    defer bundle.deinit(testing.allocator);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/leaf-client.pem"), @embedFile("testdata/inter.pem") });
    try testing.expectError(error.TlsCertificateNotVerified, verifyAgainstBundle(chain, &bundle, now));
}

test "verifyPath: the path is the chain sent and the bundle's root, leaf first" {
    var bundle = try rootBundle(testing.allocator);
    defer bundle.deinit(testing.allocator);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    var path: [max_path_len][]const u8 = undefined;
    const p = try verifyPath(chain, &bundle, now, &path);
    try testing.expectEqual(@as(usize, 3), p.len);
    try testing.expectEqual(chain[0].ptr, p[0].ptr);
    try testing.expectEqual(chain[1].ptr, p[1].ptr);
    var buf: [4096]u8 = undefined;
    try testing.expectEqualSlices(u8, try pemToDer(@embedFile("testdata/root.pem"), &buf), p[2]);
    // The verdict alone returns no path.
    try testing.expectEqual(@as(usize, 0), (try verifyPath(chain, &bundle, now, null)).len);
    try testing.expectError(error.TlsCertificateNotVerified, verifyPath(chain[0..1], &bundle, now, &path));
}

test "a chain to a root the bundle does not hold is refused" {
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    try testing.expectError(error.TlsCertificateNotVerified, verifyAgainstBundle(chain, &bundle, now));
}

test "malformed DER never reaches std's parser" {
    const cases = [_][]const u8{ "", "\x30", "\x30\x84\xff\xff\xff\xff", "\x30\x03\x30\x01", "not a certificate" };
    for (cases) |d| try testing.expectError(error.TlsCertificateNotVerified, checkWellFormed(d));
}

test "a chain of exactly max_chain_len certificates is judged, one more is refused (audit 2026-10-26, mutant 16)" {
    // leaf, intermediate and eight stray copies of the root: the anchor comes
    // from the bundle, so the strays change nothing and the chain verifies.
    var bundle = try rootBundle(testing.allocator);
    defer bundle.deinit(testing.allocator);
    var c: Chain = .{};
    const base = try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem"), @embedFile("testdata/root.pem") });
    var chain: [max_chain_len + 1][]const u8 = undefined;
    chain[0] = base[0];
    chain[1] = base[1];
    for (chain[2..]) |*d| d.* = base[2];
    try verifyAgainstBundle(chain[0..max_chain_len], &bundle, now);
    try testing.expectError(error.TlsCertificateNotVerified, verifyAgainstBundle(chain[0 .. max_chain_len + 1], &bundle, now));
    try testing.expectError(error.TlsCertificateNotVerified, verifyAgainstBundle(chain[0..0], &bundle, now));
}

test "every anchor the chain names is offered, not only the first (audit 2026-10-26, mutant 17)" {
    // The bundle holds the root and a decoy with the intermediate's subject
    // but a broken public key. The leaf's issuer name finds the decoy first;
    // the intermediate's finds the root, which is the anchor the path ends in.
    const gpa = testing.allocator;
    var bundle = try rootBundle(gpa);
    defer bundle.deinit(gpa);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    var decoy_buf: [4096]u8 = undefined;
    const decoy = decoy_buf[0..chain[1].len];
    @memcpy(decoy, chain[1]);
    const parsed = try (Certificate{ .buffer = decoy, .index = 0 }).parse();
    const key_end = parsed.pub_key_slice.end;
    decoy[key_end - 1] ^= 0x01; // the last octet of the point: off the curve
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, decoy);
    try bundle.parseCert(gpa, start, 0);
    try verifyAgainstBundle(chain, &bundle, now);
}

test "checkWellFormed refuses a certificate std's parser would read past (audit 2026-10-26, mutant 20)" {
    // leaf.pem with its signatureValue cut off and the outer length fixed:
    // well-formed DER (`validateCertificate` accepts it), but std's `parse`
    // reads the signature header at the end of the buffer.
    // `validateForStdParse` refuses it.
    var pem_buf: [4096]u8 = undefined;
    const der = try pemToDer(@embedFile("testdata/leaf.pem"), &pem_buf);
    try checkWellFormed(der);
    const Hdr = struct {
        content: usize,
        end: usize,
        fn at(d: []const u8, off: usize) !@This() {
            var i = off + 1;
            var len: usize = d[i];
            i += 1;
            if (len & 0x80 != 0) {
                const k = len & 0x7f;
                len = 0;
                for (d[i..][0..k]) |b| len = (len << 8) | b;
                i += k;
            }
            return .{ .content = i, .end = i + len };
        }
    };
    const outer = try Hdr.at(der, 0);
    const tbs = try Hdr.at(der, outer.content);
    const sig_alg = try Hdr.at(der, tbs.end);
    const body = der[outer.content..sig_alg.end];
    var cut: [4096 + 4]u8 = undefined;
    cut[0..4].* = .{ 0x30, 0x82, @intCast(body.len >> 8), @truncate(body.len) };
    @memcpy(cut[4..][0..body.len], body);
    try testing.expectError(error.TlsCertificateNotVerified, checkWellFormed(cut[0 .. 4 + body.len]));
    // The x509 guard the mutant would fall back to lets it through.
    try x509.safe.validateCertificate(cut[0 .. 4 + body.len]);
}

// ── fuzz: a server's Certificate message is attacker bytes ──────────────────

/// Split `input` into certificates the way a fuzzer can steer: each one is a
/// 2-byte big-endian length and that many bytes.
fn splitChain(input: []const u8, out: *[max_chain_len][]const u8) usize {
    var i: usize = 0;
    var n: usize = 0;
    while (n < max_chain_len and i + 2 <= input.len) {
        const len = std.mem.readInt(u16, input[i..][0..2], .big);
        i += 2;
        const end = @min(input.len, i + len);
        out[n] = input[i..end];
        n += 1;
        i = end;
    }
    return n;
}

const fz = @import("fuzz_test.zig");
const ChainMark = fz.Marker(enum { honest_verified, forged_refused, malformed, damaged_refused, raw });

fn fuzzChainSmith(bundle: *Certificate.Bundle, smith: *std.testing.Smith) anyerror!void {
    try fuzzChainDrawn(std.testing.Smith, smith, bundle);
}

fn fuzzChainRng(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var bundle = try rootBundle(gpa);
    defer bundle.deinit(gpa);
    try fuzzChainDrawn(S, src, &bundle);
}

/// A server's chain: under `Smith` the raw frame; under the driver's `Rng` one
/// of four genuine chains with 0-3 octets damaged and maybe truncated. An
/// undamaged honest chain verifies, an undamaged forged one is refused, and a
/// damaged chain is never accepted.
fn fuzzChainDrawn(comptime S: type, src: *S, bundle: *Certificate.Bundle) anyerror!void {
    var buf: [4 * 4096]u8 = undefined;
    var n: usize = 0;
    var which: u8 = 255;
    var frame: [4 * 4096]u8 = undefined;
    var fl: usize = 0;
    var gen: [4][]const u8 = undefined;
    var gen_n: usize = 0;
    var changed = true;
    var exact = false; // not a single octet differs from the genuine frame
    if (S != fz.fuzz_driver.Rng) {
        n = src.slice(&buf);
    } else if (src.valueRangeAtMost(u8, 0, 9) == 0) {
        n = src.slice(&buf);
        ChainMark.mark(.raw);
    } else {
        const sets = [_][]const []const u8{
            &.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") },
            &.{ @embedFile("testdata/forged.pem"), @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") },
            &.{ @embedFile("testdata/leaf-client.pem"), @embedFile("testdata/inter.pem") },
            &.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem"), @embedFile("testdata/root.pem") },
        };
        which = src.valueRangeAtMost(u8, 0, sets.len - 1);
        var der_buf: [4096]u8 = undefined;
        for (sets[which], 0..) |p, i| {
            const der = try pemToDer(p, &der_buf);
            std.mem.writeInt(u16, frame[fl..][0..2], @intCast(der.len), .big);
            @memcpy(frame[fl + 2 ..][0..der.len], der);
            gen[i] = frame[fl + 2 ..][0..der.len];
            fl += 2 + der.len;
        }
        gen_n = sets[which].len;
        n = fz.damage(src, &buf, frame[0..fl]);
        exact = n == fl and std.mem.eql(u8, buf[0..n], frame[0..fl]);
    }
    var chain: [max_chain_len][]const u8 = undefined;
    const cn = splitChain(buf[0..n], &chain);
    if (which != 255) {
        // "Damaged" = the certificates the server would be sending differ. A
        // length prefix that over-claims is cut at the end of the input, so
        // it can change octets and not the chain. Set 3 carries a stray copy
        // of the root: the anchor comes from the bundle, so damage confined
        // to that copy changes nothing.
        const need = if (which == 3) 2 else gen_n;
        changed = cn < need or (which != 3 and cn != gen_n);
        for (0..@min(cn, need)) |i| {
            if (!std.mem.eql(u8, chain[i], gen[i])) changed = true;
        }
    }
    for (chain[0..cn]) |der| checkWellFormed(der) catch {
        if (which != 255) ChainMark.mark(.malformed);
        return;
    };
    const verdict = verifyAgainstBundle(chain[0..cn], bundle, now);
    if (which == 255) return;
    if (verdict) |_| {
        if (changed) return error.DamagedChainAccepted;
        // Undamaged: set 0 and 3 are honest (3 carries the root too), 1 and 2 are not.
        if (which == 1 or which == 2) return error.ForgedChainAccepted;
        ChainMark.mark(.honest_verified);
    } else |_| {
        if (changed) {
            ChainMark.mark(.damaged_refused);
        } else {
            if ((which == 0 or which == 3) and exact) return error.HonestChainRefused;
            ChainMark.mark(.forged_refused);
        }
    }
}

/// A corpus seed for `fuzzChain`: the chain frame (2-byte length + DER per
/// certificate) wrapped by `testkit.fuzz.seedInto`, because `Smith.slice`
/// reads a 4-byte little-endian length first. A raw frame would lose its
/// first four bytes to that length and never reach the verifier.
fn seed(gpa: std.mem.Allocator, pems: []const []const u8) ![]u8 {
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(gpa);
    var der_buf: [4096]u8 = undefined;
    for (pems) |p| {
        const der = try pemToDer(p, &der_buf);
        var len: [2]u8 = undefined;
        std.mem.writeInt(u16, &len, @intCast(der.len), .big);
        try frame.appendSlice(gpa, &len);
        try frame.appendSlice(gpa, der);
    }
    const out = try gpa.alloc(u8, 4 + frame.items.len);
    return @constCast(testkit.fuzz.seedInto(out, frame.items));
}

test "fuzz: arbitrary chains through the guard and the verifier never panic" {
    const gpa = testing.allocator;
    var bundle = try rootBundle(gpa);
    defer bundle.deinit(gpa);
    const honest = try seed(gpa, &.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    defer gpa.free(honest);
    const forged = try seed(gpa, &.{ @embedFile("testdata/forged.pem"), @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    defer gpa.free(forged);
    try testing.fuzz(&bundle, fuzzChainSmith, .{ .corpus = &.{ honest, forged } });
}

/// Reads a corpus seed back exactly as `fuzzChain` does, through `Smith`.
fn chainFromSeed(entry: []const u8, buf: *[4 * 4096]u8, chain: *[max_chain_len][]const u8) usize {
    var smith: std.testing.Smith = .{ .in = entry };
    return splitChain(buf[0..smith.slice(buf)], chain);
}

test "corpus: the seeds reach the verifier through Smith -- honest verifies, forged is refused" {
    const gpa = testing.allocator;
    var bundle = try rootBundle(gpa);
    defer bundle.deinit(gpa);
    var buf: [4 * 4096]u8 = undefined;
    var chain: [max_chain_len][]const u8 = undefined;

    const honest = try seed(gpa, &.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    defer gpa.free(honest);
    const n = chainFromSeed(honest, &buf, &chain);
    try testing.expectEqual(@as(usize, 2), n);
    for (chain[0..n]) |der| try checkWellFormed(der);
    try verifyAgainstBundle(chain[0..n], &bundle, now);

    const forged = try seed(gpa, &.{ @embedFile("testdata/forged.pem"), @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    defer gpa.free(forged);
    const m = chainFromSeed(forged, &buf, &chain);
    try testing.expectEqual(@as(usize, 3), m);
    for (chain[0..m]) |der| try checkWellFormed(der);
    try testing.expectError(error.TlsCertificateNotVerified, verifyAgainstBundle(chain[0..m], &bundle, now));
}

test "fuzz driver: TLSCLIENT_FUZZ (chain)" {
    try fz.fuzz_driver.run(fuzzChainRng, .{ .prefix = "TLSCLIENT_FUZZ", .name = "tlsclient-chain" });
}

test "fuzz harness: chain, 400 seeds, reaches every outcome" {
    try ChainMark.reach(fuzzChainRng, "tlsclient-chain", 400);
}

test "mutation 2026-12-03: verifyPathWith takes exactly max_extra_anchors extra anchors, one more is refused" {
    // An empty bundle: the root comes only through `extra`, so the count is
    // the only thing that differs between the two calls.
    const gpa = testing.allocator;
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    var root_buf: [4096]u8 = undefined;
    const root = try pemToDer(@embedFile("testdata/root.pem"), &root_buf);
    var extra: [max_extra_anchors + 1][]const u8 = undefined;
    for (&extra) |*e| e.* = root;
    // Exactly the cap: verifies (kills `>=` at line 83).
    _ = try verifyPathWith(chain, &bundle, extra[0..max_extra_anchors], now, null);
    // One more: refused, though the root is among them (kills the disabled check at line 83).
    try testing.expectError(error.TlsCertificateNotVerified, verifyPathWith(chain, &bundle, &extra, now, null));
}

test "mutation 2026-12-03: verifyPathWith offers every extra anchor, not only the first" {
    const gpa = testing.allocator;
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    var c: Chain = .{};
    const chain = try c.of(&.{ @embedFile("testdata/leaf.pem"), @embedFile("testdata/inter.pem") });
    var root_buf: [4096]u8 = undefined;
    const root = try pemToDer(@embedFile("testdata/root.pem"), &root_buf);
    // The first extra anchor is a certificate that ends no path; the root is second.
    _ = try verifyPathWith(chain, &bundle, &.{ chain[0], root }, now, null);
    try testing.expectError(error.TlsCertificateNotVerified, verifyPathWith(chain, &bundle, &.{chain[0]}, now, null));
}

/// Inside the ML-DSA self-signed fixtures' window (2027-01-15; `pq-selfsigned.pem`
/// is valid from 2026-12-09, `pq-selfsigned-expired.pem` only on 2020-01-01).
const now_pq: i64 = 1_800_000_000;

/// std's reading of `der`, null where std's parser does not know its key (ML-DSA).
fn stdParse(der: []const u8) !?Certificate.Parsed {
    return (Certificate{ .buffer = der, .index = 0 }).parse() catch |e| switch (e) {
        error.CertificateHasUnrecognizedObjectId => null,
        else => e,
    };
}

test "verifySelfSigned (2026-12-10): an ML-DSA leaf std cannot read is checked by x509: honest, expired, signed by another key" {
    var buf: [8192]u8 = undefined;
    const honest = try pemToDer(@embedFile("testdata/pq-selfsigned.pem"), &buf);
    try testing.expectEqual(@as(?Certificate.Parsed, null), try stdParse(honest));
    try verifySelfSigned(honest, null, now_pq);
    // Before its notBefore (2026-09-25): not yet valid, under its own name.
    try testing.expectError(error.CertificateNotYetValid, verifySelfSigned(honest, null, now));

    var buf_e: [8192]u8 = undefined;
    const expired = try pemToDer(@embedFile("testdata/pq-selfsigned-expired.pem"), &buf_e);
    try testing.expectError(error.CertificateExpired, verifySelfSigned(expired, null, now_pq));

    var buf_f: [8192]u8 = undefined;
    const forged = try pemToDer(@embedFile("testdata/pq-selfsigned-forged.pem"), &buf_f);
    try testing.expectError(error.TlsCertificateNotVerified, verifySelfSigned(forged, null, now_pq));
}

test "verifySelfSigned (2026-12-10): a leaf std reads is checked against itself; without std's reading a non-ML-DSA leaf is refused" {
    var buf: [4096]u8 = undefined;
    const self = try pemToDer(@embedFile("testdata/selfsigned.pem"), &buf);
    const parsed = (try stdParse(self)).?;
    try verifySelfSigned(self, parsed, now);
    // Past notAfter (2036) it is refused.
    try testing.expectError(error.CertificateExpired, verifySelfSigned(self, parsed, 2_200_000_000));
    // The same honest ECDSA leaf with no std reading goes to x509, which only knows ML-DSA here.
    try testing.expectError(error.TlsCertificateNotVerified, verifySelfSigned(self, null, now));

    // leaf.pem is signed by inter.pem, not by itself.
    var buf_l: [4096]u8 = undefined;
    const leaf = try pemToDer(@embedFile("testdata/leaf.pem"), &buf_l);
    const lp = (try stdParse(leaf)).?;
    if (verifySelfSigned(leaf, lp, now)) |_| return error.TestUnexpectedSuccess else |_| {}
}

test "verifySelfSigned: a leaf is held to the rules of a chain -- a P-384 signature that is not DER, which std's verify takes, is refused" {
    const E = @import("p384").EcdsaP384Sha384;
    const der = testkit.der;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = try E.KeyPair.generateDeterministic(@splat(0x38));
    const alg = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03"; // ecdsa-with-SHA384
    const name = try der.tlv(a, 0x30, &.{try der.tlv(a, 0x31, &.{try der.tlv(a, 0x30, &.{ "\x06\x03\x55\x04\x03", "\x0c\x04self" })})});
    const tbs = try der.tlv(a, 0x30, &.{
        "\xa0\x03\x02\x01\x02", // v3
        "\x02\x01\x01",
        alg,
        name,
        try der.tlv(a, 0x30, &.{ "\x17\x0d200101000000Z", "\x17\x0d400101000000Z" }),
        name,
        try der.tlv(a, 0x30, &.{
            "\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22", // secp384r1
            try der.tlv(a, 0x03, &.{ "\x00", &kp.public_key.toUncompressedSec1() }),
        }),
    });
    // An `r` of 47 octets, one signature in 256, written with a zero that its
    // first octet does not need, or without the one it does.
    var noise: [E.noise_length]u8 = @splat(0);
    const sig = while (true) {
        const s = try kp.sign(tbs, noise);
        if (s.r[0] == 0 and s.r[1] != 0) break s;
        noise[0] +%= 1;
        if (noise[0] == 0) noise[1] += 1;
    };
    var sig_buf: [E.Signature.der_encoded_length_max]u8 = undefined;
    const good = sig.toDer(&sig_buf);
    const lax = try der.tlv(a, 0x30, &.{
        try der.tlv(a, 0x02, &.{if (sig.r[1] < 0x80) &sig.r else sig.r[1..]}),
        good[4 + @as(usize, good[3]) ..],
    });
    for ([_][]const u8{ good, lax }, [_]bool{ true, false }) |sig_der, honest| {
        const cert = try der.tlv(a, 0x30, &.{ tbs, alg, try der.tlv(a, 0x03, &.{ "\x00", sig_der }) });
        const parsed = (try stdParse(cert)).?;
        try parsed.verify(parsed, now);
        if (honest)
            try verifySelfSigned(cert, parsed, now)
        else
            try testing.expectError(error.CertificateSignatureInvalid, verifySelfSigned(cert, parsed, now));
    }
}

test "path record: no record of what cannot be read, none is valid at no time, a place past the chain is refused" {
    try testing.expectEqual(@as(u8, 0), recordSelfSigned("no certificate").len);
    const junk: []const []const u8 = &.{ "no certificate", "no anchor" };
    try testing.expectEqual(@as(u8, 0), recordPath(junk[0..1], junk).len);
    // An entry without a record, at the second its zero fields would allow.
    try testing.expect(!recordValidAt(&.{}, 0));
    var rec: VerifiedPath = .{ .len = 1, .valid_until_s = 10 };
    rec.idx[0] = 1;
    var bundle: Certificate.Bundle = .empty;
    var out: [max_path_len][]const u8 = undefined;
    try testing.expect(recordedPath(junk[0..1], &rec, &bundle, &.{}, 5, &out) == null);
}
