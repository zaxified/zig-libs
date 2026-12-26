// SPDX-License-Identifier: MIT
//! Real, mechanical DER parsing for the X.509v3 extension fields RFC 5280
//! §6 path validation needs that `std.crypto.Certificate.Parsed` does NOT
//! expose: `basicConstraints`, `keyUsage`, `extKeyUsage`,
//! `subjectKeyIdentifier`, `authorityKeyIdentifier`, `nameConstraints`.
//! (std's `Parsed` only pulls out `subjectAltName` among extensions — see
//! `findExtensions`'s doc comment for why the rest need a fresh DER walk.)
//!
//! Everything in this file is bounds-checked TLV decoding built on
//! `std.crypto.Certificate`'s PUBLIC primitives (`der.Element.parse`,
//! `parseVersion`, `parseExtensionId`, the `GeneralNameTag` enum) — no
//! cryptography, no policy DECISION (matching a name against a constraint,
//! chaining EKU/pathLen across a path, building a path) — those are the hard
//! RFC 5280 §6 core and are implemented in `chain.zig`. This file only turns
//! raw extension bytes into typed Zig values.

const std = @import("std");
const Certificate = std.crypto.Certificate;
const der = Certificate.der;

// ── bounds-safe DER element parsing ─────────────────────────────────────────

/// Bounds-safe wrapper around `std.crypto.Certificate.der.Element.parse`.
///
/// The std primitive reads its own header bytes with plain `bytes[i]`
/// indexing (a Zig-safety-checked panic, not a catchable error, if `i` is
/// out of bounds) and computes `slice.end` purely from the encoded length
/// field — it never validates that `slice.end` actually fits within
/// `bytes.len`. That is fine for std's own callers, which immediately feed
/// the result into another `der.Element.parse` call that will itself panic
/// the moment it reads past the buffer — but it means a single malformed
/// length field (whether from a corrupt certificate or, as this module
/// found, a badly-shaped test fixture) that is used to index `bytes`
/// directly, without an intervening `parse` call, crashes the whole
/// process instead of surfacing a typed error.
///
/// Since every function in this file and in `chain.zig` walks
/// attacker-influenced certificate DER (RFC 5280 §6 path validation exists
/// specifically to reject hostile input), every call site here goes
/// through this wrapper instead of the bare std function: it pre-validates
/// that the identifier/length-encoding bytes are actually in `bytes` before
/// letting std read them, and post-validates that the resulting
/// `slice.start <= slice.end <= bytes.len` — turning what would otherwise
/// be an uncontrolled abort into `error.CertificateFieldHasInvalidLength`.
pub fn parseElement(bytes: []const u8, index: u32) der.Element.ParseError!der.Element {
    const idx: usize = index;
    // Need `bytes[idx]` (identifier) and `bytes[idx + 1]` (first length
    // byte) to both be valid indices.
    if (idx + 1 >= bytes.len) return error.CertificateFieldHasInvalidLength;
    const size_byte = bytes[idx + 1];
    // The element's end, computed here in u64 BEFORE std computes it in u32:
    // std's `slice.end = start + length` overflows (a safety panic, or a
    // wrapped end that passes the check below in ReleaseFast) for a long-form
    // length near 2^32 (found by the ocsp fuzz driver, 2026-10-10).
    var end: u64 = idx + 2 + @as(u64, size_byte);
    if ((size_byte >> 7) != 0) {
        // Long form: `size_byte`'s low 7 bits count the following
        // length-encoding bytes, which std itself will read one at a time.
        const len_size: usize = size_byte & 0x7f;
        if (len_size > @sizeOf(u32)) return error.CertificateFieldHasInvalidLength;
        if (idx + 2 + len_size > bytes.len) return error.CertificateFieldHasInvalidLength;
        var length: u64 = 0;
        for (bytes[idx + 2 ..][0..len_size]) |b| length = (length << 8) | b;
        end = idx + 2 + len_size + length;
    }
    // std's offsets are u32: an element ending past 4 GiB (a buffer that
    // large) would wrap there too.
    if (end > bytes.len or end > std.math.maxInt(u32)) return error.CertificateFieldHasInvalidLength;
    const elem = try der.Element.parse(bytes, index);
    if (elem.slice.start > elem.slice.end or elem.slice.end > bytes.len) {
        return error.CertificateFieldHasInvalidLength;
    }
    return elem;
}

// ── locating the extensions block ───────────────────────────────────────────

pub const FindExtensionsError = der.Element.ParseError ||
    Certificate.ParseVersionError ||
    Certificate.ParseBitStringError;

/// Re-locates the `extensions [3] EXPLICIT Extensions` field of a v3
/// certificate's `TBSCertificate` (RFC 5280 §4.1.2.9). `std.crypto.Certificate.parse`
/// walks this same DER path internally to pull out `subjectAltName` alone,
/// but that walk (and the `tbs_certificate`/`pub_key_info` element
/// boundaries it computes) is private — `Parsed` has no field that exposes
/// "here is the raw extensions SEQUENCE." This function duplicates only the
/// *structural* traversal (version → serialNumber → signature →
/// issuer → validity → subject → subjectPublicKeyInfo → extensions),
/// using std's own PUBLIC `der.Element.parse`/`parseVersion` primitives —
/// no crypto, no re-parsing of anything std already validated for us
/// (callers are expected to have already called `cert.parse()` and checked
/// the result before also calling this).
///
/// Returns `null` for a v1/v2 certificate (no extensions field exists) or a
/// v3 certificate that omits the field.
pub fn findExtensions(cert: Certificate) FindExtensionsError!?der.Element.Slice {
    const bytes = cert.buffer;
    const certificate = try parseElement(bytes, cert.index);
    const tbs_certificate = try parseElement(bytes, certificate.slice.start);
    const version_elem = try parseElement(bytes, tbs_certificate.slice.start);
    const version = try Certificate.parseVersion(bytes, version_elem);
    if (version != .v3) return null;

    const serial_number = if (@as(u8, @bitCast(version_elem.identifier)) == 0xa0)
        try parseElement(bytes, version_elem.slice.end)
    else
        version_elem;
    const tbs_signature = try parseElement(bytes, serial_number.slice.end);
    const issuer = try parseElement(bytes, tbs_signature.slice.end);
    const validity = try parseElement(bytes, issuer.slice.end);
    const subject = try parseElement(bytes, validity.slice.end);
    const pub_key_info = try parseElement(bytes, subject.slice.end);

    if (pub_key_info.slice.end >= tbs_certificate.slice.end) return null;

    // `[3] EXPLICIT` on a context-specific constructed tag numbered 3 shares
    // its raw tag-number bit pattern with the universal BIT STRING tag (both
    // are 3) — this is the same coincidence `std.crypto.Certificate.parse`
    // relies on internally for this exact check, not a new assumption.
    const outer_extensions = try parseElement(bytes, pub_key_info.slice.end);
    if (outer_extensions.identifier.tag != .bitstring) return null;

    return (try parseElement(bytes, outer_extensions.slice.start)).slice;
}

// ── iterating extensions ─────────────────────────────────────────────────

pub const ExtensionEntry = struct {
    /// Recognized extension OID, when `std.crypto.Certificate.ExtensionId.map`
    /// has an entry for it; `null` for an OID std doesn't recognize (the raw
    /// bytes are still in `oid`).
    id: ?Certificate.ExtensionId,
    oid: []const u8,
    critical: bool,
    /// The extension's `extnValue OCTET STRING` CONTENT bytes (already
    /// unwrapped one level — callers parse this per-extension, e.g.
    /// `parseBasicConstraints`).
    value: []const u8,
    /// The same bytes as offsets into the certificate buffer. `value` is
    /// enough to parse an extension; this is for the callers that must hand
    /// a `std.crypto.Certificate.Parsed`-shaped slice back to std (which
    /// stores offsets, not pointers).
    value_slice: der.Element.Slice,
};

pub const IterateError = der.Element.ParseError || error{CertificateFieldHasWrongDataType};

/// Walks one `Extensions ::= SEQUENCE OF Extension` block (the slice
/// `findExtensions` returns), yielding each `Extension ::= SEQUENCE {
/// extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue
/// OCTET STRING }` (RFC 5280 §4.2).
/// `std.crypto.Certificate.parseExtensionId`'s answer for an OID's content
/// octets, without its `StaticStringMap` lookup on the common `2.5.29.x`
/// ones: the lookup ran for every extension on every walk, several walks per
/// certificate, and was 6 % of a chain verification (2026-10-26). The longer
/// OIDs std knows still go through its map. Pinned to std by a test over
/// every three-octet OID under 2.5.
pub fn extensionId(oid: []const u8) ?Certificate.ExtensionId {
    if (oid.len == 3 and oid[0] == 0x55) {
        if (oid[1] == 0x04) return if (oid[2] == 0x03) .commonName else null;
        if (oid[1] != 0x1d) return null;
        return switch (oid[2]) {
            0x01, 0x23 => .authority_key_identifier,
            0x07, 0x11 => .subject_alt_name,
            0x0a, 0x13 => .basic_constraints,
            0x0e => .subject_key_identifier,
            0x0f => .key_usage,
            0x10 => .private_key_usage_period,
            0x12 => .issuer_alt_name,
            0x14 => .crl_number,
            0x1f => .crl_distribution_points,
            0x20 => .certificate_policies,
            0x25 => .ext_key_usage,
            else => null,
        };
    }
    return Certificate.ExtensionId.map.get(oid);
}

test "extensionId: the same answer as std's ExtensionId map" {
    for (0..256) |b1| for (0..256) |b2| {
        const oid = [_]u8{ 0x55, @intCast(b1), @intCast(b2) };
        try std.testing.expectEqual(Certificate.ExtensionId.map.get(&oid), extensionId(&oid));
    };
    for (Certificate.ExtensionId.map.keys(), Certificate.ExtensionId.map.values()) |k, v| {
        try std.testing.expectEqual(@as(?Certificate.ExtensionId, v), extensionId(k));
    }
    try std.testing.expectEqual(@as(?Certificate.ExtensionId, null), extensionId(&.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x02 }));
}

test "ExtensionIterator: an extnID that is not an OBJECT IDENTIFIER is refused" {
    // Extension { extnID OCTET STRING 55 1d 13, extnValue OCTET STRING { SEQUENCE {} } }.
    const bytes = [_]u8{ 0x30, 0x09, 0x04, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00 };
    var it: ExtensionIterator = .{ .bytes = &bytes, .pos = 0, .end = bytes.len };
    try std.testing.expectError(error.CertificateFieldHasWrongDataType, it.next());
}

pub const ExtensionIterator = struct {
    bytes: []const u8,
    pos: u32,
    end: u32,

    pub fn next(it: *ExtensionIterator) IterateError!?ExtensionEntry {
        if (it.pos >= it.end) return null;
        const extension = try parseElement(it.bytes, it.pos);
        it.pos = extension.slice.end;

        const oid_elem = try parseElement(it.bytes, extension.slice.start);
        const oid_bytes = it.bytes[oid_elem.slice.start..oid_elem.slice.end];
        if (oid_elem.identifier.tag != .object_identifier) return error.CertificateFieldHasWrongDataType;
        const id = extensionId(oid_bytes);

        const after_oid = try parseElement(it.bytes, oid_elem.slice.end);
        var critical = false;
        const value_elem = if (after_oid.identifier.tag == .boolean) v: {
            // Empty BOOLEAN content is malformed DER, but don't read OOB for
            // it — treat as the ASN.1 default (false), same idiom as
            // `parseKeyUsage`'s zero-length BIT STRING content check.
            if (after_oid.slice.start < after_oid.slice.end) {
                critical = it.bytes[after_oid.slice.start] != 0;
            }
            break :v try parseElement(it.bytes, after_oid.slice.end);
        } else after_oid;

        return .{
            .id = id,
            .oid = oid_bytes,
            .critical = critical,
            .value = it.bytes[value_elem.slice.start..value_elem.slice.end],
            .value_slice = value_elem.slice,
        };
    }
};

pub fn iterate(extensions_slice: der.Element.Slice, cert: Certificate) ExtensionIterator {
    return .{ .bytes = cert.buffer, .pos = extensions_slice.start, .end = extensions_slice.end };
}

// ── extension hygiene (RFC 5280 §4.2, §6.1.4 (o)) ─────────────────────────

pub const HygieneError = error{ UnhandledCriticalExtension, DuplicateExtension };

/// The most extensions `checkHygiene` (so `chain.verifyChain`) accepts in one
/// certificate. The duplicate check is quadratic, and a 64 KiB certificate
/// holds about 9,000 seven-byte extensions, some 44 million element parses
/// per candidate issuer, and a path tries up to 100 candidates (no-panic
/// sweep 2026-10-28 F3).
/// Go has no limit; certificates in use carry a few dozen at most.
pub const max_extensions = 128;

/// Extensions `chain.verifyChain` acts on, or may ignore without changing
/// the verdict, and therefore accepts when marked critical. OID content bytes.
/// Not here although understood: subjectKeyIdentifier and
/// authorityKeyIdentifier, which RFC 5280 §4.2.1.1/.2 says MUST be
/// non-critical and Go refuses critical (probe O-crit, 2026-10-11),.
pub const handled_critical_oids = [_][]const u8{
    &.{ 0x55, 0x1d, 0x0f }, // keyUsage
    &.{ 0x55, 0x1d, 0x11 }, // subjectAltName
    &.{ 0x55, 0x1d, 0x13 }, // basicConstraints
    &.{ 0x55, 0x1d, 0x1e }, // nameConstraints
    &.{ 0x55, 0x1d, 0x1f }, // cRLDistributionPoints (CRL scope, `crl.zig`)
    &.{ 0x55, 0x1d, 0x25 }, // extKeyUsage
    &.{ 0x55, 0x1d, 0x20 }, // certificatePolicies (`policy.zig`)
    &.{ 0x55, 0x1d, 0x21 }, // policyMappings
    &.{ 0x55, 0x1d, 0x24 }, // policyConstraints
    &.{ 0x55, 0x1d, 0x36 }, // inhibitAnyPolicy
};

/// One pass over a certificate's extensions: an OID that appears twice is
/// `DuplicateExtension` (RFC 5280 §4.2: "MUST NOT include more than one
/// instance" — this module reads the first, another reader the second); a
/// critical OID that is neither in `handled_critical_oids` nor in `extra_ok`
/// is `UnhandledCriticalExtension` (§4.2: a system "MUST reject the
/// certificate if it encounters a critical extension it does not recognize").
/// More than `max_extensions` extensions is `CertificateFieldHasInvalidLength`.
pub fn checkHygiene(
    cert: Certificate,
    extra_ok: []const []const u8,
) (FindExtensionsError || IterateError || HygieneError)!void {
    const exts = (try findExtensions(cert)) orelse return;
    var count_it = iterate(exts, cert);
    var n: usize = 0;
    while (try count_it.next()) |_| {
        n += 1;
        if (n > max_extensions) return error.CertificateFieldHasInvalidLength;
    }
    var it = iterate(exts, cert);
    while (try it.next()) |entry| {
        // Quadratic in the extension count, without allocation, bounded by
        // `max_extensions`.
        var later = it;
        while (try later.next()) |other| {
            if (std.mem.eql(u8, entry.oid, other.oid)) return error.DuplicateExtension;
        }
        try checkValueTiling(entry.oid, entry.value);
        if (!entry.critical) continue;
        if (oidIn(entry.oid, &handled_critical_oids) or oidIn(entry.oid, extra_ok)) continue;
        return error.UnhandledCriticalExtension;
    }
}

/// The extensions whose value this module reads: the extnValue holds exactly
/// one element, and a nameConstraints value is well formed
/// (`parseNameConstraints`). Checked for every certificate on the path, the
/// leaf included, whose values path building would not otherwise all parse.
fn checkValueTiling(oid: []const u8, value: []const u8) IterateError!void {
    if (oid.len != 3 or oid[0] != 0x55 or oid[1] != 0x1d) return;
    switch (oid[2]) {
        0x0f, 0x11, 0x13, 0x25 => {
            const e = try parseElement(value, 0);
            if (e.slice.end != value.len) return error.CertificateFieldHasInvalidLength;
        },
        0x1e => _ = try parseNameConstraints(value),
        else => {},
    }
}

fn oidIn(oid: []const u8, set: []const []const u8) bool {
    for (set) |o| if (std.mem.eql(u8, oid, o)) return true;
    return false;
}

// ── basicConstraints (RFC 5280 §4.2.1.9) ────────────────────────────────────

pub const BasicConstraints = struct {
    is_ca: bool = false,
    /// `pathLenConstraint`, when present. Only meaningful when `is_ca` is
    /// true (RFC 5280 §4.2.1.9: "CAs MUST NOT include the pathLenConstraint
    /// field unless the cA boolean is asserted"). Applying this constraint
    /// while walking a path is chain.zig's job, not this parser's.
    path_len_constraint: ?u32 = null,
};

pub const ParseBasicConstraintsError = der.Element.ParseError || error{
    CertificateFieldHasWrongDataType,
    CertificateFieldHasInvalidLength,
};

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint
/// INTEGER (0..MAX) OPTIONAL }`. `value` is an `ExtensionEntry.value` (already
/// the extnValue OCTET STRING content — the encoded SEQUENCE itself).
pub fn parseBasicConstraints(value: []const u8) ParseBasicConstraintsError!BasicConstraints {
    const seq = try parseElement(value, 0);
    if (seq.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;
    if (seq.slice.end != value.len) return error.CertificateFieldHasInvalidLength;
    if (seq.slice.start >= seq.slice.end) return .{};

    var result: BasicConstraints = .{};
    var elem = try parseElement(value, seq.slice.start);
    if (elem.identifier.tag == .boolean) {
        // Empty BOOLEAN content is malformed DER, but don't read OOB for
        // it — treat as the ASN.1 default (false), same idiom as
        // `parseKeyUsage`'s zero-length BIT STRING content check.
        if (elem.slice.start < elem.slice.end) {
            result.is_ca = value[elem.slice.start] != 0;
        }
        if (elem.slice.end >= seq.slice.end) return result;
        elem = try parseElement(value, elem.slice.end);
    }
    if (elem.identifier.tag == .integer) {
        result.path_len_constraint = try parseSmallUint(value, elem);
    }
    return result;
}

fn parseSmallUint(bytes: []const u8, elem: der.Element) ParseBasicConstraintsError!u32 {
    const int_bytes = bytes[elem.slice.start..elem.slice.end];
    // INTEGER (0..MAX): a set top bit is a negative value. Past one sign
    // octet, more than four octets do not fit; until 2026-10-26 a fifth
    // octet shifted the top one out (01 00 00 00 00 read as 0) and 0x80 read
    // as 128 (audit 2026-10-26).
    if (int_bytes.len == 0 or int_bytes[0] & 0x80 != 0) return error.CertificateFieldHasInvalidLength;
    const magnitude = if (int_bytes.len > 1 and int_bytes[0] == 0) int_bytes[1..] else int_bytes;
    if (magnitude.len > 4) return error.CertificateFieldHasInvalidLength;
    var acc: u32 = 0;
    for (magnitude) |b| acc = (acc << 8) | b;
    return acc;
}

// ── keyUsage (RFC 5280 §4.2.1.3) ─────────────────────────────────────────────

/// Bit order matches the ASN.1 `KeyUsage ::= BIT STRING { digitalSignature(0),
/// ..., decipherOnly(8) }` NamedBitList numbering (bit 0 = MSB of the first
/// content octet, X.690 §8.6/§11.2.7) — NOT struct-declaration-order-is-LSB;
/// see `parseKeyUsage`.
pub const KeyUsage = struct {
    digital_signature: bool = false,
    non_repudiation: bool = false,
    key_encipherment: bool = false,
    data_encipherment: bool = false,
    key_agreement: bool = false,
    key_cert_sign: bool = false,
    crl_sign: bool = false,
    encipher_only: bool = false,
    decipher_only: bool = false,
};

pub const ParseKeyUsageError = der.Element.ParseError || error{
    CertificateFieldHasWrongDataType,
    CertificateHasInvalidBitString,
};

/// `value` is the extnValue OCTET STRING content, itself a `BIT STRING`
/// (unused-bits-count byte followed by content octets, per X.690 §8.6).
pub fn parseKeyUsage(value: []const u8) ParseKeyUsageError!KeyUsage {
    const bs = try parseElement(value, 0);
    if (bs.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (bs.slice.end != value.len) return error.CertificateFieldHasInvalidLength;
    const content = value[bs.slice.start..bs.slice.end];
    if (content.len == 0) return error.CertificateHasInvalidBitString;
    const unused_bits = content[0];
    if (unused_bits > 7) return error.CertificateHasInvalidBitString;
    const bits = content[1..];

    const bitAt = struct {
        fn get(b: []const u8, unused: u8, n: u4) bool {
            const byte_i = n / 8;
            if (byte_i >= b.len) return false;
            // Last used byte: bits below `unused` from the LSB side don't exist.
            if (byte_i == b.len - 1 and (7 - n % 8) < unused) return false;
            const bit_i_from_msb: u3 = @intCast(n % 8);
            const mask: u8 = @as(u8, 0x80) >> bit_i_from_msb;
            return (b[byte_i] & mask) != 0;
        }
    }.get;

    return .{
        .digital_signature = bitAt(bits, unused_bits, 0),
        .non_repudiation = bitAt(bits, unused_bits, 1),
        .key_encipherment = bitAt(bits, unused_bits, 2),
        .data_encipherment = bitAt(bits, unused_bits, 3),
        .key_agreement = bitAt(bits, unused_bits, 4),
        .key_cert_sign = bitAt(bits, unused_bits, 5),
        .crl_sign = bitAt(bits, unused_bits, 6),
        .encipher_only = bitAt(bits, unused_bits, 7),
        .decipher_only = bitAt(bits, unused_bits, 8),
    };
}

// ── extKeyUsage (RFC 5280 §4.2.1.12) ────────────────────────────────────────

/// The `id-kp-*` purposes RFC 5280 §4.2.1.12 names explicitly, plus
/// `any_extended_key_usage` (§4.2.1.12's `anyExtendedKeyUsage`, 2.5.29.37.0).
/// mTLS client-cert auth wants `.client_auth`; OPC-UA application
/// certificates don't mandate an EKU at all (OPC 10000-6 leaves it to the
/// application), so a caller validating those should treat "extension
/// absent" as "no purpose restriction", not a failure.
pub const Purpose = enum {
    server_auth, // 1.3.6.1.5.5.7.3.1
    client_auth, // 1.3.6.1.5.5.7.3.2
    code_signing, // 1.3.6.1.5.5.7.3.3
    email_protection, // 1.3.6.1.5.5.7.3.4
    time_stamping, // 1.3.6.1.5.5.7.3.8
    ocsp_signing, // 1.3.6.1.5.5.7.3.9
    any_extended_key_usage, // 2.5.29.37.0

    const oid_server_auth = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
    const oid_client_auth = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    const oid_code_signing = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    const oid_email_protection = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04 };
    const oid_time_stamping = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 };
    const oid_ocsp_signing = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 };
    const oid_any = [_]u8{ 0x55, 0x1d, 0x25, 0x00 };

    pub const map = std.StaticStringMap(Purpose).initComptime(.{
        .{ &oid_server_auth, .server_auth },
        .{ &oid_client_auth, .client_auth },
        .{ &oid_code_signing, .code_signing },
        .{ &oid_email_protection, .email_protection },
        .{ &oid_time_stamping, .time_stamping },
        .{ &oid_ocsp_signing, .ocsp_signing },
        .{ &oid_any, .any_extended_key_usage },
    });
};

pub const ExtKeyUsageIterator = struct {
    bytes: []const u8,
    pos: u32,
    end: u32,

    /// Next purpose. `known` is `null` for an OID `Purpose.map` doesn't
    /// recognize (`raw_oid` still gives the caller the bytes); no allocation
    /// — this mirrors `Certificate.der`'s own no-alloc iteration style.
    pub fn next(it: *ExtKeyUsageIterator) der.Element.ParseError!?struct { known: ?Purpose, raw_oid: []const u8 } {
        if (it.pos >= it.end) return null;
        const oid_elem = try parseElement(it.bytes, it.pos);
        it.pos = oid_elem.slice.end;
        const oid_bytes = it.bytes[oid_elem.slice.start..oid_elem.slice.end];
        return .{ .known = Purpose.map.get(oid_bytes), .raw_oid = oid_bytes };
    }
};

pub const ParseExtKeyUsageError = der.Element.ParseError || error{CertificateFieldHasWrongDataType};

/// `value` is the extnValue OCTET STRING content: `ExtKeyUsageSyntax ::=
/// SEQUENCE SIZE (1..MAX) OF KeyPurposeId` (KeyPurposeId ::= OBJECT IDENTIFIER).
pub fn parseExtKeyUsage(value: []const u8) ParseExtKeyUsageError!ExtKeyUsageIterator {
    const seq = try parseElement(value, 0);
    if (seq.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;
    if (seq.slice.end != value.len) return error.CertificateFieldHasInvalidLength;
    return .{ .bytes = value, .pos = seq.slice.start, .end = seq.slice.end };
}

/// Convenience over `parseExtKeyUsage`: does `value` list `want` (or
/// `anyExtendedKeyUsage`)?
pub fn hasPurpose(value: []const u8, want: Purpose) ParseExtKeyUsageError!bool {
    var it = try parseExtKeyUsage(value);
    while (try it.next()) |entry| {
        if (entry.known == want or entry.known == .any_extended_key_usage) return true;
    }
    return false;
}

// ── subjectKeyIdentifier / authorityKeyIdentifier (RFC 5280 §4.2.1.1/.2) ────

pub const ParseSubjectKeyIdentifierError = der.Element.ParseError || error{CertificateFieldHasWrongDataType};

/// `value` is the extnValue OCTET STRING content, which for
/// `SubjectKeyIdentifier ::= KeyIdentifier` (`KeyIdentifier ::= OCTET STRING`)
/// is itself ANOTHER OCTET STRING TLV wrapping the actual key-identifier
/// bytes — `extnValue`'s outer OCTET STRING is unwrapped by `iterate`
/// already (that's `ExtensionEntry.value`), but `KeyIdentifier`'s own
/// `OCTET STRING` tag+length is a second, inner layer that still needs
/// stripping here. Getting this wrong (returning `value` unchanged) silently
/// breaks every authorityKeyIdentifier/subjectKeyIdentifier comparison in
/// `chain.zig`'s path builder: a real SKI extnValue is `04 <len> <key
/// bytes>`, two bytes longer than the AKI side's already-unwrapped
/// `keyIdentifier` content, so a byte-for-byte match against a correctly
/// unwrapped AKI would never succeed.
pub fn parseSubjectKeyIdentifier(value: []const u8) ParseSubjectKeyIdentifierError![]const u8 {
    const elem = try parseElement(value, 0);
    if (elem.identifier.tag != .octetstring) return error.CertificateFieldHasWrongDataType;
    return value[elem.slice.start..elem.slice.end];
}

pub const AuthorityKeyIdentifier = struct {
    /// The `keyIdentifier [0] IMPLICIT KeyIdentifier OPTIONAL` field, when
    /// present. The alternative `authorityCertIssuer [1]` /
    /// `authorityCertSerialNumber [2]` forms (naming the issuer by name+serial
    /// instead of by key hash) are NOT parsed here — `keyIdentifier` is the
    /// form essentially every CA emits; add [1]/[2] support if a consumer
    /// actually needs it.
    key_identifier: ?[]const u8 = null,
};

pub const ParseAuthorityKeyIdentifierError = der.Element.ParseError || error{CertificateFieldHasWrongDataType};

/// `value` is the extnValue OCTET STRING content: `AuthorityKeyIdentifier ::=
/// SEQUENCE { keyIdentifier [0] IMPLICIT KeyIdentifier OPTIONAL, ... }`.
pub fn parseAuthorityKeyIdentifier(value: []const u8) ParseAuthorityKeyIdentifierError!AuthorityKeyIdentifier {
    const seq = try parseElement(value, 0);
    if (seq.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;
    if (seq.slice.start >= seq.slice.end) return .{};

    const first = try parseElement(value, seq.slice.start);
    // `[0] IMPLICIT KeyIdentifier` -> context-specific primitive tag number 0
    // (raw identifier byte 0x80); reuses the same "context tag number as
    // Tag enum discriminant" reading `findExtensions` already relies on.
    if (@as(u8, @bitCast(first.identifier)) == 0x80) {
        return .{ .key_identifier = value[first.slice.start..first.slice.end] };
    }
    return .{};
}

// ── nameConstraints (RFC 5280 §4.2.1.10) ────────────────────────────────────

pub const NameConstraints = struct {
    /// Raw `GeneralSubtrees` (`SEQUENCE OF GeneralSubtree`) bytes for
    /// `permittedSubtrees [0]`, when present. Walk with `subtreeIterator`.
    permitted: ?[]const u8 = null,
    /// Same shape, for `excludedSubtrees [1]`.
    excluded: ?[]const u8 = null,
};

pub const ParseNameConstraintsError = der.Element.ParseError || error{CertificateFieldHasWrongDataType};

/// `value` is the extnValue OCTET STRING content: `NameConstraints ::=
/// SEQUENCE { permittedSubtrees [0] GeneralSubtrees OPTIONAL, excludedSubtrees
/// [1] GeneralSubtrees OPTIONAL }`. As Go's `crypto/x509`: at least one of the
/// two, each in order and at most once, each non-empty (`SIZE (1..MAX)`), and
/// no other member and nothing after the SEQUENCE.
pub fn parseNameConstraints(value: []const u8) ParseNameConstraintsError!NameConstraints {
    const seq = try parseElement(value, 0);
    if (seq.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;
    if (seq.slice.end != value.len) return error.CertificateFieldHasInvalidLength;

    var result: NameConstraints = .{};
    var pos = seq.slice.start;
    while (pos < seq.slice.end) {
        const elem = try parseElement(value, pos);
        if (elem.slice.end > seq.slice.end or elem.slice.start >= elem.slice.end) return error.CertificateFieldHasInvalidLength;
        pos = elem.slice.end;
        switch (@as(u8, @bitCast(elem.identifier))) {
            0xa0 => { // [0] permittedSubtrees, constructed
                if (result.permitted != null or result.excluded != null) return error.CertificateFieldHasWrongDataType;
                result.permitted = value[elem.slice.start..elem.slice.end];
            },
            0xa1 => { // [1] excludedSubtrees
                if (result.excluded != null) return error.CertificateFieldHasWrongDataType;
                result.excluded = value[elem.slice.start..elem.slice.end];
            },
            else => return error.CertificateFieldHasWrongDataType,
        }
    }
    if (result.permitted == null and result.excluded == null) return error.CertificateFieldHasInvalidLength;
    return result;
}

pub const SubtreeEntry = struct {
    /// The `base GeneralName`'s CHOICE tag, reusing
    /// `std.crypto.Certificate.GeneralNameTag` (same enum std's own
    /// `verifyHostName` SAN walk uses).
    tag: Certificate.GeneralNameTag,
    /// The `base GeneralName`'s content bytes (e.g. ASCII for `dNSName`/
    /// `rfc822Name`/`uniformResourceIdentifier`, DER `Name` bytes for
    /// `directoryName`, raw address+mask bytes for `iPAddress`).
    value: []const u8,
};

/// Walks one `GeneralSubtrees` blob (`permitted`/`excluded` from
/// `NameConstraints`), yielding each subtree's `base GeneralName` only.
/// The optional `minimum [0] BaseDistance DEFAULT 0` / `maximum [1]
/// BaseDistance OPTIONAL` fields (RFC 5280 §4.2.1.10: "MUST NOT be used" for
/// minimum != 0 and maximum is not used in the RFC's own PKIX profile) are
/// skipped rather than parsed — the iterator advances by the *outer*
/// `GeneralSubtree` SEQUENCE's own slice, so a well-formed encoding with
/// those fields present is still walked correctly; they are simply not
/// surfaced.
pub const SubtreeIterator = struct {
    bytes: []const u8,
    pos: u32,
    end: u32,

    pub fn next(it: *SubtreeIterator) der.Element.ParseError!?SubtreeEntry {
        if (it.pos >= it.end) return null;
        const subtree = try parseElement(it.bytes, it.pos); // GeneralSubtree ::= SEQUENCE
        it.pos = subtree.slice.end;
        const base = try parseElement(it.bytes, subtree.slice.start); // base GeneralName
        return .{
            .tag = @fromBackingInt(@intCast(@backingInt(base.identifier.tag))),
            .value = it.bytes[base.slice.start..base.slice.end],
        };
    }
};

pub fn subtreeIterator(subtrees: []const u8) SubtreeIterator {
    // Past 4 GiB no element parses anyway (`parseElement`'s u32 offsets).
    return .{ .bytes = subtrees, .pos = 0, .end = @intCast(@min(subtrees.len, std.math.maxInt(u32))) };
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;
const rsa = @import("rsa");

/// Fixed-seed key + a real self-signed cert from `rsa.selfSignedCert`
/// (already unit-tested against `std.crypto.Certificate` in the `rsa`
/// module) — cross-validates `findExtensions`/`iterate`/`parseBasicConstraints`/
/// `parseKeyUsage` against a real, independently-produced DER certificate
/// instead of only hand-built byte fixtures.
fn testCert(gpa: std.mem.Allocator, is_ca: bool) ![]u8 {
    var prng = std.Random.DefaultPrng.init(0xc0ffee);
    var kp: rsa.KeyPair = undefined;
    try rsa.generate(&kp, prng.random(), 1024, 65537);
    return rsa.selfSignedCert(gpa, &kp.secret_key, kp.public_key, std.crypto.hash.sha2.Sha256, .{
        .common_name = "x509 extensions test",
        .not_before = "260101000000Z",
        .not_after = "300101000000Z",
        .is_ca = is_ca,
    });
}

fn findExt(cert: Certificate, want: Certificate.ExtensionId) !?ExtensionEntry {
    const ext_slice = (try findExtensions(cert)) orelse return null;
    var it = iterate(ext_slice, cert);
    while (try it.next()) |entry| {
        if (entry.id == want) return entry;
    }
    return null;
}

test "findExtensions + basicConstraints round-trip against rsa.selfSignedCert (CA)" {
    const gpa = testing.allocator;
    const der_bytes = try testCert(gpa, true);
    defer gpa.free(der_bytes);

    const cert: Certificate = .{ .buffer = der_bytes, .index = 0 };
    _ = try cert.parse(); // sanity: std itself accepts this certificate

    const entry = (try findExt(cert, .basic_constraints)).?;
    try testing.expect(entry.critical);
    const bc = try parseBasicConstraints(entry.value);
    try testing.expect(bc.is_ca);
    try testing.expectEqual(@as(?u32, null), bc.path_len_constraint);
}

test "findExtensions + basicConstraints round-trip against rsa.selfSignedCert (leaf)" {
    const gpa = testing.allocator;
    const der_bytes = try testCert(gpa, false);
    defer gpa.free(der_bytes);

    const cert: Certificate = .{ .buffer = der_bytes, .index = 0 };
    _ = try cert.parse();

    const entry = (try findExt(cert, .basic_constraints)).?;
    const bc = try parseBasicConstraints(entry.value);
    try testing.expect(!bc.is_ca);
}

test "keyUsage round-trip: CA sets keyCertSign+cRLSign, leaf sets only digitalSignature" {
    const gpa = testing.allocator;

    const ca_der = try testCert(gpa, true);
    defer gpa.free(ca_der);
    const leaf_der = try testCert(gpa, false);
    defer gpa.free(leaf_der);

    const ca_cert: Certificate = .{ .buffer = ca_der, .index = 0 };
    const leaf_cert: Certificate = .{ .buffer = leaf_der, .index = 0 };

    const ca_ku = try parseKeyUsage((try findExt(ca_cert, .key_usage)).?.value);
    try testing.expect(ca_ku.digital_signature);
    try testing.expect(ca_ku.key_cert_sign);
    try testing.expect(ca_ku.crl_sign);
    try testing.expect(!ca_ku.key_encipherment);

    const leaf_ku = try parseKeyUsage((try findExt(leaf_cert, .key_usage)).?.value);
    try testing.expect(leaf_ku.digital_signature);
    try testing.expect(!leaf_ku.key_cert_sign);
    try testing.expect(!leaf_ku.crl_sign);
}

test "parseBasicConstraints: pathLenConstraint present" {
    // Hand-built `BasicConstraints ::= SEQUENCE { cA TRUE, pathLenConstraint 3 }`
    // — `rsa.selfSignedCert` never emits a pathLenConstraint, so this exercises
    // the branch a real fixture can't reach.
    const value = [_]u8{ 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x03 };
    const bc = try parseBasicConstraints(&value);
    try testing.expect(bc.is_ca);
    try testing.expectEqual(@as(?u32, 3), bc.path_len_constraint);
}

test "parseBasicConstraints: zero-length BOOLEAN content does not read OOB" {
    // Regression for a crash: `SEQUENCE { BOOLEAN len 0 }` ending exactly at
    // the buffer edge used to read `value[elem.slice.start]` with
    // `elem.slice.start == value.len`, panicking instead of erroring or
    // defaulting. Malformed DER (BOOLEAN must carry exactly one content
    // octet), so the parser treats it as the ASN.1 default (cA = false)
    // rather than rejecting it outright — matching `parseKeyUsage`'s
    // zero-length-content idiom.
    const value = [_]u8{ 0x30, 0x02, 0x01, 0x00 };
    const bc = try parseBasicConstraints(&value);
    try testing.expect(!bc.is_ca);
    try testing.expectEqual(@as(?u32, null), bc.path_len_constraint);
}

test "ExtensionIterator.next: zero-length critical BOOLEAN content does not read OOB" {
    // Regression for a crash: a `critical` BOOLEAN with zero-length content
    // ending exactly at the buffer edge used to read
    // `it.bytes[after_oid.slice.start]` with `after_oid.slice.start ==
    // it.bytes.len`, panicking instead of defaulting `critical = false`.
    // The zero-length BOOLEAN content leaves no extnValue TLV to follow, so
    // this input is malformed past the point of the fixed read: after
    // defaulting `critical = false` without panicking, the iterator still
    // correctly errors trying to parse the (absent) extnValue element
    // instead of crashing.
    const bytes = [_]u8{ 0x30, 0x07, 0x06, 0x03, 0x55, 0x04, 0x03, 0x01, 0x00 };
    var it: ExtensionIterator = .{ .bytes = &bytes, .pos = 0, .end = bytes.len };
    try testing.expectError(error.CertificateFieldHasInvalidLength, it.next());
}

test "parseExtKeyUsage: serverAuth + clientAuth" {
    // ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId, two OIDs:
    // 1.3.6.1.5.5.7.3.1 (serverAuth), 1.3.6.1.5.5.7.3.2 (clientAuth).
    const value = [_]u8{
        0x30, 0x14,
        0x06, 0x08,
        0x2b, 0x06,
        0x01, 0x05,
        0x05, 0x07,
        0x03, 0x01,
        0x06, 0x08,
        0x2b, 0x06,
        0x01, 0x05,
        0x05, 0x07,
        0x03, 0x02,
    };
    try testing.expect(try hasPurpose(&value, .server_auth));
    try testing.expect(try hasPurpose(&value, .client_auth));
    try testing.expect(!try hasPurpose(&value, .code_signing));
}

test "parseAuthorityKeyIdentifier: keyIdentifier [0]" {
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING }
    const value = [_]u8{ 0x30, 0x06, 0x80, 0x04, 0xde, 0xad, 0xbe, 0xef };
    const aki = try parseAuthorityKeyIdentifier(&value);
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, aki.key_identifier.?);
}

test "parseSubjectKeyIdentifier: unwraps the inner OCTET STRING TLV" {
    // extnValue content = OCTET STRING(4 bytes) wrapping 0xde 0xad 0xbe 0xef.
    const value = [_]u8{ 0x04, 0x04, 0xde, 0xad, 0xbe, 0xef };
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef }, try parseSubjectKeyIdentifier(&value));
}

test "nameConstraints: permitted dNSName subtree" {
    // NameConstraints ::= SEQUENCE {
    //   permittedSubtrees [0] { SEQUENCE { GeneralSubtree { base dNSName "example.com" } } }
    // }
    // GeneralSubtree ::= SEQUENCE { base GeneralName }; dNSName is [2] IMPLICIT IA5String.
    // Implicit tagging (RFC 5280's PKIX1Implicit88 module): `[0]
    // GeneralSubtrees` replaces GeneralSubtrees' own SEQUENCE tag with 0xa0
    // rather than wrapping it in an extra layer, so `permitted`'s content is
    // the concatenated `GeneralSubtree` elements directly (just `general_subtree`
    // here, since this fixture has exactly one).
    const dns_name = "example.com";
    const general_subtree = [_]u8{ 0x30, 2 + dns_name.len, 0x82, dns_name.len } ++ dns_name[0..dns_name.len].*;
    const permitted = [_]u8{ 0xa0, general_subtree.len } ++ general_subtree;
    const value = [_]u8{ 0x30, permitted.len } ++ permitted;

    const nc = try parseNameConstraints(&value);
    try testing.expect(nc.excluded == null);
    var it = subtreeIterator(nc.permitted.?);
    const entry = (try it.next()).?;
    try testing.expectEqual(Certificate.GeneralNameTag.dNSName, entry.tag);
    try testing.expectEqualStrings(dns_name, entry.value);
    try testing.expect((try it.next()) == null);
}

// ── fuzz: this file's own bounded DER walk, never std's ─────────────────────
//
// Every function here is the library's OWN bounded parser (built on
// `parseElement`, which pre/post-validates offsets — see its doc comment),
// as opposed to `std.crypto.Certificate.parse` (a single-certificate parse
// std itself does not bounds-check safely against untrusted DER; see
// SPEC.md's ReleaseSafe policy note and root.zig / chain.zig doc comments
// for that tracked-but-not-fuzzed hazard). `findExtensions` below is called
// directly on a raw buffer WITHOUT going through `Certificate.parse` first —
// exactly what makes it a self-contained, fuzz-safe target: no std parser
// sits in front of it.

// ⚠ This harness used to open with
//
//     smith.bytes(&buf);
//     const len: usize = smith.valueRangeAtMost(u16, 0, buf.len);
//
// which reads the input and throws it away: `bytes` consumes
// `@min(buf.len, in.len)` octets and the ranged draw then finds fewer than the
// eight it reads as a little-endian u64, so `len` was 0 on every input. With
// no corpus, the lane ran exactly one round for ever, on the EMPTY slice —
// `findExtensions` fails at the outer tag, and every parser in Shape 2 was
// handed `""`. Not one certificate and not one extension value had ever
// reached this file's DER walk under fuzz.
//
// ⛔ The buffer was 768 octets and this module's own certificate fixtures run
// to 920 (`inter_pss`). Shape 1 treats the whole buffer as a certificate, so
// no real certificate could have gone through it even with the draw fixed — a
// seed longer than the buffer reads back EMPTY, silently.
const testkit = @import("testkit");
const fixtures = @import("fixtures_test.zig");

/// The buffer, sized against this module's largest own certificate fixture
/// (920 octets) rather than against a round number.
const fuzz_buf_bytes = 1024;

/// Bare `extnValue` contents — the shape Shape 2 feeds each parser directly.
/// These are what the extension parsers actually receive in production, and
/// none of them is reachable from drawn bytes: each is a tagged, nested,
/// length-prefixed structure.
const extension_value_seeds = [_][]const u8{
    testkit.fuzz.seedHex("30060101ff020100"), // basicConstraints CA=TRUE, pathLen 0
    testkit.fuzz.seedHex("3000"), // basicConstraints, all defaults
    testkit.fuzz.seedHex("030205a0"), // keyUsage: digitalSignature|keyEncipherment
    testkit.fuzz.seedHex("03020780"), // keyUsage: one bit, seven unused
    testkit.fuzz.seedHex("30140603551d25"), // a truncated extKeyUsage SEQUENCE
    testkit.fuzz.seedHex("301406082b06010505070301"), // extKeyUsage serverAuth
    testkit.fuzz.seedHex("301406082b06010505070302"), // extKeyUsage clientAuth
    testkit.fuzz.seedHex("0414000102030405060708090a0b0c0d0e0f10111213"), // SKI, 20 octets
    testkit.fuzz.seedHex("3016801400010203040506708090a0b0c0d0e0f1011121"), // AKI keyIdentifier
    testkit.fuzz.seedHex("300ca00a3008820663612e636f6d"), // nameConstraints, permitted dNSName
    testkit.fuzz.seedHex("300ca10a3008820663612e636f6d"), // nameConstraints, excluded dNSName
    testkit.fuzz.seedHex("300aa0083006820463612e"), // a subtree whose inner length lies
    testkit.fuzz.seedHex("0101ff"), // a bare BOOLEAN where a SEQUENCE belongs
    testkit.fuzz.seed(""), // the one input this target ran, for ever
};

/// The whole corpus: the values above, plus every certificate this module owns
/// as a byte literal. Shape 1 walks the certificate all the way to the
/// extensions block, which is the part no `extnValue` seed can reach.
const CertCorpus = struct {
    const certs = [_][]const u8{
        &fixtures.leaf_rsa,
        &fixtures.inter_rsa,
        &fixtures.root_rsa,
        &fixtures.leaf_ec256,
        &fixtures.leaf_ed,
        &fixtures.inter_pss, // 920 octets: the largest, and the buffer's reason
        &fixtures.leaf_pl,
        &fixtures.leaf_si,
    };

    stores: [certs.len][4 + fuzz_buf_bytes]u8 = undefined,
    entries: [certs.len + extension_value_seeds.len][]const u8 = undefined,

    fn build(self: *CertCorpus) []const []const u8 {
        for (certs, 0..) |c, i| {
            std.debug.assert(c.len <= fuzz_buf_bytes);
            self.entries[i] = testkit.fuzz.seedInto(&self.stores[i], c);
        }
        @memcpy(self.entries[certs.len..], &extension_value_seeds);
        return &self.entries;
    }
};

const fz = @import("fuzz_test.zig");
const ExtMark = fz.Marker(enum { found, walked, value_parsed, refused });

/// The corpus, built once for the driver's harness.
var shared_corpus: CertCorpus = .{};
var shared_entries: ?[]const []const u8 = null;
fn corpusEntries() []const []const u8 {
    if (shared_entries == null) shared_entries = shared_corpus.build();
    return shared_entries.?;
}

test "fuzz: findExtensions + all extension-value parsers never panic on arbitrary bytes" {
    var corpus: CertCorpus = .{};
    try testing.fuzz({}, fuzzExtensionsSmith, .{ .corpus = corpus.build() });
}

test "fuzz driver: X509_FUZZ (extensions)" {
    try fz.fuzz_driver.run(fuzzExtensions, .{ .prefix = "X509_FUZZ", .name = "x509-extensions" });
}

test "fuzz harness: extensions, 400 seeds, reaches every outcome" {
    try ExtMark.reach(fuzzExtensions, "x509-extensions", 400);
}

fn fuzzExtensionsSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzExtensions(std.testing.Smith, smith, testing.allocator);
}

fn fuzzExtensions(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [fuzz_buf_bytes]u8 = undefined;
    // ⚠ One `slice` (under `Smith`), never `bytes` followed by a ranged length.
    const len: usize = fz.drawInput(S, src, &buf, corpusEntries());
    const bytes = buf[0..len];

    // Shape 1: the whole buffer as a "certificate" — exercises
    // `findExtensions`'s structural walk (version → serialNumber →
    // signature → issuer → validity → subject → subjectPublicKeyInfo →
    // extensions) directly against hostile bytes, with NO prior
    // `Certificate.parse()` call (this function does not require one to
    // avoid panicking, only to be meaningful — see its doc comment).
    const cert: Certificate = .{ .buffer = bytes, .index = 0 };
    if (findExtensions(cert) catch null) |ext_slice| {
        ExtMark.mark(.found);
        var it = iterate(ext_slice, cert);
        while (it.next() catch null) |entry| {
            ExtMark.mark(.walked);
            _ = parseBasicConstraints(entry.value) catch {};
            _ = parseKeyUsage(entry.value) catch {};
            _ = hasPurpose(entry.value, .server_auth) catch {};
            _ = parseSubjectKeyIdentifier(entry.value) catch {};
            _ = parseAuthorityKeyIdentifier(entry.value) catch {};
            if (parseNameConstraints(entry.value) catch null) |nc| {
                if (nc.permitted) |p| {
                    var sit = subtreeIterator(p);
                    while (sit.next() catch null) |_| {}
                }
                if (nc.excluded) |e| {
                    var sit = subtreeIterator(e);
                    while (sit.next() catch null) |_| {}
                }
            }
        }
    }

    // Shape 2: the buffer as a bare `extnValue` OCTET STRING content — the
    // actual shape each of these functions receives in production (an
    // already-unwrapped `ExtensionEntry.value`), independent of whether
    // `findExtensions`/`iterate` above happened to walk that far.
    if (parseBasicConstraints(bytes)) |_| ExtMark.mark(.value_parsed) else |_| ExtMark.mark(.refused);
    _ = parseKeyUsage(bytes) catch {};
    _ = hasPurpose(bytes, .client_auth) catch {};
    _ = parseSubjectKeyIdentifier(bytes) catch {};
    _ = parseAuthorityKeyIdentifier(bytes) catch {};
    if (parseNameConstraints(bytes) catch null) |nc| {
        if (nc.permitted) |p| {
            var sit = subtreeIterator(p);
            while (sit.next() catch null) |_| {}
        }
        if (nc.excluded) |e| {
            var sit = subtreeIterator(e);
            while (sit.next() catch null) |_| {}
        }
    }
}

test "corpus: the extension seeds reach the DER walk, and the counts are pinned" {
    // ⛔ The number that matters is `walked` — extension ENTRIES yielded by
    // `iterate` after `findExtensions` reached the block. `findExtensions`
    // returning `null` is a legal answer (a certificate with no extensions),
    // so "it did not error" says nothing; and the one input this target ran
    // for ever, the empty slice, produces exactly zero of these.
    var corpus: CertCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var with_extensions: usize = 0;
    var walked: usize = 0;
    var parsed_values: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [fuzz_buf_bytes]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const cert: Certificate = .{ .buffer = buf[0..len], .index = 0 };
        if (findExtensions(cert) catch null) |ext_slice| {
            with_extensions += 1;
            var it = iterate(ext_slice, cert);
            while (it.next() catch null) |_| walked += 1;
        }
        // And the bare-`extnValue` shape: how many of the seeds are a value
        // one of the parsers accepts outright.
        if (parseBasicConstraints(buf[0..len])) |_| {
            parsed_values += 1;
        } else |_| if (parseKeyUsage(buf[0..len])) |_| {
            parsed_values += 1;
        } else |_| if (parseSubjectKeyIdentifier(buf[0..len])) |_| {
            parsed_values += 1;
        } else |_| {}
    }
    try testing.expectEqual(entries.len - 1, nonempty); // all but seed("")
    try testing.expectEqual(@as(usize, 8), with_extensions);
    try testing.expectEqual(@as(usize, 35), walked);
    try testing.expectEqual(@as(usize, 15), parsed_values);
}

test "parseElement REJECT: a long-form length that overflows start + length in u32 is an error, not a panic" {
    // std's `der.Element.parse` computes `slice.end = start + length` in u32;
    // with a 4-octet length near 2^32 that overflows (safety panic; in
    // ReleaseFast a wrapped end that passes the bounds check). Found by the
    // ocsp fuzz driver 2026-10-10 through `ocsp.parseResponse`.
    const cases = [_][]const u8{
        &.{ 0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00 },
        &.{ 0x30, 0x84, 0xff, 0xff, 0xff, 0xfa, 0x00, 0x00 },
        &.{ 0x00, 0x00, 0x04, 0x84, 0xff, 0xff, 0xff, 0xfc, 0x01 }, // at index 2
    };
    for (cases, [_]u32{ 0, 0, 2 }) |bytes, at| {
        try std.testing.expectError(error.CertificateFieldHasInvalidLength, parseElement(bytes, at));
    }
    // A long-form length that fits is still accepted.
    const ok = [_]u8{ 0x04, 0x81, 0x02, 0xaa, 0xbb };
    const e = try parseElement(&ok, 0);
    try std.testing.expectEqual(@as(u32, 3), e.slice.start);
    try std.testing.expectEqual(@as(u32, 5), e.slice.end);
}

test "each value parser refuses a value of another type, and odd keyUsage bit strings" {
    const WrongType = error.CertificateFieldHasWrongDataType;
    const set = [_]u8{ 0x31, 0x00 };
    try std.testing.expectError(WrongType, parseBasicConstraints(&set));
    try std.testing.expectError(WrongType, parseKeyUsage(&set));
    try std.testing.expectError(WrongType, parseExtKeyUsage(&set));
    try std.testing.expectError(WrongType, parseNameConstraints(&.{ 0x31, 0x04, 0xa0, 0x02, 0x30, 0x00 }));
    // No unused-bits octet, and more than seven unused bits.
    try std.testing.expectError(error.CertificateHasInvalidBitString, parseKeyUsage(&.{ 0x03, 0x00 }));
    try std.testing.expectError(error.CertificateHasInvalidBitString, parseKeyUsage(&.{ 0x03, 0x02, 0x08, 0x80 }));
    // Bits the string declares unused are not set, whatever they hold.
    const ku = try parseKeyUsage(&.{ 0x03, 0x02, 0x07, 0xff });
    try std.testing.expect(ku.digital_signature and !ku.non_repudiation and !ku.encipher_only);
    // A second permittedSubtrees.
    try std.testing.expectError(WrongType, parseNameConstraints(&.{ 0x30, 0x08, 0xa0, 0x02, 0x30, 0x00, 0xa0, 0x02, 0x30, 0x00 }));
}

test "checkValueTiling judges the id-ce extensions it names, by the whole OID" {
    // One element with an octet behind it.
    const junk = [_]u8{ 0x05, 0x00, 0x00 };
    try std.testing.expectError(error.CertificateFieldHasInvalidLength, checkValueTiling(&.{ 0x55, 0x1d, 0x0f }, &junk));
    try checkValueTiling(&.{ 0x2a, 0x1d, 0x0f }, &junk);
    try checkValueTiling(&.{ 0x55, 0x1c, 0x0f }, &junk);
    // nameConstraints with neither list.
    try std.testing.expectError(error.CertificateFieldHasInvalidLength, checkValueTiling(&.{ 0x55, 0x1d, 0x1e }, &.{ 0x30, 0x00 }));
}
