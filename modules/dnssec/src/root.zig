// SPDX-License-Identifier: MIT

//! dnssec — resolver-side DNSSEC validation (RFC 4033/4034/4035, RFC 5155
//! NSEC3, RFC 6605 ECDSA, RFC 8080 Ed25519/Ed448), built on the `dns` module's
//! wire codec and this repo's own `rsa` module.
//!
//! Implemented and oracle-verified: DNSKEY/RRSIG/DS/NSEC/NSEC3/NSEC3PARAM
//! RDATA parsing (`rdata.zig`), the Type Bit Maps field, the DNSKEY key tag
//! checksum, canonical name encoding (`wire.zig`), NSEC3's base32hex +
//! iterated-SHA-1 owner hash (`nsec3.zig`), DS digest computation (`ds.zig`),
//! per-algorithm DNSKEY decode + signature verification (`keys.zig`, wrapping
//! `std.crypto.sign.ecdsa`/`std.crypto.sign.Ed25519`, this repo's
//! `rsa.verifyPkcs1v15` and its `ed448` module — no crypto primitive is reimplemented), the
//! RFC 4034 §3.1.8.1 canonical signed-data construction with wildcard +
//! original-TTL handling (`canonical.buildSignedData`), the DS-to-DNSKEY
//! delegation link (`chain.validateDnskeySet`), the NSEC3 closest-encloser /
//! next-closer denial-of-existence proof incl. Opt-Out (`nsec3.proveDenial`),
//! the plain-NSEC (non-NSEC3) denial proof — canonical-order gap coverage,
//! NODATA, wildcard, and insecure-delegation (`nsec.proveDenial`) — and the
//! top-level per-RRset verdict (`validate`).
//!
//! Oracle: the signature/denial cores are validated against real zones signed
//! by `ldns-signzone` across algorithms 8/13/14/15 (RSA-SHA256, ECDSA-P256,
//! ECDSA-P384, Ed25519) with both NSEC and NSEC3 (including an Opt-Out span)
//! and a wildcard, each source zone independently cross-checked with
//! `ldns-verify-zone`. A valid RRSIG only verifies over byte-exact canonical
//! data, so signature verification is itself the byte-exactness oracle; the
//! matching tampered cases yield `.bogus`. See `oracle_test.zig` +
//! `oracle_vectors.zig`. The plain-NSEC denial proof (`nsec.proveDenial`) is
//! unit-tested (RFC 4034 §6.1 ordering + positive/adversarial cases), not yet
//! `ldns`-oracle-verified. Not yet covered: RFC 8624 algorithm-downgrade
//! policy, and RFC 9276 NSEC3 iteration caps — see SPEC.md.
//!
//! Consumer: a secure-resolver module in the net family (not yet built),
//! which would call `validate` once per zone cut while walking the
//! delegation chain from a trust anchor down to the name being resolved
//! (see `chain.zig`'s doc comment for that scope split).

const std = @import("std");
const dns = @import("dns");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Resolver-side DNSSEC validation (RFC 4033/4034/4035 + NSEC3) — DNSKEY/RRSIG/DS parsing, signature verify (ECDSA/Ed25519/RSA), NSEC/NSEC3 denial-of-existence",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure validation logic; no I/O, no socket of its own
    .concurrency = .reentrant, // no shared/global state
    .model_after = "RFC 4033/4034/4035 (DNSSEC core), RFC 5155 (NSEC3), RFC 6605 (ECDSA), RFC 8080 (Ed25519/Ed448); structure cross-checked vs. Go miekg/dns's dnssec.go and NLnet Labs' unbound/ldns validator behavior — design/behavioral reference only, no source copied",
    .deps = .{ "dns", "rsa", "p256", "p384", "base32", "ed448" }, // p256, p384: ECDSA zone signing (std's base-point multiplication can branch on the secret)
};

/// Uncompressed-name decoding + canonical name encoding (RFC 4034 §6.2) —
/// real, tested.
pub const wire = @import("wire.zig");

/// DNSKEY/RRSIG/DS/NSEC/NSEC3/NSEC3PARAM RDATA parsing + Type Bit Maps +
/// key tag — real, tested.
pub const rdata = @import("rdata.zig");

/// NSEC3 base32hex + iterated-SHA-1 hash + closest-encloser
/// denial-of-existence proof (`proveDenial`) — real, oracle-verified.
pub const nsec3 = @import("nsec3.zig");

/// Plain NSEC (non-NSEC3) denial-of-existence proof (`proveDenial`):
/// canonical-order gap coverage, NODATA, wildcard, and insecure-delegation
/// (RFC 4035 §5.4, RFC 4034 §6.1) — real, tested.
pub const nsec = @import("nsec.zig");

/// Per-algorithm DNSKEY decode + signature verification — real, tested.
pub const keys = @import("keys.zig");

/// DS digest computation + DNSKEY matching — real, tested.
pub const ds = @import("ds.zig");

/// RFC 4034 §3.1.8.1 canonical signed-data construction — real,
/// oracle-verified.
pub const canonical = @import("canonical.zig");

/// RFC 8624 algorithm / DS-digest policy (`Policy`), consulted by `validate`
/// and `chain.validateDnskeySetPolicy`.
pub const policy = @import("policy.zig");

/// DS-to-DNSKEY delegation-chain link — real, oracle-verified.
pub const chain = @import("chain.zig");
/// Zone signing: DNSKEY / DS record data and RRSIG creation (`sign.zig`).
pub const sign = @import("sign.zig");
/// RFC 5011 trust-anchor rollover state machine (`rollover.zig`).
pub const rollover = @import("rollover.zig");
/// Root-to-leaf delegation chain walker over a caller-supplied fetcher (`walk.zig`).
pub const walk = @import("walk.zig");

test {
    _ = wire;
    _ = rdata;
    _ = nsec3;
    _ = nsec;
    _ = keys;
    _ = ds;
    _ = canonical;
    _ = chain;
    _ = sign;
    _ = rollover;
    _ = walk;
    _ = policy;
    _ = @import("oracle_test.zig");
    _ = @import("rfc8080_test.zig");
    _ = @import("rfc6605_test.zig");
    _ = @import("nsec_oracle_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("stackprobe_test.zig");
}

// ── RRSIG validity window (RFC 4034 §3.1.5) ────────────────────────────────
//
// Mechanical, not crypto: RFC 1982 serial-number arithmetic on the
// inception/expiration timestamps, so a wraparound past 2^32 seconds
// (year 2106) compares correctly instead of overflowing naively.

/// Whether `now` (seconds since the Unix epoch, truncated to u32 — matching
/// the RRSIG wire field's own width) falls within `[inception, expiration]`
/// under RFC 1982 serial arithmetic (handles the eventual wraparound
/// correctly; a naive `inception <= now <= expiration` integer compare does
/// not).
pub fn rrsigTimeValid(rrsig: rdata.Rrsig, now: u32) bool {
    const since_inception: i32 = @bitCast(now -% rrsig.inception);
    const until_expiration: i32 = @bitCast(rrsig.expiration -% now);
    return since_inception >= 0 and until_expiration >= 0;
}

/// Number of labels in a dotted name, per RFC 4034 §3.1.3 (the root has 0).
/// Mirrors `canonical.labelCount`/`nsec.splitLabels`'s label-counting
/// convention (both private to their own files); duplicated here rather than
/// exported because it is one line and callers in three files would
/// otherwise fight over which one owns it.
fn ownerLabelCount(name: []const u8) u8 {
    const n = if (std.mem.endsWith(u8, name, ".")) name[0 .. name.len - 1] else name;
    if (n.len == 0) return 0;
    var count: u8 = 1;
    for (n) |c| {
        if (c == '.') count +|= 1;
    }
    return count;
}

// ── top-level validation entry point ───────────────────────────────────────

pub const ValidationResult = enum {
    /// The RRset's signature verified against a DNSKEY whose trust chains
    /// to the supplied trust anchor.
    secure,
    /// The zone is provably unsigned (no DS at the parent, confirmed by a
    /// validated NSEC/NSEC3 denial of a DS record) — DNSSEC opts out here by
    /// design, not by attack.
    insecure,
    /// Something that should have validated didn't: missing/expired/
    /// mismatched signature, broken chain, or a denial-of-existence proof
    /// that doesn't hold up. Treat exactly like SERVFAIL — never serve the
    /// answer.
    bogus,
    /// Validation could not be attempted (e.g. no trust anchor configured
    /// for this zone at all).
    indeterminate,
};

pub const ValidateOptions = struct {
    /// Seconds since the Unix epoch, for the RRSIG validity window
    /// (`rrsigTimeValid`). Callers should NOT use wall-clock time from an
    /// unauthenticated source (NTP without its own auth) as the sole input
    /// in a security-critical deployment; that caveat is the resolver's
    /// concern, not this module's.
    now: u32,
    /// RFC 8624 algorithm / digest policy. A trust anchor it does not support
    /// (a DS with a refused algorithm or digest type, or a pinned key of a
    /// refused algorithm) yields `.insecure` (RFC 4035 §5.2) instead of an
    /// attempt to validate. Default: RFC 8624's MUST NOT rows refused.
    policy: policy.Policy = .rfc8624,
};

pub const ValidateError = error{OutOfMemory};

/// Validate `rrset` (all sharing one owner name/type/class) against `rrsig`
/// under `dnskey`, where `trust_anchor` DIRECTLY vouches for `dnskey` (a
/// pinned DNSKEY, or a DS naming this exact key). Returns `.secure` iff the
/// RRSIG is inside its validity window, the covered type matches the RRset,
/// the trust anchor vouches for `dnskey`, and the signature verifies over the
/// RFC 4034 §3.1.8.1 canonical signed data; `.bogus` on any failure.
///
/// Single-zone-cut scope (see `chain.zig`): this proves an RRset secure when
/// its signing key is itself the anchor — the canonical case being the apex
/// DNSKEY RRset against a DS/pinned trust anchor. For a ZSK-signed RRset a
/// resolver first establishes the zone's DNSKEY set with
/// `chain.validateDnskeySet`, then calls this with the now-trusted signing
/// key as a `.dnskey_rdata` anchor. Fails closed: parse/decode/verify errors
/// on attacker bytes become `.bogus`, never a panic (only OOM propagates).
pub fn validate(
    gpa: std.mem.Allocator,
    rrset: []const dns.Record,
    rrsig: rdata.Rrsig,
    owner_name: []const u8,
    dnskey: rdata.Dnskey,
    trust_anchor: chain.TrustAnchor,
    opts: ValidateOptions,
) ValidateError!ValidationResult {
    if (rrset.len == 0) return .bogus;
    // RFC 8624 / RFC 4035 §5.2: an anchor of an unsupported algorithm or
    // digest makes the zone insecure. Checked on the caller's anchor only.
    if (chain.anchorUnsupported(opts.policy, trust_anchor)) return .insecure;
    if (!rrsigTimeValid(rrsig, opts.now)) return .bogus;
    if (rrsig.type_covered != @backingInt(rrset[0].ty)) return .bogus;
    if (!dnskey.isZoneKey()) return .bogus;
    // The key is decoded per `dnskey.algorithm` but the signature is verified
    // per `rrsig.algorithm`; `keys.verifySignature` then reads the field of the
    // `DecodedKey` union tagged for `rrsig.algorithm`. If the two disagree that
    // is an inactive-field access (union type confusion) — reject the algorithm
    // mismatch here, before the dispatch (RFC 4035: the RRSIG and the DNSKEY
    // that signed it necessarily share one algorithm).
    if (rrsig.algorithm != dnskey.algorithm) return .bogus;
    // RFC 4035 §5.3.1: "The RRSIG RR's Signer's Name field MUST be the name
    // of the zone that contains the RRset" — owner_name must be signer_name
    // itself or a descendant of it. Without this, a key for `example.com`
    // could vouch for an RRset owned by an unrelated name (`www.victim.org`)
    // simply because the attacker supplies that RRSIG's signer_name as
    // `example.com` while the owner_name stays victim.org: nothing here
    // compared the two (audit F1).
    if (!nsec.isNameOrDescendant(owner_name, rrsig.signer_name)) return .bogus;
    // RFC 4035 §5.3.1: "The number of labels in the RRset owner name MUST be
    // greater than or equal to the value in the RRSIG RR's Labels field."
    // `signedOwnerName` (canonical.zig) silently treats an over-large
    // `labels` as "not a wildcard" and signs the plain owner name instead of
    // rejecting it (audit F6) — reject here, before that ever runs.
    if (rrsig.labels > ownerLabelCount(owner_name)) return .bogus;

    // Reconstruct the raw DNSKEY RDATA (RFC 4034 §2.1) so the trust anchor
    // (which digests/compares raw bytes) can be checked against this key.
    const raw_dnskey = try gpa.alloc(u8, 4 + dnskey.public_key.len);
    defer gpa.free(raw_dnskey);
    std.mem.writeInt(u16, raw_dnskey[0..2], dnskey.flags, .big);
    raw_dnskey[2] = dnskey.protocol;
    raw_dnskey[3] = dnskey.algorithm;
    @memcpy(raw_dnskey[4..], dnskey.public_key);

    // The DS is published at the zone apex = the RRSIG's signer name.
    if (!chain.anchorMatches(trust_anchor, rrsig.signer_name, raw_dnskey)) return .bogus;

    const signed = canonical.buildSignedData(gpa, rrset, rrsig, owner_name) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .bogus,
    };
    defer gpa.free(signed);

    const key = keys.decodePublicKey(dnskey.algorithm, dnskey.public_key) catch return .bogus;
    keys.verifySignature(rrsig.algorithm, key, signed, rrsig.signature) catch return .bogus;
    return .secure;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "rrsigTimeValid: ordinary window, now inside/before/after" {
    const sig: rdata.Rrsig = .{
        .type_covered = 1,
        .algorithm = 8,
        .labels = 2,
        .original_ttl = 3600,
        .expiration = 2000,
        .inception = 1000,
        .key_tag = 1,
        .signer_name = "example.com",
        .signature = "",
    };
    try testing.expect(rrsigTimeValid(sig, 1500));
    try testing.expect(rrsigTimeValid(sig, 1000)); // inclusive lower bound
    try testing.expect(rrsigTimeValid(sig, 2000)); // inclusive upper bound
    try testing.expect(!rrsigTimeValid(sig, 999));
    try testing.expect(!rrsigTimeValid(sig, 2001));
}

test "rrsigTimeValid: RFC 1982 wraparound near the u32 boundary" {
    const sig: rdata.Rrsig = .{
        .type_covered = 1,
        .algorithm = 8,
        .labels = 2,
        .original_ttl = 3600,
        .expiration = 100, // wrapped past 2^32
        .inception = 0xffffff00,
        .key_tag = 1,
        .signer_name = "example.com",
        .signature = "",
    };
    try testing.expect(rrsigTimeValid(sig, 0xffffffff)); // just before wrap
    try testing.expect(rrsigTimeValid(sig, 50)); // just after wrap
    try testing.expect(!rrsigTimeValid(sig, 0x80000000)); // far outside either side
}

test "regression: algorithm-mismatched DNSKEY/RRSIG is rejected, not union-confused" {
    // The DNSKEY is Ed25519 (algorithm 15) but the RRSIG claims RSA/SHA-256
    // (algorithm 8). Previously `validate` decoded the key per `dnskey.algorithm`
    // (yielding `DecodedKey.ed25519`) yet `verifySignature` dispatched on
    // `rrsig.algorithm` (reading the inactive `key.rsa` field), an
    // inactive-union-field access that panicked inside keys.zig. The guard must
    // now reject the mismatch up front and return `.bogus`.
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(31 - i);
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
    const pub_bytes = kp.public_key.toBytes();

    const dnskey: rdata.Dnskey = .{
        .flags = rdata.Dnskey.flag_zone_key,
        .protocol = 3,
        .algorithm = rdata.algorithm.ed25519, // Ed25519 key ...
        .public_key = &pub_bytes,
    };
    // The raw RDATA `validate` reconstructs internally, for a pinned anchor
    // that matches — so WITHOUT the guard execution reaches the crashing
    // dispatch rather than failing the anchor check first.
    var raw: [4 + 32]u8 = undefined;
    std.mem.writeInt(u16, raw[0..2], dnskey.flags, .big);
    raw[2] = dnskey.protocol;
    raw[3] = dnskey.algorithm;
    @memcpy(raw[4..], &pub_bytes);

    const owner = "example.com";
    const rrset = [_]dns.Record{.{
        .name = owner,
        .ty = @fromBackingInt(@intCast(rdata.rr_type.dnskey)),
        .class = .in,
        .ttl = 3600,
        .data = .{ .unknown = &raw },
    }};
    const rrsig: rdata.Rrsig = .{
        .type_covered = rdata.rr_type.dnskey,
        .algorithm = rdata.algorithm.rsasha256, // ... but RRSIG claims RSA/SHA-256
        .labels = 2,
        .original_ttl = 3600,
        .expiration = 2000,
        .inception = 0,
        .key_tag = 0,
        .signer_name = owner,
        .signature = &@as([64]u8, @splat(0)),
    };
    const anchor: chain.TrustAnchor = .{ .dnskey_rdata = &raw };
    const r = try validate(testing.allocator, &rrset, rrsig, owner, dnskey, anchor, .{ .now = 1000 });
    try testing.expectEqual(ValidationResult.bogus, r);
}

test "regression: validate does not bind rrsig.signer_name to owner_name (audit F1)" {
    // A key trusted for `example.com` must not vouch for an RRset owned by an
    // unrelated name. Before the fix `validate` never compared `owner_name`
    // to `rrsig.signer_name` at all: as long as the signature verified over
    // whatever signer_name the attacker supplied, the RRset validated
    // `.secure` regardless of whose name it actually sat at — reproduced
    // here with a REAL Ed25519 signature over the attacker's chosen
    // signer_name, not just a shape check.
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
    const pub_bytes = kp.public_key.toBytes();

    const dnskey: rdata.Dnskey = .{
        .flags = rdata.Dnskey.flag_zone_key,
        .protocol = 3,
        .algorithm = rdata.algorithm.ed25519,
        .public_key = &pub_bytes,
    };
    var raw: [4 + 32]u8 = undefined;
    std.mem.writeInt(u16, raw[0..2], dnskey.flags, .big);
    raw[2] = dnskey.protocol;
    raw[3] = dnskey.algorithm;
    @memcpy(raw[4..], &pub_bytes);

    // The attacker owns `example.com` (the trust anchor vouches for exactly
    // this key), but claims to sign an RRset owned by `www.victim.org`.
    const owner = "www.victim.org";
    var rrsig: rdata.Rrsig = .{
        .type_covered = 16, // TXT
        .algorithm = rdata.algorithm.ed25519,
        .labels = 3,
        .original_ttl = 3600,
        .expiration = 2000,
        .inception = 0,
        .key_tag = rdata.keyTag(&raw, dnskey.algorithm),
        .signer_name = "example.com", // attacker's own zone, NOT victim.org
        .signature = &@as([64]u8, @splat(0)),
    };
    const rrset = [_]dns.Record{.{
        .name = owner,
        .ty = @fromBackingInt(@intCast(16)),
        .class = .in,
        .ttl = 3600,
        .data = .{ .unknown = "pwned" },
    }};

    // Sign the EXACT bytes `validate` itself builds, so the forged RRSIG is
    // a real signature, not a stand-in that would fail for an unrelated
    // reason.
    const signed = try canonical.buildSignedData(testing.allocator, &rrset, rrsig, owner);
    defer testing.allocator.free(signed);
    const sig = try kp.sign(signed, null);
    const sig_bytes = sig.toBytes();
    rrsig.signature = &sig_bytes;

    const anchor: chain.TrustAnchor = .{ .dnskey_rdata = &raw };
    const r = try validate(testing.allocator, &rrset, rrsig, owner, dnskey, anchor, .{ .now = 1000 });
    try testing.expectEqual(ValidationResult.bogus, r);
}

test "regression: rrsig.labels greater than the owner's own label count is rejected (audit F6)" {
    // RFC 4035 §5.3.1: "The number of labels in the RRset owner name MUST be
    // greater than or equal to the value in the RRSIG RR's Labels field."
    // `canonical.signedOwnerName` treats `labels >= owner's label count` as
    // "not a wildcard" — so an over-large `labels` field used to sail
    // through unexamined. Not independently exploitable (the signature must
    // still verify over the exact `labels` the attacker chose), but it is a
    // norm-mandated guard this validator skipped. Real Ed25519 signature,
    // same shape as the F1 regression above.
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i + 1);
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
    const pub_bytes = kp.public_key.toBytes();

    const dnskey: rdata.Dnskey = .{
        .flags = rdata.Dnskey.flag_zone_key,
        .protocol = 3,
        .algorithm = rdata.algorithm.ed25519,
        .public_key = &pub_bytes,
    };
    var raw: [4 + 32]u8 = undefined;
    std.mem.writeInt(u16, raw[0..2], dnskey.flags, .big);
    raw[2] = dnskey.protocol;
    raw[3] = dnskey.algorithm;
    @memcpy(raw[4..], &pub_bytes);

    const owner = "www.example.com"; // 3 labels
    var rrsig: rdata.Rrsig = .{
        .type_covered = 16, // TXT
        .algorithm = rdata.algorithm.ed25519,
        .labels = 200, // far over the owner's 3 labels
        .original_ttl = 3600,
        .expiration = 2000,
        .inception = 0,
        .key_tag = rdata.keyTag(&raw, dnskey.algorithm),
        .signer_name = "example.com",
        .signature = &@as([64]u8, @splat(0)),
    };
    const rrset = [_]dns.Record{.{
        .name = owner,
        .ty = @fromBackingInt(@intCast(16)),
        .class = .in,
        .ttl = 3600,
        .data = .{ .unknown = "x" },
    }};
    const signed = try canonical.buildSignedData(testing.allocator, &rrset, rrsig, owner);
    defer testing.allocator.free(signed);
    const sig = try kp.sign(signed, null);
    const sig_bytes = sig.toBytes();
    rrsig.signature = &sig_bytes;

    const anchor: chain.TrustAnchor = .{ .dnskey_rdata = &raw };
    const r = try validate(testing.allocator, &rrset, rrsig, owner, dnskey, anchor, .{ .now = 1000 });
    try testing.expectEqual(ValidationResult.bogus, r);
}

// ── RFC 8624 policy ─────────────────────────────────────────────────────────

/// `validate` over a junk key/signature of algorithm `alg`, anchored at `anchor`
/// (a DS or pinned key built by the caller from `raw`).
fn policyVerdict(alg: u8, ds_digest_type: ?u8, opts_policy: policy.Policy) !ValidationResult {
    var raw: [4 + 8]u8 = .{ 0x01, 0x00, 3, alg } ++ @as([8]u8, @splat(7));
    const dnskey = try rdata.parseDnskey(&raw);
    const owner = "example.com";
    const rrset = [_]dns.Record{.{
        .name = owner,
        .ty = @fromBackingInt(@intCast(rdata.rr_type.dnskey)),
        .class = .in,
        .ttl = 3600,
        .data = .{ .unknown = &raw },
    }};
    const rrsig: rdata.Rrsig = .{
        .type_covered = rdata.rr_type.dnskey,
        .algorithm = alg,
        .labels = 2,
        .original_ttl = 3600,
        .expiration = 2000,
        .inception = 0,
        .key_tag = 0,
        .signer_name = owner,
        .signature = &@as([64]u8, @splat(0)),
    };
    const anchor: chain.TrustAnchor = if (ds_digest_type) |dt|
        .{ .ds = .{ .key_tag = rdata.keyTag(&raw, alg), .algorithm = alg, .digest_type = dt, .digest = &@as([20]u8, @splat(0)) } }
    else
        .{ .dnskey_rdata = &raw };
    return validate(testing.allocator, &rrset, rrsig, owner, dnskey, anchor, .{ .now = 1000, .policy = opts_policy });
}

test "RFC 8624: an anchor of a MUST NOT algorithm (1, 3, 6, 0) is insecure, pinned or DS" {
    for ([_]u8{ 0, 1, 3, 6 }) |alg| {
        try testing.expectEqual(ValidationResult.insecure, try policyVerdict(alg, null, .rfc8624));
        try testing.expectEqual(ValidationResult.insecure, try policyVerdict(alg, 2, .rfc8624));
    }
}

test "RFC 8624: a DS with a MUST NOT digest (0) or an unimplemented one (GOST 3) is insecure" {
    try testing.expectEqual(ValidationResult.insecure, try policyVerdict(8, 0, .rfc8624));
    try testing.expectEqual(ValidationResult.insecure, try policyVerdict(8, 3, .rfc8624));
}

test "RFC 8624: a supported anchor is still validated (junk signature is bogus, not insecure)" {
    for ([_]u8{ 5, 7, 8, 10, 13, 14, 15 }) |alg|
        try testing.expectEqual(ValidationResult.bogus, try policyVerdict(alg, null, .rfc8624));
}

test "RFC 8624: caller override refuses RSASHA1 / SHA-1 digest; default keeps them" {
    try testing.expectEqual(ValidationResult.bogus, try policyVerdict(5, null, .rfc8624));
    const strict = policy.Policy.rfc8624.withAlgorithm(5, false);
    try testing.expectEqual(ValidationResult.insecure, try policyVerdict(5, null, strict));
    try testing.expectEqual(ValidationResult.bogus, try policyVerdict(8, 1, .rfc8624));
    const nosha1 = policy.Policy.rfc8624.withDigest(1, false);
    try testing.expectEqual(ValidationResult.insecure, try policyVerdict(8, 1, nosha1));
}

test "RFC 8624: structural failures of an attacker's RRSIG are not downgraded to insecure" {
    // Policy is checked on the caller's anchor only: a supported anchor with a
    // mismatched RRSIG algorithm stays bogus.
    var raw: [12]u8 = .{ 0x01, 0x00, 3, 8 } ++ @as([8]u8, @splat(7));
    const dnskey = try rdata.parseDnskey(&raw);
    const rrset = [_]dns.Record{.{ .name = "example.com", .ty = @fromBackingInt(@intCast(rdata.rr_type.dnskey)), .class = .in, .ttl = 1, .data = .{ .unknown = &raw } }};
    const rrsig: rdata.Rrsig = .{
        .type_covered = rdata.rr_type.dnskey,
        .algorithm = 1, // attacker claims RSAMD5
        .labels = 2,
        .original_ttl = 1,
        .expiration = 2000,
        .inception = 0,
        .key_tag = 0,
        .signer_name = "example.com",
        .signature = "",
    };
    const anchor: chain.TrustAnchor = .{ .dnskey_rdata = &raw };
    try testing.expectEqual(ValidationResult.bogus, try validate(testing.allocator, &rrset, rrsig, "example.com", dnskey, anchor, .{ .now = 1000 }));
}
