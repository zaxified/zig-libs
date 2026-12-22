// SPDX-License-Identifier: MIT

//! DNSSEC record RDATA parsing: DNSKEY (RFC 4034 §2), RRSIG (RFC 4034 §3),
//! DS (RFC 4034 §5), NSEC (RFC 4034 §4), NSEC3 + NSEC3PARAM (RFC 5155 §3-4),
//! plus the shared Type Bit Maps field (RFC 4034 §4.1.2) and the DNSKEY key
//! tag algorithm (RFC 4034 Appendix B).
//!
//! Input is the raw RDATA byte slice `dns.Record.data.unknown` already gives
//! us for any record type the `dns` module's codec doesn't decode natively
//! (DNSSEC types are not in `dns.message.Type` — see this module's README
//! "Recon notes" for why extending it wasn't necessary). All bounds are
//! checked; malformed RDATA is a typed error, never a panic — same
//! robustness discipline as `dns.message`.
//!
//! No cryptography in this file: parsing structure and computing the key tag
//! (a checksum, not a hash) are purely mechanical.

const std = @import("std");
const wire = @import("wire.zig");

/// Test-only. `testkit.fuzz.seed` is the corpus format `Smith.slice` actually
/// reads: it prefixes a little-endian `u32` length, so a raw RDATA handed to a
/// harness arrives minus its own first four octets. `testkit/src/fuzz.zig`
/// carries the other two hazards; `vectors` is where the real records live.
const testkit = @import("testkit");
const seed = testkit.fuzz.seed;
const vectors = @import("oracle_vectors.zig");

pub const ParseError = error{
    Truncated,
    BadRecord,
} || wire.NameError;

// ── DNSKEY (RFC 4034 §2.1) ──────────────────────────────────────────────────

pub const Dnskey = struct {
    flags: u16,
    protocol: u8,
    algorithm: u8,
    /// Algorithm-specific public key material (RFC 4034 §2.1.4), raw —
    /// decoding it (RFC 3110 RSA / RFC 6605 ECDSA / RFC 8080 Ed25519 and Ed448) is
    /// `keys.zig`'s job, not this parser's.
    public_key: []const u8,

    pub const flag_zone_key: u16 = 0x0100;
    pub const flag_secure_entry_point: u16 = 0x0001;

    pub fn isZoneKey(k: Dnskey) bool {
        return k.flags & flag_zone_key != 0;
    }

    pub fn isSecureEntryPoint(k: Dnskey) bool {
        return k.flags & flag_secure_entry_point != 0;
    }
};

/// Parse a DNSKEY RDATA (RFC 4034 §2.1): Flags(2) Protocol(1) Algorithm(1)
/// PublicKey(rest). `rdata` is not retained; `public_key` is a subslice of it
/// (caller must keep `rdata` alive as long as the result is used — the same
/// arena-owned-by-Message convention `dns.decode` already establishes).
pub fn parseDnskey(rdata: []const u8) ParseError!Dnskey {
    if (rdata.len < 4) return error.Truncated;
    return .{
        .flags = std.mem.readInt(u16, rdata[0..2], .big),
        .protocol = rdata[2],
        .algorithm = rdata[3],
        .public_key = rdata[4..],
    };
}

/// DNSKEY key tag (RFC 4034 Appendix B): a 16-bit checksum over the whole
/// RDATA, used to narrow down which DNSKEY an RRSIG's `key_tag` refers to
/// (several keys can collide on the same tag — it is a hint, not a unique
/// id; the algorithm + a full signature-verify attempt is what actually
/// disambiguates). Not a hash, no crypto — a big-endian-pair running sum with
/// one carry fold, straight out of the RFC's own pseudocode.
pub fn keyTag(rdata: []const u8, alg: u8) u16 {
    // RFC 4034 Appendix B.1: algorithm 1 (RSA/MD5, long deprecated) uses the
    // last two octets of the public key as the tag instead of the checksum.
    if (alg == 1) {
        if (rdata.len < 2) return 0;
        return std.mem.readInt(u16, rdata[rdata.len - 2 ..][0..2], .big);
    }
    var ac: u32 = 0;
    for (rdata, 0..) |b, i| {
        ac += if (i & 1 == 1) @as(u32, b) else @as(u32, b) << 8;
    }
    ac += (ac >> 16) & 0xffff;
    return @truncate(ac & 0xffff);
}

// ── RRSIG (RFC 4034 §3.1) ───────────────────────────────────────────────────

pub const Rrsig = struct {
    type_covered: u16,
    algorithm: u8,
    /// Number of labels in the original owner name, NOT counting the root
    /// label — RFC 4034 §3.1.3. When this is less than the actual owner
    /// name's label count, the RRset was synthesized from a wildcard and the
    /// canonical signed form must use the wildcard name (`*.<suffix>`), not
    /// the expanded query name — this is exactly the substitution
    /// `canonical.zig`'s stub must perform.
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer_name: []const u8,
    signature: []const u8,
};

/// Parse an RRSIG RDATA (RFC 4034 §3.1): TypeCovered(2) Algorithm(1)
/// Labels(1) OriginalTTL(4) SignatureExpiration(4) SignatureInception(4)
/// KeyTag(2) SignerName(uncompressed name) Signature(rest). `gpa` allocates
/// the decoded `signer_name` text (owned by the caller; `signature` remains a
/// subslice of `rdata`).
pub fn parseRrsig(gpa: std.mem.Allocator, rdata: []const u8) (ParseError || error{OutOfMemory})!Rrsig {
    if (rdata.len < 18) return error.Truncated;
    var name_buf: [wire.max_name_text_len]u8 = undefined;
    const name_res = try wire.decodeUncompressedName(rdata, 18, &name_buf);
    if (name_res.next_pos > rdata.len) return error.BadRecord;
    return .{
        .type_covered = std.mem.readInt(u16, rdata[0..2], .big),
        .algorithm = rdata[2],
        .labels = rdata[3],
        .original_ttl = std.mem.readInt(u32, rdata[4..8], .big),
        .expiration = std.mem.readInt(u32, rdata[8..12], .big),
        .inception = std.mem.readInt(u32, rdata[12..16], .big),
        .key_tag = std.mem.readInt(u16, rdata[16..18], .big),
        .signer_name = try gpa.dupe(u8, name_buf[0..name_res.text_len]),
        .signature = rdata[name_res.next_pos..],
    };
}

// ── DS (RFC 4034 §5.1) ──────────────────────────────────────────────────────

pub const Ds = struct {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: []const u8,

    pub const digest_sha1: u8 = 1;
    pub const digest_sha256: u8 = 2;
    pub const digest_gost: u8 = 3;
    pub const digest_sha384: u8 = 4;
};

/// Parse a DS RDATA (RFC 4034 §5.1): KeyTag(2) Algorithm(1) DigestType(1)
/// Digest(rest).
pub fn parseDs(rdata: []const u8) ParseError!Ds {
    if (rdata.len < 4) return error.Truncated;
    return .{
        .key_tag = std.mem.readInt(u16, rdata[0..2], .big),
        .algorithm = rdata[2],
        .digest_type = rdata[3],
        .digest = rdata[4..],
    };
}

// ── CDS / CDNSKEY (RFC 7344 §3, RFC 8078 §4) ───────────────────────────────

/// A CDS record (RFC 7344 §3.1): the child's desired DS, wire-identical to DS.
/// `ds` is the ordinary DS decode; `isDeleteSignal` recognises the RFC 8078 §4
/// "remove the DS RRset" form. Parsing only: no trust or policy decision.
pub const Cds = struct {
    ds: Ds,

    /// RFC 8078 §4 delete signal: `0 0 0 00` (key tag 0, algorithm 0, digest
    /// type 0, a single zero octet of digest).
    pub fn isDeleteSignal(c: Cds) bool {
        return c.ds.key_tag == 0 and c.ds.algorithm == 0 and c.ds.digest_type == 0 and
            c.ds.digest.len == 1 and c.ds.digest[0] == 0;
    }
};

/// Parse a CDS RDATA (RFC 7344 §3.1); same layout and errors as `parseDs`.
pub fn parseCds(rdata: []const u8) ParseError!Cds {
    return .{ .ds = try parseDs(rdata) };
}

/// A CDNSKEY record (RFC 7344 §3.2): the child's desired DNSKEY, wire-identical
/// to DNSKEY.
pub const Cdnskey = struct {
    key: Dnskey,

    /// RFC 8078 §4 delete signal: `0 3 0 AA==` (flags 0, protocol 3, algorithm
    /// 0, a single zero octet of key material).
    pub fn isDeleteSignal(c: Cdnskey) bool {
        return c.key.flags == 0 and c.key.protocol == 3 and c.key.algorithm == 0 and
            c.key.public_key.len == 1 and c.key.public_key[0] == 0;
    }
};

/// Parse a CDNSKEY RDATA (RFC 7344 §3.2); same layout and errors as
/// `parseDnskey`.
pub fn parseCdnskey(rdata: []const u8) ParseError!Cdnskey {
    return .{ .key = try parseDnskey(rdata) };
}

// ── Type Bit Maps (RFC 4034 §4.1.2, shared by NSEC and NSEC3) ──────────────

/// A parsed-but-not-copied Type Bit Maps field: a sequence of windows
/// `(window_number:u8, bitmap_length:u8, bitmap[bitmap_length])`, each window
/// covering RR types `window_number*256 .. window_number*256+255`. Validated
/// once at parse time (`parseTypeBitMap`); `contains` after that never
/// re-validates and cannot go out of bounds.
pub const TypeBitMap = struct {
    raw: []const u8,

    /// Whether RR type `wanted_type` is asserted present in this bitmap.
    ///
    /// Bounds-checks EVERY window, not just the one matching `window` — the
    /// doc comment above claims the invariant "validated once at parse time,
    /// `contains` never re-validates and cannot go out of bounds" is only
    /// true for `raw` slices that actually came from `parseTypeBitMap`.
    /// `TypeBitMap.raw` is `pub` and `proveDenial` (both `nsec.zig` and
    /// `nsec3.zig`) accepts caller-assembled `rdata.Nsec`/`rdata.Nsec3`
    /// values directly, so a hostile `raw` can reach here unchecked (audit
    /// F4): the old code sliced `self.raw[i + 2 ..][0..len]` BEFORE testing
    /// `w == window`, so an over-long declared length on a window nobody
    /// asked about still panicked (ReleaseSafe) or read out of bounds
    /// (ReleaseFast).
    pub fn contains(self: TypeBitMap, wanted_type: u16) bool {
        const window: u8 = @truncate(wanted_type >> 8);
        const bit: u8 = @truncate(wanted_type & 0xff);
        var i: usize = 0;
        while (i + 2 <= self.raw.len) {
            const w = self.raw[i];
            const len = self.raw[i + 1];
            if (i + 2 + len > self.raw.len) return false; // malformed window: fail closed
            if (w == window) {
                const bitmap = self.raw[i + 2 ..][0..len];
                const byte_idx = bit / 8;
                if (byte_idx >= len) return false;
                return bitmap[byte_idx] & (@as(u8, 0x80) >> @intCast(bit % 8)) != 0;
            }
            i += 2 + len;
        }
        return false;
    }

    /// Iterate every RR type this bitmap asserts present, in ascending
    /// order (matches the order the windows/bytes are required to be in on
    /// the wire — RFC 4034 §4.1.2 "the type bit map ... window blocks are
    /// present in increasing numerical order").
    pub const Iterator = struct {
        raw: []const u8,
        i: usize = 0,
        window: u8 = 0,
        len: u8 = 0,
        bit: usize = 0,

        pub fn next(it: *Iterator) ?u16 {
            while (true) {
                if (it.bit >= @as(usize, it.len) * 8) {
                    if (it.i + 2 > it.raw.len) return null;
                    const len = it.raw[it.i + 1];
                    // `raw` is public, so it may not have gone through `parseTypeBitMap`: a window that
                    // runs past the end, or is longer than the format's 32 octets, ends the iteration
                    // (as `contains` fails closed on it).
                    if (len > 32 or it.i + 2 + len > it.raw.len) {
                        it.i = it.raw.len;
                        it.len = 0;
                        it.bit = 0;
                        return null;
                    }
                    it.window = it.raw[it.i];
                    it.len = len;
                    it.i += 2 + len;
                    it.bit = 0;
                    continue;
                }
                const byte_idx = it.bit / 8;
                const bitmap = it.raw[it.i - it.len ..][0..it.len];
                const set = bitmap[byte_idx] & (@as(u8, 0x80) >> @intCast(it.bit % 8)) != 0;
                const ty: u16 = (@as(u16, it.window) << 8) | @as(u16, @intCast(it.bit));
                it.bit += 1;
                if (set) return ty;
            }
        }
    };

    pub fn iterator(self: TypeBitMap) Iterator {
        return .{ .raw = self.raw };
    }
};

/// Validate a Type Bit Maps field (bounds-check every window) and wrap it.
pub fn parseTypeBitMap(raw: []const u8) ParseError!TypeBitMap {
    var i: usize = 0;
    var last_window: i32 = -1;
    while (i < raw.len) {
        if (i + 2 > raw.len) return error.Truncated;
        const w = raw[i];
        const len = raw[i + 1];
        if (len == 0 or len > 32) return error.BadRecord;
        if (i + 2 + len > raw.len) return error.Truncated;
        if (@as(i32, w) <= last_window) return error.BadRecord; // strictly increasing (RFC 4034 §4.1.2)
        last_window = w;
        i += 2 + len;
    }
    return .{ .raw = raw };
}

// ── NSEC (RFC 4034 §4.1) ────────────────────────────────────────────────────

pub const Nsec = struct {
    next_domain_name: []const u8,
    types: TypeBitMap,
};

/// Parse an NSEC RDATA: NextDomainName(uncompressed name) TypeBitMaps(rest).
pub fn parseNsec(gpa: std.mem.Allocator, rdata: []const u8) (ParseError || error{OutOfMemory})!Nsec {
    var name_buf: [wire.max_name_text_len]u8 = undefined;
    const name_res = try wire.decodeUncompressedName(rdata, 0, &name_buf);
    if (name_res.next_pos > rdata.len) return error.BadRecord;
    return .{
        .next_domain_name = try gpa.dupe(u8, name_buf[0..name_res.text_len]),
        .types = try parseTypeBitMap(rdata[name_res.next_pos..]),
    };
}

// ── NSEC3 / NSEC3PARAM (RFC 5155 §3-4) ─────────────────────────────────────

pub const Nsec3 = struct {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: []const u8,
    /// Binary digest (NOT base32hex text) — compare directly against a
    /// binary hash computed by `nsec3.iteratedHash`.
    next_hashed_owner_name: []const u8,
    types: TypeBitMap,

    pub const flag_opt_out: u8 = 0x01;

    pub fn optOut(n: Nsec3) bool {
        return n.flags & flag_opt_out != 0;
    }
};

/// Parse an NSEC3 RDATA (RFC 5155 §3.2): HashAlgorithm(1) Flags(1)
/// Iterations(2) SaltLength(1) Salt(SaltLength) HashLength(1)
/// NextHashedOwnerName(HashLength) TypeBitMaps(rest).
pub fn parseNsec3(rdata: []const u8) ParseError!Nsec3 {
    if (rdata.len < 5) return error.Truncated;
    const salt_len = rdata[4];
    var pos: usize = 5;
    if (rdata.len < pos + salt_len) return error.Truncated;
    const salt = rdata[pos..][0..salt_len];
    pos += salt_len;
    if (rdata.len < pos + 1) return error.Truncated;
    const hash_len = rdata[pos];
    pos += 1;
    if (rdata.len < pos + hash_len) return error.Truncated;
    const next_hash = rdata[pos..][0..hash_len];
    pos += hash_len;
    return .{
        .hash_algorithm = rdata[0],
        .flags = rdata[1],
        .iterations = std.mem.readInt(u16, rdata[2..4], .big),
        .salt = salt,
        .next_hashed_owner_name = next_hash,
        .types = try parseTypeBitMap(rdata[pos..]),
    };
}

pub const Nsec3Param = struct {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: []const u8,
};

/// Parse an NSEC3PARAM RDATA (RFC 5155 §4.2): HashAlgorithm(1) Flags(1)
/// Iterations(2) SaltLength(1) Salt(SaltLength).
pub fn parseNsec3Param(rdata: []const u8) ParseError!Nsec3Param {
    if (rdata.len < 5) return error.Truncated;
    const salt_len = rdata[4];
    // `5 + salt_len` is u8 arithmetic -- `5` is a comptime_int, so the result
    // type comes from `salt_len` -- and a wire-supplied salt length above 250
    // overflows it. Found by the fuzzer as an integer-overflow panic, i.e. a
    // remotely triggerable abort on a malformed NSEC3PARAM. Widen first.
    //
    // The sibling `parseNsec3` is fine only by accident: its `pos + salt_len`
    // promotes to usize because `pos` already is one. Length arithmetic on a
    // wire-supplied byte must be widened deliberately, not left to whichever
    // operand happens to be next to it.
    if (rdata.len != 5 + @as(usize, salt_len)) return error.BadRecord;
    return .{
        .hash_algorithm = rdata[0],
        .flags = rdata[1],
        .iterations = std.mem.readInt(u16, rdata[2..4], .big),
        .salt = rdata[5..],
    };
}

// ── RR type numbers this module cares about (dns.Type has no tags for
//    these — see README "Recon notes" for why they weren't added there) ────

pub const rr_type = struct {
    pub const ds: u16 = 43;
    pub const rrsig: u16 = 46;
    pub const nsec: u16 = 47;
    pub const dnskey: u16 = 48;
    pub const nsec3: u16 = 50;
    pub const nsec3param: u16 = 51;
    pub const cds: u16 = 59;
    pub const cdnskey: u16 = 60;
};

// ── algorithm numbers this module targets (IANA DNSSEC Algorithm Numbers) ──

pub const algorithm = struct {
    pub const rsasha1: u8 = 5;
    pub const rsasha1_nsec3_sha1: u8 = 7;
    pub const rsasha256: u8 = 8;
    pub const rsasha512: u8 = 10;
    pub const ecdsap256sha256: u8 = 13;
    pub const ecdsap384sha384: u8 = 14;
    pub const ed25519: u8 = 15;
    pub const ed448: u8 = 16;
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const fz = @import("fuzz_test.zig");

test "parseDnskey: flags/protocol/algorithm/public_key split" {
    const rdata = "\x01\x01" ++ "\x03" ++ "\x08" ++ "\xde\xad\xbe\xef";
    const k = try parseDnskey(rdata);
    try testing.expectEqual(@as(u16, 0x0101), k.flags);
    try testing.expect(k.isZoneKey());
    try testing.expect(k.isSecureEntryPoint());
    try testing.expectEqual(@as(u8, 3), k.protocol);
    try testing.expectEqual(@as(u8, 8), k.algorithm);
    try testing.expectEqualSlices(u8, "\xde\xad\xbe\xef", k.public_key);
}

test "parseCds: DS shape, delete signal recognised" {
    const c = try parseCds("\x9c\x91\x08\x02\xaa\xbb");
    try testing.expectEqual(@as(u16, 0x9c91), c.ds.key_tag);
    try testing.expectEqual(@as(u8, 2), c.ds.digest_type);
    try testing.expectEqualSlices(u8, "\xaa\xbb", c.ds.digest);
    try testing.expect(!c.isDeleteSignal());
    try testing.expect((try parseCds("\x00\x00\x00\x00\x00")).isDeleteSignal());
    // near misses are not delete signals
    try testing.expect(!(try parseCds("\x00\x00\x00\x00\x01")).isDeleteSignal());
    try testing.expect(!(try parseCds("\x00\x00\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCds("\x00\x00\x00\x00\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCds("\x00\x01\x00\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCds("\x00\x00\x08\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCds("\x00\x00\x00\x02\x00")).isDeleteSignal());
    try testing.expectError(error.Truncated, parseCds("\x00\x00\x00"));
}

test "parseCdnskey: DNSKEY shape, delete signal recognised" {
    const c = try parseCdnskey("\x01\x01\x03\x08\xde\xad");
    try testing.expectEqual(@as(u16, 0x0101), c.key.flags);
    try testing.expectEqual(@as(u8, 8), c.key.algorithm);
    try testing.expectEqualSlices(u8, "\xde\xad", c.key.public_key);
    try testing.expect(!c.isDeleteSignal());
    try testing.expect((try parseCdnskey("\x00\x00\x03\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCdnskey("\x00\x00\x03\x00\x01")).isDeleteSignal());
    try testing.expect(!(try parseCdnskey("\x00\x00\x03\x00")).isDeleteSignal());
    try testing.expect(!(try parseCdnskey("\x00\x00\x03\x00\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCdnskey("\x01\x00\x03\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCdnskey("\x00\x00\x04\x00\x00")).isDeleteSignal());
    try testing.expect(!(try parseCdnskey("\x00\x00\x03\x08\x00")).isDeleteSignal());
    try testing.expectError(error.Truncated, parseCdnskey("\x00\x00\x03"));
}

test "parseDnskey: truncated errors" {
    try testing.expectError(error.Truncated, parseDnskey("\x01"));
}

test "keyTag: RFC 4034 Appendix B algorithm, hand-computed vector" {
    // rdata = 0x01 0x02 0x03 0x04. Per RFC 4034 Appendix B pseudocode:
    // ac = (0x01<<8) + 0x02 + (0x03<<8) + 0x04 = 0x0100+0x02+0x0300+0x04 = 0x0406.
    // ac>>16 == 0, so the tag is ac itself: 0x0406 = 1030.
    try testing.expectEqual(@as(u16, 0x0406), keyTag("\x01\x02\x03\x04", 8));
}

test "keyTag: algorithm 1 (RSA/MD5) uses the last two public-key octets" {
    const rdata = "\x00\x00" ++ "\x03" ++ "\x01" ++ "\xaa\xbb\xcc\xdd";
    try testing.expectEqual(@as(u16, 0xccdd), keyTag(rdata, 1));
}

test "parseRrsig: fields split correctly" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const rdata = "\x00\x01" ++ "\x08" ++ "\x02" ++ "\x00\x00\x0e\x10" ++
        "\x00\x00\x00\x02" ++ "\x00\x00\x00\x01" ++ "\x30\x39" ++
        "\x07example\x03com\x00" ++ "\xde\xad\xbe\xef";
    const sig = try parseRrsig(arena.allocator(), rdata);
    try testing.expectEqual(@as(u16, 1), sig.type_covered);
    try testing.expectEqual(@as(u8, 8), sig.algorithm);
    try testing.expectEqual(@as(u8, 2), sig.labels);
    try testing.expectEqual(@as(u32, 3600), sig.original_ttl);
    try testing.expectEqual(@as(u32, 2), sig.expiration);
    try testing.expectEqual(@as(u32, 1), sig.inception);
    try testing.expectEqual(@as(u16, 0x3039), sig.key_tag);
    try testing.expectEqualStrings("example.com", sig.signer_name);
    try testing.expectEqualSlices(u8, "\xde\xad\xbe\xef", sig.signature);
}

test "parseDs: fields split correctly" {
    const rdata = "\x30\x39" ++ "\x08" ++ "\x02" ++ "\xaa\xbb\xcc";
    const ds = try parseDs(rdata);
    try testing.expectEqual(@as(u16, 0x3039), ds.key_tag);
    try testing.expectEqual(@as(u8, 8), ds.algorithm);
    try testing.expectEqual(Ds.digest_sha256, ds.digest_type);
    try testing.expectEqualSlices(u8, "\xaa\xbb\xcc", ds.digest);
}

test "TypeBitMap: contains + iterator over A, RRSIG, NSEC" {
    // Window 0: A(1), RRSIG(46), NSEC(47) — matches the RFC 4034 §4.1.2
    // worked example's window-0 bitmap shape (bytes differ; types chosen
    // for a compact test).
    var bitmap = @as([6]u8, @splat(0)); // covers bits up to 47
    bitmap[0] |= 0x40; // bit 1 (A)
    bitmap[5] |= 0x03; // bits 46,47 (RRSIG, NSEC)
    const raw = [_]u8{ 0, 6 } ++ bitmap;
    const tbm = try parseTypeBitMap(&raw);
    try testing.expect(tbm.contains(1));
    try testing.expect(tbm.contains(46));
    try testing.expect(tbm.contains(47));
    try testing.expect(!tbm.contains(2));
    try testing.expect(!tbm.contains(48));

    var it = tbm.iterator();
    try testing.expectEqual(@as(?u16, 1), it.next());
    try testing.expectEqual(@as(?u16, 46), it.next());
    try testing.expectEqual(@as(?u16, 47), it.next());
    try testing.expectEqual(@as(?u16, null), it.next());
}

test "TypeBitMap: multiple windows, non-increasing window rejected" {
    const raw = [_]u8{ 1, 1, 0x80 } ++ [_]u8{ 0, 1, 0x80 }; // window 1 then 0 — invalid
    try testing.expectError(error.BadRecord, parseTypeBitMap(&raw));
}

test "TypeBitMap: truncated bitmap errors" {
    const raw = [_]u8{ 0, 5, 0x80 }; // claims 5 bytes, has 1
    try testing.expectError(error.Truncated, parseTypeBitMap(&raw));
}

test "regression: TypeBitMap.contains does not read past a caller-assembled raw (audit F4)" {
    // `TypeBitMap.raw` is `pub` and `proveDenial` accepts caller-assembled
    // `rdata.Nsec`/`rdata.Nsec3` values directly (the module's own tests do
    // exactly this via `.{ .raw = "" }`-style literals) — so `raw` reaching
    // `contains` is not guaranteed to have gone through `parseTypeBitMap`.
    // Window 0 declares length 200 but only 2 bytes follow: ReleaseSafe used
    // to panic "index out of bounds: index 202, len 4" and ReleaseFast
    // silently read out of bounds. `contains` must now fail closed to
    // `false` regardless of which type is asked for, and regardless of
    // whether that type's window is the malformed one.
    const evil = "\x00\xc8\xaa\xbb"; // window=0, len=200(0xc8), 2 bytes available
    const tbm: TypeBitMap = .{ .raw = evil };
    try testing.expect(!tbm.contains(0)); // type 0: window 0, the malformed window itself
    try testing.expect(!tbm.contains(7)); // type 7: same window, different bit
    try testing.expect(!tbm.contains(256)); // type 256: window 1, never reached — also false
}

test "parseNsec: next name + bitmap" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const rdata = "\x03www\x07example\x03com\x00" ++ [_]u8{ 0, 1, 0x40 };
    const n = try parseNsec(arena.allocator(), rdata);
    try testing.expectEqualStrings("www.example.com", n.next_domain_name);
    try testing.expect(n.types.contains(1));
}

test "parseNsec3: full field split, opt-out flag" {
    // hash_alg=1 flags=1(opt-out) iterations=12 salt="\xab\xcd" hash=20 zero bytes, empty bitmap
    var rdata_buf: [5 + 2 + 1 + 20]u8 = undefined;
    rdata_buf[0] = 1;
    rdata_buf[1] = 1;
    std.mem.writeInt(u16, rdata_buf[2..4], 12, .big);
    rdata_buf[4] = 2;
    rdata_buf[5] = 0xab;
    rdata_buf[6] = 0xcd;
    rdata_buf[7] = 20;
    @memset(rdata_buf[8..28], 0x11);
    const n = try parseNsec3(&rdata_buf);
    try testing.expectEqual(@as(u8, 1), n.hash_algorithm);
    try testing.expect(n.optOut());
    try testing.expectEqual(@as(u16, 12), n.iterations);
    try testing.expectEqualSlices(u8, "\xab\xcd", n.salt);
    try testing.expectEqual(@as(usize, 20), n.next_hashed_owner_name.len);
    try testing.expectEqual(@as(u8, 0x11), n.next_hashed_owner_name[0]);
}

test "parseNsec3Param: fields split correctly" {
    const rdata = "\x01" ++ "\x00" ++ "\x00\x0a" ++ "\x02" ++ "\xab\xcd";
    const p = try parseNsec3Param(rdata);
    try testing.expectEqual(@as(u8, 1), p.hash_algorithm);
    try testing.expectEqual(@as(u16, 10), p.iterations);
    try testing.expectEqualSlices(u8, "\xab\xcd", p.salt);
}

test "parseNsec3Param: trailing garbage rejected" {
    const rdata = "\x01" ++ "\x00" ++ "\x00\x0a" ++ "\x00" ++ "\xff";
    try testing.expectError(error.BadRecord, parseNsec3Param(rdata));
}

test "parseNsec3Param: a salt length that overflows u8 arithmetic is rejected, not a panic" {
    // Regression, found by the fuzzer: `5 + salt_len` was u8 arithmetic, so a
    // declared salt length above 250 overflowed and aborted the process --
    // remotely triggerable by any malformed NSEC3PARAM.
    //
    // Every value in the overflowing range, not one sample: the wrap lands on
    // 0..4, all below the 5-byte minimum, so each must come back BadRecord.
    // A one-value test would pass against a fix that widened only that case.
    for (251..256) |salt_len| {
        const rdata = [_]u8{ 0x01, 0x00, 0x00, 0x0a, @intCast(salt_len) };
        try testing.expectError(error.BadRecord, parseNsec3Param(&rdata));
    }

    // And the boundary that must still WORK: a salt filling the record.
    const ok = [_]u8{ 0x01, 0x00, 0x00, 0x0a, 0x02, 0xaa, 0xbb };
    const p = try parseNsec3Param(&ok);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, p.salt);
}

// ── fuzz: every RDATA parser off a hostile DNS response, never panics ──────
//
// All seven parsers here take `rdata` straight from an unauthenticated DNS
// response (`dns.decode`'s `unknown` payload for record types it doesn't
// natively model) — before DNSSEC validation has even had a chance to reject
// it. Driving them all over the same buffer also reaches `wire
// .decodeUncompressedName` (via `parseRrsig`/`parseNsec`) and the shared
// `parseTypeBitMap` (via `parseNsec`/`parseNsec3`), so one harness covers the
// whole file's parsing surface, not just the top-level entry points.

// ⚠ This harness used to open with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain -- so `len` was 0 for
// every input a corpus can carry and all seven parsers were handed an EMPTY
// slice while the RDATA sat unread in `buf`.
//
// ⛔ The buffer went 256 -> 512 with the fix, and that is not cosmetic: this
// module's own oracle vectors carry a 264-octet DNSKEY RDATA and a 283-octet
// RRSIG RDATA, both over the old 256. A seed longer than the buffer does not
// arrive truncated -- `Smith.slice` falls back to the range minimum and it
// arrives EMPTY -- so the largest real records the module owns could never have
// passed through their own harness even after the length draw was fixed.

/// The RDATA shapes these parsers must refuse, in the format the length draw
/// reads. Everything they ACCEPT is real `ldns-signzone` output and comes from
/// `oracle_vectors` at run time instead.
const rdata_reject_seeds = [_][]const u8{
    seed(""), // the empty RDATA: every parser's shortest refusal
    seed("\x01\x00\x03"), // a DNSKEY one octet short of its algorithm field
    seed("\x01\x00\x03\x08"), // a DNSKEY header with no key material
    seed("\x00\x06\x08\x01\x00\x00\x0e\x10"), // an RRSIG truncated inside its fixed header
    seed("\x00\x06\x08\x01\x00\x00\x0e\x10\x6b\x36\xec\x80\x69\x55\xb9\x00\x9c\x91"), // an RRSIG whose signer name runs off the end
    seed("\x00\x06\x08\x01\x00\x00\x0e\x10\x6b\x36\xec\x80\x69\x55\xb9\x00\x9c\x91\xc0\x0c"), // a COMPRESSION POINTER where RFC 4034 §6.2 forbids one
    seed("\x9c\x91\x08\x02"), // a DS with a zero-length digest
    seed("\x00\x00\x01"), // a type bit map window with a length and no octets
    seed("\x00\x21" ++ (strRepeat("\xff", 33))), // a bit-map window claiming 33 octets: over the 32 maximum
    seed("\x00\x01\x40\x00\x01\x40"), // two windows with a NON-INCREASING window number
    seed("\x01\x00\x00\x0a\x02\xaa"), // an NSEC3PARAM whose salt is one octet short
    seed("\x01\x00\x00\x0a\x02\xaa\xbb\x14"), // an NSEC3 whose next-hashed-owner runs off the end
    seed("\x01" ++ (strRepeat("\xff", 40))), // a long run of 0xff through every parser at once
    seed((strRepeat("\x00", 300))), // 300 zero octets: over the OLD 256 buffer, on purpose
};

/// The whole corpus: the refusals above, plus the real DNSKEY, RRSIG, DS and
/// NSEC3 RDATA the oracle vectors carry.
///
/// ⭐ The harness and the guard below both build it from HERE. A guard
/// measuring a different corpus from the one the harness gets is not a guard --
/// and this corpus reaches 0 acceptances without the built half, because none
/// of the literals above is a well-formed record.
const RdataCorpus = struct {
    stores: [9][4 + 512]u8 = undefined,
    entries: [rdata_reject_seeds.len + 9][]const u8 = undefined,

    fn build(self: *RdataCorpus) []const []const u8 {
        @memcpy(self.entries[0..rdata_reject_seeds.len], &rdata_reject_seeds);
        var n: usize = rdata_reject_seeds.len;
        // A DNSKEY and an RRSIG per algorithm family: the RSA pair is the one
        // that does not fit a 256-octet buffer, and the ECDSA/Ed25519 ones are
        // what a modern zone actually serves.
        for ([_]u8{ 8, 13, 15 }) |alg| {
            const v = for (vectors.verify_vecs) |vec| {
                if (vec.alg == alg) break vec;
            } else unreachable;
            self.entries[n] = testkit.fuzz.seedInto(&self.stores[n - rdata_reject_seeds.len], v.key_rdata);
            n += 1;
            self.entries[n] = testkit.fuzz.seedInto(&self.stores[n - rdata_reject_seeds.len], v.rrsig_rdata);
            n += 1;
        }
        self.entries[n] = testkit.fuzz.seedInto(&self.stores[n - rdata_reject_seeds.len], vectors.ds_vecs[0].ds_rdata);
        n += 1;
        self.entries[n] = testkit.fuzz.seedInto(&self.stores[n - rdata_reject_seeds.len], vectors.nsec3[0].rdata);
        n += 1;
        // ⭐ A real NSEC RDATA. Without it the guard below measured 0 for
        // `parseNsec`: none of the hand-written refusals is a well-formed NSEC,
        // and NSEC is the one record type whose RDATA is a NAME followed by a
        // type bit map, so it is also the only seed that drives
        // `wire.decodeUncompressedName` through this file.
        const nsec_vec = for (vectors.verify_vecs) |vec| {
            if (vec.ty == rr_type.nsec) break vec;
        } else unreachable;
        self.entries[n] = testkit.fuzz.seedInto(&self.stores[n - rdata_reject_seeds.len], nsec_vec.records[0]);
        n += 1;
        std.debug.assert(n == self.entries.len);
        return &self.entries;
    }
};

test "fuzz: RDATA parsers never panic on arbitrary bytes" {
    var corpus: RdataCorpus = .{};
    try testing.fuzz({}, fuzzRdataSmith, .{ .corpus = corpus.build() });
}

const fuzzRdataMark = fz.Marker(enum { ran, nonempty });

fn fuzzRdataSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzRdata(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzRdata(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: RdataCorpus = .{};
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, corpus.build());
    fuzzRdataMark.mark(.ran);
    if (len != 0) fuzzRdataMark.mark(.nonempty);
    const rdata = buf[0..len];

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const aa = arena.allocator();

    _ = parseDnskey(rdata) catch {};
    _ = parseRrsig(aa, rdata) catch {};
    _ = parseDs(rdata) catch {};
    _ = parseTypeBitMap(rdata) catch {};
    _ = parseNsec(aa, rdata) catch {};
    _ = parseNsec3(rdata) catch {};
    _ = parseNsec3Param(rdata) catch {};
    // ⛔ Not `src.value(u8)`: a knob drawn AFTER the byte draw reads an
    // exhausted input and returns the weight minimum, which is 0 -- and
    // algorithm 0 is the one `keyTag` special-cases nowhere. Sweeping the
    // registered numbers instead costs seven cheap calls and does not depend on
    // input that is no longer there.
    for ([_]u8{ 0, algorithm.rsasha1, algorithm.rsasha256, algorithm.ecdsap256sha256, algorithm.ed25519, 200, 255 }) |alg| {
        _ = keyTag(rdata, alg);
    }
}

test "fuzz driver: DNSSEC_FUZZ (fuzzRdata)" {
    try fz.fuzz_driver.run(fuzzRdata, .{ .prefix = "DNSSEC_FUZZ", .name = "dnssec-rdata-rdata" });
}

test "fuzz harness: fuzzRdata, 400 seeds, reaches every outcome" {
    try fuzzRdataMark.reach(fuzzRdata, "dnssec-rdata-Rdata", 400);
}

test "corpus: every RDATA seed reaches the parsers, and what each accepted is pinned" {
    // ⭐ Seven parsers, one buffer, and a per-parser count -- because a
    // single "accepted" total would hide the shape that actually happens here:
    // `parseTypeBitMap("")` succeeds (an empty bit map is a legal, empty type
    // set), so a corpus of empty RDATA would already have a non-zero accepted
    // total while every other parser refused everything. The numbers pinned are
    // per parser, and the DNSKEY/RRSIG/DS/NSEC3 columns are the ones no empty
    // or truncated input can produce.
    var nonempty: usize = 0;
    var dnskey: usize = 0;
    var rrsig: usize = 0;
    var ds: usize = 0;
    var bitmap: usize = 0;
    var nsec: usize = 0;
    var nsec3: usize = 0;
    var nsec3param: usize = 0;
    var corpus: RdataCorpus = .{};
    const entries = corpus.build();
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const raw = buf[0..len];

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const gpa = arena.allocator();

        if (parseDnskey(raw)) |_| dnskey += 1 else |_| {}
        if (parseRrsig(gpa, raw)) |_| rrsig += 1 else |_| {}
        if (parseDs(raw)) |_| ds += 1 else |_| {}
        if (parseTypeBitMap(raw)) |_| bitmap += 1 else |_| {}
        if (parseNsec(gpa, raw)) |_| nsec += 1 else |_| {}
        if (parseNsec3(raw)) |_| nsec3 += 1 else |_| {}
        if (parseNsec3Param(raw)) |_| nsec3param += 1 else |_| {}
    }
    // One seed is deliberately the empty RDATA, so it is `len - 1`, not `len`.
    try testing.expectEqual(entries.len - 1, nonempty);
    // Measured 2026-09-07: 0 of 22 seeds non-empty before the draw was fixed,
    // and every parser saw only the empty slice.
    //
    // ⚠ Read the DNSKEY and DS columns as what they are: `parseDnskey` needs
    // only 4 octets and `parseDs` only 4, so 20 of 23 seeds satisfy both and
    // neither number says much on its own. The four that DO say something are
    // RRSIG, NSEC, NSEC3 and NSEC3PARAM — each of which needs a real record —
    // and `parseNsec` measured 0 until a genuine NSEC RDATA was pulled out of
    // the oracle vectors, because no hand-written refusal is a well-formed one.
    try testing.expectEqual(@as(usize, 20), dnskey);
    try testing.expectEqual(@as(usize, 4), rrsig);
    try testing.expectEqual(@as(usize, 20), ds);
    try testing.expectEqual(@as(usize, 2), bitmap);
    try testing.expectEqual(@as(usize, 1), nsec);
    try testing.expectEqual(@as(usize, 1), nsec3);
    try testing.expectEqual(@as(usize, 1), nsec3param);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}
