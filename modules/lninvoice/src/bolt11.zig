// SPDX-License-Identifier: MIT
//! BOLT#11 payment requests (Lightning invoices) — bech32-encoded (no
//! length cap, see `bech32_raw.zig`), decode/verify + encode/sign. Parses
//! untrusted invoice strings; every decode path is fail-closed: a bad
//! bech32 checksum, a malformed/truncated tagged field, a fixed-length
//! field (`p`/`h`/`s`/`n`) with the wrong length, a missing required field,
//! or a signature that fails to verify/recover is a specific typed error,
//! never a best-effort partial parse.
//!
//! Decode's security core is the `signature` field: when no `n` field pins
//! the payee, the payee's node ID is *recovered* from the signature
//! (`ecdsa_recover.recoverPubkey`) — a tampered `payment_hash`/`amount`/
//! anything-covered-by-the-signature changes the signed hash and recovers a
//! wrong (or non-recoverable) key, not the payee's real one. When an `n`
//! field IS present, it is verified against the signature directly
//! (standard ECDSA verify) and low-S is required (BOLT#11 "MUST fail the
//! payment" on high-S with `n` present — recovery-only invoices accept
//! either, per spec).
//!
//! ⚠ **On the `.recovered` path `decode` AUTHENTICATES NOTHING, and cannot.**
//! "Fail-closed" above is about structure and about recovery *failing*; key
//! recovery mostly succeeds. Measured by tampering every quintet of the spec
//! donation invoice's signed payload, signature and checksum recomputed so the
//! string stays well formed: of 5859 single-symbol variants, **5430 (92%)
//! decoded successfully**, every one of them returning a payee key different
//! from the real one, with `verification = .recovered` and no error. That is
//! correct and unavoidable for a recovery-only BOLT#11 invoice — recovery is a
//! function, not a check — but it means the security step is the CALLER's:
//! compare `verified_pubkey` against a node id you already trust. Only
//! `.declared_node_id` carries an actual verification.

const std = @import("std");
const hexToBytes = @import("testkit").hex.bytes;
const Allocator = std.mem.Allocator;
const k256 = @import("k256");
const bech32raw = @import("bech32_raw.zig");
const bitpack = @import("bitpack.zig");
const ecdsa = @import("ecdsa_recover.zig");
const burn = @import("burn.zig");
const amount_vectors = @import("bolt11_amount_kat_vectors.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

// ── network / amount (human-readable part) ──────────────────────────────

pub const Network = enum { mainnet, testnet, signet, regtest };

fn networkPrefix(n: Network) []const u8 {
    return switch (n) {
        .mainnet => "bc",
        .testnet => "tb",
        .signet => "tbs",
        .regtest => "bcrt",
    };
}

const NetworkMatch = struct { prefix: []const u8, network: Network };
// Longest-prefix-first: "tbs" (signet) must be tried before "tb" (testnet),
// since "tb" is itself a prefix of "tbs".
const network_matches = [_]NetworkMatch{
    .{ .prefix = "bcrt", .network = .regtest },
    .{ .prefix = "tbs", .network = .signet },
    .{ .prefix = "bc", .network = .mainnet },
    .{ .prefix = "tb", .network = .testnet },
};

fn multiplierExp(c: u8) ?u8 {
    return switch (c) {
        'm' => 3,
        'u' => 6,
        'n' => 9,
        'p' => 12,
        else => null,
    };
}

fn pow10(e: u8) u128 {
    var r: u128 = 1;
    for (0..e) |_| r *= 10;
    return r;
}

pub const AmountError = error{
    InvalidAmountDigits,
    SubMilliSatoshiPrecision,
    AmountTooLarge,
};

/// Parses the optional `amount` + `multiplier` suffix of the HRP (BOLT#11
/// "Human-Readable Part"/"Requirements"). `null` means no amount specified.
fn parseAmountMsat(s: []const u8) AmountError!?u64 {
    if (s.len == 0) return null;

    var digits = s;
    var exp: u8 = 0;
    if (multiplierExp(s[s.len - 1])) |e| {
        exp = e;
        digits = s[0 .. s.len - 1];
    }
    if (digits.len == 0) return error.InvalidAmountDigits;
    // Leading zeros are accepted (`lnbc01u` = `lnbc1u`): BOLT#11 forbids them for
    // WRITERS only, and lnd (zpay32) and LDK (lightning-invoice) parse the digits
    // as an integer. Skip them so the width guard below counts significant digits.
    var lead: usize = 0;
    while (lead + 1 < digits.len and digits[lead] == '0') lead += 1;
    digits = digits[lead..];
    if (digits.len > 20) return error.AmountTooLarge; // guards the u128 accumulation below

    var v: u128 = 0;
    for (digits) |c| {
        if (c < '0' or c > '9') return error.InvalidAmountDigits;
        v = v * 10 + (c - '0');
    }

    var msat: u128 = undefined;
    if (exp <= 11) {
        msat = v * pow10(11 - exp);
    } else {
        // multiplier 'p' (10^-12 BTC): msat = v * 10^11 / 10^12 = v / 10,
        // exact iff v's last decimal is 0 (BOLT#11's own "p multiplier"
        // rationale: sub-millisatoshi amounts can't exist on the wire).
        if (v % 10 != 0) return error.SubMilliSatoshiPrecision;
        msat = v / 10;
    }
    if (msat > std.math.maxInt(u64)) return error.AmountTooLarge;
    return @intCast(msat);
}

/// Shortest-representation amount encoding (BOLT#11 "SHOULD use the
/// shortest representation possible, by using the largest multiplier or
/// omitting the multiplier"): tries no-multiplier, then `m`/`u`/`n` in
/// decreasing-precision order, falling back to `p` (always exact, since any
/// integer msat times 10 always ends in a 0 decimal).
fn formatAmount(msat: u64, buf: *[32]u8) []const u8 {
    const m: u128 = msat;
    const Case = struct { divisor_exp: u8, mult: ?u8 };
    const cases = [_]Case{
        .{ .divisor_exp = 11, .mult = null },
        .{ .divisor_exp = 8, .mult = 'm' },
        .{ .divisor_exp = 5, .mult = 'u' },
        .{ .divisor_exp = 2, .mult = 'n' },
    };
    for (cases) |c| {
        const d = pow10(c.divisor_exp);
        if (m % d == 0) return fmtDigits(buf, m / d, c.mult);
    }
    return fmtDigits(buf, m * 10, 'p');
}

fn fmtDigits(buf: *[32]u8, digits: u128, mult: ?u8) []const u8 {
    var tmp: [24]u8 = undefined;
    const s = std.mem.print(&tmp, "{d}", .{digits}) catch unreachable;
    @memcpy(buf[0..s.len], s);
    var n = s.len;
    if (mult) |mm| {
        buf[n] = mm;
        n += 1;
    }
    return buf[0..n];
}

// ── tagged-field type codes (BOLT#11 "Tagged Fields") ────────────────────

const TAG_PAYMENT_HASH: u5 = 1;
const TAG_ROUTING_INFO: u5 = 3;
const TAG_FEATURES: u5 = 5;
const TAG_EXPIRY: u5 = 6;
const TAG_FALLBACK: u5 = 9;
const TAG_DESCRIPTION: u5 = 13;
const TAG_PAYMENT_SECRET: u5 = 16;
const TAG_NODE_ID: u5 = 19;
const TAG_DESCRIPTION_HASH: u5 = 23;
const TAG_MIN_FINAL_CLTV: u5 = 24;
const TAG_METADATA: u5 = 27;

/// The `r` tagged field's one routing-hint hop (BOLT#11 "Tagged Fields"):
/// `pubkey(264 bits) || short_channel_id(64) || fee_base_msat(32) ||
/// fee_proportional_millionths(32) || cltv_expiry_delta(16)` = 51 bytes.
pub const RouteHop = struct {
    pubkey: [33]u8,
    short_channel_id: u64,
    fee_base_msat: u32,
    fee_proportional_millionths: u32,
    cltv_expiry_delta: u16,
};

pub const RouteHint = struct { hops: []RouteHop };

/// The `f` tagged field: a 5-bit version (witness version 0-16, or 17 for a
/// P2PKH hash / 18 for a P2SH hash) plus the raw program/hash bytes.
/// Address-format interpretation is left to the caller (out of this
/// module's scope — see `SPEC.md`); a reader that doesn't understand
/// `version` is expected to skip the entry (BOLT#11 "MUST skip over `f`
/// fields that use an unknown `version`"), which this typed representation
/// lets the caller do trivially.
pub const Fallback = struct { version: u5, program: []u8 };

pub const VerificationSource = enum { declared_node_id, recovered };

pub const Invoice = struct {
    network: Network,
    amount_msat: ?u64,
    timestamp: u64,
    payment_hash: [32]u8,
    payment_secret: [32]u8,
    /// Exactly one of `description`/`description_hash` is set (BOLT#11:
    /// "MUST include either exactly one `d` or exactly one `h` field").
    description: ?[]u8,
    description_hash: ?[32]u8,
    metadata: ?[]u8,
    expiry_seconds: u64 = 3600,
    min_final_cltv_expiry: u64 = 18,
    /// The raw `n` field, if present (33-byte compressed SEC1 pubkey).
    node_id_field: ?[33]u8,
    fallbacks: []Fallback,
    route_hints: []RouteHint,
    /// The `9` field as a big-endian feature vector: bit 0 (BOLT#11's
    /// "least-significant bit is numbered 0") is the low bit of the LAST
    /// byte, matching how `lnwire` carries BOLT#1/#7 feature vectors. The
    /// field is a bit string whose width need not be a multiple of 8, so a
    /// leading zero byte here is normal and carries no meaning. Feature-bit
    /// semantics (odd/even, dependencies) are BOLT#9's scope, not this
    /// module's.
    features: ?[]u8,
    signature: ecdsa.Signature,
    /// Compressed SEC1 pubkey: the verified `n` field, or the pubkey
    /// recovered from the signature when `n` was absent — see `verification`.
    verified_pubkey: [33]u8,
    verification: VerificationSource,

    pub fn deinit(self: *Invoice, allocator: Allocator) void {
        if (self.description) |d| allocator.free(d);
        if (self.metadata) |m| allocator.free(m);
        if (self.features) |f| allocator.free(f);
        for (self.fallbacks) |fb| allocator.free(fb.program);
        allocator.free(self.fallbacks);
        for (self.route_hints) |rh| allocator.free(rh.hops);
        allocator.free(self.route_hints);
        self.* = undefined;
    }
};

pub const DecodeError = bech32raw.DecodeError || bitpack.PaddingError || bitpack.IntError ||
    AmountError || ecdsa.RecoverError || Allocator.Error || error{
    UnknownPrefix,
    UnknownNetwork,
    InvoiceTooShort,
    TruncatedTaggedField,
    WrongFixedFieldLength,
    NonMinimalTaggedField,
    BadRouteHintLength,
    MissingPaymentHash,
    MissingPaymentSecret,
    MissingDescription,
    AmbiguousDescription,
    InvalidRecoveryId,
    InvalidSignature,
    HighSNotAllowed,
};

/// Decode + fully verify a BOLT#11 payment request. Fail-closed throughout
/// — see the module doc comment for the signature-verification core.
/// The returned `Invoice` owns `description`/`metadata`/`features`/
/// `fallbacks[].program`/`route_hints[].hops` — call `.deinit(allocator)`.
// secret-api-ok: `Invoice.payment_secret` is a field of the invoice string itself, handed to the
// payer by design (BOLT#11 `s`); it is not key material, and decoding is public-data parsing.
pub fn decode(allocator: Allocator, invoice_str: []const u8) DecodeError!Invoice {
    var raw = try bech32raw.decode(allocator, invoice_str);
    defer raw.deinit(allocator);

    // ── HRP: "ln" + network + optional amount ──
    if (raw.hrp.len < 2 or !std.mem.eql(u8, raw.hrp[0..2], "ln")) return error.UnknownPrefix;
    const rest = raw.hrp[2..];
    var network: Network = undefined;
    var amount_part: []const u8 = undefined;
    var matched = false;
    for (network_matches) |m| {
        if (std.mem.startsWith(u8, rest, m.prefix)) {
            network = m.network;
            amount_part = rest[m.prefix.len..];
            matched = true;
            break;
        }
    }
    if (!matched) return error.UnknownNetwork;
    const amount_msat = try parseAmountMsat(amount_part);

    // ── data part: 35-bit timestamp + tagged fields + 520-bit signature ──
    const data = raw.data;
    if (data.len < 7 + 104) return error.InvoiceTooShort;
    const timestamp = try bitpack.quintetsToUint(data[0..7]);
    const sig_start = data.len - 104;

    var payment_hash: ?[32]u8 = null;
    var payment_secret: ?[32]u8 = null;
    var description: ?[]u8 = null;
    var description_hash: ?[32]u8 = null;
    var metadata: ?[]u8 = null;
    var expiry_seconds: u64 = 3600;
    var expiry_seen = false;
    var min_final_cltv_expiry: u64 = 18;
    var cltv_seen = false;
    var node_id_field: ?[33]u8 = null;
    var features: ?[]u8 = null;
    var fallbacks: std.ArrayList(Fallback) = .empty;
    var route_hints: std.ArrayList(RouteHint) = .empty;
    errdefer {
        if (description) |d| allocator.free(d);
        if (metadata) |m| allocator.free(m);
        if (features) |f| allocator.free(f);
        for (fallbacks.items) |fb| allocator.free(fb.program);
        fallbacks.deinit(allocator);
        for (route_hints.items) |rh| allocator.free(rh.hops);
        route_hints.deinit(allocator);
    }

    var idx: usize = 7;
    while (idx < sig_start) {
        if (sig_start - idx < 3) return error.TruncatedTaggedField;
        const tag: u5 = data[idx];
        const len: usize = @as(usize, data[idx + 1]) * 32 + @as(usize, data[idx + 2]);
        idx += 3;
        if (sig_start - idx < len) return error.TruncatedTaggedField;
        const value = data[idx .. idx + len];
        idx += len;

        switch (tag) {
            // Fixed-length fields (p/h/s/n): BOLT#11's own "including fields
            // which must be ignored" vector demonstrates that an occurrence
            // with the WRONG fixed length is simply skipped (never fatal,
            // regardless of whether it's the first occurrence of that tag)
            // -- only a correctly-sized occurrence ever claims the slot. A
            // reader still fails closed overall via the post-loop
            // "MissingPaymentHash"/etc checks if no valid occurrence of a
            // REQUIRED field ever appears.
            TAG_PAYMENT_HASH => if (payment_hash == null and len == 52) {
                const bytes = try bitpack.quintetsToBytesStrict(allocator, value);
                defer allocator.free(bytes);
                payment_hash = bytes[0..32].*;
            },
            TAG_PAYMENT_SECRET => if (payment_secret == null and len == 52) {
                const bytes = try bitpack.quintetsToBytesStrict(allocator, value);
                defer allocator.free(bytes);
                payment_secret = bytes[0..32].*;
            },
            TAG_DESCRIPTION => if (description == null) {
                description = try bitpack.quintetsToBytesStrict(allocator, value);
            },
            TAG_DESCRIPTION_HASH => if (description_hash == null and len == 52) {
                const bytes = try bitpack.quintetsToBytesStrict(allocator, value);
                defer allocator.free(bytes);
                description_hash = bytes[0..32].*;
            },
            TAG_METADATA => if (metadata == null) {
                metadata = try bitpack.quintetsToBytesStrict(allocator, value);
            },
            TAG_NODE_ID => if (node_id_field == null and len == 53) {
                const bytes = try bitpack.quintetsToBytesStrict(allocator, value);
                defer allocator.free(bytes);
                node_id_field = bytes[0..33].*;
            },
            TAG_EXPIRY => if (!expiry_seen) {
                if (value.len > 0 and value[0] == 0) return error.NonMinimalTaggedField;
                expiry_seconds = try bitpack.quintetsToUint(value);
                expiry_seen = true;
            },
            TAG_MIN_FINAL_CLTV => if (!cltv_seen) {
                if (value.len > 0 and value[0] == 0) return error.NonMinimalTaggedField;
                min_final_cltv_expiry = try bitpack.quintetsToUint(value);
                cltv_seen = true;
            },
            TAG_FALLBACK => {
                if (len == 0) return error.WrongFixedFieldLength;
                const version: u5 = value[0];
                const program = try bitpack.quintetsToBytesStrict(allocator, value[1..]);
                errdefer allocator.free(program);
                try fallbacks.append(allocator, .{ .version = version, .program = program });
            },
            TAG_ROUTING_INFO => {
                const bytes = try bitpack.quintetsToBytesStrict(allocator, value);
                defer allocator.free(bytes);
                if (bytes.len == 0 or bytes.len % 51 != 0) return error.BadRouteHintLength;
                const n_hops = bytes.len / 51;
                const hops = try allocator.alloc(RouteHop, n_hops);
                errdefer allocator.free(hops);
                for (0..n_hops) |i| {
                    const off = i * 51;
                    hops[i] = .{
                        .pubkey = bytes[off..][0..33].*,
                        .short_channel_id = std.mem.readInt(u64, bytes[off + 33 ..][0..8], .big),
                        .fee_base_msat = std.mem.readInt(u32, bytes[off + 41 ..][0..4], .big),
                        .fee_proportional_millionths = std.mem.readInt(u32, bytes[off + 45 ..][0..4], .big),
                        .cltv_expiry_delta = std.mem.readInt(u16, bytes[off + 49 ..][0..2], .big),
                    };
                }
                try route_hints.append(allocator, .{ .hops = hops });
            },
            // `9` is a BIT VECTOR, not a byte string: its slack bits sit at
            // the FRONT and its low bits are real feature bits, so the
            // byte-string decoder both misaligns it and can reject it as
            // "non-zero padding". See `bitpack.quintetsToFeatureBytes`.
            TAG_FEATURES => if (features == null) {
                features = try bitpack.quintetsToFeatureBytes(allocator, value);
            },
            else => {}, // unrecognized tag: already consumed above, discard
        }
    }

    if (payment_hash == null) return error.MissingPaymentHash;
    if (payment_secret == null) return error.MissingPaymentSecret;
    if (description == null and description_hash == null) return error.MissingDescription;
    if (description != null and description_hash != null) return error.AmbiguousDescription;

    // ── signature ──
    const sig_bytes = try bitpack.quintetsToBytesStrict(allocator, data[sig_start..]);
    defer allocator.free(sig_bytes);
    // Invariant, not a bounds check: `data.len < 7 + 104` is rejected above and
    // `sig_start = data.len - 104`, so this slice is exactly 104 quintets =
    // 520 bits = 65 bytes. Safe to keep as an assert -- nothing here depends on
    // it surviving ReleaseFast.
    std.debug.assert(sig_bytes.len == 65);
    const sig_r = sig_bytes[0..32].*;
    const sig_s = sig_bytes[32..64].*;
    if (sig_bytes[64] > 3) return error.InvalidRecoveryId;
    const recid: u2 = @intCast(sig_bytes[64]);

    // ── preimage + hash (BOLT#11: HRP || data-without-signature, 0-padded
    // to a byte boundary) ──
    const data_bytes = try bitpack.quintetsToBytesPadded(allocator, data[0..sig_start]);
    defer allocator.free(data_bytes);
    const preimage = try std.mem.concat(allocator, u8, &.{ raw.hrp, data_bytes });
    defer allocator.free(preimage);
    var hash: [32]u8 = undefined;
    Sha256.hash(preimage, &hash, .{});

    var verified_pubkey: [33]u8 = undefined;
    var verification: VerificationSource = undefined;
    if (node_id_field) |n_bytes| {
        if (!ecdsa.isLowS(sig_s)) return error.HighSNotAllowed;
        var sig_rs: [64]u8 = undefined;
        sig_rs[0..32].* = sig_r;
        sig_rs[32..64].* = sig_s;
        if (!k256.sign.ecdsaVerify(&n_bytes, preimage, sig_rs)) return error.InvalidSignature;
        verified_pubkey = n_bytes;
        verification = .declared_node_id;
    } else {
        const Q = try ecdsa.recoverPubkey(hash, sig_r, sig_s, recid);
        verified_pubkey = Q.toCompressedSec1();
        verification = .recovered;
    }

    return .{
        .network = network,
        .amount_msat = amount_msat,
        .timestamp = timestamp,
        .payment_hash = payment_hash.?,
        .payment_secret = payment_secret.?,
        .description = description,
        .description_hash = description_hash,
        .metadata = metadata,
        .expiry_seconds = expiry_seconds,
        .min_final_cltv_expiry = min_final_cltv_expiry,
        .node_id_field = node_id_field,
        .fallbacks = try fallbacks.toOwnedSlice(allocator),
        .route_hints = try route_hints.toOwnedSlice(allocator),
        .features = features,
        .signature = .{ .r = sig_r, .s = sig_s, .recid = recid },
        .verified_pubkey = verified_pubkey,
        .verification = verification,
    };
}

// ── encode ────────────────────────────────────────────────────────────────

pub const TaggedFieldOut = union(enum) {
    payment_hash: [32]u8,
    payment_secret: [32]u8,
    description: []const u8,
    description_hash: [32]u8,
    metadata: []const u8,
    node_id: [33]u8,
    expiry_seconds: u64,
    min_final_cltv_expiry: u64,
    fallback: struct { version: u5, program: []const u8 },
    route_hint: []const RouteHop,
    /// Big-endian feature vector (bit 0 = low bit of the last byte), emitted
    /// at the minimum `data_length` that covers its highest set bit. An
    /// all-zero vector omits the `9` field entirely, per BOLT#11's writer
    /// requirement. Leading zero bytes are ignored, not encoded.
    features: []const u8,
};

pub const EncodeParams = struct {
    network: Network,
    amount_msat: ?u64 = null,
    timestamp: u64,
    /// Emitted in exactly this order (BOLT#11 gives the writer free choice
    /// of tagged-field order; there is no canonical order to reconstruct).
    fields: []const TaggedFieldOut,
};

/// How `encode` gets its signature: either a ready-made one (the node signed
/// out of process) or the node's secp256k1 private key to sign with here.
///
/// **`private_key` points at caller-owned storage** (CONVENTIONS §2.1 Z2):
/// a pointer, so no copy of the key lands in `encode`'s frames or the
/// caller's (as a by-value `[32]u8` it was copied into every frame the union
/// passed through, where nothing wiped it — dead-stack sweep).
/// The caller must `std.crypto.secureZero` its own key storage once the
/// invoice is encoded. Prefer the `signature` variant where the key never has
/// to cross this boundary at all.
pub const SignInput = union(enum) {
    signature: ecdsa.Signature,
    private_key: *const [32]u8,
};

fn appendBytesAsQuintets(allocator: Allocator, list: *std.ArrayList(u5), bytes: []const u8) !void {
    const q = try bitpack.bytesToQuintets(allocator, bytes);
    defer allocator.free(q);
    try list.appendSlice(allocator, q);
}

fn appendTaggedField(allocator: Allocator, data: *std.ArrayList(u5), f: TaggedFieldOut) !void {
    var value: std.ArrayList(u5) = .empty;
    defer value.deinit(allocator);
    var tag: u5 = undefined;

    switch (f) {
        .payment_hash => |h| {
            tag = TAG_PAYMENT_HASH;
            try appendBytesAsQuintets(allocator, &value, &h);
        },
        .payment_secret => |h| {
            tag = TAG_PAYMENT_SECRET;
            try appendBytesAsQuintets(allocator, &value, &h);
        },
        .description => |s| {
            tag = TAG_DESCRIPTION;
            try appendBytesAsQuintets(allocator, &value, s);
        },
        .description_hash => |h| {
            tag = TAG_DESCRIPTION_HASH;
            try appendBytesAsQuintets(allocator, &value, &h);
        },
        .metadata => |s| {
            tag = TAG_METADATA;
            try appendBytesAsQuintets(allocator, &value, s);
        },
        .node_id => |p| {
            tag = TAG_NODE_ID;
            try appendBytesAsQuintets(allocator, &value, &p);
        },
        .expiry_seconds => |v| {
            tag = TAG_EXPIRY;
            var buf: [13]u5 = undefined;
            try value.appendSlice(allocator, bitpack.uintToQuintets(v, &buf));
        },
        .min_final_cltv_expiry => |v| {
            tag = TAG_MIN_FINAL_CLTV;
            var buf: [13]u5 = undefined;
            try value.appendSlice(allocator, bitpack.uintToQuintets(v, &buf));
        },
        .fallback => |fb| {
            tag = TAG_FALLBACK;
            try value.append(allocator, fb.version);
            try appendBytesAsQuintets(allocator, &value, fb.program);
        },
        .route_hint => |hops| {
            tag = TAG_ROUTING_INFO;
            var bytes: std.ArrayList(u8) = .empty;
            defer bytes.deinit(allocator);
            for (hops) |h| {
                try bytes.appendSlice(allocator, &h.pubkey);
                var b8: [8]u8 = undefined;
                std.mem.writeInt(u64, &b8, h.short_channel_id, .big);
                try bytes.appendSlice(allocator, &b8);
                var b4a: [4]u8 = undefined;
                std.mem.writeInt(u32, &b4a, h.fee_base_msat, .big);
                try bytes.appendSlice(allocator, &b4a);
                var b4b: [4]u8 = undefined;
                std.mem.writeInt(u32, &b4b, h.fee_proportional_millionths, .big);
                try bytes.appendSlice(allocator, &b4b);
                var b2: [2]u8 = undefined;
                std.mem.writeInt(u16, &b2, h.cltv_expiry_delta, .big);
                try bytes.appendSlice(allocator, &b2);
            }
            try appendBytesAsQuintets(allocator, &value, bytes.items);
        },
        .features => |s| {
            tag = TAG_FEATURES;
            const q = try bitpack.featureBytesToQuintets(allocator, s);
            defer allocator.free(q);
            // BOLT#11 writer: "if `9` contains non-zero bits: MUST use the
            // minimum `data_length` possible ... otherwise: MUST omit the `9`
            // field altogether." An all-zero vector encodes to zero quintets,
            // which is exactly that omission case.
            if (q.len == 0) return;
            try value.appendSlice(allocator, q);
        },
    }

    if (value.items.len > 1023) return error.TaggedFieldTooLong; // data_length is 10 bits
    try data.append(allocator, tag);
    try data.append(allocator, @intCast((value.items.len >> 5) & 0x1f));
    try data.append(allocator, @intCast(value.items.len & 0x1f));
    try data.appendSlice(allocator, value.items);
}

/// Encode + sign a BOLT#11 payment request. `sign_input` is either a
/// caller-supplied signature (the module never needs to hold a private
/// key) or a raw private key to sign with directly (RFC 6979 deterministic
/// nonce — see `ecdsa_recover.zig`). Returns an owned, freshly bech32
/// (no length cap) - encoded invoice string.
pub fn encode(allocator: Allocator, params: EncodeParams, sign_input: SignInput) ![]u8 {
    return burn.run(burn.encode_burn, @typeInfo(@TypeOf(encodeBody)).@"fn".return_type.?, encodeBody, .{ allocator, params, sign_input });
}

fn encodeBody(allocator: Allocator, params: EncodeParams, sign_input: SignInput) ![]u8 {
    // The timestamp field is 35 bits wide: a larger value used to be written as `timestamp mod 2^35`
    // (a signed invoice carrying a different time), e.g. for a clock in milliseconds.
    if (params.timestamp > (1 << 35) - 1) return error.TimestampTooLarge;
    var amt_buf: [32]u8 = undefined;
    const amt_str: []const u8 = if (params.amount_msat) |m| formatAmount(m, &amt_buf) else "";
    const hrp = try allocator.print("ln{s}{s}", .{ networkPrefix(params.network), amt_str });
    defer allocator.free(hrp);

    var data: std.ArrayList(u5) = .empty;
    defer data.deinit(allocator);

    // timestamp: fixed-width 7 quintets (35 bits), NOT minimally encoded --
    // unlike x/c it has no variable-length data_length header.
    {
        var v = params.timestamp;
        var tmp: [7]u5 = undefined;
        var i: usize = 7;
        while (i > 0) {
            i -= 1;
            tmp[i] = @intCast(v & 0x1f);
            v >>= 5;
        }
        try data.appendSlice(allocator, &tmp);
    }

    for (params.fields) |f| try appendTaggedField(allocator, &data, f);

    const data_bytes = try bitpack.quintetsToBytesPadded(allocator, data.items);
    defer allocator.free(data_bytes);
    const preimage = try std.mem.concat(allocator, u8, &.{ hrp, data_bytes });
    defer allocator.free(preimage);
    var hash: [32]u8 = undefined;
    Sha256.hash(preimage, &hash, .{});

    const sig: ecdsa.Signature = switch (sign_input) {
        .signature => |s| s,
        .private_key => |pk| try ecdsa.sign(pk, hash),
    };

    var sig_bytes: [65]u8 = undefined;
    sig_bytes[0..32].* = sig.r;
    sig_bytes[32..64].* = sig.s;
    sig_bytes[64] = sig.recid;
    const sig_quintets = try bitpack.bytesToQuintets(allocator, &sig_bytes);
    defer allocator.free(sig_quintets);
    std.debug.assert(sig_quintets.len == 104);
    try data.appendSlice(allocator, sig_quintets);

    return bech32raw.encode(allocator, hrp, data.items);
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;
const testkit = @import("testkit");

// BOLT#11's own worked examples are all signed with this private key, node
// ID `03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad`.
const spec_privkey = hexToBytes(32, "e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734");
const spec_node_id = hexToBytes(33, "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad");

// BOLT#11's first worked example ("Please make a donation of any amount ..."),
// driven in BOTH directions below: decoded field-by-field, and rebuilt
// byte-exact by `encode`.
const donation_invoice = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";

test "BOLT#11 vector: donation invoice, no 'n' field -- recovers the spec's own node ID" {
    const allocator = testing.allocator;
    const invoice = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";

    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);

    try testing.expectEqual(Network.mainnet, inv.network);
    try testing.expectEqual(@as(?u64, null), inv.amount_msat);
    try testing.expectEqual(@as(u64, 1496314658), inv.timestamp);
    try testing.expectEqualSlices(u8, &hexToBytes(32, "0001020304050607080900010203040506070809000102030405060708090102"), &inv.payment_hash);
    try testing.expectEqualSlices(u8, &hexToBytes(32, "1111111111111111111111111111111111111111111111111111111111111111"), &inv.payment_secret);
    try testing.expectEqualStrings("Please consider supporting this project", inv.description.?);
    try testing.expectEqual(@as(?[32]u8, null), inv.description_hash);
    // The spec's breakdown prints the `9` field as `sgq` = `b100000100000000`
    // -- 15 bits, feature bits 14 and 8 set. Big-endian that is 0x4100. (The
    // byte-string decoder used to report this as the single byte 0x82, i.e.
    // bits 7 and 1: every feature bit shifted down by the field's 7 slack
    // bits, which for `9` sit at the front, not the back.)
    try testing.expectEqualSlices(u8, &.{ 0x41, 0x00 }, inv.features.?);
    try testing.expectEqual(VerificationSource.recovered, inv.verification);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv.verified_pubkey);

    // The signature's own recovery id / r / s match the spec's documented
    // breakdown byte-exact.
    try testing.expectEqualSlices(u8, &hexToBytes(32, "8d3ce9e28357337f62da0162d9454df827f83cfe499aeb1c1db349d4d8112742"), &inv.signature.r);
    try testing.expectEqual(@as(u2, 1), inv.signature.recid);
}

test "BOLT#11 vector: high-S variant -- same r, s = n-s_donation, decodes without error" {
    // BOLT#11's own "Public-key recovery with high-S signature" example: same
    // `r` as the donation invoice, `s` negated mod the group order (verified
    // independently below), same transmitted recid (1). Cross-checked outside
    // this module with Python's `cryptography` library: BOTH (r, s_donation)
    // and (r, s_high) verify as genuine signatures by the spec's node key
    // under SHA256(preimage) -- s_high is a real "other" valid signature, not
    // a garbage/corrupted one. But `s_high = n - s_donation` implies the
    // *other* nonce `k' = n-k` was used, whose `R' = -R` has the OPPOSITE y
    // parity from the donation signature's `R` -- so recovering it correctly
    // needs recid 0, not the transmitted 1. The spec's own worked example
    // ships recid 1 for both, which is why decoding this exact invoice with
    // the module's (spec-compliant: trust the transmitted recid) recovery
    // does NOT reproduce the node ID -- documented, not silently "fixed" by
    // guessing recid, since guessing would mean *any* recid always "succeeds"
    // and defeats the module's actual security property (see the module doc
    // comment / the "tampered invoice" test below).
    const allocator = testing.allocator;
    const invoice = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap2r09nt4ndd0unm3z9u5t48y6ucv4r5sg7lk98c77ctvjczkspk5qprc90gx";

    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);

    try testing.expectEqual(VerificationSource.recovered, inv.verification);
    try testing.expect(!ecdsa.isLowS(inv.signature.s)); // this is the documented high-S example
    try testing.expectEqualSlices(u8, &hexToBytes(32, "8d3ce9e28357337f62da0162d9454df827f83cfe499aeb1c1db349d4d8112742"), &inv.signature.r);
    try testing.expectEqual(@as(u2, 1), inv.signature.recid); // the vector's transmitted recid

    // Proves the recovery ALGORITHM (not the vector's own recid choice) is
    // correct: with the mathematically-consistent recid (0, per the parity
    // argument above), recovery over this exact (hash, r, s) reproduces the
    // spec's own node ID byte-exact.
    const hash = hexToBytes(32, "6daf4d488be41ce7cbb487cab1ef2975e5efcea879b20d421f0ef86b07cbb987");
    const Q = try ecdsa.recoverPubkey(hash, inv.signature.r, inv.signature.s, 0);
    try testing.expectEqualSlices(u8, &spec_node_id, &Q.toCompressedSec1());
}

test "BOLT#11 vector: $3 coffee -- amount(2500u)/expiry/description decode exactly" {
    const allocator = testing.allocator;
    const invoice = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";

    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);

    try testing.expectEqual(@as(?u64, 250_000_000), inv.amount_msat); // 2500 micro-BTC
    try testing.expectEqual(@as(u64, 60), inv.expiry_seconds);
    try testing.expectEqualStrings("1 cup coffee", inv.description.?);
    try testing.expectEqual(VerificationSource.recovered, inv.verification);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv.verified_pubkey);
}

test "BOLT#11 vector: sub-millisatoshi pico amount (9678785340p -> 967878534 msat) + route hint" {
    const allocator = testing.allocator;
    const invoice = "lnbc9678785340p1pwmna7lpp5gc3xfm08u9qy06djf8dfflhugl6p7lgza6dsjxq454gxhj9t7a0sd8dgfkx7cmtwd68yetpd5s9xar0wfjn5gpc8qhrsdfq24f5ggrxdaezqsnvda3kkum5wfjkzmfqf3jkgem9wgsyuctwdus9xgrcyqcjcgpzgfskx6eqf9hzqnteypzxz7fzypfhg6trddjhygrcyqezcgpzfysywmm5ypxxjemgw3hxjmn8yptk7untd9hxwg3q2d6xjcmtv4ezq7pqxgsxzmnyyqcjqmt0wfjjq6t5v4khxsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsxqyjw5qcqp2rzjq0gxwkzc8w6323m55m4jyxcjwmy7stt9hwkwe2qxmy8zpsgg7jcuwz87fcqqeuqqqyqqqqlgqqqqn3qq9q9qrsgqrvgkpnmps664wgkp43l22qsgdw4ve24aca4nymnxddlnp8vh9v2sdxlu5ywdxefsfvm0fq3sesf08uf6q9a2ke0hc9j6z6wlxg5z5kqpu2v9wz";

    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);

    try testing.expectEqual(@as(?u64, 967_878_534), inv.amount_msat);
    try testing.expectEqual(@as(u64, 604_800), inv.expiry_seconds);
    try testing.expectEqual(@as(u64, 10), inv.min_final_cltv_expiry);
    try testing.expectEqualSlices(u8, &hexToBytes(32, "462264ede7e14047e9b249da94fefc47f41f7d02ee9b091815a5506bc8abf75f"), &inv.payment_hash);

    try testing.expectEqual(@as(usize, 1), inv.route_hints.len);
    try testing.expectEqual(@as(usize, 1), inv.route_hints[0].hops.len);
    const hop = inv.route_hints[0].hops[0];
    try testing.expectEqualSlices(u8, &hexToBytes(33, "03d06758583bb5154774a6eb221b1276c9e82d65bbaceca806d90e20c108f4b1c7"), &hop.pubkey);
    try testing.expectEqual(@as(u32, 1000), hop.fee_base_msat);
    try testing.expectEqual(@as(u32, 2500), hop.fee_proportional_millionths);
    try testing.expectEqual(@as(u16, 40), hop.cltv_expiry_delta);
    // short_channel_id 589390x3312x1 packed as block<<40 | tx<<16 | output.
    try testing.expectEqual(@as(u64, (589390 << 40) | (3312 << 16) | 1), hop.short_channel_id);

    try testing.expectEqual(VerificationSource.recovered, inv.verification);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv.verified_pubkey);
}

test "BOLT#11 vector: $24 with 'h' description-hash field decodes and matches the documented SHA256" {
    const allocator = testing.allocator;
    const invoice = "lnbc20m1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqhp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqs9qrsgq7ea976txfraylvgzuxs8kgcw23ezlrszfnh8r6qtfpr6cxga50aj6txm9rxrydzd06dfeawfk6swupvz4erwnyutnjq7x39ymw6j38gp7ynn44";

    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);

    try testing.expectEqual(@as(?u64, 2_000_000_000), inv.amount_msat); // 20 milli-BTC
    try testing.expectEqual(@as(?[]u8, null), inv.description);
    try testing.expectEqualSlices(u8, &hexToBytes(32, "3925b6f67e2c340036ed12093dd44e0368df1b6ea26c53dbe4811f58fd5db8c1"), &inv.description_hash.?);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv.verified_pubkey);
}

test "BOLT#11 vector: same-but-uppercase decodes identically (case-insensitive bech32)" {
    const allocator = testing.allocator;
    const invoice = "LNBC25M1PVJLUEZPP5QQQSYQCYQ5RQWZQFQQQSYQCYQ5RQWZQFQQQSYQCYQ5RQWZQFQYPQDQ5VDHKVEN9V5SXYETPDEESSP5ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYGS9Q5SQQQQQQQQQQQQQQQQSGQ2A25DXL5HRNTDTN6ZVYDT7D66HYZSYHQS4WDYNAVYS42XGL6SGX9C4G7ME86A27T07MDTFRY458RTJR0V92CNMSWPSJSCGT2VCSE3SGPZ3UAPA";
    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);
    try testing.expectEqualStrings("coffee beans", inv.description.?);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv.verified_pubkey);
}

test "BOLT#11 vector: duplicate/unknown fields after the first are ignored" {
    const allocator = testing.allocator;
    const invoice = "lnbc25m1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5vdhkven9v5sxyetpdeessp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9q5sqqqqqqqqqqqqqqqqsgq2qrqqqfppnqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqppnqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpp4qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhpnqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhp4qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqspnqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsp4qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnp5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnpkqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqz599y53s3ujmcfjp5xrdap68qxymkqphwsexhmhr8wdz5usdzkzrse33chw6dlp3jhuhge9ley7j2ayx36kawe7kmgg8sv5ugdyusdcqzn8z9x";

    var inv = try decode(allocator, invoice);
    defer inv.deinit(allocator);

    // The FIRST 'd' field ("coffee beans") wins; the later duplicate 'p'/
    // 'h'/'s'/'n' fields (some with deliberately wrong fixed lengths) and
    // the unknown type-2 field are all silently discarded, not fatal.
    try testing.expectEqualStrings("coffee beans", inv.description.?);
    try testing.expectEqual(@as(usize, 1), inv.fallbacks.len); // the one real 'f' (type 19, unknown version)
    try testing.expectEqual(@as(u5, 19), inv.fallbacks[0].version);
    try testing.expectEqual(@as(?[33]u8, null), inv.node_id_field); // both 'n' occurrences had wrong length, both duplicates of "unset"
}

test "hostile: bad bech32 checksum is rejected" {
    const allocator = testing.allocator;
    const invoice = "lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpquwpc4curk03c9wlrswe78q4eyqc7d8d0xqzpuyk0sg5g70me25alkluzd2x62aysf2pyy8edtjeevuv4p2d5p76r4zkmneet7uvyakky2zr4cusd45tftc9c5fh0nnqpnl2jfll544esqchsrnt";
    try testing.expectError(error.InvalidChecksum, decode(allocator, invoice));
}

test "hostile: malformed bech32 (no separator) is rejected" {
    const allocator = testing.allocator;
    const invoice = "pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpquwpc4curk03c9wlrswe78q4eyqc7d8d0xqzpuyk0sg5g70me25alkluzd2x62aysf2pyy8edtjeevuv4p2d5p76r4zkmneet7uvyakky2zr4cusd45tftc9c5fh0nnqpnl2jfll544esqchsrny";
    try testing.expectError(error.NoSeparator, decode(allocator, invoice));
}

test "hostile: mixed-case bech32 is rejected" {
    const allocator = testing.allocator;
    const invoice = "LNBC2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpquwpc4curk03c9wlrswe78q4eyqc7d8d0xqzpuyk0sg5g70me25alkluzd2x62aysf2pyy8edtjeevuv4p2d5p76r4zkmneet7uvyakky2zr4cusd45tftc9c5fh0nnqpnl2jfll544esqchsrny";
    try testing.expectError(error.MixedCase, decode(allocator, invoice));
}

test "hostile: unrecoverable signature (no 'n' field, corrupted r) is rejected -- the security core" {
    // BOLT#11's own "Signature is not recoverable" invalid-invoice vector:
    // `r` (with the recid's x-overflow bit set) resolves to an x-coordinate
    // >= the field prime, so it cannot even be lifted to a curve point --
    // `ecdsa_recover.recoverPubkey` rejects it as `error.InvalidScalar`
    // before ever reaching a curve operation. This is the security property
    // the module exists for: a bad/tampered signature does NOT silently
    // recover a plausible-looking pubkey, it fails closed.
    const allocator = testing.allocator;
    const invoice = "lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpusp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9qrsgqwgt7mcn5yqw3yx0w94pswkpq6j9uh6xfqqqtsk4tnarugeektd4hg5975x9am52rz4qskukxdmjemg92vvqz8nvmsye63r5ykel43pgz7zq0g2";
    try testing.expectError(error.InvalidScalar, decode(allocator, invoice));
}

test "hostile: invalid multiplier char is rejected" {
    const allocator = testing.allocator;
    const invoice = "lnbc2500x1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpusp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9qrsgqrrzc4cvfue4zp3hggxp47ag7xnrlr8vgcmkjxk3j5jqethnumgkpqp23z9jclu3v0a7e0aruz366e9wqdykw6dxhdzcjjhldxq0w6wgqcnu43j";
    // 'x' isn't a recognized multiplier char, so it's parsed as (rejected)
    // part of the amount digit string itself -- "amount contains a
    // non-digit" (BOLT#11 reader requirement), same underlying spec clause.
    try testing.expectError(error.InvalidAmountDigits, decode(allocator, invoice));
}

test "hostile: sub-millisatoshi precision ('p' multiplier, non-zero last decimal) is rejected" {
    const allocator = testing.allocator;
    const invoice = "lnbc2500000001p1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpusp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9qrsgq0lzc236j96a95uv0m3umg28gclm5lqxtqqwk32uuk4k6673k6n5kfvx3d2h8s295fad45fdhmusm8sjudfhlf6dcsxmfvkeywmjdkxcp99202x";
    try testing.expectError(error.SubMilliSatoshiPrecision, decode(allocator, invoice));
}

test "hostile: missing required 's' (payment_secret) field is rejected" {
    const allocator = testing.allocator;
    const invoice = "lnbc20m1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqhp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqs9qrsgq7ea976txfraylvgzuxs8kgcw23ezlrszfnh8r6qtfpr6cxga50aj6txm9rxrydzd06dfeawfk6swupvz4erwnyutnjq7x39ymw6j38gp49qdkj";
    try testing.expectError(error.MissingPaymentSecret, decode(allocator, invoice));
}

test "hostile: too-short invoice (not enough quintets for timestamp+signature) is rejected" {
    const allocator = testing.allocator;
    const invoice = "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6na6hlh";
    try testing.expectError(error.InvoiceTooShort, decode(allocator, invoice));
}

test "hostile: 'n' field present + high-S signature is rejected (low-S required when node ID is declared)" {
    const allocator = testing.allocator;
    const invoice = "lnbc25m1p70xwfzpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaqnp4q0n326hr8v9zprg8gsvezcch06gfaqqhde2aj730yg0durunfhv66sp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9qrsgqsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsp5cfzp9ugllvk03rltd6hvndxj26ux6gcxc5azyxk060rj9tzghct5zvjlps76gx8wpq5yuu79688k8gnm2c0al6v608s96l0xzrrlqqwnzxmu";
    try testing.expectError(error.HighSNotAllowed, decode(allocator, invoice));
}

test "encode -> decode round-trip: fields survive re-parsing, node ID recovered matches signer" {
    const allocator = testing.allocator;
    var privkey: [32]u8 = undefined;
    @memset(&privkey, 0x11);
    const pub_point = try k256.Secp256k1.combMulBase(privkey, .big);
    const pub_compressed = pub_point.toCompressedSec1();

    const payment_hash: [32]u8 = hexToBytes(32, "0001020304050607080900010203040506070809000102030405060708090102");
    const payment_secret: [32]u8 = hexToBytes(32, "1111111111111111111111111111111111111111111111111111111111111111");
    const fields = [_]TaggedFieldOut{
        .{ .payment_hash = payment_hash },
        .{ .payment_secret = payment_secret },
        .{ .description = "round-trip test invoice" },
        .{ .expiry_seconds = 900 },
        .{ .min_final_cltv_expiry = 40 },
    };
    const params = EncodeParams{
        .network = .testnet,
        .amount_msat = 1_234_000,
        .timestamp = 1_700_000_000,
        .fields = &fields,
    };
    const str = try encode(allocator, params, .{ .private_key = &privkey });
    defer allocator.free(str);
    try testing.expect(std.mem.startsWith(u8, str, "lntb"));

    var inv = try decode(allocator, str);
    defer inv.deinit(allocator);
    try testing.expectEqual(Network.testnet, inv.network);
    try testing.expectEqual(@as(?u64, 1_234_000), inv.amount_msat);
    try testing.expectEqual(@as(u64, 1_700_000_000), inv.timestamp);
    try testing.expectEqualSlices(u8, &payment_hash, &inv.payment_hash);
    try testing.expectEqualSlices(u8, &payment_secret, &inv.payment_secret);
    try testing.expectEqualStrings("round-trip test invoice", inv.description.?);
    try testing.expectEqual(@as(u64, 900), inv.expiry_seconds);
    try testing.expectEqual(@as(u64, 40), inv.min_final_cltv_expiry);
    try testing.expectEqual(VerificationSource.recovered, inv.verification);
    try testing.expectEqualSlices(u8, &pub_compressed, &inv.verified_pubkey);
}

test "TEETH: an 'n' field naming a node that did NOT sign is refused" {
    // The module's own security core on the `declared_node_id` path, and
    // `error.InvalidSignature` appeared in no test body anywhere: deleting the
    // `ecdsaVerify` call outright left all 79 tests green. Without it, `decode`
    // returns `verification = .declared_node_id` with whatever pubkey the
    // invoice CLAIMED, and a wallet trusting `verified_pubkey` routes payment
    // to a node id an attacker merely wrote down.
    const allocator = testing.allocator;

    var signer_key: [32]u8 = undefined;
    @memset(&signer_key, 0x11);
    const signer_pub = (try k256.Secp256k1.combMulBase(signer_key, .big)).toCompressedSec1();

    // A different key, whose public key the invoice will name in its `n` field.
    var impostor_key: [32]u8 = undefined;
    @memset(&impostor_key, 0x22);
    const impostor_pub = (try k256.Secp256k1.combMulBase(impostor_key, .big)).toCompressedSec1();
    try testing.expect(!std.mem.eql(u8, &signer_pub, &impostor_pub));

    const payment_hash: [32]u8 = hexToBytes(32, "0001020304050607080900010203040506070809000102030405060708090102");
    const payment_secret: [32]u8 = hexToBytes(32, "1111111111111111111111111111111111111111111111111111111111111111");

    // Honest control first: `n` naming the key that actually signs.
    {
        const fields = [_]TaggedFieldOut{
            .{ .payment_hash = payment_hash },
            .{ .payment_secret = payment_secret },
            .{ .description = "honest n-invoice" },
            .{ .node_id = signer_pub },
        };
        const str = try encode(allocator, .{
            .network = .testnet,
            .amount_msat = 1000,
            .timestamp = 1_700_000_000,
            .fields = &fields,
        }, .{ .private_key = &signer_key });
        defer allocator.free(str);
        var inv = try decode(allocator, str);
        defer inv.deinit(allocator);
        try testing.expectEqual(VerificationSource.declared_node_id, inv.verification);
        try testing.expectEqualSlices(u8, &signer_pub, &inv.verified_pubkey);
    }

    // The forgery: identical shape, but `n` names the impostor while the
    // signature is still the signer's. Everything else about the invoice is
    // well formed — bech32 checksum, field lengths, low-S — so the ECDSA
    // verification is the ONLY check that can reject it.
    {
        const fields = [_]TaggedFieldOut{
            .{ .payment_hash = payment_hash },
            .{ .payment_secret = payment_secret },
            .{ .description = "honest n-invoice" },
            .{ .node_id = impostor_pub },
        };
        const str = try encode(allocator, .{
            .network = .testnet,
            .amount_msat = 1000,
            .timestamp = 1_700_000_000,
            .fields = &fields,
        }, .{ .private_key = &signer_key });
        defer allocator.free(str);
        try testing.expectError(error.InvalidSignature, decode(allocator, str));
    }
}

test "TEETH: the network prefix is not guessed — an unknown one is refused, not defaulted to mainnet" {
    // `UnknownPrefix` and `UnknownNetwork` were both deletable with the suite
    // green, and the second is a fund-loss shape: silently reading a testnet or
    // regtest invoice as mainnet.
    const allocator = testing.allocator;
    const mainnet = "lnbc25m1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5vdhkven9v5sxyetpdeessp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9q5sqqqqqqqqqqqqqqqqsgq2a25dxl5hrntdtn6zvydt7d66hyzsyhqs4wdynavys42xgl6sgx9c4g7me86a27t07mdtfry458rtjr0v92cnmswpsjscgt2vcse3sgpz3uapa";

    // The genuine vector decodes as mainnet — the control.
    {
        var inv = try decode(allocator, mainnet);
        defer inv.deinit(allocator);
        try testing.expectEqual(Network.mainnet, inv.network);
    }
    // Re-spelling the HRP of a real invoice breaks its bech32 checksum, which
    // fails first — so the prefix and network tables are driven with freshly
    // ENCODED invoices instead, where the checksum is correct by construction
    // and the HRP is the only thing wrong.
    var privkey: [32]u8 = undefined;
    @memset(&privkey, 0x44);
    const payment_hash: [32]u8 = hexToBytes(32, "0001020304050607080900010203040506070809000102030405060708090102");
    const payment_secret: [32]u8 = hexToBytes(32, "1111111111111111111111111111111111111111111111111111111111111111");
    const fields = [_]TaggedFieldOut{
        .{ .payment_hash = payment_hash },
        .{ .payment_secret = payment_secret },
        .{ .description = "prefix test" },
    };
    const testnet_str = try encode(allocator, .{
        .network = .testnet,
        .amount_msat = 1000,
        .timestamp = 1_700_000_000,
        .fields = &fields,
    }, .{ .private_key = &privkey });
    defer allocator.free(testnet_str);

    // Control: it decodes, and as TESTNET — not as mainnet.
    {
        var inv = try decode(allocator, testnet_str);
        defer inv.deinit(allocator);
        try testing.expectEqual(Network.testnet, inv.network);
        try testing.expect(inv.network != .mainnet);
    }

    // Now re-checksum the same data part under two broken HRPs. `bech32_raw`
    // is this module's own encoder, so both strings are structurally valid
    // bech32 and the ONLY thing wrong is the human-readable part.
    const sep = std.mem.findScalarLast(u8, testnet_str, '1').?;
    const data_part = testnet_str[sep + 1 .. testnet_str.len - 6];
    for ([_]struct { hrp: []const u8, want: anyerror }{
        .{ .hrp = "xxtb1000n", .want = error.UnknownPrefix },
        .{ .hrp = "lnzz1000n", .want = error.UnknownNetwork },
    }) |c| {
        var quintets: std.ArrayList(u5) = .empty;
        defer quintets.deinit(allocator);
        for (data_part) |ch| {
            const idx = std.mem.findScalar(u8, bech32raw.charset, ch).?;
            try quintets.append(allocator, @intCast(idx));
        }
        const s2 = try bech32raw.encode(allocator, c.hrp, quintets.items);
        defer allocator.free(s2);
        try testing.expectError(c.want, decode(allocator, s2));
    }
}

test "TEETH: a u64 expiry survives the round trip — encode cannot emit what decode refuses" {
    // `quintetsToUint` capped at 12 quintets (60 bits) on the strength of a
    // comment about what BOLT#11 fields "are", while `uintToQuintets` writes up
    // to 13 and `EncodeParams.expiry_seconds` is a plain u64 with no bound. At
    // exactly 2^60 this module produced a well-formed, correctly signed invoice
    // that this module then refused to decode.
    const allocator = testing.allocator;
    var privkey: [32]u8 = undefined;
    @memset(&privkey, 0x33);

    const payment_hash: [32]u8 = hexToBytes(32, "0001020304050607080900010203040506070809000102030405060708090102");
    const payment_secret: [32]u8 = hexToBytes(32, "1111111111111111111111111111111111111111111111111111111111111111");

    for ([_]u64{ (1 << 60) - 1, 1 << 60, std.math.maxInt(u64) }) |expiry| {
        const fields = [_]TaggedFieldOut{
            .{ .payment_hash = payment_hash },
            .{ .payment_secret = payment_secret },
            .{ .description = "expiry round trip" },
            .{ .expiry_seconds = expiry },
        };
        const str = try encode(allocator, .{
            .network = .testnet,
            .amount_msat = 1000,
            .timestamp = 1_700_000_000,
            .fields = &fields,
        }, .{ .private_key = &privkey });
        defer allocator.free(str);
        var inv = decode(allocator, str) catch |e| {
            std.debug.print("encode emitted an expiry of {d} that decode refuses: {s}\n", .{ expiry, @errorName(e) });
            return e;
        };
        defer inv.deinit(allocator);
        try testing.expectEqual(expiry, inv.expiry_seconds);
    }
}

test "RFC6979 byte-exact re-derivation: signing the donation vector's own hash with its own privkey reproduces its exact r/s" {
    // The strongest possible encoder check: BOLT#11's own donation-invoice
    // hash (SHA256(hrp || data-without-signature), independently confirmed
    // to equal the spec's own documented "hex of SHA256 of the preimage")
    // signed with RFC6979 + the spec's own documented private key must
    // reproduce the EXACT (r, s) the spec's bech32 invoice carries -- not
    // merely "a valid signature", the literal same bytes, since RFC6979 is
    // deterministic. Isolates the signature from the serializer: this test
    // signs the spec's documented hash directly, while the KAT below drives
    // the whole encode pipeline to the same invoice string.
    //
    // (This comment used to claim the spec's `9` field carried "non-minimal
    // padding" that made a full-pipeline match impossible. That was wrong in
    // both halves: the spec's field is minimal, and it was this module's own
    // encoder that mis-sized it -- see the KAT below.)
    const hash = hexToBytes(32, "6daf4d488be41ce7cbb487cab1ef2975e5efcea879b20d421f0ef86b07cbb987");
    const sig = try ecdsa.sign(&spec_privkey, hash);
    try testing.expectEqualSlices(u8, &hexToBytes(32, "8d3ce9e28357337f62da0162d9454df827f83cfe499aeb1c1db349d4d8112742"), &sig.r);
    try testing.expectEqualSlices(u8, &hexToBytes(32, "5e434ca29929406c23bba1ae8ac6ca32880b38d4bf6ff874024cac34ba9625f1"), &sig.s);
    try testing.expectEqual(@as(u2, 1), sig.recid);

    // And recovering from that freshly-computed signature reproduces the
    // spec's own node ID -- signer and verifier agree end-to-end.
    const Q = try ecdsa.recoverPubkey(hash, sig.r, sig.s, sig.recid);
    try testing.expectEqualSlices(u8, &spec_node_id, &Q.toCompressedSec1());
}

test "BOLT#11 KAT: donation invoice ENCODE byte-exact against the spec's own lnbc1... string" {
    // THE external anchor for the serializer (wave-2 audit F4). Everything
    // else that touches `encode` ends in this module's own `decode`, which
    // proves encoder and decoder share a convention, not that the convention
    // is BOLT#11's. This builds the spec's first worked example from its
    // documented field values, signs with the spec's own documented private
    // key (RFC 6979 => deterministic, so the signature bytes are reproducible
    // too), and demands the literal string the spec prints.
    //
    // Field ORDER is taken from the spec's own breakdown (`s`, `p`, `d`, `9`),
    // which BOLT#11 leaves to the writer -- so it is an input here, not
    // something `encode` is being asked to reconstruct.
    const allocator = testing.allocator;
    const fields = [_]TaggedFieldOut{
        .{ .payment_secret = hexToBytes(32, "1111111111111111111111111111111111111111111111111111111111111111") },
        .{ .payment_hash = hexToBytes(32, "0001020304050607080900010203040506070809000102030405060708090102") },
        .{ .description = "Please consider supporting this project" },
        // The spec's breakdown prints this field's contents as the 15-bit
        // string `b100000100000000` -- feature bits 14 and 8 -- whose
        // big-endian byte form is 0x4100.
        .{ .features = &[_]u8{ 0x41, 0x00 } },
    };
    const str = try encode(allocator, .{
        .network = .mainnet,
        .amount_msat = null,
        .timestamp = 1496314658,
        .fields = &fields,
    }, .{ .private_key = &spec_privkey });
    defer allocator.free(str);

    try testing.expectEqualStrings(donation_invoice, str);
}

// ── fuzz: decode never panics on a user-pasted invoice string ────────────
//
// `decode` is the module's whole reason to exist: a BOLT#11 invoice is
// text a user copy-pastes from an untrusted counterparty/webpage straight
// into a wallet. Plain random bytes would die almost immediately on
// `bech32_raw.decode`'s checksum check (a 1-in-2^30 chance of passing by
// luck), testing nothing past it -- so this harness builds a
// checksum-VALID bech32 string via `bech32raw.encode` itself (real HRP
// grammar: "ln" + a real network prefix + an optional amount+multiplier;
// real data-part length, biased toward >= 7+104 quintets so the
// tagged-field loop at the heart of this file actually runs) and lets
// only the HRP shape, amount digits, and tagged-field quintets vary
// randomly. This is what actually drives the parser into
// `TruncatedTaggedField`/fixed-length-field/signature-recovery territory
// instead of bouncing off `InvalidChecksum` every time.
test "fuzz: decode never panics on arbitrary attacker-supplied invoice strings" {
    var corpus: InvoiceCorpus = .{};
    try testing.fuzz({}, fuzzDecodeSmith, .{ .corpus = try corpus.build(testing.allocator) });
}

test "hostile: an out-of-range recovery id (4) is a typed error, not an @intCast panic" {
    // The fuzz test above throws unstructured bytes at `decode` and almost
    // never survives bech32's own checksum, so it essentially never reaches
    // this far into the parse. Reaching it deliberately: take a real,
    // checksummed invoice, tamper only the signature's trailing recovery-id
    // byte to an out-of-range value (4; valid range is 0-3), and rebuild a
    // validly-checksummed invoice around it. `sig_bytes[64] > 3` must catch
    // this before `@intCast(sig_bytes[64])` to `u2` ever runs — that cast
    // panics on any value past 3, on a field that arrived over the wire in a
    // user-pasted string.
    const allocator = testing.allocator;
    const invoice = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";
    var raw = try bech32raw.decode(allocator, invoice);
    defer raw.deinit(allocator);

    const sig_start = raw.data.len - 104;
    const sig_bytes = try bitpack.quintetsToBytesStrict(allocator, raw.data[sig_start..]);
    defer allocator.free(sig_bytes);
    sig_bytes[64] = 4; // out-of-range recovery id

    const new_sig_quintets = try bitpack.bytesToQuintets(allocator, sig_bytes);
    defer allocator.free(new_sig_quintets);

    const new_data = try allocator.alloc(u5, raw.data.len);
    defer allocator.free(new_data);
    @memcpy(new_data[0..sig_start], raw.data[0..sig_start]);
    @memcpy(new_data[sig_start..], new_sig_quintets);

    const tampered = try bech32raw.encode(allocator, raw.hrp, new_data);
    defer allocator.free(tampered);

    try testing.expectError(error.InvalidRecoveryId, decode(allocator, tampered));
}

test "hostile: an amount digit run past u128 capacity is rejected before it can overflow the accumulator" {
    // 45 digits: past u128's ~39-digit capacity. The width cap
    // (digits.len > 20) must fire before `v = v * 10 + digit` ever risks
    // overflowing the u128 accumulator itself. A cap that is merely "large
    // enough that the amount would be rejected anyway" is not the same
    // property — a cap raised as far as, say, 30 digits would still be
    // caught later by `msat > maxInt(u64)`, so only an input this long
    // distinguishes "the cap fires early and cleanly" from "the accumulator
    // traps with an unchecked overflow panic".
    try testing.expectError(
        error.AmountTooLarge,
        parseAmountMsat("999999999999999999999999999999999999999999999m"),
    );
}

/// `testkit.fuzz.Cursor` over one corpus seed, which is what drives
/// `fuzzDecode`.
///
/// ⚠ Every choice here used to come from a scalar `Smith` draw, the FIRST of
/// them `valueRangeAtMost(u8, 0, net_prefixes.len - 1)` — `check-fuzz-reach`
/// classifies that R1. A scalar draw reads eight octets as a little-endian u64
/// and returns the range MINIMUM unless the whole word falls inside the range,
/// so on the one input an ordinary `zig build test-*` run gets EVERY choice
/// was its minimum: HRP `lnbc` with no amount, and a data part of length
/// **0** — one invoice, `InvoiceTooShort`, for ever. Reading the choices out
/// of ONE `smith.slice` fixes both halves: the draw is byte-first, and a seed
/// is a script rather than a list of u64 words.
const Script = @import("testkit").fuzz.Cursor;

const fuzz_net_prefixes = [_][]const u8{ "bc", "tb", "tbs", "bcrt" };

/// The body of `fuzzDecode`, factored out so the harness and the corpus guard
/// build the SAME invoice from the same octets. Returns the encoded invoice
/// string, allocated.
///
/// The layout the cursor reads is `netIdx, amountPresent, digitCount` then
/// that many `digit` octets, `multiplierPresent, multiplierIdx`, then
/// `dataLong, dataLen(2 octets)` and `dataLen` quintet octets. A short script
/// cycles.
fn buildInvoice(allocator: Allocator, script: []const u8) ![]u8 {
    var s = Script{ .bytes = script };

    var hrp_buf: [16]u8 = undefined;
    var hrp_len: usize = 0;
    const net = fuzz_net_prefixes[s.ranged(0, fuzz_net_prefixes.len - 1)];
    @memcpy(hrp_buf[0..2], "ln");
    hrp_len = 2;
    @memcpy(hrp_buf[hrp_len..][0..net.len], net);
    hrp_len += net.len;
    // ⚠ Every knob is read unconditionally, even the ones this shape will not
    // use, so a seed's octets always mean the same thing. A cursor whose
    // offsets depend on earlier choices is a script nobody can review.
    const amount_present = s.byte() & 1 != 0;
    const n_digits = s.ranged(0, 5);
    var digit_buf: [5]u8 = undefined;
    for (&digit_buf) |*d| d.* = "0123456789"[s.ranged(0, 9)];
    const mult_present = s.byte() & 1 != 0;
    const mult = "munp"[s.ranged(0, 3)];
    if (amount_present) {
        @memcpy(hrp_buf[hrp_len..][0..n_digits], digit_buf[0..n_digits]);
        hrp_len += n_digits;
        if (n_digits > 0 and mult_present) {
            hrp_buf[hrp_len] = mult;
            hrp_len += 1;
        }
    }

    // Data part: quintets, biased toward >= 7+104 (timestamp + signature) so
    // the tagged-field loop actually runs most of the time; occasionally
    // shorter, to exercise `InvoiceTooShort` too.
    //
    // ⛔ This was `[200]u5`, and 200 is below EVERY real invoice this module
    // owns. Measured over the BOLT#11 vectors in this file: the shortest is
    // 206 quintets (`lnbc2500u`, the "$3 coffee" vector's minimal form), the
    // donation invoice is 293, and the longest is 751. So no invoice this
    // module can decode could ever have been built by its own fuzz harness —
    // the same shape as `scl.fuzzScl`, whose 1024-octet buffer could not carry
    // the module's own 4065-octet reference document. 800 fits the longest.
    var data_buf: [800]u5 = undefined;
    const long = s.byte() & 1 != 0;
    const raw_len: usize = s.word() % (data_buf.len + 1);
    const data_len: usize = if (long) @max(raw_len, 111) else raw_len;
    for (data_buf[0..data_len]) |*q| q.* = @intCast(s.ranged(0, 31));

    return bech32raw.encode(allocator, hrp_buf[0..hrp_len], data_buf[0..data_len]);
}

/// Invoice scripts, in the format `Smith.slice` reads.
///
/// The octet layout `buildInvoice` reads is `netIdx, amountPresent,
/// digitCount, d0..d4, multPresent, multIdx, dataLong, dataLenHi, dataLenLo`,
/// then one octet per quintet.
///
/// ⭐ `spell` exists because a corpus of shape scripts alone scored **0
/// accepted** — measured, and a finding rather than a result. A BOLT#11
/// invoice ends in a 104-quintet signature over a preimage that includes the
/// HRP, so no quintet sequence anyone writes by hand is one `decode` will
/// take. `spell` therefore emits the script that reproduces a REAL invoice
/// this file already owns, quintet for quintet, so the harness reaches the
/// tagged-field walk and the signature recovery behind it rather than only the
/// refusals in front.
const InvoiceCorpus = struct {
    store: [8 * 1024]u8 = undefined,
    used: usize = 0,
    entries: [10][]const u8 = undefined,
    n: usize = 0,

    fn pushHex(self: *InvoiceCorpus, comptime h: []const u8) void {
        var script: [h.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&script, h) catch unreachable;
        self.push(&script);
    }

    fn push(self: *InvoiceCorpus, script: []const u8) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], script);
        self.entries[self.n] = head;
        self.used += head.len;
        self.n += 1;
    }

    /// Emit the script that makes `buildInvoice` reproduce `invoice`.
    fn spell(self: *InvoiceCorpus, allocator: Allocator, invoice: []const u8) !void {
        var raw = try bech32raw.decode(allocator, invoice);
        defer raw.deinit(allocator);
        var script: [16 + 800]u8 = undefined;
        var k: usize = 0;
        // The HRP: `ln` + the network prefix, no amount. Every invoice spelled
        // here is an `lnbc` one, which is `netIdx` 0.
        script[k] = 0; // netIdx
        script[k + 1] = 0; // amountPresent = false
        script[k + 2] = 0; // digitCount
        @memset(script[k + 3 ..][0..5], 0); // the five digit octets
        script[k + 8] = 0; // multPresent
        script[k + 9] = 0; // multIdx
        script[k + 10] = 0; // dataLong = false, so the length is used verbatim
        k += 11;
        std.mem.writeInt(u16, script[k..][0..2], @intCast(raw.data.len), .big);
        k += 2;
        for (raw.data) |q| {
            script[k] = @backingInt(@as(enum(u5) { _ }, @fromBackingInt(@intCast(q))));
            k += 1;
        }
        self.push(script[0..k]);
    }

    fn build(self: *InvoiceCorpus, allocator: Allocator) ![]const []const u8 {
        // BOLT#11's own worked example, spelled quintet for quintet. 293
        // quintets — one and a half times the buffer this harness used to have.
        try self.spell(allocator, donation_invoice);

        // lnbc, no amount, 111 quintets: the shortest data part that carries a
        // timestamp and a signature, so the tagged-field loop runs.
        self.pushHex("00" ++ "00" ++ "00" ++ "0000000000" ++ "00" ++ "00" ++ "01" ++ "0000" ++ (strRepeat("01", 32)));
        // lntb with a `2500u` amount and a long data part.
        self.pushHex("01" ++ "01" ++ "04" ++ "0205000000" ++ "01" ++ "01" ++ "01" ++ "00C8" ++ (strRepeat("07", 32)));
        // lntbs, amount digits but NO multiplier — the bare-satoshi HRP form.
        self.pushHex("02" ++ "01" ++ "03" ++ "0102030000" ++ "00" ++ "00" ++ "01" ++ "0080" ++ (strRepeat("1F", 32)));
        // lnbcrt, the longest HRP this harness can build, with a `p` multiplier.
        self.pushHex("03" ++ "01" ++ "05" ++ "0908070605" ++ "01" ++ "03" ++ "01" ++ "00C8" ++ (strRepeat("00", 32)));
        // A data part of exactly 110 quintets: one short of the timestamp +
        // signature floor, so `InvoiceTooShort` fires.
        self.pushHex("00" ++ "00" ++ "00" ++ "0000000000" ++ "00" ++ "00" ++ "00" ++ "006E" ++ (strRepeat("01", 32)));
        // A data part of 0: the shape the collapsed draw produced on every input.
        self.pushHex("00" ++ "00" ++ "00" ++ "0000000000" ++ "00" ++ "00" ++ "00" ++ "0000");
        // The full 800 quintets — the whole raised buffer, so the ceiling is
        // exercised rather than merely raised.
        self.pushHex("00" ++ "00" ++ "00" ++ "0000000000" ++ "00" ++ "00" ++ "01" ++ "0320" ++ (strRepeat("15", 32)));
        // A one-octet script, cycled: the degenerate case.
        self.pushHex("00");
        return self.entries[0..self.n];
    }
};

const fz = @import("fuzz_test.zig");
const InvMark = fz.Marker(enum { accepted, recovered, refused_structure, refused_signature });
const SignMark = fz.Marker(enum { genuine_accepted, declared_node, flipped_refused, tampered_refused, tampered_other_key, truncated_refused });

var corpus_cache: ?InvoiceCorpus = null;

fn corpusEntries() []const []const u8 {
    if (corpus_cache == null) {
        corpus_cache = .{};
        _ = corpus_cache.?.build(std.heap.page_allocator) catch unreachable; // global-alloc-ok: process-lifetime fuzz/test fixture cached across driver runs, outlives testing.allocator's per-test teardown
    }
    return corpus_cache.?.entries[0..corpus_cache.?.n];
}

test "fuzz driver: LNINVOICE_FUZZ (bolt11)" {
    try fz.fuzz_driver.run(fuzzDecode, .{ .prefix = "LNINVOICE_FUZZ", .name = "lninvoice-bolt11-decode" });
}

test "fuzz harness: bolt11, 500 seeds, reaches every outcome" {
    try InvMark.reach(fuzzDecode, "lninvoice-bolt11-decode", 500);
}

test "fuzz: a signed invoice decodes to its signer; damaged copies are refused" {
    try testing.fuzz({}, fuzzSignSmith, .{});
}

test "fuzz driver: LNINVOICE_FUZZ (bolt11 sign)" {
    // A run is a key derivation, a signature and several decodes (each a
    // public-key recovery): share the budget with the parser harnesses.
    try fz.fuzz_driver.run(fuzzSign, .{ .prefix = "LNINVOICE_FUZZ", .name = "lninvoice-bolt11-sign", .scale = 20 });
}

test "fuzz harness: bolt11 sign, 40 seeds, reaches every outcome" {
    try SignMark.reach(fuzzSign, "lninvoice-bolt11-sign", 40);
}

fn fuzzDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzDecode(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn fuzzSignSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzSign(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn fuzzDecode(comptime S: type, src: *S, allocator: Allocator) anyerror!void {
    // ⚠ One `slice`, then the octets say what happens -- see `Script`. Under
    // the driver's `Rng`, half the scripts are a corpus entry (the spelled-out
    // BOLT#11 donation invoice among them) with 0-3 octets damaged.
    var script: [1024]u8 = undefined;
    const n: usize = if (S == fz.fuzz_driver.Rng) fz.drawInput(S, src, &script, corpusEntries()) else src.slice(&script);
    const invoice = buildInvoice(allocator, script[0..n]) catch return;
    defer allocator.free(invoice);

    var inv = decode(allocator, invoice) catch |e| {
        switch (e) {
            error.InvalidSignature, error.InvalidRecoveryId, error.HighSNotAllowed => InvMark.mark(.refused_signature),
            else => InvMark.mark(.refused_structure),
        }
        return;
    };
    defer inv.deinit(allocator);
    InvMark.mark(.accepted);
    switch (inv.verification) {
        .recovered => InvMark.mark(.recovered),
        .declared_node_id => {},
    }
}

/// The oracle the parser harness cannot be. A random key signs a random
/// invoice through this module's own `encode`; `decode` must accept it and
/// return the signer's key, the amount and the fields. Then three damaged
/// copies: one replaced character after the separator (bech32 detects every
/// single-symbol error) and a truncation are refused; and a quintet of the
/// SIGNED region replaced, with the checksum recomputed so the string stays
/// well formed, is refused or -- when no node id is declared and it is
/// accepted -- recovers a DIFFERENT key (the signature no longer vouches for
/// the signer).
fn fuzzSign(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var privkey: [32]u8 = undefined;
    src.bytes(&privkey);
    const pub_point = k256.Secp256k1.combMulBase(privkey, .big) catch return;
    const signer = pub_point.toCompressedSec1();

    var payment_hash: [32]u8 = undefined;
    var payment_secret: [32]u8 = undefined;
    src.bytes(&payment_hash);
    src.bytes(&payment_secret);
    var desc: [40]u8 = undefined;
    const desc_len = src.valueRangeAtMost(u8, 1, desc.len);
    for (desc[0..desc_len]) |*c| c.* = src.valueRangeAtMost(u8, 'a', 'z');
    var fields: [6]TaggedFieldOut = undefined;
    var nf: usize = 0;
    fields[nf] = .{ .payment_hash = payment_hash };
    nf += 1;
    fields[nf] = .{ .payment_secret = payment_secret };
    nf += 1;
    fields[nf] = .{ .description = desc[0..desc_len] };
    nf += 1;
    const declare = src.valueRangeAtMost(u8, 0, 3) == 0;
    if (declare) {
        fields[nf] = .{ .node_id = signer };
        nf += 1;
    }
    const expiry = src.valueRangeAtMost(u16, 1, 60000);
    if (src.value(bool)) {
        fields[nf] = .{ .expiry_seconds = expiry };
        nf += 1;
    }
    const amount: ?u64 = if (src.value(bool)) @as(u64, src.value(u32)) * 1000 else null;
    const params: EncodeParams = .{
        .network = src.value(Network),
        .amount_msat = amount,
        .timestamp = src.value(u32),
        .fields = fields[0..nf],
    };
    const str = encode(gpa, params, .{ .private_key = &privkey }) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return,
    };
    defer gpa.free(str);

    var inv = decode(gpa, str) catch return error.GenuineInvoiceRefused;
    defer inv.deinit(gpa);
    if (!std.mem.eql(u8, &inv.verified_pubkey, &signer)) return error.SignerNotRecovered;
    if (inv.amount_msat != amount or !std.mem.eql(u8, &inv.payment_hash, &payment_hash)) return error.FieldsChanged;
    if (!std.mem.eql(u8, inv.description.?, desc[0..desc_len])) return error.DescriptionChanged;
    if (declare and inv.verification != .declared_node_id) return error.DeclaredNodeNotUsed;
    SignMark.mark(.genuine_accepted);
    if (declare) SignMark.mark(.declared_node);

    // One replaced character after the separator.
    const sep = std.mem.findScalarLast(u8, str, '1').?;
    const copy = try gpa.dupe(u8, str);
    defer gpa.free(copy);
    const at = sep + 1 + src.index(str.len - sep - 1);
    const cur = std.mem.findScalar(u8, bech32raw.charset, copy[at]).?;
    copy[at] = bech32raw.charset[(cur + 1 + src.index(bech32raw.charset.len - 1)) % bech32raw.charset.len];
    if (decode(gpa, copy)) |d| {
        var dd = d;
        dd.deinit(gpa);
        return error.FlippedInvoiceAccepted;
    } else |_| {}
    SignMark.mark(.flipped_refused);

    // A truncation.
    if (decode(gpa, str[0..src.index(str.len)])) |d| {
        var dd = d;
        dd.deinit(gpa);
        return error.TruncatedInvoiceAccepted;
    } else |_| {}
    SignMark.mark(.truncated_refused);

    // A quintet of the signed region replaced, checksum recomputed.
    var raw = try bech32raw.decode(gpa, str);
    defer raw.deinit(gpa);
    const signed_len = raw.data.len - 104;
    const q = src.index(signed_len);
    raw.data[q] = @intCast((@as(u8, raw.data[q]) + 1 + src.index(31)) % 32);
    const forged = try bech32raw.encode(gpa, raw.hrp, raw.data);
    defer gpa.free(forged);
    if (decode(gpa, forged)) |d| {
        var dd = d;
        defer dd.deinit(gpa);
        if (std.mem.eql(u8, &dd.verified_pubkey, &signer)) return error.TamperedInvoiceStillVouchedBySigner;
        SignMark.mark(.tampered_other_key);
    } else |_| SignMark.mark(.tampered_refused);
}

test "corpus: every invoice script builds an invoice, and the data parts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets and through the SAME `buildInvoice`.
    //
    // `quintets` is the reach claim in the form that fits a harness whose seed
    // is a SCRIPT: what the collapse destroyed was the data-part LENGTH, and
    // an empty data part is `InvoiceTooShort` before a single tagged field is
    // read. `hrps` pins that the four HRP shapes are all reached, which the
    // first draw being the range minimum made impossible.
    const allocator = testing.allocator;
    var corpus: InvoiceCorpus = .{};
    const entries = try corpus.build(allocator);
    var quintets: usize = 0;
    var hrps: usize = 0;
    var decoded: usize = 0;
    var seen: [fuzz_net_prefixes.len]bool = @splat(false);
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [1024]u8 = undefined;
        const n: usize = smith.slice(&script);
        const invoice = try buildInvoice(allocator, script[0..n]);
        defer allocator.free(invoice);
        var raw = try bech32raw.decode(allocator, invoice);
        defer raw.deinit(allocator);
        quintets += raw.data.len;
        for (fuzz_net_prefixes, 0..) |pfx, i| {
            if (std.mem.startsWith(u8, raw.hrp, "ln") and
                std.mem.startsWith(u8, raw.hrp[2..], pfx) and !seen[i])
            {
                seen[i] = true;
                hrps += 1;
            }
        }
        var inv = decode(allocator, invoice) catch continue;
        defer inv.deinit(allocator);
        decoded += 1;
    }
    try testing.expectEqual(@as(usize, 1842), quintets);
    try testing.expectEqual(@as(usize, 4), hrps);
    // 1: BOLT#11's donation invoice, spelled quintet for quintet. It is the
    // only accepted seed and it has to be — an invoice ends in a 104-quintet
    // signature over a preimage that includes the HRP, so no hand-written
    // quintet sequence is one `decode` will take. A corpus without it scores
    // 0 accepted, which is what the first draft of this one did.
    try testing.expectEqual(@as(usize, 1), decoded);

    // The "before" measurement, executable: the empty script is exactly what
    // the collapsed harness ran — HRP `lnbc` with no amount, and a data part
    // of zero quintets.
    const zero = try buildInvoice(allocator, &.{});
    defer allocator.free(zero);
    var zero_raw = try bech32raw.decode(allocator, zero);
    defer zero_raw.deinit(allocator);
    try testing.expectEqualStrings("lnbc", zero_raw.hrp);
    try testing.expectEqual(@as(usize, 0), zero_raw.data.len);
}

// ── external anchor for the HRP amount multipliers ───────────────────────
//
// BOLT#11's own example invoices use `m`, `u`, `p` and no multiplier —
// never `n`. That left the nano multiplier pinned by nothing but this
// file's encoder agreeing with this file's decoder, which a *consistent*
// error in both survives: every `lnbc…n…` amount would be off by 10× and
// still round trip, and since the amount sits in the HRP (inside the
// signed preimage, `signedPreimage` below) the signature would still
// verify. The rows below come from bitcoinjs/bolt11, an independent
// implementation, in both directions — see
// `bolt11_amount_kat_vectors.zig` for provenance and for which upstream
// rows were deliberately not imported.

test "BOLT#11 amount anchor (bitcoinjs/bolt11): every HRP amount string decodes to the msat upstream says" {
    for (amount_vectors.hrp_to_msat) |v| {
        const got = parseAmountMsat(v.hrp_amount) catch |err| {
            std.debug.print("row '{s}' ({s}) failed: {}\n", .{ v.hrp_amount, v.upstream, err });
            return err;
        };
        testing.expectEqual(@as(?u64, v.msat), got) catch |err| {
            std.debug.print("row '{s}' ({s})\n", .{ v.hrp_amount, v.upstream });
            return err;
        };
    }
}

test "BOLT#11 amount anchor (bitcoinjs/bolt11): every msat encodes to the shortest HRP amount upstream emits" {
    var buf: [32]u8 = undefined;
    for (amount_vectors.msat_to_hrp) |v| {
        const got = formatAmount(v.msat, &buf);
        testing.expectEqualStrings(v.hrp_amount, got) catch |err| {
            std.debug.print("row {d} msat ({s})\n", .{ v.msat, v.upstream });
            return err;
        };
    }
}

test "BOLT#11 amount anchor: a published 120n invoice's own HRP parses to the amount its publisher states" {
    const allocator = testing.allocator;
    const inv = amount_vectors.nano_invoice;

    // Straight off the wire: bech32-checksummed bytes an outside
    // implementation signed and published, not a string assembled here.
    var raw = try bech32raw.decode(allocator, inv.payment_request);
    defer raw.deinit(allocator);
    try testing.expectEqualStrings(inv.hrp, raw.hrp);
    try testing.expectEqualStrings(inv.hrp_amount, raw.hrp["lnbcrt".len..]);
    try testing.expectEqual(@as(?u64, inv.msat), try parseAmountMsat(raw.hrp["lnbcrt".len..]));

    // …and the same amount is what this module would put back into the HRP.
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings(inv.hrp_amount, formatAmount(inv.msat, &buf));
}

test "BOLT#11 amount anchor (bitcoinjs/bolt11): the amount strings upstream rejects are rejected here too" {
    for (amount_vectors.invalid_hrp_amounts) |s| {
        if (parseAmountMsat(s)) |ok| {
            std.debug.print("expected '{s}' to be rejected, got {?d} msat\n", .{ s, ok });
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── whole-module mutation: crafted invoices and boundaries ─────

fn tfq(a: Allocator, list: *std.ArrayList(u5), tag: u5, value: []const u5) !void {
    try list.append(a, tag);
    try list.append(a, @intCast((value.len >> 5) & 0x1f));
    try list.append(a, @intCast(value.len & 0x1f));
    try list.appendSlice(a, value);
}

fn tfb(a: Allocator, list: *std.ArrayList(u5), tag: u5, bytes: []const u8) !void {
    const q = try bitpack.bytesToQuintets(a, bytes);
    defer a.free(q);
    try tfq(a, list, tag, q);
}

fn tfu(a: Allocator, list: *std.ArrayList(u5), tag: u5, v: u64) !void {
    var buf: [13]u5 = undefined;
    try tfq(a, list, tag, bitpack.uintToQuintets(v, &buf));
}

const ts7 = [7]u5{ 0, 0, 0, 0, 0, 0, 1 };

/// `body` (timestamp + tagged fields) signed with the spec key, wrapped as a bech32 invoice.
fn rawInvoiceSig(a: Allocator, hrp: []const u8, body: []const u5, r: [32]u8, s: [32]u8, recid: u8) ![]u8 {
    var sb: [65]u8 = undefined;
    sb[0..32].* = r;
    sb[32..64].* = s;
    sb[64] = recid;
    const sq = try bitpack.bytesToQuintets(a, &sb);
    defer a.free(sq);
    var all: std.ArrayList(u5) = .empty;
    defer all.deinit(a);
    try all.appendSlice(a, body);
    try all.appendSlice(a, sq);
    return bech32raw.encode(a, hrp, all.items);
}

fn rawInvoice(a: Allocator, hrp: []const u8, body: []const u5) ![]u8 {
    const data_bytes = try bitpack.quintetsToBytesPadded(a, body);
    defer a.free(data_bytes);
    const preimage = try std.mem.concat(a, u8, &.{ hrp, data_bytes });
    defer a.free(preimage);
    var hash: [32]u8 = undefined;
    Sha256.hash(preimage, &hash, .{});
    const sig = try ecdsa.sign(&spec_privkey, hash);
    return rawInvoiceSig(a, hrp, body, sig.r, sig.s, sig.recid);
}

const fx_hash_a: [32]u8 = @splat(0xa1);
const fx_hash_b: [32]u8 = @splat(0xb2);
const fx_secret_a: [32]u8 = @splat(0xc3);
const fx_secret_b: [32]u8 = @splat(0xd4);

/// timestamp + p + s + `d "x"`: the smallest body `decode` accepts.
fn minimalBody(a: Allocator, body: *std.ArrayList(u5)) !void {
    try body.appendSlice(a, &ts7);
    try tfb(a, body, TAG_PAYMENT_HASH, &fx_hash_a);
    try tfb(a, body, TAG_PAYMENT_SECRET, &fx_secret_a);
    try tfb(a, body, TAG_DESCRIPTION, "x");
}

test "mutation: HRP amount grammar at its edges" {
    try testing.expectError(error.InvalidAmountDigits, parseAmountMsat("m"));
    // Leading zeros are accepted (reference behaviour), also very many of them.
    try testing.expectEqual(@as(?u64, 100_000_000_000), try parseAmountMsat("01"));
    try testing.expectEqual(@as(?u64, 100_000), try parseAmountMsat("01u"));
    try testing.expectEqual(@as(?u64, 0), try parseAmountMsat("00"));
    try testing.expectEqual(@as(?u64, 0), try parseAmountMsat("000n"));
    try testing.expectEqual(@as(?u64, 1), try parseAmountMsat("0000000000000000000000010p"));
    try testing.expectError(error.InvalidAmountDigits, parseAmountMsat("0x1"));
    try testing.expectError(error.InvalidAmountDigits, parseAmountMsat("00x"));
    try testing.expectError(error.AmountTooLarge, parseAmountMsat("0123456789012345678901n"));
    try testing.expectError(error.SubMilliSatoshiPrecision, parseAmountMsat("005p"));
    // The width guard counts significant characters: the junk after 24 zeros is
    // reported as junk, 21 significant characters (junk included) as too large.
    try testing.expectError(error.InvalidAmountDigits, parseAmountMsat("000000000000000000000001x"));
    try testing.expectError(error.AmountTooLarge, parseAmountMsat("012345678901234567890x"));
    try testing.expectEqual(@as(?u64, 0), try parseAmountMsat("0"));
    // 20 digits is the widest accepted run: 10^19 pico-bitcoin = 10^18 msat.
    try testing.expectEqual(@as(?u64, 1_000_000_000_000_000_000), try parseAmountMsat("10000000000000000000p"));
    // 21 characters of digits+junk: refused as too large before the digit scan.
    try testing.expectError(error.AmountTooLarge, parseAmountMsat("12345678901234567890x"));
    try testing.expectError(error.InvalidAmountDigits, parseAmountMsat("1:"));
    try testing.expectError(error.SubMilliSatoshiPrecision, parseAmountMsat("5p"));
    try testing.expectEqual(@as(?u64, 1), try parseAmountMsat("10p"));
    try testing.expectEqual(@as(?u64, 2), try parseAmountMsat("20p"));
    // u64 range edge: 184467440737095516 n = 18446744073709551600 msat fits, ...517 does not.
    try testing.expectEqual(@as(?u64, 18446744073709551600), try parseAmountMsat("184467440737095516n"));
    try testing.expectError(error.AmountTooLarge, parseAmountMsat("184467440737095517n"));
}

test "writer never emits a leading zero in the HRP amount" {
    var buf: [32]u8 = undefined;
    const samples = [_]u64{ 0, 1, 9, 10, 99, 100, 101, 999, 1000, 10_000, 12_345, 100_000, 1_000_000, 100_000_000, 123_456_789, 100_000_000_000, 250_000_000_000, 18446744073709551600 };
    for (samples) |m| {
        const s = formatAmount(m, &buf);
        // "0" alone is the (non-positive) zero amount; any longer string never starts with 0.
        if (s.len > 1) try testing.expect(s[0] != '0');
        // The writer's output reads back to the same value.
        try testing.expectEqual(@as(?u64, m), try parseAmountMsat(s));
    }
}

test "mutation: every network writes its own prefix; each decodes back to itself" {
    const a = testing.allocator;
    const fields = [_]TaggedFieldOut{
        .{ .payment_hash = fx_hash_a },
        .{ .payment_secret = fx_secret_a },
        .{ .description = "x" },
    };
    const Case = struct { n: Network, prefix: []const u8 };
    for ([_]Case{
        .{ .n = .mainnet, .prefix = "lnbc1" },
        .{ .n = .testnet, .prefix = "lntb1" },
        .{ .n = .signet, .prefix = "lntbs1" },
        .{ .n = .regtest, .prefix = "lnbcrt1" },
    }) |c| {
        const s = try encode(a, .{ .network = c.n, .timestamp = 1, .fields = &fields }, .{ .private_key = &spec_privkey });
        defer a.free(s);
        try testing.expect(std.mem.startsWith(u8, s, c.prefix));
        var inv = try decode(a, s);
        defer inv.deinit(a);
        try testing.expectEqual(c.n, inv.network);
    }
}

test "mutation: data-part length edges and a bare 'ln' prefix" {
    const a = testing.allocator;
    const z111: [111]u5 = @splat(0);
    const z110: [110]u5 = @splat(0);
    const s111 = try bech32raw.encode(a, "lnbc", &z111);
    defer a.free(s111);
    try testing.expectError(error.MissingPaymentHash, decode(a, s111));
    const s110 = try bech32raw.encode(a, "lnbc", &z110);
    defer a.free(s110);
    try testing.expectError(error.InvoiceTooShort, decode(a, s110));
    const sln = try bech32raw.encode(a, "ln", &z111);
    defer a.free(sln);
    try testing.expectError(error.UnknownNetwork, decode(a, sln));
    const sl = try bech32raw.encode(a, "l", &z111);
    defer a.free(sl);
    try testing.expectError(error.UnknownPrefix, decode(a, sl));
}

test "mutation: a tagged-field header needs exactly 3 quintets before the signature; 1 or 2 stray ones are truncation" {
    const a = testing.allocator;
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);
    try minimalBody(a, &body);
    const base = body.items.len;

    // A zero-length `d` right before the signature is a complete (empty) field.
    try tfq(a, &body, TAG_DESCRIPTION, &.{});
    const s0 = try rawInvoice(a, "lnbc", body.items);
    defer a.free(s0);
    var inv = try decode(a, s0);
    inv.deinit(a);

    for ([_][]const u5{ &.{0}, &.{ 0, 0 } }) |stray| {
        body.shrinkRetainingCapacity(base);
        try body.appendSlice(a, stray);
        const s = try rawInvoice(a, "lnbc", body.items);
        defer a.free(s);
        try testing.expectError(error.TruncatedTaggedField, decode(a, s));
    }
}

test "mutation: p, s, h, n take the first correctly sized occurrence, a wrong size is skipped" {
    const a = testing.allocator;
    const z54: [54]u5 = @splat(0);
    const z53: [53]u5 = @splat(0);
    const z52: [52]u5 = @splat(0);
    const z51: [51]u5 = @splat(0);
    const other_node: [33]u8 = @splat(0x02);
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);
    try body.appendSlice(a, &ts7);
    for ([_]struct { tag: u5, one: *const [32]u8, two: *const [32]u8 }{
        .{ .tag = TAG_PAYMENT_HASH, .one = &fx_hash_a, .two = &fx_hash_b },
        .{ .tag = TAG_PAYMENT_SECRET, .one = &fx_secret_a, .two = &fx_secret_b },
        .{ .tag = TAG_DESCRIPTION_HASH, .one = &fx_hash_b, .two = &fx_hash_a },
    }) |f| {
        try tfq(a, &body, f.tag, &z53);
        try tfq(a, &body, f.tag, &z51);
        try tfb(a, &body, f.tag, f.one);
        try tfb(a, &body, f.tag, f.two);
    }
    try tfq(a, &body, TAG_NODE_ID, &z54);
    try tfq(a, &body, TAG_NODE_ID, &z52);
    try tfb(a, &body, TAG_NODE_ID, &spec_node_id);
    try tfb(a, &body, TAG_NODE_ID, &other_node);
    const s = try rawInvoice(a, "lnbc", body.items);
    defer a.free(s);
    var inv = try decode(a, s);
    defer inv.deinit(a);
    try testing.expectEqualSlices(u8, &fx_hash_a, &inv.payment_hash);
    try testing.expectEqualSlices(u8, &fx_secret_a, &inv.payment_secret);
    try testing.expectEqualSlices(u8, &fx_hash_b, &inv.description_hash.?);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv.node_id_field.?);
    try testing.expectEqual(VerificationSource.declared_node_id, inv.verification);
}

test "mutation: d, m, x, c, 9 take the first occurrence" {
    const a = testing.allocator;
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);
    try body.appendSlice(a, &ts7);
    try tfb(a, &body, TAG_PAYMENT_HASH, &fx_hash_a);
    try tfb(a, &body, TAG_PAYMENT_SECRET, &fx_secret_a);
    try tfb(a, &body, TAG_DESCRIPTION, "first");
    try tfb(a, &body, TAG_DESCRIPTION, "second");
    try tfb(a, &body, TAG_METADATA, "m1");
    try tfb(a, &body, TAG_METADATA, "m2");
    try tfu(a, &body, TAG_EXPIRY, 5);
    try tfu(a, &body, TAG_EXPIRY, 7);
    try tfu(a, &body, TAG_MIN_FINAL_CLTV, 9);
    try tfu(a, &body, TAG_MIN_FINAL_CLTV, 12);
    try tfq(a, &body, TAG_FEATURES, &.{ 0, 0, 1 });
    try tfq(a, &body, TAG_FEATURES, &.{ 1, 0, 0, 0 });
    const s = try rawInvoice(a, "lnbc", body.items);
    defer a.free(s);
    var inv = try decode(a, s);
    defer inv.deinit(a);
    try testing.expectEqualStrings("first", inv.description.?);
    try testing.expectEqualStrings("m1", inv.metadata.?);
    try testing.expectEqual(@as(u64, 5), inv.expiry_seconds);
    try testing.expectEqual(@as(u64, 9), inv.min_final_cltv_expiry);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x01 }, inv.features.?);
}

test "mutation: defaults and the optional fields an invoice carries through decode" {
    const a = testing.allocator;
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);
    try minimalBody(a, &body);
    const s = try rawInvoice(a, "lnbc", body.items);
    defer a.free(s);
    var inv = try decode(a, s);
    defer inv.deinit(a);
    try testing.expectEqual(@as(u64, 3600), inv.expiry_seconds);
    try testing.expectEqual(@as(u64, 18), inv.min_final_cltv_expiry);
    try testing.expect(inv.features == null and inv.metadata == null and inv.node_id_field == null);
    try testing.expectEqual(VerificationSource.recovered, inv.verification);

    try tfb(a, &body, TAG_METADATA, "meta");
    try tfb(a, &body, TAG_NODE_ID, &spec_node_id);
    const s2 = try rawInvoice(a, "lnbc", body.items);
    defer a.free(s2);
    var inv2 = try decode(a, s2);
    defer inv2.deinit(a);
    try testing.expectEqualStrings("meta", inv2.metadata.?);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv2.node_id_field.?);
    try testing.expectEqualSlices(u8, &spec_node_id, &inv2.verified_pubkey);
}

test "mutation: required fields and the d/h exclusivity" {
    const a = testing.allocator;
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);

    try body.appendSlice(a, &ts7);
    try tfb(a, &body, TAG_PAYMENT_SECRET, &fx_secret_a);
    try tfb(a, &body, TAG_DESCRIPTION, "x");
    const no_p = try rawInvoice(a, "lnbc", body.items);
    defer a.free(no_p);
    try testing.expectError(error.MissingPaymentHash, decode(a, no_p));

    body.clearRetainingCapacity();
    try body.appendSlice(a, &ts7);
    try tfb(a, &body, TAG_PAYMENT_HASH, &fx_hash_a);
    try tfb(a, &body, TAG_DESCRIPTION, "x");
    const no_s = try rawInvoice(a, "lnbc", body.items);
    defer a.free(no_s);
    try testing.expectError(error.MissingPaymentSecret, decode(a, no_s));

    body.clearRetainingCapacity();
    try body.appendSlice(a, &ts7);
    try tfb(a, &body, TAG_PAYMENT_HASH, &fx_hash_a);
    try tfb(a, &body, TAG_PAYMENT_SECRET, &fx_secret_a);
    const no_d = try rawInvoice(a, "lnbc", body.items);
    defer a.free(no_d);
    try testing.expectError(error.MissingDescription, decode(a, no_d));

    try tfb(a, &body, TAG_DESCRIPTION, "x");
    try tfb(a, &body, TAG_DESCRIPTION_HASH, &fx_hash_b);
    const both = try rawInvoice(a, "lnbc", body.items);
    defer a.free(both);
    try testing.expectError(error.AmbiguousDescription, decode(a, both));
}

test "mutation: fallback and routing-hint fields decode field by field" {
    const a = testing.allocator;
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);
    try minimalBody(a, &body);
    const base = body.items.len;

    // f: version 17 + a 20-byte program.
    const prog: [20]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };
    const pq = try bitpack.bytesToQuintets(a, &prog);
    defer a.free(pq);
    var fv: std.ArrayList(u5) = .empty;
    defer fv.deinit(a);
    try fv.append(a, 17);
    try fv.appendSlice(a, pq);
    try tfq(a, &body, TAG_FALLBACK, fv.items);

    // r: two hops with every field distinct, serialized here independently of the module.
    var hops_bytes: [102]u8 = undefined;
    for (0..2) |h| {
        const o = h * 51;
        hops_bytes[o] = 2 + @as(u8, @intCast(h));
        for (1..33) |i| hops_bytes[o + i] = @intCast(10 * (h + 1) + i);
        std.mem.writeInt(u64, hops_bytes[o + 33 ..][0..8], @as(u64, 0x0102030405060708) + h, .big);
        std.mem.writeInt(u32, hops_bytes[o + 41 ..][0..4], @as(u32, 0x090a0b0c) + @as(u32, @intCast(h)), .big);
        std.mem.writeInt(u32, hops_bytes[o + 45 ..][0..4], @as(u32, 0x0d0e0f10) + @as(u32, @intCast(h)), .big);
        std.mem.writeInt(u16, hops_bytes[o + 49 ..][0..2], @as(u16, 0x1112) + @as(u16, @intCast(h)), .big);
    }
    try tfb(a, &body, TAG_ROUTING_INFO, &hops_bytes);
    const s = try rawInvoice(a, "lnbc", body.items);
    defer a.free(s);
    var inv = try decode(a, s);
    defer inv.deinit(a);
    try testing.expectEqual(@as(usize, 1), inv.fallbacks.len);
    try testing.expectEqual(@as(u5, 17), inv.fallbacks[0].version);
    try testing.expectEqualSlices(u8, &prog, inv.fallbacks[0].program);
    try testing.expectEqual(@as(usize, 1), inv.route_hints.len);
    try testing.expectEqual(@as(usize, 2), inv.route_hints[0].hops.len);
    for (inv.route_hints[0].hops, 0..) |hop, h| {
        const o = h * 51;
        try testing.expectEqualSlices(u8, hops_bytes[o..][0..33], &hop.pubkey);
        try testing.expectEqual(@as(u64, 0x0102030405060708) + @as(u64, @intCast(h)), hop.short_channel_id);
        try testing.expectEqual(@as(u32, 0x090a0b0c) + @as(u32, @intCast(h)), hop.fee_base_msat);
        try testing.expectEqual(@as(u32, 0x0d0e0f10) + @as(u32, @intCast(h)), hop.fee_proportional_millionths);
        try testing.expectEqual(@as(u16, 0x1112) + @as(u16, @intCast(h)), hop.cltv_expiry_delta);
    }

    // An empty `f`, an empty `r` and an `r` that is not a multiple of 51 bytes are refused.
    body.shrinkRetainingCapacity(base);
    try tfq(a, &body, TAG_FALLBACK, &.{});
    const f0 = try rawInvoice(a, "lnbc", body.items);
    defer a.free(f0);
    try testing.expectError(error.WrongFixedFieldLength, decode(a, f0));
    body.shrinkRetainingCapacity(base);
    try tfq(a, &body, TAG_ROUTING_INFO, &.{});
    const r0 = try rawInvoice(a, "lnbc", body.items);
    defer a.free(r0);
    try testing.expectError(error.BadRouteHintLength, decode(a, r0));
    body.shrinkRetainingCapacity(base);
    try tfb(a, &body, TAG_ROUTING_INFO, hops_bytes[0..52]);
    const r52 = try rawInvoice(a, "lnbc", body.items);
    defer a.free(r52);
    try testing.expectError(error.BadRouteHintLength, decode(a, r52));
}

test "mutation: recovery id 3 is not the 'out of range' error" {
    const a = testing.allocator;
    var body: std.ArrayList(u5) = .empty;
    defer body.deinit(a);
    try minimalBody(a, &body);
    const data_bytes = try bitpack.quintetsToBytesPadded(a, body.items);
    defer a.free(data_bytes);
    const preimage = try std.mem.concat(a, u8, &.{ "lnbc", data_bytes });
    defer a.free(preimage);
    var hash: [32]u8 = undefined;
    Sha256.hash(preimage, &hash, .{});
    const sig = try ecdsa.sign(&spec_privkey, hash);
    const s = try rawInvoiceSig(a, "lnbc", body.items, sig.r, sig.s, 3);
    defer a.free(s);
    var res = decode(a, s) catch |e| {
        try testing.expect(e != error.InvalidRecoveryId);
        return;
    };
    res.deinit(a);
}

test "mutation: encode round-trips description_hash, metadata, fallback, an asymmetric route hint; all-zero features are omitted" {
    const a = testing.allocator;
    var pk: [33]u8 = undefined;
    pk[0] = 2;
    for (1..33) |i| pk[i] = @intCast(i);
    const hop: RouteHop = .{
        .pubkey = pk,
        .short_channel_id = 0x0102030405060708,
        .fee_base_msat = 0x090a0b0c,
        .fee_proportional_millionths = 0x0d0e0f10,
        .cltv_expiry_delta = 0x1112,
    };
    const hops = [_]RouteHop{hop};
    const prog: [20]u8 = .{ 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    const fields = [_]TaggedFieldOut{
        .{ .payment_hash = fx_hash_a },
        .{ .payment_secret = fx_secret_a },
        .{ .description_hash = fx_hash_b },
        .{ .metadata = "meta" },
        .{ .fallback = .{ .version = 17, .program = &prog } },
        .{ .route_hint = &hops },
        .{ .features = &.{ 0, 0 } },
        .{ .expiry_seconds = 7200 },
        .{ .min_final_cltv_expiry = 40 },
    };
    const s = try encode(a, .{ .network = .mainnet, .timestamp = 1496314658, .fields = &fields }, .{ .private_key = &spec_privkey });
    defer a.free(s);
    var inv = try decode(a, s);
    defer inv.deinit(a);
    try testing.expectEqualSlices(u8, &fx_hash_b, &inv.description_hash.?);
    try testing.expect(inv.description == null);
    try testing.expectEqualStrings("meta", inv.metadata.?);
    try testing.expectEqual(@as(usize, 1), inv.fallbacks.len);
    try testing.expectEqual(@as(u5, 17), inv.fallbacks[0].version);
    try testing.expectEqualSlices(u8, &prog, inv.fallbacks[0].program);
    try testing.expectEqual(@as(usize, 1), inv.route_hints.len);
    try testing.expectEqualSlices(u8, &hop.pubkey, &inv.route_hints[0].hops[0].pubkey);
    try testing.expectEqual(hop.short_channel_id, inv.route_hints[0].hops[0].short_channel_id);
    try testing.expectEqual(hop.fee_base_msat, inv.route_hints[0].hops[0].fee_base_msat);
    try testing.expectEqual(hop.fee_proportional_millionths, inv.route_hints[0].hops[0].fee_proportional_millionths);
    try testing.expectEqual(hop.cltv_expiry_delta, inv.route_hints[0].hops[0].cltv_expiry_delta);
    try testing.expect(inv.features == null); // an all-zero vector omits the field
    try testing.expectEqual(@as(u64, 7200), inv.expiry_seconds);
    try testing.expectEqual(@as(u64, 40), inv.min_final_cltv_expiry);
}

test "mutation: a tagged field holds at most 1023 quintets (639 bytes of description are the longest)" {
    const a = testing.allocator;
    const long: [640]u8 = @splat('x');
    const base = [_]TaggedFieldOut{
        .{ .payment_hash = fx_hash_a },
        .{ .payment_secret = fx_secret_a },
    };
    var ok_fields: [3]TaggedFieldOut = undefined;
    @memcpy(ok_fields[0..2], &base);
    ok_fields[2] = .{ .description = long[0..639] };
    const s = try encode(a, .{ .network = .mainnet, .timestamp = 1, .fields = &ok_fields }, .{ .private_key = &spec_privkey });
    defer a.free(s);
    var inv = try decode(a, s);
    defer inv.deinit(a);
    try testing.expectEqual(@as(usize, 639), inv.description.?.len);

    var bad_fields: [3]TaggedFieldOut = undefined;
    @memcpy(bad_fields[0..2], &base);
    bad_fields[2] = .{ .description = &long };
    try testing.expectError(error.TaggedFieldTooLong, encode(a, .{ .network = .mainnet, .timestamp = 1, .fields = &bad_fields }, .{ .private_key = &spec_privkey }));
}

test "sweep: a timestamp that does not fit the 35-bit field is an error, not a silently different time" {
    const a = testing.allocator;
    const fields = [_]TaggedFieldOut{
        .{ .payment_hash = @splat(0x11) },
        .{ .payment_secret = @splat(0x22) },
        .{ .description = "t" },
    };
    const max35: u64 = (1 << 35) - 1;
    const ok = try encode(a, .{ .network = .mainnet, .timestamp = max35, .fields = &fields }, .{ .private_key = &spec_privkey });
    defer a.free(ok);
    var inv = try decode(a, ok);
    defer inv.deinit(a);
    try testing.expectEqual(max35, inv.timestamp);
    // A millisecond clock (1.7e12) is the likely mistake: it used to encode as `ts mod 2^35`.
    try testing.expectError(error.TimestampTooLarge, encode(a, .{ .network = .mainnet, .timestamp = max35 + 1, .fields = &fields }, .{ .private_key = &spec_privkey }));
    try testing.expectError(error.TimestampTooLarge, encode(a, .{ .network = .mainnet, .timestamp = 1_700_000_000_000, .fields = &fields }, .{ .private_key = &spec_privkey }));
}
