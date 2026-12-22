// SPDX-License-Identifier: MIT

//! round — parse a drand `/public/<round>` beacon-round JSON document
//! into a plain-value `Round` (no retained allocations, no `deinit`).
//!
//! A beacon round document carries the `round` number, the threshold-BLS
//! `signature` for that round, the derived `randomness`, and — for the
//! legacy CHAINED scheme only — the `previous_signature` folded into the
//! round's signed message. Example (mainnet quicknet round 1000,
//! unchained — no `previous_signature`):
//!
//! ```json
//! {
//!   "round": 1000,
//!   "randomness": "fe290bec...4fdd",
//!   "signature": "b44679b9...5e39"
//! }
//! ```
//!
//! For the sig-on-`G1` scheme (quicknet), the 48-byte compressed
//! `signature` is decoded into a `bls12_381` `G1` point (the group
//! element `verify` pairs against) and that point IS subgroup-checked
//! here, mirroring what `chaininfo.parseInfo` does for the `G2` public
//! key and what drand's own Go client does on deserialization: its
//! `kyber-bls12381` `KyberG1.UnmarshalBinary` calls
//! `bls12381.NewG1().FromCompressed`, and kilic/bls12-381's
//! `G1.FromCompressed` ends with
//! `if !g.InCorrectSubgroup(p) { return nil, errors.New("point is not
//! on correct subgroup") }` (both read from upstream master while
//! making this fix).
//!
//! ⚠ The pairing equation in `verify.verifyRoundPoints` does NOT stand in
//! for this check. For a cofactor-torsion point `T` (`ord(T) | h1`,
//! `gcd(h1, r) = 1`) the pairing `e(T, Q)` lands in `μ_r` with order
//! dividing `ord(T)`, hence `e(T, Q) = 1`; so by bilinearity
//! `e(sig + T, Q) = e(sig, Q)` and `sig' = sig + T` is a DIFFERENT 48-byte
//! encoding that satisfies the same equation. Without this check two
//! honest verifiers could be handed different "verified" signatures — and
//! different `randomness`, since the attacker recomputes
//! `SHA-256(sig')` — for the same round. Found by the wave-2 audit
//! (W2-32), which demonstrated the acceptance live.
//!
//! For the chained default network (`pedersen-bls-chained`) the
//! signature is a 96-byte compressed `G2` element; it is decoded into
//! `sig_g2` under the same discipline — on-curve, order-`r` subgroup
//! (`SignatureNotInSubgroup`), non-identity (`InvalidPoint`). The reason
//! differs in degree from `G1`'s: the optimal-ate pairing is bilinear only
//! on the order-`r` subgroup of `G2`, so an off-subgroup `sig + T` is not
//! guaranteed to satisfy the equation, and on the one tested it does not
//! (`verify.zig`). Refusing it at decode is drand's `KeyValidate`
//! discipline, not reliance on the pairing to fail. `previous_signature`
//! is retained (up to 96 bytes;
//! round 1 of the default chain carries the 32-byte genesis seed there)
//! because the chained message folds it in.
//!
//! `randomness`, when present, is retained for the
//! `randomness == SHA-256(signature)` check `verify` performs.
//!
//! The parser is pure and bounds-checked: malformed / truncated /
//! oversized JSON or hex yields a typed `RoundParseError`, never a panic,
//! OOB read, hang, or amplified allocation.

const std = @import("std");
const bls12_381 = @import("bls12_381");
const json_uint = @import("json_uint.zig");

const g1 = bls12_381.g1;
const g2 = bls12_381.g2;

/// The largest `/public/<round>` document this parser accepts. A real
/// round body is ~300 bytes; 64 KiB is generous headroom that still
/// bounds the arena `std.json` fills.
pub const max_document_bytes: usize = 64 * 1024;

const sig_g1_bytes: usize = g1.compressed_bytes; // 48
const sig_g2_bytes: usize = g2.compressed_bytes; // 96

pub const RoundParseError = error{
    /// Input exceeds `max_document_bytes`.
    DocumentTooLarge,
    /// `std.json` could not parse the document as the expected shape.
    MalformedJson,
    /// A hex field contained a non-hex character or an odd length.
    InvalidHex,
    /// A hex field decoded to the wrong number of bytes.
    InvalidLength,
    /// The signature bytes are not a valid compressed `G1` (48-byte) or
    /// `G2` (96-byte) point, or encode the identity.
    InvalidPoint,
    /// The signature decoded to a point that is on the curve (`E(Fp)` or
    /// `E'(Fp2)`) but NOT in the order-`r` subgroup. See the module doc
    /// comment: the pairing equation cannot see a cofactor-torsion addend,
    /// so this is the only place a malleated `sig + T` is caught.
    SignatureNotInSubgroup,
    OutOfMemory,
};

/// Parsed, validated drand beacon round — a plain value type owning no
/// heap memory.
pub const Round = struct {
    /// The round number.
    round: u64,
    /// The round's threshold-BLS signature, raw compressed bytes
    /// (48 for `G1`, 96 for `G2` schemes). Retained for the
    /// `randomness == SHA-256(signature)` check.
    sig_bytes: [96]u8,
    sig_len: usize,
    /// The signature decoded into a `bls12_381` `G1` point — present
    /// only when it is a 48-byte compressed `G1` element (quicknet).
    /// `null` for a `G2`-signature (chained) round.
    sig_g1: ?g1.Affine,
    /// The signature decoded into a `bls12_381` `G2` point — present only
    /// when it is a 96-byte compressed `G2` element (chained default
    /// network). `null` for a `G1`-signature round. Defaulted so a
    /// hand-built `Round` literal from before this field existed still
    /// compiles.
    sig_g2: ?g2.Affine = null,
    /// `randomness`, if the document carried it (32 bytes). drand
    /// defines `randomness = SHA-256(signature)`.
    randomness: ?[32]u8,
    /// `previous_signature`, if present (chained schemes). Folded into
    /// the chained message `SHA-256(previous_signature ‖ round_be)`;
    /// unused by quicknet verification.
    previous_signature: ?PreviousSignature,

    pub const PreviousSignature = struct {
        bytes: [96]u8,
        len: usize,
        /// A hand-built `len` past the buffer is cut to the buffer.
        pub fn slice(self: *const PreviousSignature) []const u8 {
            return self.bytes[0..@min(self.len, self.bytes.len)];
        }
    };

    /// The raw compressed signature bytes as a slice. A hand-built
    /// `sig_len` past the buffer is cut to the buffer.
    pub fn signatureBytes(self: *const Round) []const u8 {
        return self.sig_bytes[0..@min(self.sig_len, self.sig_bytes.len)];
    }

    /// The signature as a `G1` point, or `error.InvalidPoint` if the
    /// round is not a `G1`-signature round.
    pub fn signatureG1(self: *const Round) RoundParseError!g1.Affine {
        return self.sig_g1 orelse error.InvalidPoint;
    }

    /// The signature as a `G2` point, or `error.InvalidPoint` if the
    /// round is not a `G2`-signature round.
    pub fn signatureG2(self: *const Round) RoundParseError!g2.Affine {
        return self.sig_g2 orelse error.InvalidPoint;
    }

    /// The `previous_signature` bytes, or the empty slice when the
    /// document carried none (drand's Go `DigestBeacon` then hashes the
    /// round alone).
    pub fn previousSignatureBytes(self: *const Round) []const u8 {
        return if (self.previous_signature) |*p| p.slice() else &.{};
    }
};

const RoundJson = struct {
    round: json_uint.Uint64,
    signature: []const u8,
    randomness: ?[]const u8 = null,
    previous_signature: ?[]const u8 = null,
};

fn decodeHexVar(dst: []u8, hex: []const u8) RoundParseError!usize {
    if (hex.len == 0 or hex.len % 2 != 0) return error.InvalidHex;
    const nbytes = hex.len / 2;
    if (nbytes > dst.len) return error.InvalidLength;
    _ = std.fmt.hexToBytes(dst[0..nbytes], hex) catch return error.InvalidHex;
    return nbytes;
}

/// Parse a drand `/public/<round>` document. `gpa` is used only
/// transiently (freed before return); the returned `Round` owns nothing.
pub fn parseRound(gpa: std.mem.Allocator, bytes: []const u8) RoundParseError!Round {
    if (bytes.len > max_document_bytes) return error.DocumentTooLarge;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // `use_last` and `json_uint.Uint64` read the document as drand's Go
    // reference does (audit F7); see `json_uint.zig`.
    const raw = std.json.parseFromSliceLeaky(RoundJson, arena, bytes, .{
        .ignore_unknown_fields = true,
        .duplicate_field_behavior = .use_last,
    }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedJson,
    };

    var sig_bytes: [96]u8 = @as([96]u8, @splat(0)); // zeroed: Round is a plain value callers copy/compare
    const sig_len = try decodeHexVar(&sig_bytes, raw.signature);

    var sig_g1: ?g1.Affine = null;
    if (sig_len == sig_g1_bytes) {
        // The decoder runs the subgroup check the pairing equation cannot do
        // for us — see the module doc comment. Same guard `chaininfo.parseInfo`
        // applies to the G2 public key (`PublicKeyNotInSubgroup`).
        const pt = g1.fromBytesCompressed(sig_bytes[0..sig_g1_bytes].*) catch |err| return switch (err) {
            error.NotInSubgroup => error.SignatureNotInSubgroup,
            else => error.InvalidPoint,
        };
        // The identity is never a signature; `parseInfo` refuses the identity
        // key the same way. A caller using only the parser would otherwise be
        // handed the point at infinity from a "successful" parse.
        if (pt.infinity) return error.InvalidPoint;
        sig_g1 = pt;
    }

    var sig_g2: ?g2.Affine = null;
    if (sig_len == sig_g2_bytes) {
        // The chained scheme's G2 signature: the same KeyValidate the G1
        // signature gets above (subgroup in the decoder, identity here).
        const pt = g2.fromBytesCompressed(sig_bytes[0..sig_g2_bytes].*) catch |err| return switch (err) {
            error.NotInSubgroup => error.SignatureNotInSubgroup,
            else => error.InvalidPoint,
        };
        if (pt.infinity) return error.InvalidPoint;
        sig_g2 = pt;
    }

    var randomness: ?[32]u8 = null;
    if (raw.randomness) |r| {
        var rnd: [32]u8 = undefined;
        if (r.len != 64) return error.InvalidLength;
        _ = std.fmt.hexToBytes(&rnd, r) catch return error.InvalidHex;
        randomness = rnd;
    }

    var previous_signature: ?Round.PreviousSignature = null;
    if (raw.previous_signature) |p| {
        var pbuf: [96]u8 = @as([96]u8, @splat(0));
        const plen = try decodeHexVar(&pbuf, p);
        previous_signature = .{ .bytes = pbuf, .len = plen };
    }

    return .{
        .round = raw.round.value,
        .sig_bytes = sig_bytes,
        .sig_len = sig_len,
        .sig_g1 = sig_g1,
        .sig_g2 = sig_g2,
        .randomness = randomness,
        .previous_signature = previous_signature,
    };
}

/// Build the drand HTTP request path for a round, e.g.
/// `parseRoundPath(buf, "52db9ba7...", 1000)` → `/52db9ba7.../public/1000`.
/// FETCHING the path is the CALLER's job (this module is transport-
/// agnostic — see the module doc comment and `SPEC.md`); this is only a
/// convenience for constructing the URL path. Returns the slice of `buf`
/// written, or `error.NoSpaceLeft` if `buf` is too small.
pub fn roundPath(buf: []u8, chain_hash_hex: []const u8, round: u64) PathError![]const u8 {
    try checkChainHashHex(chain_hash_hex);
    return std.mem.print(buf, "/{s}/public/{d}", .{ chain_hash_hex, round }) catch
        return error.NoSpaceLeft;
}

/// The path for the LATEST round: `/<chain_hash>/public/latest`.
pub fn latestPath(buf: []u8, chain_hash_hex: []const u8) PathError![]const u8 {
    try checkChainHashHex(chain_hash_hex);
    return std.mem.print(buf, "/{s}/public/latest", .{chain_hash_hex}) catch
        return error.NoSpaceLeft;
}

pub const PathError = error{
    NoSpaceLeft,
    /// `chain_hash_hex` is empty or contains a non-hex character. The value
    /// is pasted into a URL path the caller's HTTP client sends, so `/`,
    /// `?`, `#` or CR/LF in it would be path or request-line injection.
    InvalidChainHash,
};

fn checkChainHashHex(hex: []const u8) PathError!void {
    if (hex.len == 0) return error.InvalidChainHash;
    for (hex) |c| if (!std.ascii.isHex(c)) return error.InvalidChainHash;
}

// ── tests ──────────────────────────────────────────────────────────────

const testing = std.testing;

// Genuine mainnet quicknet round 1000 (signature is the same live-fetched
// value `tlock`'s KAT harness pins; `randomness` = SHA-256(signature),
// drand's definition).
const round_1000_json =
    \\{
    \\  "round": 1000,
    \\  "randomness": "fe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd",
    \\  "signature": "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39"
    \\}
;

test "parseRound: genuine quicknet round 1000 decodes to a typed Round with a G1 signature" {
    const r = try parseRound(testing.allocator, round_1000_json);
    try testing.expectEqual(@as(u64, 1000), r.round);
    try testing.expectEqual(@as(usize, 48), r.sig_len);
    try testing.expect(r.sig_g1 != null);
    try testing.expect(r.randomness != null);
    try testing.expect(r.previous_signature == null);
}

test "parseRound: the round number is read as drand's Go reference reads it (audit F7)" {
    const sig = "\"signature\":\"b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39\"";
    // Go's `uint64` refuses a string and an exponent; this parser used to
    // accept both, and verified the string form as round 1000.
    try testing.expectError(error.MalformedJson, parseRound(testing.allocator, "{\"round\":\"1000\"," ++ sig ++ "}"));
    try testing.expectError(error.MalformedJson, parseRound(testing.allocator, "{\"round\":1e3," ++ sig ++ "}"));
    try testing.expectError(error.MalformedJson, parseRound(testing.allocator, "{\"round\":1000.0," ++ sig ++ "}"));
    // Go keeps the last of two equal keys; this parser used to refuse the
    // document. Both orders, so the test cannot pass by keeping the first.
    const last_1000 = try parseRound(testing.allocator, "{\"round\":1001,\"round\":1000," ++ sig ++ "}");
    try testing.expectEqual(@as(u64, 1000), last_1000.round);
    const last_1001 = try parseRound(testing.allocator, "{\"round\":1000,\"round\":1001," ++ sig ++ "}");
    try testing.expectEqual(@as(u64, 1001), last_1001.round);
}

test "parseRound: decoded G1 signature is in the subgroup" {
    const r = try parseRound(testing.allocator, round_1000_json);
    const sig = try r.signatureG1();
    try testing.expect(!sig.infinity);
    try testing.expect(g1.Jacobian.fromAffine(sig).subgroupCheck());
}

test "parseRound: an on-curve signature OUTSIDE G1 → SignatureNotInSubgroup (W2-32)" {
    // The on-curve, non-subgroup point at x = 4 (the same construction
    // `bls12_381`'s own subgroupCheck test uses), presented as a round
    // signature. Only the curve equation holds, so `InvalidPoint` never
    // fires; the decoder's subgroup check (mapped to SignatureNotInSubgroup)
    // is the ONLY guard between such a point and the pairing equation,
    // which cannot see it.
    var comp = @as([sig_g1_bytes]u8, @splat(0));
    comp[0] = 0x80;
    comp[sig_g1_bytes - 1] = 4;
    const pt = try g1.fromBytesCompressedUnchecked(comp);
    try testing.expect(g1.Jacobian.fromAffine(pt).isOnCurve());
    try testing.expect(!g1.Jacobian.fromAffine(pt).subgroupCheck());

    const doc = try testing.allocator.print(
        "{{\"round\":1000,\"signature\":\"{s}\"}}",
        .{std.fmt.bytesToHex(comp, .lower)},
    );
    defer testing.allocator.free(doc);
    try testing.expectError(error.SignatureNotInSubgroup, parseRound(testing.allocator, doc));
}

test "parseRound: flipped-byte signature is REJECTED, not silently decoded" {
    // Flip the last hex nibble of the signature. Before W2-32's fix this
    // test allowed the parse to SUCCEED ("decoded to some point"), which
    // is precisely the hole: a tampered x-coordinate that still satisfies
    // the curve equation lands in the order-`r` subgroup with probability
    // `1/h1` (h1 ≈ 2^126), so what it actually produces is an off-subgroup
    // point — and it used to be handed straight to the pairing. The
    // expectation was widened, not the check: both outcomes below are
    // typed REJECTIONS, and success is no longer among them.
    const flipped =
        \\{"round":1000,"signature":"b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e38"}
    ;
    const res = parseRound(testing.allocator, flipped);
    try testing.expect(std.meta.isError(res));
    if (res) |_| unreachable else |err| {
        try testing.expect(err == error.InvalidPoint or err == error.SignatureNotInSubgroup);
    }
}

test "parseRound: bad hex signature → InvalidHex" {
    const bad =
        \\{"round":1,"signature":"zzzz"}
    ;
    try testing.expectError(error.InvalidHex, parseRound(testing.allocator, bad));
}

test "parseRound: missing signature → MalformedJson" {
    const bad =
        \\{"round":1}
    ;
    try testing.expectError(error.MalformedJson, parseRound(testing.allocator, bad));
}

test "parseRound: wrong-length randomness → InvalidLength" {
    const bad =
        \\{"round":1000,"randomness":"abcd","signature":"b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39"}
    ;
    try testing.expectError(error.InvalidLength, parseRound(testing.allocator, bad));
}

test "parseRound: oversized document → DocumentTooLarge" {
    const big = try testing.allocator.alloc(u8, max_document_bytes + 1);
    defer testing.allocator.free(big);
    @memset(big, ' ');
    try testing.expectError(error.DocumentTooLarge, parseRound(testing.allocator, big));
}

test "parseRound: max_document_bytes is pinned at 64 KiB, not just self-referential (A1 F13)" {
    // The test above allocates `max_document_bytes + 1` -- it moves WITH the
    // constant, so it stays green even if the constant is mistakenly
    // widened by three orders of magnitude (measured: mutating it to 64 MiB
    // left the suite 42/42 green, only the test process's MaxRSS grew from
    // 21 MB to 69 MB). This pins the actual enforced byte count.
    try testing.expectEqual(@as(usize, 64 * 1024), max_document_bytes);
}

// Genuine default-chain (pedersen-bls-chained) round 1000000 — see
// verify.zig's chained fixtures for provenance.
const chained_round_1000000_json =
    \\{"round":1000000,"randomness":"a26ba4d229c666f52a06f1a9be1278dcc7a80dbc1dd2004a1ae7b63cb79fd37e","signature":"87e355169c4410a8ad6d3e7f5094b2122932c1062f603e6628aba2e4cb54f46c3bf1083c3537cd3b99e8296784f46fb40e090961cf9634f02c7dc2a96b69fc3c03735bc419962780a71245b72f81882cf6bb9c961bcf32da5624993bb747c9e5","previous_signature":"86bbc40c9d9347568967add4ddf6e351aff604352a7e1eec9b20dea4ca531ed6c7d38de9956ffc3bb5a7fabe28b3a36b069c8113bd9824135c3bff9b03359476f6b03beec179d4aeff456f4d34bbf702b9af78c3bb44e1892ace8e581bf4afa9"}
;

test "parseRound: genuine chained round decodes a G2 signature and keeps previous_signature" {
    const r = try parseRound(testing.allocator, chained_round_1000000_json);
    try testing.expectEqual(@as(u64, 1000000), r.round);
    try testing.expectEqual(@as(usize, 96), r.sig_len);
    try testing.expect(r.sig_g1 == null);
    const sig = try r.signatureG2();
    try testing.expect(!sig.infinity);
    try testing.expect(g2.Jacobian.fromAffine(sig).subgroupCheck());
    try testing.expectEqual(@as(usize, 96), r.previousSignatureBytes().len);
    try testing.expectError(error.InvalidPoint, r.signatureG1());
}

test "parseRound: a 96-byte signature that is not a G2 point → InvalidPoint (was retained undecoded)" {
    const junk = "{\"round\":2,\"signature\":\"" ++ (strRepeat("ab", 96)) ++
        "\",\"previous_signature\":\"" ++ (strRepeat("cd", 96)) ++ "\"}";
    try testing.expectError(error.InvalidPoint, parseRound(testing.allocator, junk));
    const identity = "{\"round\":2,\"signature\":\"c0" ++ (strRepeat("00", 95)) ++ "\"}";
    try testing.expectError(error.InvalidPoint, parseRound(testing.allocator, identity));
}

/// An on-curve G2 point OUTSIDE the order-r subgroup (scan of small x).
fn nonSubgroupG2Compressed() ![g2.compressed_bytes]u8 {
    var x: u8 = 1;
    while (x < 255) : (x += 1) {
        var comp = @as([g2.compressed_bytes]u8, @splat(0));
        comp[0] = 0x80;
        comp[g2.compressed_bytes - 1] = x;
        const pt = g2.fromBytesCompressedUnchecked(comp) catch continue;
        if (pt.infinity) continue;
        if (!g2.Jacobian.fromAffine(pt).subgroupCheck()) return comp;
    }
    return error.NoTorsionPointFound;
}

test "parseRound: an on-curve G2 signature OUTSIDE the subgroup → SignatureNotInSubgroup" {
    const comp = try nonSubgroupG2Compressed();
    const doc = try testing.allocator.print(
        "{{\"round\":2,\"signature\":\"{s}\"}}",
        .{std.fmt.bytesToHex(comp, .lower)},
    );
    defer testing.allocator.free(doc);
    try testing.expectError(error.SignatureNotInSubgroup, parseRound(testing.allocator, doc));
}

test "parseRound: previousSignatureBytes is empty when the field is absent; round-1 genesis seed kept" {
    const r = try parseRound(testing.allocator, round_1000_json);
    try testing.expectEqual(@as(usize, 0), r.previousSignatureBytes().len);
    // Default-chain round 1 carries the 32-byte genesis seed (= groupHash).
    const r1 = try parseRound(testing.allocator,
        \\{"round":1,"signature":"8d61d9100567de44682506aea1a7a6fa6e5491cd27a0a0ed349ef6910ac5ac20ff7bc3e09d7c046566c9f7f3c6f3b10104990e7cb424998203d8f7de586fb7fa5f60045417a432684f85093b06ca91c769f0e7ca19268375e659c2a2352b4655","previous_signature":"176f93498eac9ca337150b46d21dd58673ea4e3581185f869672e59fa4cb390a"}
    );
    try testing.expectEqual(@as(usize, 32), r1.previousSignatureBytes().len);
}

test "parseRound: previous_signature longer than 96 bytes → InvalidLength" {
    const bad = "{\"round\":2,\"signature\":\"b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39\",\"previous_signature\":\"" ++ (strRepeat("cd", 97)) ++ "\"}";
    try testing.expectError(error.InvalidLength, parseRound(testing.allocator, bad));
}

test "roundPath / latestPath build the drand request path" {
    var buf: [128]u8 = undefined;
    const p = try roundPath(&buf, "52db9ba70e0cc0f6", 1000);
    try testing.expectEqualStrings("/52db9ba70e0cc0f6/public/1000", p);
    const l = try latestPath(&buf, "52db9ba70e0cc0f6");
    try testing.expectEqualStrings("/52db9ba70e0cc0f6/public/latest", l);
}

test "parseRound: identity (infinity) signature → InvalidPoint, not a 'successful' parse (audit F10)" {
    const doc = "{\"round\":1000,\"signature\":\"c0" ++ (strRepeat("00", 47)) ++ "\"}";
    try testing.expectError(error.InvalidPoint, parseRound(testing.allocator, doc));
}

test "roundPath/latestPath refuse a chain hash that is not hex (audit F17)" {
    var buf: [128]u8 = undefined;
    try testing.expectError(error.InvalidChainHash, roundPath(&buf, "52db/../public", 1));
    try testing.expectError(error.InvalidChainHash, roundPath(&buf, "52db?x=1", 1));
    try testing.expectError(error.InvalidChainHash, latestPath(&buf, "ab\r\nX: y"));
    try testing.expectError(error.InvalidChainHash, latestPath(&buf, ""));
}

test "roundPath: too-small buffer → NoSpaceLeft" {
    var buf: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, roundPath(&buf, "52db9ba70e0cc0f6", 1000));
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
