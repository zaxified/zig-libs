// SPDX-License-Identifier: MIT
//! taproot — BIP341 output construction for Bitcoin Taproot (SegWit version
//! 1 outputs): the `"TapTweak"` tagged hash, the tweaked public/secret key
//! types + codecs, the two crypto cores that turn an internal BIP340 key into
//! its Taproot output key/scalar, and script-tree building (Merkle root and
//! control blocks) for script-path spends.
//!
//! Script trees (`tree.zig`, re-exported below): `tapLeafHash`/`tapBranchHash`,
//! `buildFromTree`/`buildFromLeaves` (explicit shape or BIP371 depth list) →
//! `SpendInfo` with the Merkle root, output key and each leaf's control block.
//!
//! **Status: complete.** The `"TapTweak"` tagged hash, `TweakedPublicKey`
//! codec, error types, AND both crypto cores — `tweakPublicKey` (BIP341's
//! `taproot_output_key`) and `tweakSecretKey` (the matching secret-key
//! tweak) — are real and tested against all 7 rows of the official BIP341
//! `wallet-test-vectors.json` (`kat_test.zig`): the tweak hash, the tweaked
//! public key + its y-parity, and the tweaked secret scalar are each
//! reproduced byte-exact, plus a full sign→verify round-trip through
//! `bip340` with the tweaked key pair. See each function's doc comment for
//! the exact algorithm and `SPEC.md` for the threat model — a WRONG tweak
//! either burns the coins (unspendable output) or hands them to an attacker
//! who can predict the tweak.
//!
//! Zig std GAP: yes — same as `bip340` (`std.crypto.ecc.Secp256k1` supplies
//! the curve group; it has no BIP341 layer of its own). Depends on the
//! sibling `bip340` module for `XOnlyPublicKey`/`SecretKey`/`lift_x` and the
//! tagged-hash machinery (`bip340.hash.taggedHash`/`taggedHasher`) — this
//! module only adds the new `"TapTweak"` domain tag and the BIP341-specific
//! algebra on top. Clean-room from the BIP341 specification (public spec,
//! not copyrightable expression — see `NOTICE`); the official
//! `bitcoin/bips` `wallet-test-vectors.json` is a public spec artifact,
//! cited (not copied from any third-party test suite) in `kat_vectors.zig`.

const std = @import("std");
const bip340 = @import("bip340");
const Secp256k1 = @import("k256").Secp256k1;
const scalar = Secp256k1.scalar;
const Scalar = scalar.Scalar;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "BIP341 Taproot output construction — key tweaking (`tweakPublicKey`/`tweakSecretKey`) and script trees (Merkle root, per-leaf control blocks) built over `bip340`.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation — no I/O, no wire framing of its own
    .concurrency = .reentrant, // no globals; keys are plain value types
    .model_after = "BIP341 (bitcoin/bips) — Taproot: key-path spending's output-key tweak; builds on the sibling bip340 module + the k256 curve group (byte-exact to std.crypto.ecc.Secp256k1)",
    .deps = .{ "bip340", "k256", "bitcointx" },
};

// ── "TapTweak" tagged hash (BIP341 §"Constructing and Spending Taproot Outputs") ──

/// BIP341's `"TapTweak"` domain tag — a NEW tag, distinct from BIP340's
/// three (`aux`/`nonce`/`challenge`), but built with the exact same
/// `taggedHash` construction (`SHA256(SHA256(tag) ‖ SHA256(tag) ‖ msg)`,
/// `bip340.hash`).
pub const tap_tweak_tag = "TapTweak";

/// BIP341's "nothing up my sleeve" point `H`, as an x-only key: the x-coordinate is
/// `SHA256(0x04 || Gx || Gy)` (the uncompressed secp256k1 generator), and `lift_x` of it exists, so no
/// one knows a secret key for it. Used directly as the internal key it makes the key path unspendable
/// (a script-path-only output); BIP341 recommends `H + rG` for a random `r` to also hide that no key
/// path exists, which is the caller's (needs point addition on the caller's `r`).
pub const nums_internal_x: [32]u8 = .{
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
};

/// `nums_internal_x` as a `bip340.XOnlyPublicKey` (BIP341's `H`), for `tweakPublicKey`.
pub fn numsInternalKey() bip340.XOnlyPublicKey {
    return bip340.XOnlyPublicKey.fromBytes(nums_internal_x) catch unreachable; // H lifts: pinned by a test
}

/// BIP341's tweak hash: `t_hash = taggedHash("TapTweak", P_x ‖
/// merkle_root)`.
///
/// `merkle_root` is 32 bytes for a script-path-enabled output (the Merkle
/// root of the script tree — possibly itself a single leaf hash, or even a
/// caller-supplied all-zero root for "script path disabled but still
/// committed", per BIP341's "no scripts" convention), or `null` for a
/// KEY-PATH-ONLY output: no script tree exists at all, so the hash runs
/// over `P_x` alone with nothing appended (BIP341 §"Constructing and
/// Spending Taproot Outputs": "If the spending policy doesn't require a
/// script path, the output key should commit to an unspendable script
/// path" is a *caller* choice about what 32 bytes to pass as
/// `merkle_root`; passing `null` here is the distinct "no script tree at
/// all" case, not "a script tree whose root happens to be zero").
pub fn tapTweakHash(internal_x: [32]u8, merkle_root: ?[32]u8) [32]u8 {
    if (merkle_root) |mr| {
        var buf: [64]u8 = undefined;
        buf[0..32].* = internal_x;
        buf[32..64].* = mr;
        return bip340.taggedHash(tap_tweak_tag, &buf);
    }
    return bip340.taggedHash(tap_tweak_tag, &internal_x);
}

// ── tweaked public key ──────────────────────────────────────────────────────

/// BIP341's Taproot output key `Q`: a 32-byte x-only point plus the parity
/// of its (implicit) y-coordinate. Unlike `bip340.XOnlyPublicKey` (which
/// always represents the EVEN-y resolution and drops the parity bit
/// entirely), Taproot spending needs the parity explicitly — it is encoded
/// into the low bit of a script-path control block's leading byte
/// (`leaf_version | parity`) so verifiers can re-lift `Q` with the right
/// sign.
pub const TweakedPublicKey = struct {
    x: [32]u8,
    /// 0 = even y, 1 = odd y.
    parity: u1,

    pub const encoded_length = 32;

    /// The 32-byte x-only encoding alone (what actually goes in a
    /// `scriptPubKey`/witness program — the parity is carried
    /// out-of-band, e.g. in a control block, not in this 32-byte value).
    pub fn toBytes(k: TweakedPublicKey) [32]u8 {
        return k.x;
    }

    /// Reinterpret as a plain BIP340 x-only key (e.g. to feed
    /// `bip340.verify` when checking a key-path spend's signature against
    /// the output key). Always succeeds structurally — an
    /// already-computed `TweakedPublicKey` is by construction the x
    /// coordinate of a real curve point (whichever crypto core produced
    /// it validated that); this is a relabeling, not a re-validation.
    pub fn asXOnly(k: TweakedPublicKey) bip340.XOnlyPublicKey {
        return .{ .x = k.x };
    }
};

pub const TweakError = error{
    /// `t = int(tapTweakHash(...))` landed `>= n` (the curve order) —
    /// BIP341 requires the whole tweak to fail in this case rather than
    /// silently reduce it. Astronomically unlikely for a real SHA-256
    /// output (probability ~ n/2^256, i.e. essentially the SHA-256
    /// preimage-density gap) but not zero, and MUST be checked rather than
    /// assumed away.
    TweakOutOfRange,
    /// The internal x-only public key does not lift to a valid curve point
    /// (non-canonical x, or x has no on-curve y at all).
    InvalidInternalKey,
};

/// The result of a public-key tweak: the output key plus the raw tweak
/// hash bytes `t` (exposed for callers that need to re-derive/verify the
/// tweak independently, e.g. a script-path verifier checking a control
/// block against a claimed internal key).
pub const TweakResult = struct {
    output: TweakedPublicKey,
    tweak: [32]u8,
};

// ── crypto cores ─────────────────────────────────────────────────────────

/// BIP341's `taproot_output_key` (§"Constructing and Spending Taproot
/// Outputs"): the public-key half of the key-path tweak. A wrong
/// implementation here is fund-losing in one of two directions: too
/// permissive (e.g. skipping the `t >= n` check, or getting the parity
/// convention backwards) can hand an attacker a spendable output; too
/// strict, or an arithmetic slip in the point addition, produces an output
/// nobody — including the legitimate owner — can ever spend.
///
/// The algorithm, as implemented:
///
/// 1. `t = int(tapTweakHash(internal.toBytes(), merkle_root))` — the tweak
///    hash above, interpreted as a big-endian scalar.
/// 2. Fail with `error.TweakOutOfRange` if `t >= n` (`n` = the curve
///    order, `Secp256k1.scalar`'s modulus) — `Scalar.fromBytes`'s canonical
///    check rejects exactly this; it never reduces. A zero `t` is in range
///    and allowed (BIP341 rejects only `t >= n`).
/// 3. `P = internal.lift()` (BIP340 `lift_x`, i.e. `bip340.XOnlyPublicKey.
///    lift` — always resolves to internal's even-y point; fail with
///    `error.InvalidInternalKey` on lift failure).
/// 4. `Q = P + t*G` (`Secp256k1.combMulBase(t_bytes, .big)` then complete
///    point addition with `P` — NOT a double-base multiply; this is a
///    single scalar-mult plus one point-add, since `P` is not itself a
///    public generator-relative term here). `mul` refuses a zero scalar
///    (the one case where `t*G` is the identity), so that branch degrades
///    to `Q = P` explicitly. `Q` itself being the identity would mean
///    `P == -t*G` — unconstructible for a SHA-256-derived `t` without a
///    secp256k1 discrete-log break, but checked anyway (mapped to
///    `error.InvalidInternalKey`) because the identity has no affine
///    x/y to encode.
/// 5. `output.x = bytes(x(Q))` (32-byte big-endian x coordinate).
/// 6. `output.parity = 1` if `y(Q)` is odd, else `0`.
/// 7. Return `.{ .output = .{ .x = ..., .parity = ... }, .tweak =
///    t_bytes }` (the pre-reduction 32-byte tweak-hash bytes, i.e. the
///    `tapTweakHash` output computed in step 1 — NOT `t`'s post-check
///    scalar re-encoding, which would be byte-identical anyway since step
///    2 only rejects, never reduces).
///
/// Constant-time: NOT required and not attempted — every input here is
/// public (an x-only public key, a Merkle root that appears on-chain in
/// the control block, and a hash of the two), mirroring `bip340.verify`'s
/// documented exemption.
///
/// KAT: `kat_test.zig` checks this end-to-end against all 7 official
/// BIP341 wallet-test-vector rows — `tweakedPubkey` byte-exact, `parity`
/// against the control-block-recovered bit (rows 1-6), and the returned
/// `tweak` against the published `tweak` field.
pub fn tweakPublicKey(internal: bip340.XOnlyPublicKey, merkle_root: ?[32]u8) TweakError!TweakResult {
    // Step 1: the tagged tweak hash over the internal x + optional root.
    const t_bytes = tapTweakHash(internal.toBytes(), merkle_root);

    // Step 2: reject t >= n; never reduce.
    _ = Scalar.fromBytes(t_bytes, .big) catch return error.TweakOutOfRange;

    // Step 3: P = lift_x(internal) — the even-y point.
    const p = internal.lift() catch return error.InvalidInternalKey;

    // Step 4: Q = P + t*G. `mul` errors only on a zero scalar (it refuses
    // to produce the identity); t == 0 means t*G is the identity, so Q = P.
    const q = if (Secp256k1.combMulBase(t_bytes, .big)) |tg|
        p.add(tg)
    else |_|
        p;

    // Defensive (see doc comment): the identity has no affine coordinates.
    q.rejectIdentity() catch return error.InvalidInternalKey;

    // Steps 5-7: x-only encoding + y-parity of Q, plus the raw tweak bytes.
    const xy = q.affineCoordinates();
    return .{
        .output = .{
            .x = xy.x.toBytes(.big),
            .parity = @intFromBool(xy.y.isOdd()),
        },
        .tweak = t_bytes,
    };
}

/// BIP341's key-path secret-key tweak (§"Constructing and Spending Taproot
/// Outputs", the signing-side counterpart of `tweakPublicKey`): produces
/// the scalar `q` that signs for output key `Q = q*G`.
///
/// The algorithm, as implemented:
///
/// 1. Let `d0 = int(internal_sk.bytes)` (the RAW secret scalar, exactly as
///    stored in `bip340.SecretKey` — BEFORE any even-y normalization).
/// 2. Compute `P0 = d0*G` and its y-parity.
/// 3. Even-y normalize (steps 1-3 are delegated to
///    `bip340.KeyPair.fromSecretKey` VERBATIM — BIP341 tweaks the SAME
///    normalized scalar BIP340 signing would use, not the raw one, so
///    reusing bip340's own normalization code path makes divergence
///    structurally impossible): `d = d0` if `P0.y` is even, else `d = n -
///    d0`. After this step `d*G` has the SAME x-coordinate as `d0*G` but
///    is guaranteed even-y — i.e. `x(d*G) == internal`'s x-only encoding
///    (`KeyPair.public`).
/// 4. `t = int(tapTweakHash(internal_x, merkle_root))` where `internal_x =
///    bytes(x(d*G))` (the same 32 bytes as step 3's even-y point, and the
///    same value `tweakPublicKey` would take as its `internal` argument).
///    Fail with `error.TweakOutOfRange` if `t >= n` (`Scalar.fromBytes`'s
///    canonical check — reject, never reduce).
/// 5. `q = (d + t) mod n` — `Secp256k1.scalar`'s constant-time field add
///    (`d` is secret). Step 3's parity branch inside bip340 is the exact
///    branch `bip340.sign` itself takes via `KeyPair.fromSecretKey` — this
///    function introduces no secret-dependent branching beyond what the
///    bip340 signing path already has. A zero `q` (only if
///    `t == n - d`, unconstructible for a SHA-256-derived `t` without
///    knowing `d`) would be rejected downstream by
///    `bip340.SecretKey.fromBytes`'s zero check.
/// 6. Return `q` as 32 bytes big-endian.
///
/// The caller signs the OUTPUT key's messages with `q` via
/// `bip340.sign`/`bip340.verify` against `tweakPublicKey`'s `output` — this
/// module does not itself wrap signing.
///
/// **Even-y interaction (the single most error-prone step here):** the
/// additive tweak `+ t` must land on the NORMALIZED scalar `d` from step 3,
/// never on the raw `d0` from step 1 — tweaking the raw scalar produces a
/// `q` whose public key is `d0*G + t*G`, which has the WRONG x-coordinate
/// whenever `d0*G` had odd y (i.e. correct exactly half the time,
/// wrong the other half — a bug of exactly this shape is a classic Taproot
/// implementation pitfall, not a hypothetical one).
///
/// KAT: `kat_test.zig`'s secret-key-tweak KAT checks all 7 vectors'
/// `internalPrivkey` + `merkleRoot` → the exact published `tweakedPrivkey`
/// scalar, plus a sign→verify round-trip: `bip340.sign` under this `q`
/// verifies against `tweakPublicKey`'s output key for every vector.
///
/// **Dead stack (review 2026-10-08, HIGH).** Measured with
/// `stackprobe_test.zig` (ReleaseFast), the by-value form left the internal
/// key ×2, the normalised `d` ×2 and `q` ×3 per call in dead frames,
/// although `kp` and `d` were wiped. Hence the shape: the key comes in by
/// pointer, `q` goes out through `out` (a returned `[32]u8` lands in a
/// temporary of the CALLER's frame, which no wipe here can reach), and the
/// body runs one frame down, followed by a `stack_burn`-byte zeroing at that
/// depth. On error `out` is left untouched.
pub fn tweakSecretKey(internal_sk: *const bip340.SecretKey, merkle_root: ?[32]u8, out: *[32]u8) TweakError!void {
    defer burnStack();
    return tweakSecretKeyBody(internal_sk, merkle_root, out);
}

noinline fn tweakSecretKeyBody(internal_sk: *const bip340.SecretKey, merkle_root: ?[32]u8, out: *[32]u8) TweakError!void {
    // Steps 1-3: even-y normalization + internal_x = bytes(x(d*G)), exactly
    // bip340.KeyPair.fromSecretKey's own computation (kp.secret = the
    // normalized d, kp.public.x = the even-y x-only encoding). fromSecretKey
    // fails only on a zero/non-canonical scalar — bip340.SecretKey.fromBytes
    // already rejects those, so this is a defensive re-check.
    var kp: bip340.KeyPair = undefined;
    bip340.KeyPair.fromSecretKey(&kp, internal_sk) catch return error.InvalidInternalKey;
    defer kp.deinit(); // zeroizes kp.secret (the normalized internal scalar d0/d source)
    var d = Scalar.fromBytes(kp.secret, .big) catch unreachable; // canonical by construction
    defer std.crypto.secureZero(u8, std.mem.asBytes(&d));

    // Step 4: t over the even-y internal x; reject t >= n, never reduce.
    // t is derived entirely from PUBLIC data (internal x-only key, Merkle
    // root) — not secret, so it is not zeroized.
    const t_bytes = tapTweakHash(kp.public.x, merkle_root);
    const t = Scalar.fromBytes(t_bytes, .big) catch return error.TweakOutOfRange;

    // Steps 5-6: q = (d + t) mod n, constant-time scalar add. `d`/`kp` are
    // zeroized (defers above) AFTER this expression is evaluated but
    // before the caller-visible return — the returned `q` itself is the
    // useful output and is intentionally left intact.
    out.* = d.add(t).toBytes(.big);
}

/// Zero `stack_burn` bytes at the depth `tweakSecretKeyBody` used. `noinline`
/// is load-bearing.
noinline fn burnStack() void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns, 2026-10-09). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe, 2026-10-09; `align(16)` on
    // the buffer alone did not stop it). At 16 the frame needs no realignment and
    // the buffer ends at the saved frame pointer.
    const V = @Vector(2, u64);
    var buf: [stack_burn / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

/// `tweakSecretKeyBody`'s call tree (with `bip340.KeyPair.fromSecretKey`'s
/// own 8 KiB burn under it) — see `stackprobe_test.zig`, which goes red when
/// it outgrows this.
const stack_burn = 16 * 1024;

// ── script trees (BIP341 §"Constructing and Spending Taproot Outputs") ──

/// Script-tree construction: leaf/branch hashes, Merkle root, output key and
/// per-leaf control blocks. See `tree.zig`.
pub const tree = @import("tree.zig");
pub const tapLeafHash = tree.tapLeafHash;
pub const tapBranchHash = tree.tapBranchHash;
pub const Leaf = tree.Leaf;
pub const Node = tree.Node;
pub const DepthLeaf = tree.DepthLeaf;
pub const SpendInfo = tree.SpendInfo;
pub const ControlBlock = tree.ControlBlock;
pub const verifyCommitment = tree.verifyCommitment;
pub const buildFromTree = tree.buildFromTree;
pub const buildFromLeaves = tree.buildFromLeaves;
pub const WeightedLeaf = tree.WeightedLeaf;
pub const huffmanLeaves = tree.huffmanLeaves;
pub const buildFromWeights = tree.buildFromWeights;
/// BIP341 wallet-vector script trees (test data, not API): exported so a
/// sibling module's cross-check tests (`bitcoinscript`) can reuse them.
/// Compiled only where referenced.
pub const tree_vectors = @import("tree_vectors.zig");

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = @import("kat_vectors.zig");
    _ = @import("kat_test.zig");
    _ = @import("tree.zig");
    _ = @import("tree_vectors.zig");
    _ = @import("panic_test.zig");
    _ = @import("tree_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("fuzz_test.zig");
}

test "meta.model_after names BIP341" {
    try std.testing.expect(std.mem.find(u8, meta.model_after, "BIP341") != null);
}

test "TweakedPublicKey.encoded_length" {
    try std.testing.expectEqual(@as(usize, 32), TweakedPublicKey.encoded_length);
}

test "tap_tweak_tag is the BIP341 domain tag string" {
    try std.testing.expectEqualStrings("TapTweak", tap_tweak_tag);
}

test "tweakPublicKey: rejects an internal key that is not on the curve" {
    // BIP340's own KAT vector index 5 ("public key not on the curve").
    // XOnlyPublicKey.fromBytes would already reject this at parse time, so
    // to reach tweakPublicKey's own lift()-failure branch (step 3) the
    // struct is built directly, bypassing that earlier validation — this is
    // the only way to exercise taproot's *own* InvalidInternalKey path
    // rather than bip340's parse-time one.
    var bad_x: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bad_x, "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34");
    const bad_internal = bip340.XOnlyPublicKey{ .x = bad_x };
    try std.testing.expectError(error.InvalidInternalKey, tweakPublicKey(bad_internal, null));
}

test "tweakSecretKey's internal bip340.KeyPair.deinit zeroizes the normalized scalar (regression: fails if secureZero is removed)" {
    // tweakSecretKey (above) defers kp.deinit() on exactly this type;
    // this test exercises that same deinit path directly so a regression
    // in bip340's secureZero call is caught from taproot's own test
    // binary too, not only bip340's.
    var kp: bip340.KeyPair = undefined;
    try bip340.KeyPair.fromSecretKey(&kp, &(try bip340.SecretKey.fromBytes(@as([32]u8, @splat(0x02)))));
    const zero: [32]u8 = @as([32]u8, @splat(0));
    try std.testing.expect(!std.mem.eql(u8, &kp.secret, &zero));
    kp.deinit();
    try std.testing.expectEqualSlices(u8, &zero, &kp.secret);
}
