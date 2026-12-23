// SPDX-License-Identifier: MIT

//! credential — Coconut's Pointcheval-Sanders (PS) re-randomizable
//! credential: partial issuance, threshold aggregation, and the
//! selective-disclosure show/verify NIZK (Sonnino-Bano-Al-Bassam-Danezis,
//! NDSS 2019, §4.2 `Sign`/`AggCred`/`ProveCred`/`VerifyCred`). A credential
//! is a PS signature `σ = (h, s)` on the attribute vector, where
//! `s = h^{x + Σ mᵢ yᵢ}` under the group secret key `(x, y_i)` and `h` is
//! the common base every authority derives from the public attribute
//! commitment (`params.commonBase`).
//!
//! ## What is REAL here (harness teeth, no gate)
//!
//! - `psSignWithSecret` — a single-signer PS signature from KNOWN scalars
//!   `(x, y_i)`: `s = [x + Σ mᵢ yᵢ] h`. Pure `Fr`/`G1` arithmetic. This is
//!   the mechanical oracle that stands in for a correctly threshold-
//!   aggregated credential (by construction the two must be byte-equal —
//!   Lagrange interpolation reconstructs the SAME `x + Σ mᵢ yᵢ` exponent).
//! - `psVerifyPlain` — the PS pairing-verify equation `e(h, α · Π βᵢ^{mᵢ})
//!   == e(s, g2)` with the mandatory `h ≠ 1` guard. This is the
//!   verification math with teeth: it accepts a valid `psSignWithSecret`
//!   output and rejects any tampered `s` or wrong attribute — proven in the
//!   harness + the `BrokenCoconut` positive control BEFORE any gated core
//!   exists.
//! - the wire codecs for `Credential`/`PartialCredential`/`ShowProof`.
//!
//! ## The FABLE CORE (`gate.fable_core_implemented` — now `true`)
//!
//! - `signPartial` — an authority's partial PS signature under its Shamir
//!   SHARE of `(x, y_i)`.
//! - `aggregateCredential` — Lagrange-in-EXPONENT recombination of `t`
//!   partial signatures (sharing a common `h`) into one PS credential.
//! - `proveCredential` / `verifyCredential` — the genuinely Fable-hard
//!   part: re-randomise `σ → σ'`, build the ZK commitment `κ`/`ν`, and run
//!   the Fiat-Shamir selective-disclosure NIZK proving knowledge of the
//!   HIDDEN attributes + the blinding, checked against the recomputed
//!   challenge and the `e(σ₁', κ) == e(σ₂'·ν, g2)` pairing equation. The
//!   classic real-world break — omitting a commitment (e.g. `ν` or a
//!   disclosed index) from the challenge hash — must be caught by the
//!   soundness controls, and a self-consistent proof can PASS while being
//!   unsound, so there is no external byte-exact anchor for it (see SPEC's
//!   tier finding).

const std = @import("std");
const bls = @import("bls12_381");
const gate = @import("gate.zig");
const lagrange = @import("lagrange.zig");
const keys = @import("keys.zig");
const burn = @import("burn.zig");
const params_mod = @import("params.zig");

const g1 = bls.g1;
const g2 = bls.g2;
const Fr = bls.Fr;

const Parameters = params_mod.Parameters;
const SecretKey = keys.SecretKey;
const SecretKeyShare = keys.SecretKeyShare;
const VerificationKey = keys.VerificationKey;

pub const CoconutError = error{
    /// Attribute-count mismatch between two operands.
    MismatchedAttributes,
    /// Fewer than `t` partial signatures supplied to aggregation.
    NotEnoughPartials,
    /// Partial signatures do not all share the same base point `h` — they
    /// cannot be Lagrange-combined (each authority must sign under the
    /// SAME `commonBase`).
    InconsistentBase,
    /// A serialized artifact was malformed / not a valid curve point or
    /// scalar.
    InvalidEncoding,
    /// The disclosure mask length or disclosed-value count is inconsistent.
    InvalidDisclosure,
} || keys.KeysError;

// ── credential types ────────────────────────────────────────────────────────

/// Decodes a compressed `G1` point and refuses anything outside the
/// order-`r` subgroup (`g1.fromBytesCompressed` checks it since 2026-10-03).
/// The pairing is blind to a point whose order divides the cofactor: with
/// `σ = (T, 1)` for such a `T`, `e(T, κ) == e(1, g2)` holds for every key and
/// every attribute vector — a universal forgery, which this module accepted
/// while the decoder checked the curve only.
fn decodeG1(bytes: [g1.compressed_bytes]u8) CoconutError!g1.Affine {
    return g1.fromBytesCompressed(bytes) catch error.InvalidEncoding;
}

fn decodeG2(bytes: [g2.compressed_bytes]u8) CoconutError!g2.Affine {
    return g2.fromBytesCompressed(bytes) catch error.InvalidEncoding;
}

fn inG1(p: g1.Affine) bool {
    return g1.Jacobian.fromAffine(p).subgroupCheck();
}

fn inG2(p: g2.Affine) bool {
    return g2.Jacobian.fromAffine(p).subgroupCheck();
}

/// A PS credential `σ = (h, s)` — the aggregated, unblinded credential.
pub const Credential = struct {
    h: g1.Affine,
    s: g1.Affine,

    pub const encoded_bytes = 2 * g1.compressed_bytes; // 96

    pub fn toBytes(self: Credential) [encoded_bytes]u8 {
        var out: [encoded_bytes]u8 = undefined;
        out[0..g1.compressed_bytes].* = g1.toBytesCompressed(self.h);
        out[g1.compressed_bytes..].* = g1.toBytesCompressed(self.s);
        return out;
    }

    pub fn fromBytes(bytes: [encoded_bytes]u8) CoconutError!Credential {
        const h = try decodeG1(bytes[0..g1.compressed_bytes].*);
        const s = try decodeG1(bytes[g1.compressed_bytes..].*);
        return .{ .h = h, .s = s };
    }
};

/// One authority's partial credential `σⱼ = (h, sⱼ)` at index `j`.
pub const PartialCredential = struct {
    index: u64,
    h: g1.Affine,
    s: g1.Affine,

    pub const encoded_bytes = 8 + 2 * g1.compressed_bytes; // 104

    pub fn toBytes(self: PartialCredential) [encoded_bytes]u8 {
        var out: [encoded_bytes]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], self.index, .big);
        out[8..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.h);
        out[8 + g1.compressed_bytes ..].* = g1.toBytesCompressed(self.s);
        return out;
    }

    pub fn fromBytes(bytes: [encoded_bytes]u8) CoconutError!PartialCredential {
        const index = std.mem.readInt(u64, bytes[0..8], .big);
        const h = try decodeG1(bytes[8..][0..g1.compressed_bytes].*);
        const s = try decodeG1(bytes[8 + g1.compressed_bytes ..].*);
        return .{ .index = index, .h = h, .s = s };
    }
};

/// A selective-disclosure show proof (§4.2 `ProveCred` output): the
/// re-randomised credential `(σ₁', σ₂')`, the ZK commitments `κ`/`ν`, the
/// Fiat-Shamir `challenge`, and the responses (`response_r` for the
/// blinding, one `responses_m` entry per HIDDEN attribute in ascending
/// attribute-index order). `disclosed` (length `q`) records which
/// attribute indices are revealed. Heap-owned slices; call `deinit`.
pub const ShowProof = struct {
    sigma1: g1.Affine,
    sigma2: g1.Affine,
    kappa: g2.Affine,
    nu: g1.Affine,
    challenge: Fr,
    response_r: Fr,
    responses_m: []Fr,
    disclosed: []bool,

    pub fn deinit(self: ShowProof, allocator: std.mem.Allocator) void {
        allocator.free(self.responses_m);
        allocator.free(self.disclosed);
    }

    /// Self-describing wire form: `q:u16 ‖ disclosed[q] ‖ σ₁(48) ‖ σ₂(48)
    /// ‖ κ(96) ‖ ν(48) ‖ challenge(32) ‖ response_r(32) ‖ responses_m[k]
    /// (32 each)`, where `k` = number of hidden attributes = zeros in
    /// `disclosed`. Caller frees the returned slice. `error.InvalidDisclosure`
    /// when `q` does not fit its two bytes (more than 65535 attributes) or `k`
    /// is not the number of zeros: `fromBytes` would refuse those bytes.
    pub fn toBytes(self: ShowProof, allocator: std.mem.Allocator) CoconutError![]u8 {
        const q = self.disclosed.len;
        const k = self.responses_m.len;
        if (q > std.math.maxInt(u16) or k != std.mem.countScalar(bool, self.disclosed, false)) return error.InvalidDisclosure;
        const len = 2 + q + 2 * g1.compressed_bytes + g2.compressed_bytes + g1.compressed_bytes + 2 * 32 + k * 32;
        var out = try allocator.alloc(u8, len);
        errdefer allocator.free(out);
        var off: usize = 0;
        std.mem.writeInt(u16, out[0..2], @intCast(q), .big);
        off = 2;
        for (self.disclosed) |d| {
            out[off] = if (d) 1 else 0;
            off += 1;
        }
        out[off..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.sigma1);
        off += g1.compressed_bytes;
        out[off..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.sigma2);
        off += g1.compressed_bytes;
        out[off..][0..g2.compressed_bytes].* = g2.toBytesCompressed(self.kappa);
        off += g2.compressed_bytes;
        out[off..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.nu);
        off += g1.compressed_bytes;
        out[off..][0..32].* = self.challenge.toBytes();
        off += 32;
        out[off..][0..32].* = self.response_r.toBytes();
        off += 32;
        for (self.responses_m) |m| {
            out[off..][0..32].* = m.toBytes();
            off += 32;
        }
        return out;
    }

    pub fn fromBytes(allocator: std.mem.Allocator, bytes: []const u8) CoconutError!ShowProof {
        if (bytes.len < 2) return error.InvalidEncoding;
        const q = std.mem.readInt(u16, bytes[0..2], .big);
        const floor = 2 + @as(usize, q) + 2 * g1.compressed_bytes + g2.compressed_bytes + g1.compressed_bytes + 2 * 32;
        if (bytes.len < floor or (bytes.len - floor) % 32 != 0) return error.InvalidEncoding;
        const k = (bytes.len - floor) / 32;

        const disclosed = try allocator.alloc(bool, q);
        errdefer allocator.free(disclosed);
        var off: usize = 2;
        var revealed: usize = 0;
        for (disclosed) |*d| {
            if (bytes[off] > 1) return error.InvalidEncoding;
            d.* = bytes[off] == 1;
            if (d.*) revealed += 1;
            off += 1;
        }
        // k hidden responses must match q - revealed.
        if (k + revealed != q) return error.InvalidDisclosure;

        const sigma1 = try decodeG1(bytes[off..][0..g1.compressed_bytes].*);
        off += g1.compressed_bytes;
        const sigma2 = try decodeG1(bytes[off..][0..g1.compressed_bytes].*);
        off += g1.compressed_bytes;
        const kappa = try decodeG2(bytes[off..][0..g2.compressed_bytes].*);
        off += g2.compressed_bytes;
        const nu = try decodeG1(bytes[off..][0..g1.compressed_bytes].*);
        off += g1.compressed_bytes;
        const challenge = Fr.fromBytes(bytes[off..][0..32].*) catch return error.InvalidEncoding;
        off += 32;
        const response_r = Fr.fromBytes(bytes[off..][0..32].*) catch return error.InvalidEncoding;
        off += 32;
        const responses_m = try allocator.alloc(Fr, k);
        errdefer allocator.free(responses_m);
        for (responses_m) |*m| {
            m.* = Fr.fromBytes(bytes[off..][0..32].*) catch return error.InvalidEncoding;
            off += 32;
        }
        return .{
            .sigma1 = sigma1,
            .sigma2 = sigma2,
            .kappa = kappa,
            .nu = nu,
            .challenge = challenge,
            .response_r = response_r,
            .responses_m = responses_m,
            .disclosed = disclosed,
        };
    }
};

// ── REAL mechanical oracles (harness teeth) ─────────────────────────────────

/// The signing exponent `x + Σ mᵢ yᵢ` for a KNOWN secret key — the scalar
/// half of a PS signature, itself a secret: written to `out`, the key comes
/// in by pointer. The body runs one frame down and the stack it dirtied is
/// zeroed after it (`burn.zig`). `error.MismatchedAttributes` unless there is
/// one attribute per `y_i`. REAL.
pub fn signingExponent(out: *Fr, sk: *const SecretKey, attributes: []const Fr) CoconutError!void {
    if (sk.ys.len != attributes.len) return error.MismatchedAttributes;
    burn.run(burn.sign_burn, void, signingExponentBody, .{ out, &sk.x, sk.ys, attributes });
}

/// The caller has checked `ys.len == attributes.len`.
fn signingExponentBody(out: *Fr, x: *const Fr, ys: []const Fr, attributes: []const Fr) void {
    out.* = x.*;
    for (ys, attributes) |y, m| out.* = out.add(y.mul(m));
}

/// A single-signer PS credential `σ = (h, [x + Σ mᵢ yᵢ] h)` from a KNOWN
/// secret key, `h = parameters.commonBase(attributes)`. REAL, mechanical —
/// the oracle a correct threshold aggregation must reproduce byte-for-byte.
/// The base is computed here and is not a parameter, for the reason given at
/// `signPartial`: two signatures on one base combine into a third.
///
/// `error.MismatchedAttributes` unless the key, `parameters` and `attributes`
/// agree on the attribute count. The key comes in by pointer; the body runs
/// one frame down and the stack it dirtied is zeroed after it (`burn.zig`).
pub fn psSignWithSecret(sk: *const SecretKey, parameters: Parameters, attributes: []const Fr) CoconutError!Credential {
    if (sk.ys.len != attributes.len) return error.MismatchedAttributes;
    const h = try parameters.commonBase(attributes); // no secret in it, so outside the burned body
    return burn.run(burn.sign_burn, Credential, psSignBody, .{ sk, h, attributes });
}

/// **TEST ONLY** — `psSignWithSecret` over a base the caller chooses, to
/// compare with a blind issuance (`BlindSignRequest.base`). Never in
/// production: a base used for two attribute vectors forges a third. Refuses a
/// base that is the identity or outside G1 (`[e] T` for a `T` of small order
/// reveals `e` modulo that order).
pub fn psSignWithBaseForTest(sk: *const SecretKey, h: g1.Affine, attributes: []const Fr) CoconutError!Credential {
    if (sk.ys.len != attributes.len) return error.MismatchedAttributes;
    if (g1.Jacobian.fromAffine(h).isIdentity() or !inG1(h)) return error.InvalidEncoding;
    return burn.run(burn.sign_burn, Credential, psSignBody, .{ sk, h, attributes });
}

fn psSignBody(sk: *const SecretKey, h: g1.Affine, attributes: []const Fr) Credential {
    var e: Fr = undefined;
    signingExponentBody(&e, &sk.x, sk.ys, attributes);
    const s = g1.Jacobian.fromAffine(h).scalarMul(e).toAffine();
    return .{ .h = h, .s = s };
}

/// The commitment `κ = α · Π βᵢ^{mᵢ} ∈ G2` for a fully-disclosed
/// attribute vector (no ZK blinding). `error.MismatchedAttributes` unless
/// there is one attribute per `β_i`. REAL.
pub fn kappaPlain(vk: VerificationKey, attributes: []const Fr) error{MismatchedAttributes}!g2.Affine {
    if (vk.betas.len != attributes.len) return error.MismatchedAttributes;
    var acc = g2.Jacobian.fromAffine(vk.alpha);
    for (vk.betas, attributes) |b, m| acc = acc.add(g2.Jacobian.fromAffine(b).scalarMul(m));
    return acc.toAffine();
}

/// The PS pairing-verify equation `e(h, α · Π βᵢ^{mᵢ}) == e(s, g2)` with
/// the mandatory `h ≠ 1` guard, for a fully-disclosed credential. REAL —
/// the verification math with teeth (accepts a valid `psSignWithSecret`
/// output, rejects any tampered `s`). False too for an attribute vector of
/// another length than the key.
pub fn psVerifyPlain(vk: VerificationKey, cred: Credential, attributes: []const Fr) bool {
    if (g1.Jacobian.fromAffine(cred.h).isIdentity()) return false;
    // A struct built in memory never passed `decodeG1`; see its note.
    if (!inG1(cred.h) or !inG1(cred.s)) return false;
    const kappa = kappaPlain(vk, attributes) catch return false;
    const neg_s = g1.Jacobian.fromAffine(cred.s).negate().toAffine();
    // e(h, κ) · e(−s, g2) == 1  ⇔  e(h, κ) == e(s, g2).
    return bls.pairing.pairingCheck(&.{
        .{ .p = cred.h, .q = kappa },
        .{ .p = neg_s, .q = g2.Affine.generator },
    });
}

// ── GATED Fable cores ───────────────────────────────────────────────────────

/// Domain-separation tag for the show-proof Fiat-Shamir challenge. Names
/// the scheme, the curve, and the transcript version — bumping the wire
/// or transcript layout MUST bump the version.
const show_challenge_dst = "COCONUT-BLS12381_XMD:SHA-512_SHOW-V02_CHALLENGE_";

/// The Fiat-Shamir challenge for the selective-disclosure show proof —
/// SHA-512 over the FULL transcript, reduced into `Fr` (`Fr.reduceWide`,
/// the RFC 9380 hash-to-field reduction shape). Shared verbatim by
/// `proveCredential` (with the prover's fresh witnesses `Aw`/`Bw`) and
/// `verifyCredential` (with the recomputed `Aw'`/`Bw'`), so any
/// divergence in ANY hashed element makes the recomputed challenge
/// mismatch and the proof reject.
///
/// Transcript, in order (every field fixed-width given `q`, so the
/// encoding is injective — no length-extension/concatenation ambiguity):
///
///  1. `show_challenge_dst`             — domain separation (scheme/curve/version);
///  1b. `context.len` (u64 BE) ‖ `context` — the verifier's context (nonce,
///                                        session id, audience): without it a
///                                        captured show proof replays to any
///                                        verifier of the same authority set;
///  2. `q` (u64 BE)                     — attribute count, frames all vectors;
///  3. `hs[0..q]` (48 B each)           — the attribute generators: binds the
///                                        parameter set the commitment/base
///                                        derivation lives in;
///  4. `vk.alpha` (96 B), `vk.betas[0..q]` (96 B each) — the verifier key the
///                                        statement is relative to: a proof
///                                        must not transplant to another
///                                        authority set's key;
///  5. `σ₁'`, `σ₂'` (48 B each)         — the re-randomised credential being
///                                        shown (σ₁' is a NIZK base; σ₂' ties
///                                        the proof to the exact credential
///                                        half checked by the pairing);
///  6. `κ` (96 B), `ν` (48 B)           — the statement group elements;
///  7. `Aw` (96 B), `Bw` (48 B)         — the sigma-protocol commitments (the
///                                        strictly load-bearing FS binding:
///                                        omit either and the challenge is
///                                        forgeable straight-line);
///  8. `disclosed` mask (q bytes 0/1)   — WHICH attribute indices are claimed
///                                        revealed;
///  9. `n_disclosed` (u64 BE), then per disclosed index ascending:
///     `index` (u64 BE) ‖ `value` (32 B) — the claimed revealed values
///                                        themselves.
fn showChallenge(
    parameters: Parameters,
    vk: VerificationKey,
    sigma1: g1.Affine,
    sigma2: g1.Affine,
    kappa: g2.Affine,
    nu: g1.Affine,
    aw: g2.Affine,
    bw: g1.Affine,
    disclosed: []const bool,
    disclosed_values: []const Fr,
    context: []const u8,
) Fr {
    var hasher = std.crypto.hash.sha2.Sha512.init(.{});
    hasher.update(show_challenge_dst);
    var u64buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &u64buf, @as(u64, context.len), .big);
    hasher.update(&u64buf);
    hasher.update(context);
    std.mem.writeInt(u64, &u64buf, @as(u64, parameters.q), .big);
    hasher.update(&u64buf);
    for (parameters.hs) |h| hasher.update(&g1.toBytesCompressed(h));
    hasher.update(&g2.toBytesCompressed(vk.alpha));
    for (vk.betas) |b| hasher.update(&g2.toBytesCompressed(b));
    hasher.update(&g1.toBytesCompressed(sigma1));
    hasher.update(&g1.toBytesCompressed(sigma2));
    hasher.update(&g2.toBytesCompressed(kappa));
    hasher.update(&g1.toBytesCompressed(nu));
    hasher.update(&g2.toBytesCompressed(aw));
    hasher.update(&g1.toBytesCompressed(bw));
    for (disclosed) |d| hasher.update(&[1]u8{if (d) 1 else 0});
    std.mem.writeInt(u64, &u64buf, @as(u64, disclosed_values.len), .big);
    hasher.update(&u64buf);
    var k: usize = 0;
    for (disclosed, 0..) |d, i| {
        if (!d) continue;
        std.mem.writeInt(u64, &u64buf, @as(u64, i), .big);
        hasher.update(&u64buf);
        hasher.update(&disclosed_values[k].toBytes());
        k += 1;
    }
    var digest: [64]u8 = undefined;
    hasher.final(&digest);
    return Fr.reduceWide(&digest);
}

/// §4.2 `Sign` (threshold, per-authority): the authority holding Shamir
/// share `(x(j), y_i(j))` produces `σⱼ = (h, [x(j) + Σ mᵢ yᵢ(j)] h)` over
/// the common base `h = parameters.commonBase(attributes)`. Every authority
/// derives the same `h` from the same attributes, so the partials can be
/// Lagrange-combined. GATED core.
///
/// **One base, one attribute vector.** The base is computed here and is not a
/// parameter: two signatures on one `h` over different attributes combine
/// linearly into a valid credential on a third vector nobody issued. That
/// rests on `parameters` being the authority's own (`Parameters.generate`):
/// attribute generators with a known relation between them give one
/// commitment, and so one base, to many vectors.
///
/// `error.MismatchedAttributes` unless the share, `parameters` and `attributes`
/// agree on the attribute count. The share comes in by pointer; the body runs
/// one frame down and the stack it dirtied is zeroed after it (`burn.zig`).
pub fn signPartial(share: *const SecretKeyShare, parameters: Parameters, attributes: []const Fr) CoconutError!PartialCredential {
    if (share.ys.len != attributes.len) return error.MismatchedAttributes;
    // No secret in it, so outside the burned body.
    const h = try parameters.commonBase(attributes);
    // The share is a point-evaluation of the master key vector, so the
    // partial signing exponent is the SAME `x + Σ mᵢ yᵢ` form over the
    // share's scalars — Lagrange over these exponents reconstructs the
    // group exponent by linearity.
    return burn.run(burn.sign_burn, PartialCredential, signPartialBody, .{ share, h, attributes });
}

fn signPartialBody(share: *const SecretKeyShare, h: g1.Affine, attributes: []const Fr) PartialCredential {
    var e: Fr = undefined;
    signingExponentBody(&e, &share.x, share.ys, attributes);
    const s = g1.Jacobian.fromAffine(h).scalarMul(e).toAffine();
    return .{ .index = share.index, .h = h, .s = s };
}

/// §4.4 `AggCred`: Lagrange-in-EXPONENT recombination of `t` (or more)
/// partial signatures — all sharing the SAME base `h` — into a single PS
/// credential `σ = (h, Π sⱼ^{lⱼ})`, where `lⱼ` is the Lagrange coefficient
/// (`lagrange.coefficientAtZero`) for authority `j`'s index. The result
/// must be byte-equal to `psSignWithSecret` under the reconstructed group
/// key. GATED core. `partials` must have distinct nonzero indices; at
/// least `t` are required. Caller supplies `t` for the count check. The work
/// is quadratic in `partials.len` (cheap index arithmetic; one point
/// multiplication per partial), so pass no more partials than the deployment
/// has authorities.
pub fn aggregateCredential(
    allocator: std.mem.Allocator,
    partials: []const PartialCredential,
    t: u64,
) CoconutError!Credential {
    if (t == 0 or partials.len < t) return error.NotEnoughPartials;
    const h = partials[0].h;
    for (partials[1..]) |p| {
        if (!(p.h.x.eql(h.x) and p.h.y.eql(h.y) and p.h.infinity == h.infinity))
            return error.InconsistentBase;
    }
    // Public authority indices for the Lagrange coefficients at x = 0.
    const indices = try allocator.alloc(u64, partials.len);
    defer allocator.free(indices);
    for (indices, partials) |*ix, p| ix.* = p.index;
    // Duplicate / zero indices, once for the whole set.
    try lagrange.checkIndices(indices);

    // Lagrange-in-EXPONENT: s = Σ [lⱼ] sⱼ = [Σ lⱼ (x(j) + Σ mᵢ yᵢ(j))] h
    // = [x + Σ mᵢ yᵢ] h — byte-equal to the single-signer oracle.
    var acc = g1.Jacobian.identity;
    for (partials) |p| {
        const l = lagrange.coefficientChecked(indices, p.index);
        acc = acc.add(g1.Jacobian.fromAffine(p.s).scalarMul(l));
    }
    return .{ .h = h, .s = acc.toAffine() };
}

/// §4.2 `ProveCred`: re-randomise `σ → σ' = (σ₁', σ₂') = ([r'] h, [r'] s)`,
/// build the ZK commitment `κ = α · Π βᵢ^{mᵢ} · [r] g2` and `ν = [r] σ₁'`,
/// and run the Fiat-Shamir selective-disclosure NIZK proving knowledge of
/// the HIDDEN attributes `{mᵢ : ¬disclosed[i]}` and the blinding `r`.
/// `disclosed` (length `q`) selects revealed indices; `attributes` is the
/// full length-`q` vector. GATED core — the genuinely Fable-hard construction
/// (the challenge MUST commit to `κ`, `ν`, `σ'`, and every disclosed
/// index/value or the proof is unsound). Caller frees the returned proof.
///
/// **Entropy.** `io` supplies the re-randomisation scalars `r'`/`r` and the
/// Sigma-protocol witness nonces `r̃`/`m̃ⱼ`, each drawn via `Entropy.scalar`
/// through `Fr.random`, which is fail-closed on `std.Io.randomSecure`
/// (`entropy.fill`; see `keys.zig`'s `Entropy` doc comment). That matters
/// here: a stream that REPEATS across two
/// shows (a re-seeded `DefaultPrng`, PRNG state inherited across a `fork`)
/// produces two transcripts with identical witnesses but different challenges
/// `c` — different `κ`/`ν`/disclosure set means a different Fiat-Shamir hash.
/// Subtracting the two responses recovers `r̃`, hence the blinding `r` and
/// every HIDDEN attribute, by the standard two-transcript extraction. A
/// verifier who simply watches two shows learns exactly what selective
/// disclosure exists to withhold. Tests use `proveCredentialSeededForTest`.
///
/// **Context.** `context` is hashed into the challenge and must equal the
/// verifier's: a nonce or session id the verifier issued, plus whatever
/// names the verifier (audience). The proof then verifies only there and
/// only once per nonce — the replay protection is the verifier's nonce
/// discipline; an empty context gives none.
///
/// **The verification key must come from `VerificationKey.fromBytes`,
/// `fromSecret` or `aggregateVerificationKeys` over decoded shares.** It is not checked again
/// here: a `β_i` outside G2 put into the struct by hand (or decoded without the
/// subgroup check) shows `mᵢ` modulo its small order in `κ`, a hidden attribute included.
pub fn proveCredential(
    allocator: std.mem.Allocator,
    io: std.Io,
    parameters: Parameters,
    vk: VerificationKey,
    cred: Credential,
    attributes: []const Fr,
    disclosed: []const bool,
    context: []const u8,
) CoconutError!ShowProof {
    return proveCredentialFrom(allocator, .{ .io = io }, parameters, vk, cred, attributes, disclosed, context);
}

/// **TEST ONLY** — `proveCredential` over a caller-seeded `std.Random`, so a
/// suite can reproduce a show. Two shows from the same seed leak the hidden
/// attributes to anyone who sees both (see `proveCredential`'s entropy note).
/// Production callers want `proveCredential`. A constant generator that never
/// gives a valid nonzero scalar loops forever.
pub fn proveCredentialSeededForTest(
    allocator: std.mem.Allocator,
    random: std.Random,
    parameters: Parameters,
    vk: VerificationKey,
    cred: Credential,
    attributes: []const Fr,
    disclosed: []const bool,
    context: []const u8,
) CoconutError!ShowProof {
    return proveCredentialFrom(allocator, .{ .seeded_for_test = random }, parameters, vk, cred, attributes, disclosed, context);
}

fn proveCredentialFrom(
    allocator: std.mem.Allocator,
    entropy: keys.Entropy,
    parameters: Parameters,
    vk: VerificationKey,
    cred: Credential,
    attributes: []const Fr,
    disclosed: []const bool,
    context: []const u8,
) CoconutError!ShowProof {
    const q = parameters.q;
    if (attributes.len != q or vk.betas.len != q or !parameters.consistent()) return error.MismatchedAttributes;
    if (disclosed.len != q) return error.InvalidDisclosure;
    return burn.run(burn.prove_burn, CoconutError!ShowProof, proveBody, .{ allocator, entropy, parameters, vk, cred, attributes, disclosed, context });
}

fn proveBody(
    allocator: std.mem.Allocator,
    entropy: keys.Entropy,
    parameters: Parameters,
    vk: VerificationKey,
    cred: Credential,
    attributes: []const Fr,
    disclosed: []const bool,
    context: []const u8,
) CoconutError!ShowProof {
    var revealed: usize = 0;
    for (disclosed) |d| revealed += @intFromBool(d);
    const hidden = parameters.q - revealed;

    // Re-randomise σ → σ' = ([r'] h, [r'] s). r' MUST be nonzero or σ₁'
    // degenerates to the identity (which VerifyCred rejects — e(1, κ)
    // is trivially satisfiable).
    var r_prime: Fr = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&r_prime));
    while (true) {
        entropy.scalar(&r_prime);
        if (!r_prime.isZero()) break;
    }
    var r: Fr = undefined;
    entropy.scalar(&r);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&r));
    const sigma1_jac = g1.Jacobian.fromAffine(cred.h).scalarMul(r_prime);
    const sigma1 = sigma1_jac.toAffine();
    const sigma2 = g1.Jacobian.fromAffine(cred.s).scalarMul(r_prime).toAffine();

    // Statement: κ = α · Π βᵢ^{mᵢ} (ALL attributes) · [r] g2, ν = [r] σ₁'.
    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    const kappa = g2.Jacobian.fromAffine(try kappaPlain(vk, attributes)).add(g2gen.scalarMul(r)).toAffine();
    const nu = sigma1_jac.scalarMul(r).toAffine();

    // Sigma-protocol commitments over fresh witnesses: one nonce for the
    // blinding r, one per HIDDEN attribute:
    //   Aw = [r̃] g2 + Σ_{hidden j} [m̃ⱼ] βⱼ   (the κ-side witness)
    //   Bw = [r̃] σ₁'                          (the ν-side witness)
    var r_tilde: Fr = undefined;
    entropy.scalar(&r_tilde);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&r_tilde));
    const m_tilde = try allocator.alloc(Fr, hidden);
    defer {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(m_tilde));
        allocator.free(m_tilde);
    }
    for (m_tilde) |*m| entropy.scalar(m);

    var aw_acc = g2gen.scalarMul(r_tilde);
    {
        var k: usize = 0;
        for (disclosed, vk.betas) |d, beta| {
            if (d) continue;
            aw_acc = aw_acc.add(g2.Jacobian.fromAffine(beta).scalarMul(m_tilde[k]));
            k += 1;
        }
    }
    const aw = aw_acc.toAffine();
    const bw = sigma1_jac.scalarMul(r_tilde).toAffine();

    // Fiat-Shamir challenge over the FULL transcript (see showChallenge).
    const disclosed_values = try allocator.alloc(Fr, revealed);
    defer allocator.free(disclosed_values);
    {
        var k: usize = 0;
        for (disclosed, attributes) |d, m| {
            if (!d) continue;
            disclosed_values[k] = m;
            k += 1;
        }
    }
    const challenge = showChallenge(parameters, vk, sigma1, sigma2, kappa, nu, aw, bw, disclosed, disclosed_values, context);

    // Responses: z = witness + c · secret (ascending attribute-index
    // order for the hidden responses, matching the verifier's walk).
    const response_r = r_tilde.add(challenge.mul(r));
    const responses_m = try allocator.alloc(Fr, hidden);
    errdefer allocator.free(responses_m);
    {
        var k: usize = 0;
        for (disclosed, attributes) |d, m| {
            if (d) continue;
            responses_m[k] = m_tilde[k].add(challenge.mul(m));
            k += 1;
        }
    }
    const disclosed_copy = try allocator.dupe(bool, disclosed);
    return .{
        .sigma1 = sigma1,
        .sigma2 = sigma2,
        .kappa = kappa,
        .nu = nu,
        .challenge = challenge,
        .response_r = response_r,
        .responses_m = responses_m,
        .disclosed = disclosed_copy,
    };
}

/// §4.2 `VerifyCred`: recompute the Fiat-Shamir challenge from the proof's
/// transcript (`κ ‖ ν ‖ σ' ‖ disclosed indices/values ‖ vk`), check every
/// NIZK response equation, enforce `σ₁' ≠ 1`, and finally verify the PS
/// pairing equation `e(σ₁', κ) == e(σ₂' · ν, g2)`. `disclosed` is the
/// mask the VERIFIER asks for (length `q`) and `disclosed_values` its
/// revealed attribute scalars in ascending index order; a proof that
/// reveals any other set is refused (`false`) — the mask is not taken from
/// the proof, or a caller expecting attribute 0 could be handed a proof
/// revealing attribute 2 with the same value. `context` must be the one
/// the prover hashed (see `proveCredential`). Returns `true` iff every
/// check passes; `error.InvalidDisclosure` for the caller's own
/// inconsistent arguments (or a proof whose mask is not length `q`). GATED
/// core.
pub fn verifyCredential(
    allocator: std.mem.Allocator,
    parameters: Parameters,
    vk: VerificationKey,
    proof: ShowProof,
    disclosed: []const bool,
    disclosed_values: []const Fr,
    context: []const u8,
) CoconutError!bool {
    _ = allocator; // recompute-commitment verification is allocation-free
    const q = parameters.q;
    if (vk.betas.len != q or !parameters.consistent()) return error.MismatchedAttributes;
    if (disclosed.len != q or proof.disclosed.len != q) return error.InvalidDisclosure;
    var revealed: usize = 0;
    for (disclosed) |d| revealed += @intFromBool(d);
    if (disclosed_values.len != revealed) return error.InvalidDisclosure;
    if (!std.mem.eql(bool, disclosed, proof.disclosed)) return false;
    if (proof.responses_m.len != q - revealed) return error.InvalidDisclosure;

    // σ₁' ≠ 1 — mandatory: with σ₁' = 1 the pairing equation is trivially
    // satisfiable by σ₂'·ν = 1 without any credential.
    const sigma1_jac = g1.Jacobian.fromAffine(proof.sigma1);
    if (sigma1_jac.isIdentity()) return false;
    // Every point in G1/G2 — a proof built in memory never passed
    // `decodeG1`. Outside G1 the pairing is blind: σ₁' = T of cofactor
    // order, σ₂' = ν = 1 and an NIZK over r = 0 (public data only) pass
    // `e(T, κ) == e(1, g2)` with no credential at all.
    if (!inG1(proof.sigma1) or !inG1(proof.sigma2) or !inG1(proof.nu) or !inG2(proof.kappa)) return false;

    // Public offset A = α · Π_{disclosed i} βᵢ^{vᵢ} from the CLAIMED
    // disclosed values — a wrong claim shifts A, hence Aw', hence the
    // recomputed challenge.
    var a_acc = g2.Jacobian.fromAffine(vk.alpha);
    {
        var k: usize = 0;
        for (disclosed, vk.betas) |d, beta| {
            if (!d) continue;
            a_acc = a_acc.add(g2.Jacobian.fromAffine(beta).scalarMul(disclosed_values[k]));
            k += 1;
        }
    }

    // Recompute the sigma commitments from the responses:
    //   Aw' = [z_r] g2 + Σ_{hidden j} [zⱼ] βⱼ − [c](κ − A)
    //   Bw' = [z_r] σ₁' − [c] ν
    // For an honest proof both collapse to the prover's Aw/Bw; any
    // tampering with κ, ν, σ₁', the responses, the challenge, or the
    // claimed disclosure diverges here and fails the challenge equality.
    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    var aw_acc = g2gen.scalarMul(proof.response_r);
    {
        var k: usize = 0;
        for (disclosed, vk.betas) |d, beta| {
            if (d) continue;
            aw_acc = aw_acc.add(g2.Jacobian.fromAffine(beta).scalarMul(proof.responses_m[k]));
            k += 1;
        }
    }
    const a_minus_kappa = a_acc.add(g2.Jacobian.fromAffine(proof.kappa).negate());
    aw_acc = aw_acc.add(a_minus_kappa.scalarMul(proof.challenge));
    const bw = sigma1_jac.scalarMul(proof.response_r)
        .add(g1.Jacobian.fromAffine(proof.nu).scalarMul(proof.challenge).negate());

    const expected = showChallenge(
        parameters,
        vk,
        proof.sigma1,
        proof.sigma2,
        proof.kappa,
        proof.nu,
        aw_acc.toAffine(),
        bw.toAffine(),
        disclosed,
        disclosed_values,
        context,
    );
    if (!expected.eql(proof.challenge)) return false;

    // PS pairing equation over the re-randomised credential:
    //   e(σ₁', κ) == e(σ₂' · ν, g2)
    // via the product form e(σ₁', κ) · e(−(σ₂'·ν), g2) == 1.
    const s2nu = g1.Jacobian.fromAffine(proof.sigma2).add(g1.Jacobian.fromAffine(proof.nu));
    return bls.pairing.pairingCheck(&.{
        .{ .p = proof.sigma1, .q = proof.kappa },
        .{ .p = s2nu.negate().toAffine(), .q = g2.Affine.generator },
    });
}

// ── tests (real, ungated) ───────────────────────────────────────────────────

test "psSignWithSecret / psVerifyPlain: valid credential accepted, tamper rejected" {
    const allocator = std.testing.allocator;
    const p = try Parameters.generate(allocator, 3);
    defer p.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(0x5151);
    var kk: keys.ThresholdKeys = undefined;
    try keys.keygenSeededForTest(&kk, allocator, prng.random(), 3, 2, 3);
    defer kk.deinit(allocator);

    const attrs = [_]Fr{ frOf(10), frOf(20), frOf(30) };
    const cred = try psSignWithSecret(&kk.master_sk, p, &attrs);

    try std.testing.expect(psVerifyPlain(kk.master_vk, cred, &attrs));

    // tampered s → reject
    var bad = cred;
    bad.s = g1.Jacobian.fromAffine(cred.s).add(g1.Jacobian.fromAffine(cred.h)).toAffine();
    try std.testing.expect(!psVerifyPlain(kk.master_vk, bad, &attrs));

    // wrong attribute → reject
    const wrong = [_]Fr{ frOf(10), frOf(99), frOf(30) };
    try std.testing.expect(!psVerifyPlain(kk.master_vk, cred, &wrong));

    // h == identity, s == a REAL (nonzero) signature value → reject. NOTE:
    // this specific combination is already rejected by the pairing math
    // alone (e(1, kappa) = 1, but e(s, g2) != 1 for a nonzero s), so on its
    // own it does NOT prove the `h != 1` guard in `psVerifyPlain` is
    // load-bearing — see the DEGENERATE FORGERY case right below, which is
    // the actual attack the guard exists to stop.
    const id_cred = Credential{ .h = g1.Affine.identity, .s = cred.s };
    try std.testing.expect(!psVerifyPlain(kk.master_vk, id_cred, &attrs));

    // DEGENERATE FORGERY: h == identity AND s == identity. Both sides of
    // the pairing equation collapse to e(1, x) == 1 for ANY vk/attributes —
    // e(h, kappa) = e(1, kappa) = 1 and e(-s, g2) = e(-1, g2) = 1, so
    // 1 * 1 == 1 regardless of the verification key or claimed attributes.
    // This is the universal forgery the explicit `h != 1` guard exists to
    // block; without it, `(identity, identity)` verifies against EVERY key.
    const forged = Credential{ .h = g1.Affine.identity, .s = g1.Affine.identity };
    try std.testing.expect(!psVerifyPlain(kk.master_vk, forged, &attrs));
}

/// A point of `E(Fp)` outside `G1`: some curve point times `r`, so its order
/// divides the cofactor `h1` (coprime to `r`). The ate pairing is a power of
/// the reduced Tate pairing `t_r(Q, ·)`, trivial on `[r]E`, so `e(T, Q) = 1`
/// for every `Q` — the forger's point.
fn cofactorTorsionPoint() g1.Affine {
    const r_be = [_]u8{
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
        0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    };
    var x: u8 = 1;
    while (true) : (x += 1) {
        var enc = @as([g1.compressed_bytes]u8, @splat(0));
        enc[0] = 0x80;
        enc[g1.compressed_bytes - 1] = x;
        const p = g1.fromBytesCompressedUnchecked(enc) catch continue;
        const t = g1.Jacobian.fromAffine(p).scalarMulBytes(&r_be);
        if (!t.isIdentity()) return t.toAffine();
    }
}

test "SOUNDNESS: a point outside G1 is no credential (no authority signed anything)" {
    const allocator = std.testing.allocator;
    const p = try Parameters.generate(allocator, 2);
    defer p.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(0x7070);
    var kk: keys.ThresholdKeys = undefined;
    try keys.keygenSeededForTest(&kk, allocator, prng.random(), 2, 2, 3);
    defer kk.deinit(allocator);

    const t = cofactorTorsionPoint();
    const t_jac = g1.Jacobian.fromAffine(t);
    if (!t_jac.isOnCurve() or t_jac.subgroupCheck()) return error.ProbePointNotOutsideG1;

    // σ = (T, 1) for ANY key and ANY attribute vector: the pairing is blind
    // to T, so without the subgroup guard both sides are 1.
    const attrs = [_]Fr{ frOf(1234), frOf(5678) };
    const forged = Credential{ .h = t, .s = g1.Affine.identity };
    if (psVerifyPlain(kk.master_vk, forged, &attrs)) return error.PsForgeryAccepted;
    try std.testing.expectError(error.InvalidEncoding, Credential.fromBytes(forged.toBytes()));
    // A signer that takes its base from outside would hand out `[e] T`, i.e.
    // its signing exponent mod the order of T.
    try std.testing.expectError(error.InvalidEncoding, psSignWithBaseForTest(&kk.master_sk, t, &attrs));

    // Show proof from public data only: σ₁' = T, σ₂' = ν = 1, blinding r = 0
    // (so ν = [0] T and no scalar is reduced mod r against a point of another
    // order), κ = α·Π βᵢ^{mᵢ}, and an honest Sigma protocol over that.
    const disclosed = [_]bool{ true, false };
    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    const kappa = try kappaPlain(kk.master_vk, &attrs);
    const r_tilde = frOf(77);
    const m_tilde = frOf(88);
    const aw = g2gen.scalarMul(r_tilde).add(g2.Jacobian.fromAffine(kk.master_vk.betas[1]).scalarMul(m_tilde)).toAffine();
    const bw = t_jac.scalarMul(r_tilde).toAffine();
    const disclosed_values = [_]Fr{attrs[0]};
    const c = showChallenge(p, kk.master_vk, t, g1.Affine.identity, kappa, g1.Affine.identity, aw, bw, &disclosed, &disclosed_values, "");
    var responses_m = [_]Fr{m_tilde.add(c.mul(attrs[1]))};
    var disclosed_mask = disclosed;
    const proof = ShowProof{
        .sigma1 = t,
        .sigma2 = g1.Affine.identity,
        .kappa = kappa,
        .nu = g1.Affine.identity,
        .challenge = c,
        .response_r = r_tilde,
        .responses_m = &responses_m,
        .disclosed = &disclosed_mask,
    };
    if (try verifyCredential(allocator, p, kk.master_vk, proof, &disclosed, &disclosed_values, "")) return error.ShowForgeryAccepted;
    const wire = try proof.toBytes(allocator);
    defer allocator.free(wire);
    try std.testing.expectError(error.InvalidEncoding, ShowProof.fromBytes(allocator, wire));
}

// ── refusals the mutation run of 2026-10-05 found unpinned ─────────────────

/// `(0, 2)`: on `y² = x³ + 4`, of order 3, so outside `G1`.
fn order3Point() g1.Affine {
    var enc = @as([g1.compressed_bytes]u8, @splat(0));
    enc[0] = 0x80;
    return g1.fromBytesCompressedUnchecked(enc) catch unreachable;
}

/// `c mod 3` of the canonical integer: `256 ≡ 1 (mod 3)`, so it is the
/// byte sum mod 3.
fn frMod3(c: Fr) u32 {
    var sum: u32 = 0;
    for (c.toBytes()) |b| sum += b;
    return sum % 3;
}

const Fixture = struct {
    p: Parameters,
    kk: keys.ThresholdKeys,
    attrs: [3]Fr,
    cred: Credential,

    fn init(allocator: std.mem.Allocator, seed: u64) !Fixture {
        const p = try Parameters.generate(allocator, 3);
        errdefer p.deinit(allocator);
        var prng = std.Random.DefaultPrng.init(seed);
        var kk: keys.ThresholdKeys = undefined;
        try keys.keygenSeededForTest(&kk, allocator, prng.random(), 3, 2, 3);
        errdefer kk.deinit(allocator);
        const attrs = [_]Fr{ frOf(10), frOf(20), frOf(30) };
        const c = try psSignWithSecret(&kk.master_sk, p, &attrs);
        return .{ .p = p, .kk = kk, .attrs = attrs, .cred = c };
    }

    fn deinit(self: *Fixture, allocator: std.mem.Allocator) void {
        self.kk.deinit(allocator);
        self.p.deinit(allocator);
    }
};

test "psVerifyPlain refuses s carrying a cofactor-torsion component the pairing cannot see" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA001);
    defer f.deinit(allocator);
    const bad = Credential{ .h = f.cred.h, .s = g1.Jacobian.fromAffine(f.cred.s).add(g1.Jacobian.fromAffine(order3Point())).toAffine() };
    const neg_s = g1.Jacobian.fromAffine(bad.s).negate().toAffine();
    // Premise: the pairing equation alone accepts it.
    try std.testing.expect(bls.pairing.pairingCheck(&.{
        .{ .p = bad.h, .q = try kappaPlain(f.kk.master_vk, &f.attrs) },
        .{ .p = neg_s, .q = g2.Affine.generator },
    }));
    try std.testing.expect(psVerifyPlain(f.kk.master_vk, f.cred, &f.attrs));
    try std.testing.expect(!psVerifyPlain(f.kk.master_vk, bad, &f.attrs));
}

test "signPartial refuses a share, parameters or an attribute vector of another length" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA002);
    defer f.deinit(allocator);
    const share = &f.kk.sk_shares[0];
    const p2 = try Parameters.generate(allocator, 2);
    defer p2.deinit(allocator);
    const share2 = keys.SecretKeyShare{ .index = share.index, .x = share.x, .ys = share.ys[0..2] };
    _ = try signPartial(share, f.p, &f.attrs);
    _ = try signPartial(&share2, p2, f.attrs[0..2]);
    // One of the three differs from the other two.
    try std.testing.expectError(error.MismatchedAttributes, signPartial(&share2, f.p, &f.attrs));
    try std.testing.expectError(error.MismatchedAttributes, signPartial(share, p2, &f.attrs));
    try std.testing.expectError(error.MismatchedAttributes, signPartial(share, f.p, f.attrs[0..2]));
    // A hand-built struct with `q` right and one generator missing.
    var odd = f.p;
    odd.hs = f.p.hs[0..2];
    try std.testing.expectError(error.MismatchedAttributes, signPartial(share, odd, &f.attrs));
}

test "signPartial: one base per attribute vector, the same at every authority" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA005);
    defer f.deinit(allocator);
    const a = try signPartial(&f.kk.sk_shares[0], f.p, &f.attrs);
    const b = try signPartial(&f.kk.sk_shares[1], f.p, &f.attrs);
    const base = g1.toBytesCompressed(try f.p.commonBase(&f.attrs));
    try std.testing.expectEqualSlices(u8, &base, &g1.toBytesCompressed(a.h));
    try std.testing.expectEqualSlices(u8, &base, &g1.toBytesCompressed(b.h));
    try std.testing.expect(psVerifyPlain(f.kk.master_vk, try aggregateCredential(allocator, &.{ a, b }, 2), &f.attrs));
    // Another vector, one position changed at a time, gets another base, so
    // its signature does not combine with the first one.
    for (0..f.attrs.len) |i| {
        var other = f.attrs;
        other[i] = other[i].add(Fr.one);
        const c = try signPartial(&f.kk.sk_shares[1], f.p, &other);
        try std.testing.expect(!std.mem.eql(u8, &base, &g1.toBytesCompressed(c.h)));
        try std.testing.expectError(error.InconsistentBase, aggregateCredential(allocator, &.{ a, c }, 2));
    }
}

test "aggregateCredential refuses t == 0 and partials whose bases differ only in y" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA003);
    defer f.deinit(allocator);
    const a = try signPartial(&f.kk.sk_shares[0], f.p, &f.attrs);
    const b = try signPartial(&f.kk.sk_shares[1], f.p, &f.attrs);
    try std.testing.expectError(error.NotEnoughPartials, aggregateCredential(allocator, &.{ a, b }, 0));
    var neg_b = b;
    neg_b.h = g1.Jacobian.fromAffine(b.h).negate().toAffine();
    try std.testing.expectError(error.InconsistentBase, aggregateCredential(allocator, &.{ a, neg_b }, 2));
}

test "ShowProof.fromBytes refusals: short, misaligned, bad mask byte, response count, kappa outside G2" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA004);
    defer f.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(0xA104);
    const disclosed = [_]bool{ true, false, false };
    const proof = try proveCredentialSeededForTest(allocator, prng.random(), f.p, f.kk.master_vk, f.cred, &f.attrs, &disclosed, "");
    defer proof.deinit(allocator);
    const wire = try proof.toBytes(allocator);
    defer allocator.free(wire);
    (try ShowProof.fromBytes(allocator, wire)).deinit(allocator);

    try std.testing.expectError(error.InvalidEncoding, ShowProof.fromBytes(allocator, wire[0..1]));
    try std.testing.expectError(error.InvalidEncoding, ShowProof.fromBytes(allocator, wire[0 .. wire.len - 1]));
    try std.testing.expectError(error.InvalidDisclosure, ShowProof.fromBytes(allocator, wire[0 .. wire.len - 32]));
    const bad = try allocator.dupe(u8, wire);
    defer allocator.free(bad);
    bad[2] = 2; // mask bytes are 0 or 1
    try std.testing.expectError(error.InvalidEncoding, ShowProof.fromBytes(allocator, bad));
    @memcpy(bad, wire);
    // x = u (c1 = 1, c0 = 0) is on the twist and outside G2.
    const kappa_off = 2 + 3 + 2 * g1.compressed_bytes;
    @memset(bad[kappa_off..][0..g2.compressed_bytes], 0);
    bad[kappa_off] = 0x80;
    bad[kappa_off + g1.compressed_bytes - 1] = 1;
    try std.testing.expectError(error.InvalidEncoding, ShowProof.fromBytes(allocator, bad));
}

test "proveCredential redraws a zero r' (a degenerate draw would give sigma1' = 1)" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA005);
    defer f.deinit(allocator);
    const ZeroFirst = struct {
        inner: std.Random.DefaultPrng,
        zeros: usize = 32,
        fn fill(self: *@This(), buf: []u8) void {
            for (buf) |*b| {
                if (self.zeros > 0) {
                    b.* = 0;
                    self.zeros -= 1;
                } else b.* = self.inner.random().int(u8);
            }
        }
    };
    var zf: ZeroFirst = .{ .inner = std.Random.DefaultPrng.init(0xA105) };
    const disclosed = [_]bool{ false, true, false };
    const proof = try proveCredentialSeededForTest(allocator, std.Random.init(&zf, ZeroFirst.fill), f.p, f.kk.master_vk, f.cred, &f.attrs, &disclosed, "");
    defer proof.deinit(allocator);
    try std.testing.expect(try verifyCredential(allocator, f.p, f.kk.master_vk, proof, &disclosed, &.{f.attrs[1]}, ""));
}

test "verifyCredential refusals: extra disclosed values, a swapped mask, sigma1' = 1, a nu with an order-3 component" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA006);
    defer f.deinit(allocator);
    const vk = f.kk.master_vk;
    var prng = std.Random.DefaultPrng.init(0xA106);
    const disclosed = [_]bool{ true, false, false };
    const proof = try proveCredentialSeededForTest(allocator, prng.random(), f.p, vk, f.cred, &f.attrs, &disclosed, "");
    defer proof.deinit(allocator);
    try std.testing.expect(try verifyCredential(allocator, f.p, vk, proof, &disclosed, &.{f.attrs[0]}, ""));

    try std.testing.expectError(error.InvalidDisclosure, verifyCredential(allocator, f.p, vk, proof, &disclosed, &.{ f.attrs[0], f.attrs[1] }, ""));

    // The proof's own mask must equal the verifier's; nothing else reads it.
    var swapped_mask = [_]bool{ false, true, false };
    var swapped = proof;
    swapped.disclosed = &swapped_mask;
    try std.testing.expect(!try verifyCredential(allocator, f.p, vk, swapped, &disclosed, &.{f.attrs[0]}, ""));

    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    // A = α · β₀^{m₀} (attribute 0 disclosed).
    const a_pt = g2.Jacobian.fromAffine(vk.alpha).add(g2.Jacobian.fromAffine(vk.betas[0]).scalarMul(f.attrs[0]));
    const r = frOf(7);
    const m = [2]Fr{ frOf(1111), frOf(2222) }; // the "hidden attributes" claimed
    const kappa = a_pt.add(g2gen.scalarMul(r))
        .add(g2.Jacobian.fromAffine(vk.betas[1]).scalarMul(m[0]))
        .add(g2.Jacobian.fromAffine(vk.betas[2]).scalarMul(m[1])).toAffine();

    // σ₁' = σ₂' = ν = 1 and an honest Sigma protocol over κ: the pairing
    // equation reads 1 == 1 for any κ — no credential at all.
    {
        const r_t = frOf(31);
        const m_t = [2]Fr{ frOf(32), frOf(33) };
        const aw = g2gen.scalarMul(r_t).add(g2.Jacobian.fromAffine(vk.betas[1]).scalarMul(m_t[0])).add(g2.Jacobian.fromAffine(vk.betas[2]).scalarMul(m_t[1])).toAffine();
        const id = g1.Affine.identity;
        const c = showChallenge(f.p, vk, id, id, kappa, id, aw, id, &disclosed, &.{f.attrs[0]}, "");
        var resp = [2]Fr{ m_t[0].add(c.mul(m[0])), m_t[1].add(c.mul(m[1])) };
        var mask = disclosed;
        const forged = ShowProof{ .sigma1 = id, .sigma2 = id, .kappa = kappa, .nu = id, .challenge = c, .response_r = r_t.add(c.mul(r)), .responses_m = &resp, .disclosed = &mask };
        try std.testing.expect(!try verifyCredential(allocator, f.p, vk, forged, &disclosed, &.{f.attrs[0]}, ""));
    }

    // A real credential (σ₁' = h, σ₂' = s), with ν = [r] h + T for T of
    // order 3: the recomputed Bw' is Bw − [c] T, equal to Bw whenever
    // c ≡ 0 (mod 3) — ground for below — and the pairing is blind to T.
    {
        const kappa_real = g2.Jacobian.fromAffine(try kappaPlain(vk, &f.attrs)).add(g2gen.scalarMul(r)).toAffine();
        const nu = g1.Jacobian.fromAffine(f.cred.h).scalarMul(r).add(g1.Jacobian.fromAffine(order3Point())).toAffine();
        var seed: u64 = 1;
        while (true) : (seed += 1) {
            const r_t = frOf(1000 + seed);
            const m_t = [2]Fr{ frOf(2000 + seed), frOf(3000 + seed) };
            const aw = g2gen.scalarMul(r_t).add(g2.Jacobian.fromAffine(vk.betas[1]).scalarMul(m_t[0])).add(g2.Jacobian.fromAffine(vk.betas[2]).scalarMul(m_t[1])).toAffine();
            const bw = g1.Jacobian.fromAffine(f.cred.h).scalarMul(r_t).toAffine();
            const c = showChallenge(f.p, vk, f.cred.h, f.cred.s, kappa_real, nu, aw, bw, &disclosed, &.{f.attrs[0]}, "");
            if (frMod3(c) != 0) continue;
            var resp = [2]Fr{ m_t[0].add(c.mul(f.attrs[1])), m_t[1].add(c.mul(f.attrs[2])) };
            var mask = disclosed;
            const forged = ShowProof{ .sigma1 = f.cred.h, .sigma2 = f.cred.s, .kappa = kappa_real, .nu = nu, .challenge = c, .response_r = r_t.add(c.mul(r)), .responses_m = &resp, .disclosed = &mask };
            try std.testing.expect(!try verifyCredential(allocator, f.p, vk, forged, &disclosed, &.{f.attrs[0]}, ""));
            break;
        }
    }
}

test "showChallenge: the transcript layout is pinned byte for byte" {
    // Prover and verifier call the same function, so an item dropped from (or
    // added to) the hash is invisible to every round-trip test. A digest over
    // fixed inputs is the only thing that sees it; the layout is versioned by
    // `show_challenge_dst`, so a deliberate change re-pins this value.
    const allocator = std.testing.allocator;
    const p = try Parameters.generate(allocator, 3);
    defer p.deinit(allocator);
    const g1j = g1.Jacobian.fromAffine(g1.Affine.generator);
    const g2j = g2.Jacobian.fromAffine(g2.Affine.generator);
    var betas = [3]g2.Affine{
        g2j.scalarMul(frOf(3)).toAffine(),
        g2j.scalarMul(frOf(5)).toAffine(),
        g2j.scalarMul(frOf(7)).toAffine(),
    };
    const vk = VerificationKey{ .alpha = g2j.scalarMul(frOf(2)).toAffine(), .betas = &betas };
    const mask = [3]bool{ true, false, true };
    const values = [2]Fr{ frOf(11), frOf(12) };
    const c = showChallenge(
        p,
        vk,
        g1j.scalarMul(frOf(13)).toAffine(),
        g1j.scalarMul(frOf(17)).toAffine(),
        g2j.scalarMul(frOf(19)).toAffine(),
        g1j.scalarMul(frOf(23)).toAffine(),
        g2j.scalarMul(frOf(29)).toAffine(),
        g1j.scalarMul(frOf(31)).toAffine(),
        &mask,
        &values,
        "ctx",
    );
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, "02fc69b597fbb074bca91934ff0b556bf6b18690392f1deda5d499e378cb89a3");
    try std.testing.expectEqualSlices(u8, &want, &c.toBytes());
}

test "ShowProof.fromBytes refuses a non-canonical challenge, response_r and hidden response" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA007);
    defer f.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(0xA107);
    const disclosed = [_]bool{ true, false, false };
    const proof = try proveCredentialSeededForTest(allocator, prng.random(), f.p, f.kk.master_vk, f.cred, &f.attrs, &disclosed, "");
    defer proof.deinit(allocator);
    const wire = try proof.toBytes(allocator);
    defer allocator.free(wire);
    const bad = try allocator.dupe(u8, wire);
    defer allocator.free(bad);
    // q:u16 | mask[3] | sigma1 | sigma2 | kappa | nu | challenge | response_r | responses_m
    const challenge_off = 2 + 3 + 2 * g1.compressed_bytes + g2.compressed_bytes + g1.compressed_bytes;
    for ([_]usize{ challenge_off, challenge_off + 32, challenge_off + 64, challenge_off + 96 }) |off| {
        @memcpy(bad, wire);
        @memset(bad[off..][0..32], 0xff); // >= r
        try std.testing.expectError(error.InvalidEncoding, ShowProof.fromBytes(allocator, bad));
    }
}

test "proveCredential and verifyCredential refuse inconsistent arguments with the documented errors" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA008);
    defer f.deinit(allocator);
    const vk = f.kk.master_vk;
    const short_vk = VerificationKey{ .alpha = vk.alpha, .betas = vk.betas[0..2] };
    var prng = std.Random.DefaultPrng.init(0xA108);
    const rnd = prng.random();
    const disclosed = [_]bool{ true, false, false };

    try std.testing.expectError(error.MismatchedAttributes, proveCredentialSeededForTest(allocator, rnd, f.p, vk, f.cred, f.attrs[0..2], &disclosed, ""));
    try std.testing.expectError(error.MismatchedAttributes, proveCredentialSeededForTest(allocator, rnd, f.p, short_vk, f.cred, &f.attrs, &disclosed, ""));
    try std.testing.expectError(error.InvalidDisclosure, proveCredentialSeededForTest(allocator, rnd, f.p, vk, f.cred, &f.attrs, disclosed[0..2], ""));

    const proof = try proveCredentialSeededForTest(allocator, rnd, f.p, vk, f.cred, &f.attrs, &disclosed, "");
    defer proof.deinit(allocator);
    const values = [_]Fr{f.attrs[0]};
    try std.testing.expect(try verifyCredential(allocator, f.p, vk, proof, &disclosed, &values, ""));

    try std.testing.expectError(error.MismatchedAttributes, verifyCredential(allocator, f.p, short_vk, proof, &disclosed, &values, ""));
    // The proof's own mask is not of length q (the verifier's is).
    var short_mask = proof;
    short_mask.disclosed = proof.disclosed[0..2];
    try std.testing.expectError(error.InvalidDisclosure, verifyCredential(allocator, f.p, vk, short_mask, &disclosed, &values, ""));
    // One response too many for the verifier's mask (q - revealed = 2).
    var long_resp = proof;
    var extra = [_]Fr{ proof.responses_m[0], proof.responses_m[1], Fr.one };
    long_resp.responses_m = &extra;
    try std.testing.expectError(error.InvalidDisclosure, verifyCredential(allocator, f.p, vk, long_resp, &disclosed, &values, ""));
}

test "aggregateCredential refuses partials whose bases differ only in x or only in the infinity flag" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA009);
    defer f.deinit(allocator);
    const a = try signPartial(&f.kk.sk_shares[0], f.p, &f.attrs);
    const b = try signPartial(&f.kk.sk_shares[1], f.p, &f.attrs);
    _ = try aggregateCredential(allocator, &.{ a, b }, 2);
    try std.testing.expectError(error.DuplicateIndex, aggregateCredential(allocator, &.{ a, a }, 2));
    var zero = b;
    zero.index = 0;
    try std.testing.expectError(error.InvalidIndex, aggregateCredential(allocator, &.{ a, zero }, 2));
    var bx = b;
    bx.h.x = bx.h.x.add(bls.Fp.one);
    try std.testing.expectError(error.InconsistentBase, aggregateCredential(allocator, &.{ a, bx }, 2));
    var binf = b;
    binf.h.infinity = true;
    try std.testing.expectError(error.InconsistentBase, aggregateCredential(allocator, &.{ a, binf }, 2));
}

/// An honest Sigma protocol over a real credential `(h, s)` for the claim
/// "attribute 0 is disclosed, 1 and 2 are hidden", with the caller's
/// perturbed `sigma2` / `kappa` / `nu`. Returns the proof; `resp` is the
/// caller's storage for the responses, `mask` for the mask.
fn forgeShow(
    f: *const Fixture,
    sigma2: g1.Affine,
    kappa: g2.Affine,
    nu: g1.Affine,
    r: Fr,
    r_t: Fr,
    m_t: [2]Fr,
    resp: *[2]Fr,
    mask: *[3]bool,
) ShowProof {
    const vk = f.kk.master_vk;
    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    const disclosed = [3]bool{ true, false, false };
    const aw = g2gen.scalarMul(r_t).add(g2.Jacobian.fromAffine(vk.betas[1]).scalarMul(m_t[0])).add(g2.Jacobian.fromAffine(vk.betas[2]).scalarMul(m_t[1])).toAffine();
    const bw = g1.Jacobian.fromAffine(f.cred.h).scalarMul(r_t).toAffine();
    const c = showChallenge(f.p, vk, f.cred.h, sigma2, kappa, nu, aw, bw, &disclosed, &.{f.attrs[0]}, "");
    resp.* = .{ m_t[0].add(c.mul(f.attrs[1])), m_t[1].add(c.mul(f.attrs[2])) };
    mask.* = disclosed;
    return .{ .sigma1 = f.cred.h, .sigma2 = sigma2, .kappa = kappa, .nu = nu, .challenge = c, .response_r = r_t.add(c.mul(r)), .responses_m = resp, .disclosed = mask };
}

test "verifyCredential refuses a sigma2 outside G1 (the pairing cannot see it)" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA00A);
    defer f.deinit(allocator);
    const vk = f.kk.master_vk;
    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    const r = frOf(7);
    const kappa = g2.Jacobian.fromAffine(try kappaPlain(vk, &f.attrs)).add(g2gen.scalarMul(r)).toAffine();
    const nu = g1.Jacobian.fromAffine(f.cred.h).scalarMul(r).toAffine();
    const disclosed = [_]bool{ true, false, false };
    var resp: [2]Fr = undefined;
    var mask: [3]bool = undefined;

    // Control: the honest forgery harness accepts the genuine sigma2.
    const ok = forgeShow(&f, f.cred.s, kappa, nu, r, frOf(41), .{ frOf(42), frOf(43) }, &resp, &mask);
    try std.testing.expect(try verifyCredential(allocator, f.p, vk, ok, &disclosed, &.{f.attrs[0]}, ""));

    // sigma2' = s + T, T of order 3: the prover hashes whatever it sends, so
    // the Sigma protocol passes, and the pairing is blind to T.
    const bad_s2 = g1.Jacobian.fromAffine(f.cred.s).add(g1.Jacobian.fromAffine(order3Point())).toAffine();
    const bad = forgeShow(&f, bad_s2, kappa, nu, r, frOf(41), .{ frOf(42), frOf(43) }, &resp, &mask);
    const s2nu = g1.Jacobian.fromAffine(bad_s2).add(g1.Jacobian.fromAffine(nu));
    try std.testing.expect(bls.pairing.pairingCheck(&.{
        .{ .p = bad.sigma1, .q = bad.kappa },
        .{ .p = s2nu.negate().toAffine(), .q = g2.Affine.generator },
    }));
    try std.testing.expect(!try verifyCredential(allocator, f.p, vk, bad, &disclosed, &.{f.attrs[0]}, ""));
}

/// `c mod 13` of the canonical big-endian integer.
fn frMod13(c: Fr) u32 {
    var acc: u32 = 0;
    for (c.toBytes()) |b| acc = (acc * 256 + b) % 13;
    return acc;
}

test "verifyCredential refuses a kappa outside G2 (order-13 component)" {
    const allocator = std.testing.allocator;
    var f = try Fixture.init(allocator, 0xA00B);
    defer f.deinit(allocator);
    const vk = f.kk.master_vk;
    const g2gen = g2.Jacobian.fromAffine(g2.Affine.generator);
    // [r * h2 / 13^2] Q for a twist point Q outside G2 lies in the 13-primary part
    // (13^2 exactly divides the cofactor h2); one more [13] brings an order-169 point to 13.
    var k_be: [96]u8 = undefined;
    _ = try std.fmt.hexToBytes(&k_be, "0004005449cda731a7136c440a0c65b728ba1c1fa6b6708356f3b9bdc84396cab33907d71557a7d33677f5d45f7cedb8cfdac10ff1fc5b48d6461e907737d78e96568f2d18c750b4b3ca5c33c3fd8ff8a70629888281914529f4e3380941cfdd");
    var t13: g2.Jacobian = undefined;
    var x: u8 = 1;
    while (true) : (x += 1) {
        var enc = @as([g2.compressed_bytes]u8, @splat(0));
        enc[0] = 0x80;
        enc[g1.compressed_bytes - 1] = 1; // c1 = 1
        enc[g2.compressed_bytes - 1] = x; // c0 = x
        const q = g2.fromBytesCompressedUnchecked(enc) catch continue;
        t13 = g2.Jacobian.fromAffine(q).scalarMulBytes(&k_be);
        if (t13.isIdentity()) continue;
        if (!t13.scalarMulBytes(&[_]u8{13}).isIdentity()) t13 = t13.scalarMulBytes(&[_]u8{13});
        break;
    }
    try std.testing.expect(t13.isOnCurve() and !t13.subgroupCheck());
    try std.testing.expect(t13.scalarMulBytes(&[_]u8{13}).isIdentity());

    const r = frOf(7);
    const kappa_real = g2.Jacobian.fromAffine(try kappaPlain(vk, &f.attrs)).add(g2gen.scalarMul(r));
    const kappa = kappa_real.add(t13).toAffine();
    const nu = g1.Jacobian.fromAffine(f.cred.h).scalarMul(r).toAffine();
    const disclosed = [_]bool{ true, false, false };
    var resp: [2]Fr = undefined;
    var mask: [3]bool = undefined;
    // Recomputed Aw' = Aw - [c] T13, equal to Aw whenever c = 0 (mod 13):
    // search the prover's nonces for such a challenge.
    var seed: u64 = 1;
    while (true) : (seed += 1) {
        const proof = forgeShow(&f, f.cred.s, kappa, nu, r, frOf(1000 + seed), .{ frOf(2000 + seed), frOf(3000 + seed) }, &resp, &mask);
        if (frMod13(proof.challenge) != 0) continue;
        // Premise 1: the Sigma protocol alone accepts (the torsion cancels).
        try std.testing.expect(t13.scalarMul(proof.challenge).isIdentity());
        // Premise 2, why the answer is "refused" with or without verify's own
        // subgroup check: the pairing is NOT blind to this torsion (its Miller
        // loop is not bilinear off G2), so the check is defence in depth.
        const s2nu = g1.Jacobian.fromAffine(proof.sigma2).add(g1.Jacobian.fromAffine(proof.nu));
        try std.testing.expect(!bls.pairing.pairingCheck(&.{
            .{ .p = proof.sigma1, .q = proof.kappa },
            .{ .p = s2nu.negate().toAffine(), .q = g2.Affine.generator },
        }));
        try std.testing.expect(!try verifyCredential(allocator, f.p, vk, proof, &disclosed, &.{f.attrs[0]}, ""));
        break;
    }
}

test "Credential / PartialCredential codec round-trips" {
    const allocator = std.testing.allocator;
    const p = try Parameters.generate(allocator, 2);
    defer p.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(7);
    var kk: keys.ThresholdKeys = undefined;
    try keys.keygenSeededForTest(&kk, allocator, prng.random(), 2, 2, 3);
    defer kk.deinit(allocator);
    const attrs = [_]Fr{ frOf(3), frOf(4) };
    const cred = try psSignWithSecret(&kk.master_sk, p, &attrs);

    const back = try Credential.fromBytes(cred.toBytes());
    try std.testing.expect(g1Eql(back.h, cred.h) and g1Eql(back.s, cred.s));

    const part = PartialCredential{ .index = 2, .h = cred.h, .s = cred.s };
    const pback = try PartialCredential.fromBytes(part.toBytes());
    try std.testing.expect(pback.index == 2 and g1Eql(pback.h, cred.h));
}

test "ShowProof codec round-trip (hand-constructed artifact, no gated core)" {
    const allocator = std.testing.allocator;
    const responses = try allocator.dupe(Fr, &[_]Fr{ frOf(101), frOf(202) });
    const disclosed = try allocator.dupe(bool, &[_]bool{ true, false, false });
    const proof = ShowProof{
        .sigma1 = g1.Affine.generator,
        .sigma2 = g1.Affine.generator,
        .kappa = g2.Affine.generator,
        .nu = g1.Affine.generator,
        .challenge = frOf(9),
        .response_r = frOf(8),
        .responses_m = responses,
        .disclosed = disclosed,
    };
    defer proof.deinit(allocator);

    const bytes = try proof.toBytes(allocator);
    defer allocator.free(bytes);
    const back = try ShowProof.fromBytes(allocator, bytes);
    defer back.deinit(allocator);

    try std.testing.expect(back.challenge.eql(proof.challenge));
    try std.testing.expect(back.response_r.eql(proof.response_r));
    try std.testing.expectEqual(@as(usize, 2), back.responses_m.len);
    try std.testing.expect(back.responses_m[0].eql(frOf(101)));
    try std.testing.expectEqualSlices(bool, disclosed, back.disclosed);
}

test "gate is flipped: the gated end-to-end tests EXECUTE (no silent skip)" {
    // Inversion of the scaffold-era assertion (which pinned the gate to
    // false while the cores were @panic stubs): the cores are implemented,
    // so the gate MUST be on — otherwise the harness's end-to-end anchor
    // and soundness rejections would silently SKIP instead of asserting.
    try std.testing.expect(gate.fable_core_implemented);
}

fn frOf(v: u64) Fr {
    var buf: [32]u8 = @as([32]u8, @splat(0));
    std.mem.writeInt(u64, buf[24..32], v, .big);
    return Fr.fromBytes(buf) catch unreachable;
}

fn g1Eql(a: g1.Affine, b: g1.Affine) bool {
    return a.x.eql(b.x) and a.y.eql(b.y) and a.infinity == b.infinity;
}

// ── fuzz: untrusted-wire decoders never panic/OOB on arbitrary bytes ──────

const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");
const CredMark = fz.Marker(enum { accepted, refused, canonical_roundtrip });
const PartMark = fz.Marker(enum { accepted, refused, canonical_roundtrip });
const ProofMark = fz.Marker(enum { accepted, refused, canonical_roundtrip, disclosure_refused, hidden_responses });
const ProtoMark = fz.Marker(enum { genuine_accepted, plain_verified, wrong_value_refused, wrong_context_refused, wrong_mask_refused, flipped_proof_refused, other_key_refused });

/// A genuine encoded credential: `[k1]G1`, `[k2]G1` (compressed).
fn genuineCredentialBytes(src: anytype) [Credential.encoded_bytes]u8 {
    const c: Credential = .{
        .h = g1.Jacobian.fromAffine(g1.Affine.generator).scalarMul(frOf(1 + src.valueRangeAtMost(u16, 0, 1000))).toAffine(),
        .s = g1.Jacobian.fromAffine(g1.Affine.generator).scalarMul(frOf(1 + src.valueRangeAtMost(u16, 0, 1000))).toAffine(),
    };
    return c.toBytes();
}

fn fuzzCredentialDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzCredentialDecode(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzCredentialDecode(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var buf: [Credential.encoded_bytes]u8 = undefined;
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        // Real encodings with 0-3 octets damaged; uniform bytes almost never
        // are a point on the curve.
        const g = genuineCredentialBytes(src);
        _ = fz.damage(src, &buf, &g);
        if (src.value(bool)) @memcpy(&buf, &g);
        if (src.value(bool)) buf[src.index(buf.len)] = src.value(u8);
    } else src.bytes(&buf);
    const cred = Credential.fromBytes(buf) catch {
        CredMark.mark(.refused);
        return;
    };
    CredMark.mark(.accepted);
    // What decodes re-encodes to the very octets it came from (no second
    // spelling of the same credential).
    if (!std.mem.eql(u8, &cred.toBytes(), &buf)) return error.NonCanonicalCredentialAccepted;
    CredMark.mark(.canonical_roundtrip);
}
test "fuzz Credential.fromBytes never panics" {
    try std.testing.fuzz({}, fuzzCredentialDecodeSmith, .{});
}
test "fuzz driver: COCONUT_FUZZ (credential decode)" {
    try fz.fuzz_driver.run(fuzzCredentialDecode, .{ .prefix = "COCONUT_FUZZ", .name = "coconut-credential-decode" });
}
test "fuzz harness: credential decode, 300 seeds, reaches every outcome" {
    try CredMark.reach(fuzzCredentialDecode, "coconut-credential-decode", 300);
}

fn fuzzPartialCredentialDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzPartialCredentialDecode(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzPartialCredentialDecode(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var buf: [PartialCredential.encoded_bytes]u8 = undefined;
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        const c = genuineCredentialBytes(src);
        var g: [PartialCredential.encoded_bytes]u8 = undefined;
        std.mem.writeInt(u64, g[0..8], src.value(u64), .big);
        @memcpy(g[8..], &c);
        _ = fz.damage(src, &buf, &g);
        if (src.value(bool)) @memcpy(&buf, &g);
    } else src.bytes(&buf);
    const part = PartialCredential.fromBytes(buf) catch {
        PartMark.mark(.refused);
        return;
    };
    PartMark.mark(.accepted);
    if (!std.mem.eql(u8, &part.toBytes(), &buf)) return error.NonCanonicalPartialAccepted;
    PartMark.mark(.canonical_roundtrip);
}
test "fuzz PartialCredential.fromBytes never panics" {
    try std.testing.fuzz({}, fuzzPartialCredentialDecodeSmith, .{});
}
test "fuzz driver: COCONUT_FUZZ (partial decode)" {
    try fz.fuzz_driver.run(fuzzPartialCredentialDecode, .{ .prefix = "COCONUT_FUZZ", .name = "coconut-partial-decode" });
}
test "fuzz harness: partial decode, 300 seeds, reaches every outcome" {
    try PartMark.reach(fuzzPartialCredentialDecode, "coconut-partial-decode", 300);
}

/// `testkit.fuzz` — see that module for why a corpus entry is not the frame.
const tkfuzz = @import("testkit").fuzz;

/// The harness buffer, and therefore the largest proof the corpus can carry.
/// ⚠ A seed longer than this reads back EMPTY, not truncated — `Smith.slice`
/// falls back to the range minimum — so the builder below asserts the encoded
/// proof fits rather than letting it vanish.
const show_proof_buf_len = 1024;
const show_proof_seed_count = 8;

/// The corpus both the harness and its guard replay. A valid `ShowProof`
/// encoding carries four COMPRESSED group elements and three `Fr` scalars, so
/// only the module's own `toBytes` can produce one — a hand-written byte
/// string dies at `g1.fromBytesCompressed` on the first of them, which is a
/// refusal path this corpus is not about.
const ShowProofCorpus = struct {
    stores: [show_proof_seed_count][4 + show_proof_buf_len]u8 = undefined,
    slots: [show_proof_seed_count][]const u8 = undefined,

    fn build(self: *ShowProofCorpus, allocator: std.mem.Allocator) ![]const []const u8 {
        const responses = try allocator.dupe(Fr, &[_]Fr{ frOf(101), frOf(202) });
        const disclosed = try allocator.dupe(bool, &[_]bool{ true, false, false });
        const proof = ShowProof{
            .sigma1 = g1.Affine.generator,
            .sigma2 = g1.Affine.generator,
            .kappa = g2.Affine.generator,
            .nu = g1.Affine.generator,
            .challenge = frOf(9),
            .response_r = frOf(8),
            .responses_m = responses,
            .disclosed = disclosed,
        };
        defer proof.deinit(allocator);
        const bytes = try proof.toBytes(allocator);
        defer allocator.free(bytes);
        try std.testing.expect(bytes.len <= show_proof_buf_len);

        // A scratch copy for the mutants, so each seed is independent.
        var mutant: [show_proof_buf_len]u8 = undefined;

        // 0: the encoding the round-trip test produces. Decodes.
        self.slots[0] = tkfuzz.seedInto(&self.stores[0], bytes);
        // 1: one octet short — `(len - floor) % 32 != 0`.
        self.slots[1] = tkfuzz.seedInto(&self.stores[1], bytes[0 .. bytes.len - 1]);
        // 2: a `disclosed` octet that is neither 0 nor 1.
        @memcpy(mutant[0..bytes.len], bytes);
        mutant[2] = 2;
        self.slots[2] = tkfuzz.seedInto(&self.stores[2], mutant[0..bytes.len]);
        // 3: one extra scalar, so `k + revealed != q` → InvalidDisclosure.
        @memcpy(mutant[0..bytes.len], bytes);
        @memset(mutant[bytes.len..][0..32], 0);
        self.slots[3] = tkfuzz.seedInto(&self.stores[3], mutant[0 .. bytes.len + 32]);
        // 4: `q` declared 0xFFFF against the same buffer — the classic
        // attacker-controlled count against the real length.
        @memcpy(mutant[0..bytes.len], bytes);
        std.mem.writeInt(u16, mutant[0..2], 0xFFFF, .big);
        self.slots[4] = tkfuzz.seedInto(&self.stores[4], mutant[0..bytes.len]);
        // 5: `q = 0`, so every hidden response has to account for itself.
        @memcpy(mutant[0..bytes.len], bytes);
        std.mem.writeInt(u16, mutant[0..2], 0, .big);
        self.slots[5] = tkfuzz.seedInto(&self.stores[5], mutant[0..bytes.len]);
        // 6: the right length, all zeros — invalid compressed points.
        @memset(mutant[0..bytes.len], 0);
        self.slots[6] = tkfuzz.seedInto(&self.stores[6], mutant[0..bytes.len]);
        // 7: two octets: past the `bytes.len < 2` check and nothing else.
        self.slots[7] = tkfuzz.seedInto(&self.stores[7], &[_]u8{ 0x00, 0x00 });
        return &self.slots;
    }
};

test "fuzz ShowProof.fromBytes never panics" {
    var corpus: ShowProofCorpus = .{};
    const seeds = try corpus.build(std.testing.allocator);
    try std.testing.fuzz({}, fuzzShowProofDecodeSmith, .{ .corpus = seeds });
}

var proof_corpus_cache: ?ShowProofCorpus = null;

fn proofCorpusEntries() []const []const u8 {
    if (proof_corpus_cache == null) {
        proof_corpus_cache = .{};
        _ = proof_corpus_cache.?.build(std.heap.page_allocator) catch unreachable; // global-alloc-ok: process-lifetime fuzz/test fixture cached across driver runs, outlives testing.allocator's per-test teardown
    }
    return &proof_corpus_cache.?.slots;
}

test "fuzz driver: COCONUT_FUZZ (showproof decode)" {
    try fz.fuzz_driver.run(fuzzShowProofDecode, .{ .prefix = "COCONUT_FUZZ", .name = "coconut-showproof-decode" });
}
test "fuzz harness: showproof decode, 300 seeds, reaches every outcome" {
    try ProofMark.reach(fuzzShowProofDecode, "coconut-showproof-decode", 300);
}

fn fuzzShowProofDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzShowProofDecode(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzShowProofDecode(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [show_proof_buf_len]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 for every input and `fromBytes` refused on its
    // `bytes.len < 2` line, with the proof sitting unread in `buf`. The
    // "attacker-controlled count vs. actual buffer length" surface the comment
    // below describes was never entered once. Measured 2026-09-07 over the
    // corpus above: **0 of 8 seeds non-empty and 0 proofs decoded before, 8 of
    // 8 non-empty and 1 decoded after.**
    const len: usize = fz.drawInput(S, src, &buf, proofCorpusEntries());
    // Self-describing (length-prefixed `q`, then a `disclosed` mask, then a
    // count of remaining 32-byte scalars derived from the REST of the
    // buffer) — the classic "attacker-controlled count vs. actual buffer
    // length" surface. Must never panic/OOB, only return a typed error.
    const proof = ShowProof.fromBytes(gpa, buf[0..len]) catch |e| {
        ProofMark.mark(.refused);
        if (e == error.InvalidDisclosure) ProofMark.mark(.disclosure_refused);
        return;
    };
    defer proof.deinit(gpa);
    ProofMark.mark(.accepted);
    if (proof.responses_m.len != 0) ProofMark.mark(.hidden_responses);
    const again = try proof.toBytes(gpa);
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, buf[0..len])) return error.NonCanonicalProofAccepted;
    ProofMark.mark(.canonical_roundtrip);
}

test "corpus: every ShowProof seed reaches fromBytes, and the counts are pinned" {
    // ⭐ Built from `ShowProofCorpus.build`, the same call the harness makes:
    // a guard measuring a different corpus is not a guard.
    //
    // `q_walked` is pinned beside `decoded`: it counts the `disclosed` octets
    // the decoder actually walked, across all seeds, which the empty input
    // cannot move — and it notices a seed being shortened as well as dropped.
    var corpus: ShowProofCorpus = .{};
    const seeds = try corpus.build(std.testing.allocator);

    var nonempty: usize = 0;
    var decoded: usize = 0;
    var q_walked: usize = 0;
    var typed_errors: usize = 0;
    for (seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [show_proof_buf_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (ShowProof.fromBytes(std.testing.allocator, buf[0..len])) |p| {
            defer p.deinit(std.testing.allocator);
            decoded += 1;
            q_walked += p.disclosed.len;
        } else |_| {
            typed_errors += 1;
        }
    }
    try std.testing.expectEqual(seeds.len, nonempty);
    // Measured 2026-09-07: with the collapsing draw, 0 non-empty, 0 decoded
    // and 0 disclosure octets walked — the same empty slice eight times.
    try std.testing.expectEqual(@as(usize, 1), decoded);
    try std.testing.expectEqual(@as(usize, 3), q_walked);
    try std.testing.expectEqual(@as(usize, 7), typed_errors);
}

// ── RNG-seam pin (B6, 2026-08-12) ───────────────────────────────────────────

test "proveCredential takes std.Io; the seeded form exists only under a name that says so" {
    const gen_params = @typeInfo(@TypeOf(proveCredential)).@"fn".param_types;
    // Two shows under a nonce stream that repeats (a re-seeded PRNG, a forked
    // process inheriting PRNG state) give two transcripts with the same
    // witnesses `r̃`/`m̃` but a different challenge `c` — the standard
    // Sigma-protocol two-transcript extraction, which recovers the HIDDEN
    // attributes and the blinding `r`. That is the module's entire purpose,
    // gone. `proveCredential`'s draws go through `Entropy.scalar` →
    // `Fr.random`, fail-closed on `std.Io.randomSecure` (`entropy.fill`), not
    // the silently-degrading `std.Io.random`.
    try std.testing.expectEqual(std.Io, gen_params[1].?);
    const test_params = @typeInfo(@TypeOf(proveCredentialSeededForTest)).@"fn".param_types;
    try std.testing.expectEqual(std.Random, test_params[1].?);
}

// ── fuzz: the whole issue -> show -> verify protocol, with damage ───────────

/// One key set for every run (key generation and parameter derivation are the
/// expensive, not the interesting, part): q = 3 attributes, a 2-of-3 authority
/// set, plus a second, unrelated key set for the wrong-key control.
const ProtoFixture = struct {
    params: Parameters,
    keys_a: keys.ThresholdKeys,
    keys_b: keys.ThresholdKeys,
};
var proto_fixture: ?ProtoFixture = null;

fn protoFixture() *const ProtoFixture {
    if (proto_fixture == null) {
        const gpa = std.heap.page_allocator; // global-alloc-ok: process-lifetime fuzz/test fixture cached across driver runs, outlives testing.allocator's per-test teardown
        var prng = std.Random.DefaultPrng.init(0xC0C0);
        var f: ProtoFixture = undefined;
        f.params = Parameters.generate(gpa, 3) catch unreachable;
        keys.keygenSeededForTest(&f.keys_a, gpa, prng.random(), 3, 2, 3) catch unreachable;
        keys.keygenSeededForTest(&f.keys_b, gpa, prng.random(), 3, 2, 3) catch unreachable;
        proto_fixture = f;
    }
    return &proto_fixture.?;
}

test "fuzz: threshold issuance, show and verify; wrong value, mask, context, key and flipped proof octets are refused" {
    try std.testing.fuzz({}, fuzzProtocolSmith, .{});
}

test "fuzz driver: COCONUT_FUZZ (protocol)" {
    // A run is two partial signatures, an aggregation, a show and up to seven
    // pairing-based verifications: one run is worth many parser runs.
    try fz.fuzz_driver.run(fuzzProtocol, .{ .prefix = "COCONUT_FUZZ", .name = "coconut-protocol", .scale = 1000 });
}

test "fuzz harness: protocol, 6 seeds, reaches every outcome" {
    try ProtoMark.reach(fuzzProtocol, "coconut-protocol", 6);
}

fn fuzzProtocolSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzProtocol(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}

fn fuzzProtocol(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const f = protoFixture();
    var prng_seed: [8]u8 = undefined;
    src.bytes(&prng_seed);
    var prng = std.Random.DefaultPrng.init(std.mem.readInt(u64, &prng_seed, .little));

    const attrs = [_]Fr{ frOf(src.value(u32)), frOf(src.value(u32)), frOf(src.value(u32)) };
    const first = src.valueRangeAtMost(u8, 0, 2);
    const second = (first + 1 + src.valueRangeAtMost(u8, 0, 1)) % 3;
    const partials = [_]PartialCredential{
        try signPartial(&f.keys_a.sk_shares[first], f.params, &attrs),
        try signPartial(&f.keys_a.sk_shares[second], f.params, &attrs),
    };
    const credential = try aggregateCredential(gpa, &partials, 2);
    if (!psVerifyPlain(f.keys_a.master_vk, credential, &attrs)) return error.GenuineCredentialRefused;
    ProtoMark.mark(.plain_verified);

    var disclosed: [3]bool = undefined;
    var values: [3]Fr = undefined;
    var nv: usize = 0;
    for (&disclosed, 0..) |*d, i| {
        d.* = src.value(bool);
        if (d.*) {
            values[nv] = attrs[i];
            nv += 1;
        }
    }
    const ctx = "fuzz-gate/nonce-0001";
    const proof = try proveCredentialSeededForTest(gpa, prng.random(), f.params, f.keys_a.master_vk, credential, &attrs, &disclosed, ctx);
    defer proof.deinit(gpa);
    if (!try verifyCredential(gpa, f.params, f.keys_a.master_vk, proof, &disclosed, values[0..nv], ctx)) return error.GenuineShowRefused;
    ProtoMark.mark(.genuine_accepted);

    // The wire form carries it, byte for byte.
    const wire = try proof.toBytes(gpa);
    defer gpa.free(wire);
    {
        const back = try ShowProof.fromBytes(gpa, wire);
        defer back.deinit(gpa);
        if (!try verifyCredential(gpa, f.params, f.keys_a.master_vk, back, &disclosed, values[0..nv], ctx)) return error.RoundTrippedShowRefused;
    }

    // Another context / another gate's mask / another key: refused.
    if (try verifyCredential(gpa, f.params, f.keys_a.master_vk, proof, &disclosed, values[0..nv], "fuzz-gate/nonce-0002")) return error.ReplayAcceptedAtOtherContext;
    ProtoMark.mark(.wrong_context_refused);
    if (try verifyCredential(gpa, f.params, f.keys_b.master_vk, proof, &disclosed, values[0..nv], ctx)) return error.AcceptedUnderOtherKey;
    ProtoMark.mark(.other_key_refused);

    // A different value for the first disclosed attribute (when there is one).
    if (nv > 0) {
        var wrong = values;
        wrong[0] = wrong[0].add(Fr.one);
        if (try verifyCredential(gpa, f.params, f.keys_a.master_vk, proof, &disclosed, wrong[0..nv], ctx)) return error.WrongDisclosedValueAccepted;
        ProtoMark.mark(.wrong_value_refused);
    }
    // A different mask of the same size: refused (not an error).
    {
        var other = disclosed;
        const i = src.index(3);
        const j = (i + 1 + src.index(2)) % 3;
        if (other[i] != other[j]) {
            std.mem.swap(bool, &other[i], &other[j]);
            if (try verifyCredential(gpa, f.params, f.keys_a.master_vk, proof, &other, values[0..nv], ctx)) return error.OtherMaskAccepted;
            ProtoMark.mark(.wrong_mask_refused);
        }
    }

    // One flipped octet anywhere in the encoded proof: refused at decode or
    // at verification.
    const copy = try gpa.dupe(u8, wire);
    defer gpa.free(copy);
    copy[src.index(copy.len)] ^= @as(u8, 1) << @intCast(src.valueRangeAtMost(u8, 0, 7));
    if (ShowProof.fromBytes(gpa, copy)) |bent| {
        defer bent.deinit(gpa);
        const ok = verifyCredential(gpa, f.params, f.keys_a.master_vk, bent, &disclosed, values[0..nv], ctx) catch false;
        if (ok) return error.FlippedProofAccepted;
    } else |_| {}
    ProtoMark.mark(.flipped_proof_refused);
}

// ── no-panic sweep 2026-12-22 ────────────────────────────────────────────────

test "sweep: a wrong attribute count or an unusable base is an error in every signing and commitment helper" {
    const allocator = std.testing.allocator;
    const p = try Parameters.generate(allocator, 2);
    defer p.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(0x5EE3);
    var kk: keys.ThresholdKeys = undefined;
    try keys.keygenSeededForTest(&kk, allocator, prng.random(), 2, 2, 3);
    defer kk.deinit(allocator);
    const attrs = [_]Fr{ frOf(1), frOf(2), frOf(3) };
    const h = try p.commonBase(attrs[0..2]);
    const good = try psSignWithSecret(&kk.master_sk, p, attrs[0..2]);
    try std.testing.expect(g1Eql(good.h, h));
    try std.testing.expect(g1Eql(good.s, (try psSignWithBaseForTest(&kk.master_sk, h, attrs[0..2])).s));
    for ([_][]const Fr{ attrs[0..1], attrs[0..3] }) |wrong| {
        var e: Fr = undefined;
        try std.testing.expectError(error.MismatchedAttributes, signingExponent(&e, &kk.master_sk, wrong));
        try std.testing.expectError(error.MismatchedAttributes, psSignWithSecret(&kk.master_sk, p, wrong));
        try std.testing.expectError(error.MismatchedAttributes, psSignWithBaseForTest(&kk.master_sk, h, wrong));
        try std.testing.expectError(error.MismatchedAttributes, kappaPlain(kk.master_vk, wrong));
        try std.testing.expect(!psVerifyPlain(kk.master_vk, good, wrong));
        try std.testing.expectError(error.MismatchedAttributes, p.commitAttributes(wrong));
        try std.testing.expectError(error.MismatchedAttributes, p.commonBase(wrong));
    }
    // `[e] T` for a small-order `T` would give `e` modulo that order.
    try std.testing.expectError(error.InvalidEncoding, psSignWithBaseForTest(&kk.master_sk, cofactorTorsionPoint(), attrs[0..2]));
    try std.testing.expectError(error.InvalidEncoding, psSignWithBaseForTest(&kk.master_sk, g1.Affine.identity, attrs[0..2]));
    // Parameters for more attributes than the key has.
    const three = try params_mod.Parameters.generate(allocator, 3);
    defer three.deinit(allocator);
    try std.testing.expectError(error.MismatchedAttributes, psSignWithSecret(&kk.master_sk, three, attrs[0..3]));
    // Parameters whose `hs` is not `q` long.
    var odd = p;
    odd.hs = p.hs[0..1];
    try std.testing.expectError(error.MismatchedAttributes, odd.commitAttributes(attrs[0..2]));
    try std.testing.expectError(error.MismatchedAttributes, odd.commitAttributes(attrs[0..1]));
    const mask = [_]bool{ true, false };
    try std.testing.expectError(error.MismatchedAttributes, proveCredentialSeededForTest(allocator, prng.random(), odd, kk.master_vk, good, attrs[0..2], &mask, "c"));
    const proof = try proveCredentialSeededForTest(allocator, prng.random(), p, kk.master_vk, good, attrs[0..2], &mask, "c");
    defer proof.deinit(allocator);
    try std.testing.expectError(error.MismatchedAttributes, verifyCredential(allocator, odd, kk.master_vk, proof, &mask, attrs[0..1], "c"));
    // No vector holds `maxInt + 1` polynomials.
    try std.testing.expectError(error.OutOfMemory, keys.keygenSeededForTest(&kk, allocator, prng.random(), std.math.maxInt(usize), 2, 3));
}

test "sweep: ShowProof.toBytes refuses more than 65535 attributes and a mask that does not fit the responses" {
    const allocator = std.testing.allocator;
    const mask = try allocator.alloc(bool, 65536);
    defer allocator.free(mask);
    @memset(mask, true);
    var responses = [_]Fr{frOf(1)};
    var proof: ShowProof = .{
        .sigma1 = g1.Affine.generator,
        .sigma2 = g1.Affine.generator,
        .kappa = g2.Affine.generator,
        .nu = g1.Affine.generator,
        .challenge = Fr.one,
        .response_r = Fr.one,
        .responses_m = responses[0..0],
        .disclosed = mask,
    };
    try std.testing.expectError(error.InvalidDisclosure, proof.toBytes(allocator));
    proof.disclosed = mask[0..65535];
    const wire = try proof.toBytes(allocator);
    defer allocator.free(wire);
    const back = try ShowProof.fromBytes(allocator, wire);
    back.deinit(allocator);
    proof.responses_m = &responses;
    try std.testing.expectError(error.InvalidDisclosure, proof.toBytes(allocator));
}
