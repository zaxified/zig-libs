// SPDX-License-Identifier: MIT

//! blind — Coconut's blind issuance (Sonnino et al., NDSS 2019, §4.3
//! `PrepareBlindSign` / `BlindSign` / `Unblind`, as the authors' reference
//! `asonnino/coconut` implements it): the authorities sign attributes they
//! never see.
//!
//! The user holds an ElGamal key `(d, γ = [d] g1)`. For private attributes
//! `m_1..m_p` and public ones `m_{p+1}..m_q` it commits
//! `cm = [o] g1 + Σ [m_i] h_i`, derives the base `h = H(cm)`, encrypts each
//! private attribute "in the exponent" of `h`, `(a_i, b_i) = ([k_i] g1,
//! [k_i] γ + [m_i] h)`, and proves in zero knowledge (`π_s`, Fiat-Shamir)
//! that the ciphertexts and `cm` are well formed and open to the same `m_i`.
//! An authority checks `π_s` and returns
//! `c̃ = (Σ [y_i] a_i, [x] h + Σ_{i≤p} [y_i] b_i + Σ_{i>p} [y_i m_i] h)`,
//! an ElGamal encryption of its PS signature `[x + Σ y_i m_i] h`; the user
//! decrypts it (`b − [d] a`) into an ordinary `PartialCredential`, and the
//! partials aggregate (`credential.aggregateCredential`) and show
//! (`credential.proveCredential`) like publicly issued ones.
//!
//! Secrets: `d`, the attribute blinding `o`, the ElGamal randomness `k_i`, the
//! private attributes and the proof witnesses on the user side; the key share
//! on the authority side. Every entry point that touches them takes them by
//! pointer, writes key material through an out-parameter, and runs its body
//! under a dead-stack burn (`burn.zig`).

const std = @import("std");
const bls = @import("bls12_381");
const keys = @import("keys.zig");
const burn = @import("burn.zig");
const params_mod = @import("params.zig");
const credential = @import("credential.zig");

const g1 = bls.g1;
const Fr = bls.Fr;
const Parameters = params_mod.Parameters;
const SecretKeyShare = keys.SecretKeyShare;
const PartialCredential = credential.PartialCredential;

/// The blind-issuance errors: `CoconutError`, plus a request whose `π_s`
/// does not verify.
pub const BlindError = credential.CoconutError || error{InvalidProof};

const blind_challenge_dst = "COCONUT-BLS12381_XMD:SHA-512_BLINDSIGN-V01_CHALLENGE_";

fn inG1(p: g1.Affine) bool {
    return g1.Jacobian.fromAffine(p).subgroupCheck();
}

fn jac(p: g1.Affine) g1.Jacobian {
    return g1.Jacobian.fromAffine(p);
}

/// The user's ElGamal key pair: secret `d`, public `γ = [d] g1`.
pub const ElGamalKeyPair = struct {
    d: Fr,
    gamma: g1.Affine,

    /// Zero the secret `d`.
    pub fn deinit(self: *ElGamalKeyPair) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.d));
    }
};

/// A fresh ElGamal key pair from `io`'s CSPRNG, written through `out`.
pub fn elgamalKeyGen(io: std.Io, out: *ElGamalKeyPair) void {
    return burn.run(burn.sign_burn, void, elgamalKeyGenBody, .{ keys.Entropy{ .io = io }, out });
}

/// **TEST ONLY** — `elgamalKeyGen` over a caller-seeded generator. A constant
/// one that never gives a valid nonzero scalar loops forever.
pub fn elgamalKeyGenSeededForTest(random: std.Random, out: *ElGamalKeyPair) void {
    return burn.run(burn.sign_burn, void, elgamalKeyGenBody, .{ keys.Entropy{ .seeded_for_test = random }, out });
}

fn elgamalKeyGenBody(entropy: keys.Entropy, out: *ElGamalKeyPair) void {
    while (true) {
        entropy.scalar(&out.d);
        if (!out.d.isZero()) break;
    }
    out.gamma = jac(g1.Affine.generator).scalarMul(out.d).toAffine();
}

pub const ElGamalCiphertext = struct { a: g1.Affine, b: g1.Affine };

/// `π_s`: the challenge and the responses for `o` (`rr`), each `k_i` (`rk`,
/// one per private attribute) and each attribute (`rm`, all `q`). A public
/// attribute has no witness: its response is `−c·m_i`, which the authority
/// checks, so `cm` opens to the public values it is asked to sign.
pub const BlindSignProof = struct {
    challenge: Fr,
    rr: Fr,
    rk: []Fr,
    rm: []Fr,
};

/// What the user sends every authority (`Λ` in the paper).
pub const BlindSignRequest = struct {
    cm: g1.Affine,
    ciphertexts: []ElGamalCiphertext,
    proof: BlindSignProof,

    pub fn deinit(self: *BlindSignRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.ciphertexts);
        allocator.free(self.proof.rk);
        allocator.free(self.proof.rm);
        self.* = undefined;
    }

    /// Encoded length for `p` private of `q` attributes:
    /// `p (u64 BE) ‖ cm ‖ p·(a ‖ b) ‖ challenge ‖ rr ‖ p·rk ‖ q·rm`
    /// (compressed G1 points, 32-byte big-endian scalars). Saturates.
    pub fn encodedLen(p: usize, q: usize) usize {
        return 8 +| g1.compressed_bytes *| (1 +| 2 *| p) +| Fr.encoded_bytes *| (2 +| p +| q);
    }

    /// Encode into a fresh allocation (`encodedLen(ciphertexts.len, rm.len)`).
    /// `error.MismatchedAttributes` for a proof whose `rk` / `rm` do not belong
    /// to the ciphertexts.
    pub fn toBytes(self: *const BlindSignRequest, allocator: std.mem.Allocator) BlindError![]u8 {
        const p = self.ciphertexts.len;
        if (self.proof.rk.len != p or self.proof.rm.len < p) return error.MismatchedAttributes;
        const out = try allocator.alloc(u8, encodedLen(p, self.proof.rm.len));
        std.mem.writeInt(u64, out[0..8], @intCast(p), .big);
        var off: usize = 8;
        const put = struct {
            fn pt(buf: []u8, o: *usize, x: g1.Affine) void {
                buf[o.*..][0..g1.compressed_bytes].* = g1.toBytesCompressed(x);
                o.* += g1.compressed_bytes;
            }
            fn fr(buf: []u8, o: *usize, x: Fr) void {
                buf[o.*..][0..Fr.encoded_bytes].* = x.toBytes();
                o.* += Fr.encoded_bytes;
            }
        };
        put.pt(out, &off, self.cm);
        for (self.ciphertexts) |c| {
            put.pt(out, &off, c.a);
            put.pt(out, &off, c.b);
        }
        put.fr(out, &off, self.proof.challenge);
        put.fr(out, &off, self.proof.rr);
        for (self.proof.rk) |x| put.fr(out, &off, x);
        for (self.proof.rm) |x| put.fr(out, &off, x);
        return out;
    }

    /// Decode a request for `q` attributes; every point must be in G1 and
    /// every scalar canonical (`error.InvalidEncoding`), the length exact.
    /// Caller `deinit`s.
    pub fn fromBytes(allocator: std.mem.Allocator, bytes: []const u8, q: usize) BlindError!BlindSignRequest {
        if (bytes.len < 8) return error.InvalidEncoding;
        const p64 = std.mem.readInt(u64, bytes[0..8], .big);
        if (p64 > q) return error.InvalidEncoding;
        const p: usize = @intCast(p64);
        if (bytes.len != encodedLen(p, q)) return error.InvalidEncoding;
        var off: usize = 8;
        const get = struct {
            fn pt(buf: []const u8, o: *usize) BlindError!g1.Affine {
                const x = g1.fromBytesCompressed(buf[o.*..][0..g1.compressed_bytes].*) catch return error.InvalidEncoding;
                o.* += g1.compressed_bytes;
                return x;
            }
            fn fr(buf: []const u8, o: *usize) BlindError!Fr {
                const x = Fr.fromBytes(buf[o.*..][0..Fr.encoded_bytes].*) catch return error.InvalidEncoding;
                o.* += Fr.encoded_bytes;
                return x;
            }
        };
        const cm = try get.pt(bytes, &off);
        const cts = try allocator.alloc(ElGamalCiphertext, p);
        errdefer allocator.free(cts);
        for (cts) |*c| c.* = .{ .a = try get.pt(bytes, &off), .b = try get.pt(bytes, &off) };
        const challenge = try get.fr(bytes, &off);
        const rr = try get.fr(bytes, &off);
        const rk = try allocator.alloc(Fr, p);
        errdefer allocator.free(rk);
        for (rk) |*x| x.* = try get.fr(bytes, &off);
        const rm = try allocator.alloc(Fr, q);
        errdefer allocator.free(rm);
        for (rm) |*x| x.* = try get.fr(bytes, &off);
        return .{ .cm = cm, .ciphertexts = cts, .proof = .{ .challenge = challenge, .rr = rr, .rk = rk, .rm = rm } };
    }

    /// The common base every authority signs under: `H(cm)`.
    pub fn base(self: *const BlindSignRequest) g1.Affine {
        return bls.hash_to_curve.hashToCurveG1(&g1.toBytesCompressed(self.cm), params_mod.base_dst);
    }
};

/// An authority's blinded partial signature: `c̃ = (a, b)`, an ElGamal
/// encryption under `γ` of `[x(j) + Σ y_i(j) m_i] h`.
pub const BlindSignature = struct {
    index: u64,
    h: g1.Affine,
    a: g1.Affine,
    b: g1.Affine,

    pub const encoded_bytes = 8 + 3 * g1.compressed_bytes; // 152

    pub fn toBytes(self: BlindSignature) [encoded_bytes]u8 {
        var out: [encoded_bytes]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], self.index, .big);
        out[8..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.h);
        out[8 + g1.compressed_bytes ..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.a);
        out[8 + 2 * g1.compressed_bytes ..][0..g1.compressed_bytes].* = g1.toBytesCompressed(self.b);
        return out;
    }

    /// Every point must be in G1 (`error.InvalidEncoding`): `unblind`
    /// multiplies `a` by the user's secret `d`.
    pub fn fromBytes(bytes: [encoded_bytes]u8) BlindError!BlindSignature {
        var pts: [3]g1.Affine = undefined;
        for (&pts, 0..) |*x, i| x.* = g1.fromBytesCompressed(bytes[8 + i * g1.compressed_bytes ..][0..g1.compressed_bytes].*) catch return error.InvalidEncoding;
        return .{ .index = std.mem.readInt(u64, bytes[0..8], .big), .h = pts[0], .a = pts[1], .b = pts[2] };
    }
};

fn blindChallenge(
    parameters: Parameters,
    gamma: g1.Affine,
    cm: g1.Affine,
    h: g1.Affine,
    ciphertexts: []const ElGamalCiphertext,
    public_attributes: []const Fr,
    cw: g1.Affine,
    aw: []const g1.Affine,
    bw: []const g1.Affine,
) Fr {
    var hasher = std.crypto.hash.sha2.Sha512.init(.{});
    hasher.update(blind_challenge_dst);
    var u64buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &u64buf, @as(u64, parameters.q), .big);
    hasher.update(&u64buf);
    std.mem.writeInt(u64, &u64buf, @as(u64, ciphertexts.len), .big);
    hasher.update(&u64buf);
    hasher.update(&g1.toBytesCompressed(g1.Affine.generator));
    hasher.update(&bls.g2.toBytesCompressed(bls.g2.Affine.generator));
    for (parameters.hs) |hi| hasher.update(&g1.toBytesCompressed(hi));
    hasher.update(&g1.toBytesCompressed(gamma));
    hasher.update(&g1.toBytesCompressed(cm));
    hasher.update(&g1.toBytesCompressed(h));
    for (ciphertexts) |c| {
        hasher.update(&g1.toBytesCompressed(c.a));
        hasher.update(&g1.toBytesCompressed(c.b));
    }
    for (public_attributes) |m| hasher.update(&m.toBytes());
    hasher.update(&g1.toBytesCompressed(cw));
    for (aw) |p| hasher.update(&g1.toBytesCompressed(p));
    for (bw) |p| hasher.update(&g1.toBytesCompressed(p));
    var digest: [64]u8 = undefined;
    hasher.final(&digest);
    return Fr.reduceWide(&digest);
}

/// §4.3 `PrepareBlindSign`: the request for `private_attributes` (encrypted,
/// proven) and `public_attributes` (in the clear, proven equal to what `cm` holds), attribute order
/// `private ++ public` (`q` in all). `gamma` is the user's ElGamal public key.
/// `io` draws `o`, every `k_i` and the proof witnesses. Caller `deinit`s.
pub fn prepareBlindSign(
    allocator: std.mem.Allocator,
    io: std.Io,
    parameters: Parameters,
    gamma: g1.Affine,
    private_attributes: []const Fr,
    public_attributes: []const Fr,
) BlindError!BlindSignRequest {
    return prepareFrom(allocator, .{ .io = io }, parameters, gamma, private_attributes, public_attributes);
}

/// **TEST ONLY** — `prepareBlindSign` over a caller-seeded generator. Two
/// requests from one seed share their witnesses and leak the private
/// attributes by two-transcript extraction. A constant generator that never
/// gives a valid nonzero scalar loops forever.
pub fn prepareBlindSignSeededForTest(
    allocator: std.mem.Allocator,
    random: std.Random,
    parameters: Parameters,
    gamma: g1.Affine,
    private_attributes: []const Fr,
    public_attributes: []const Fr,
) BlindError!BlindSignRequest {
    return prepareFrom(allocator, .{ .seeded_for_test = random }, parameters, gamma, private_attributes, public_attributes);
}

fn prepareFrom(
    allocator: std.mem.Allocator,
    entropy: keys.Entropy,
    parameters: Parameters,
    gamma: g1.Affine,
    private_attributes: []const Fr,
    public_attributes: []const Fr,
) BlindError!BlindSignRequest {
    if (private_attributes.len +| public_attributes.len != parameters.q or !parameters.consistent()) return error.MismatchedAttributes;
    if (jac(gamma).isIdentity() or !inG1(gamma)) return error.InvalidEncoding;
    return burn.run(burn.prove_burn, BlindError!BlindSignRequest, prepareBody, .{ allocator, entropy, parameters, gamma, private_attributes, public_attributes });
}

fn prepareBody(
    allocator: std.mem.Allocator,
    entropy: keys.Entropy,
    parameters: Parameters,
    gamma: g1.Affine,
    private_attributes: []const Fr,
    public_attributes: []const Fr,
) BlindError!BlindSignRequest {
    const p = private_attributes.len;
    const q = parameters.q;
    const g1gen = jac(g1.Affine.generator);
    const gj = jac(gamma);

    // Secrets: o, k_i, and the witnesses; zeroed on every path.
    const scratch = try allocator.alloc(Fr, 2 + 3 * p);
    defer {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(scratch));
        allocator.free(scratch);
    }
    const o = &scratch[0];
    const wr = &scratch[1];
    const k = scratch[2..][0..p];
    const wk = scratch[2 + p ..][0..p];
    const wm = scratch[2 + 2 * p ..][0..p];
    entropy.scalar(o);
    entropy.scalar(wr);
    for (k) |*x| entropy.scalar(x);
    for (wk) |*x| entropy.scalar(x);
    for (wm) |*x| entropy.scalar(x);

    // cm = [o] g1 + Σ [m_i] h_i, attributes in private ++ public order.
    var cm_acc = g1gen.scalarMul(o.*);
    var cw_acc = g1gen.scalarMul(wr.*);
    for (parameters.hs, 0..) |hi, i| {
        const m = if (i < p) private_attributes[i] else public_attributes[i - p];
        cm_acc = cm_acc.add(jac(hi).scalarMul(m));
        if (i < p) cw_acc = cw_acc.add(jac(hi).scalarMul(wm[i]));
    }
    const cm = cm_acc.toAffine();
    const h = bls.hash_to_curve.hashToCurveG1(&g1.toBytesCompressed(cm), params_mod.base_dst);
    const hj = jac(h);

    const ciphertexts = try allocator.alloc(ElGamalCiphertext, p);
    errdefer allocator.free(ciphertexts);
    const aw = try allocator.alloc(g1.Affine, p);
    defer allocator.free(aw);
    const bw = try allocator.alloc(g1.Affine, p);
    defer allocator.free(bw);
    for (0..p) |i| {
        ciphertexts[i] = .{
            .a = g1gen.scalarMul(k[i]).toAffine(),
            .b = gj.scalarMul(k[i]).add(hj.scalarMul(private_attributes[i])).toAffine(),
        };
        aw[i] = g1gen.scalarMul(wk[i]).toAffine();
        bw[i] = gj.scalarMul(wk[i]).add(hj.scalarMul(wm[i])).toAffine();
    }
    const c = blindChallenge(parameters, gamma, cm, h, ciphertexts, public_attributes, cw_acc.toAffine(), aw, bw);

    // Responses z = w − c·secret (the reference's sign convention).
    const rk = try allocator.alloc(Fr, p);
    errdefer allocator.free(rk);
    const rm = try allocator.alloc(Fr, q);
    errdefer allocator.free(rm);
    for (rk, wk, k) |*r, w, s| r.* = w.sub(c.mul(s));
    for (rm[0..p], wm, private_attributes) |*r, w, m| r.* = w.sub(c.mul(m));
    for (rm[p..], public_attributes) |*r, m| r.* = c.mul(m).neg();
    return .{
        .cm = cm,
        .ciphertexts = ciphertexts,
        .proof = .{ .challenge = c, .rr = wr.sub(c.mul(o.*)), .rk = rk, .rm = rm },
    };
}

/// Check `π_s` of `request` against `gamma` and `public_attributes` (what an
/// authority does first in `blindSign`). Also refuses any point outside the
/// order-`r` subgroup: an authority multiplies the ciphertexts by its key
/// share, and `[y] T` for a small-order `T` reveals `y` modulo that order.
pub fn verifyBlindSignRequest(
    allocator: std.mem.Allocator,
    parameters: Parameters,
    gamma: g1.Affine,
    request: *const BlindSignRequest,
    public_attributes: []const Fr,
) BlindError!bool {
    const p = request.ciphertexts.len;
    if (p +| public_attributes.len != parameters.q or !parameters.consistent()) return error.MismatchedAttributes;
    if (request.proof.rk.len != p or request.proof.rm.len != parameters.q) return error.MismatchedAttributes;
    if (jac(gamma).isIdentity() or !inG1(gamma) or !inG1(request.cm)) return false;
    for (request.ciphertexts) |c| if (!inG1(c.a) or !inG1(c.b)) return false;

    const pr = request.proof;
    // `cm` must open to THESE public attributes. Hashing them is not enough: a
    // requester that commits to one public vector and hashes another gets a
    // valid proof for each, so two signatures on one `h = H(cm)`, which combine
    // into a credential on public attributes no authority was asked to sign.
    for (pr.rm[p..], public_attributes) |r, m| if (!r.eql(pr.challenge.mul(m).neg())) return false;
    const g1gen = jac(g1.Affine.generator);
    const h = request.base();
    const hj = jac(h);
    const aw = try allocator.alloc(g1.Affine, p);
    defer allocator.free(aw);
    const bw = try allocator.alloc(g1.Affine, p);
    defer allocator.free(bw);
    for (request.ciphertexts, 0..) |c, i| {
        // Aw_i = [c] a_i + [rk_i] g1;  Bw_i = [c] b_i + [rk_i] γ + [rm_i] h.
        aw[i] = jac(c.a).scalarMul(pr.challenge).add(g1gen.scalarMul(pr.rk[i])).toAffine();
        bw[i] = jac(c.b).scalarMul(pr.challenge).add(jac(gamma).scalarMul(pr.rk[i])).add(hj.scalarMul(pr.rm[i])).toAffine();
    }
    // Cw = [c] cm + [rr] g1 + Σ [rm_i] h_i.
    var cw = jac(request.cm).scalarMul(pr.challenge).add(g1gen.scalarMul(pr.rr));
    for (parameters.hs, pr.rm) |hi, r| cw = cw.add(jac(hi).scalarMul(r));
    const c = blindChallenge(parameters, gamma, request.cm, h, request.ciphertexts, public_attributes, cw.toAffine(), aw, bw);
    return c.eql(pr.challenge);
}

/// §4.3 `BlindSign`, by the authority holding `share`: verify the request
/// (`error.InvalidProof` if `π_s` fails), then return the encrypted partial
/// signature. The share comes in by pointer and the body is burned.
pub fn blindSign(
    allocator: std.mem.Allocator,
    share: *const SecretKeyShare,
    parameters: Parameters,
    gamma: g1.Affine,
    request: *const BlindSignRequest,
    public_attributes: []const Fr,
) BlindError!BlindSignature {
    if (share.ys.len != parameters.q) return error.MismatchedAttributes;
    if (!try verifyBlindSignRequest(allocator, parameters, gamma, request, public_attributes)) return error.InvalidProof;
    return burn.run(burn.sign_burn, BlindSignature, blindSignBody, .{ share, request, public_attributes });
}

fn blindSignBody(share: *const SecretKeyShare, request: *const BlindSignRequest, public_attributes: []const Fr) BlindSignature {
    const p = request.ciphertexts.len;
    const h = request.base();
    // a = Σ_{i≤p} [y_i] a_i;  b = [x + Σ_{i>p} y_i m_i] h + Σ_{i≤p} [y_i] b_i.
    var a = g1.Jacobian.identity;
    var b = g1.Jacobian.identity;
    for (request.ciphertexts, share.ys[0..p]) |c, y| {
        a = a.add(jac(c.a).scalarMul(y));
        b = b.add(jac(c.b).scalarMul(y));
    }
    var e: Fr = share.x;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&e));
    for (share.ys[p..], public_attributes) |y, m| e = e.add(y.mul(m));
    b = b.add(jac(h).scalarMul(e));
    return .{ .index = share.index, .h = h, .a = a.toAffine(), .b = b.toAffine() };
}

/// §4.3 `Unblind`: decrypt an authority's `c̃` with the user's ElGamal secret
/// into the partial credential `(h, b − [d] a)`, ready for
/// `aggregateCredential`. The key comes in by pointer; the body is burned.
///
/// `sig` must come from `BlindSignature.fromBytes` (or `blindSign`), which
/// refuses a point outside G1; it is not checked again. With an `a` of small
/// order put in by hand the partial shows `d` modulo that order to whoever
/// sees it.
pub fn unblind(kp: *const ElGamalKeyPair, sig: *const BlindSignature) PartialCredential {
    return burn.run(burn.sign_burn, PartialCredential, unblindBody, .{ kp, sig });
}

fn unblindBody(kp: *const ElGamalKeyPair, sig: *const BlindSignature) PartialCredential {
    var nd = kp.d.neg();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&nd));
    const s = jac(sig.b).add(jac(sig.a).scalarMul(nd)).toAffine();
    return .{ .index = sig.index, .h = sig.h, .s = s };
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

fn frOf(v: u64) Fr {
    var b: [32]u8 = @splat(0);
    std.mem.writeInt(u64, b[24..32], v, .big);
    return Fr.fromBytes(b) catch unreachable;
}

const Setup = struct {
    p: Parameters,
    kk: keys.ThresholdKeys,
    eg: ElGamalKeyPair,

    fn init(allocator: std.mem.Allocator, seed: u64) !Setup {
        const p = try Parameters.generate(allocator, 4);
        errdefer p.deinit(allocator);
        var prng = std.Random.DefaultPrng.init(seed);
        var kk: keys.ThresholdKeys = undefined;
        try keys.keygenSeededForTest(&kk, allocator, prng.random(), 4, 2, 3);
        var eg: ElGamalKeyPair = undefined;
        elgamalKeyGenSeededForTest(prng.random(), &eg);
        return .{ .p = p, .kk = kk, .eg = eg };
    }

    fn deinit(self: *Setup, allocator: std.mem.Allocator) void {
        self.eg.deinit();
        self.kk.deinit(allocator);
        self.p.deinit(allocator);
    }
};

test "blind issuance end to end: 2-of-3 authorities sign hidden attributes; the credential verifies and shows" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB11D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(7);
    const private = [_]Fr{ frOf(111), frOf(222) };
    const public = [_]Fr{ frOf(3), frOf(4) };
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    try testing.expect(try verifyBlindSignRequest(allocator, s.p, s.eg.gamma, &req, &public));

    var partials: [2]PartialCredential = undefined;
    for (&partials, [_]usize{ 0, 2 }) |*pc, j| {
        const bs = try blindSign(allocator, &s.kk.sk_shares[j], s.p, s.eg.gamma, &req, &public);
        pc.* = unblind(&s.eg, &bs);
    }
    const cred = try credential.aggregateCredential(allocator, &partials, 2);
    const attrs = private ++ public;
    try testing.expect(credential.psVerifyPlain(s.kk.master_vk, cred, &attrs));
    // It is the PS signature under the master key on the blinded base.
    const direct = try credential.psSignWithBaseForTest(&s.kk.master_sk, req.base(), &attrs);
    try testing.expect(direct.s.x.eql(cred.s.x) and direct.s.y.eql(cred.s.y));
    // And it shows like a publicly issued credential, hiding the private two.
    const mask = [_]bool{ false, false, true, true };
    const proof = try credential.proveCredentialSeededForTest(allocator, prng.random(), s.p, s.kk.master_vk, cred, &attrs, &mask, "ctx");
    defer proof.deinit(allocator);
    try testing.expect(try credential.verifyCredential(allocator, s.p, s.kk.master_vk, proof, &mask, &public, "ctx"));
    // Wrong private attribute: the PS check fails.
    const wrong = [_]Fr{ frOf(111), frOf(223), frOf(3), frOf(4) };
    try testing.expect(!credential.psVerifyPlain(s.kk.master_vk, cred, &wrong));
}

test "blind issuance: a tampered request, a different public vector or gamma, and small-order points are refused" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB12D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(9);
    const private = [_]Fr{frOf(5)};
    const public = [_]Fr{ frOf(6), frOf(7), frOf(8) };
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    const share = &s.kk.sk_shares[0];

    // Another public vector than the one proven.
    const other_public = [_]Fr{ frOf(6), frOf(7), frOf(9) };
    try testing.expectError(error.InvalidProof, blindSign(allocator, share, s.p, s.eg.gamma, &req, &other_public));
    // Another gamma (the ciphertexts would not decrypt under it).
    var eg2: ElGamalKeyPair = undefined;
    elgamalKeyGenSeededForTest(prng.random(), &eg2);
    defer eg2.deinit();
    try testing.expectError(error.InvalidProof, blindSign(allocator, share, s.p, eg2.gamma, &req, &public));
    // Each field of the request, tampered.
    {
        const saved = req.ciphertexts[0];
        req.ciphertexts[0].b = jac(saved.b).add(jac(g1.Affine.generator)).toAffine();
        try testing.expectError(error.InvalidProof, blindSign(allocator, share, s.p, s.eg.gamma, &req, &public));
        req.ciphertexts[0] = saved;
    }
    {
        const saved = req.cm;
        req.cm = jac(saved).add(jac(g1.Affine.generator)).toAffine();
        try testing.expectError(error.InvalidProof, blindSign(allocator, share, s.p, s.eg.gamma, &req, &public));
        req.cm = saved;
    }
    inline for (.{ "rr", "challenge" }) |f| {
        const saved = @field(req.proof, f);
        @field(req.proof, f) = saved.add(frOf(1));
        try testing.expectError(error.InvalidProof, blindSign(allocator, share, s.p, s.eg.gamma, &req, &public));
        @field(req.proof, f) = saved;
    }
    for ([_][]Fr{ req.proof.rk, req.proof.rm }) |v| {
        const saved = v[0];
        v[0] = saved.add(frOf(1));
        try testing.expectError(error.InvalidProof, blindSign(allocator, share, s.p, s.eg.gamma, &req, &public));
        v[0] = saved;
    }
    // Still good after restoring every field.
    _ = try blindSign(allocator, share, s.p, s.eg.gamma, &req, &public);
    // Length mismatches.
    try testing.expectError(error.MismatchedAttributes, blindSign(allocator, share, s.p, s.eg.gamma, &req, public[0..2]));
    try testing.expectError(error.MismatchedAttributes, prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, public[0..2]));
    // An identity gamma is refused up front.
    try testing.expectError(error.InvalidEncoding, prepareBlindSignSeededForTest(allocator, prng.random(), s.p, g1.Affine.identity, &private, &public));
    try testing.expect(!try verifyBlindSignRequest(allocator, s.p, g1.Affine.identity, &req, &public));
}

test "blind issuance with no private attribute reduces to public issuance" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB13D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(11);
    const public = [_]Fr{ frOf(1), frOf(2), frOf(3), frOf(4) };
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &.{}, &public);
    defer req.deinit(allocator);
    var partials: [2]PartialCredential = undefined;
    for (&partials, [_]usize{ 1, 2 }) |*pc, j| {
        const bs = try blindSign(allocator, &s.kk.sk_shares[j], s.p, s.eg.gamma, &req, &public);
        pc.* = unblind(&s.eg, &bs);
    }
    const cred = try credential.aggregateCredential(allocator, &partials, 2);
    try testing.expect(credential.psVerifyPlain(s.kk.master_vk, cred, &public));
}

test "blind issuance codecs: request and blind signature round-trip; bad bytes refused" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB14D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(13);
    const private = [_]Fr{ frOf(8), frOf(9), frOf(10) };
    const public = [_]Fr{frOf(11)};
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    const bytes = try req.toBytes(allocator);
    defer allocator.free(bytes);
    try testing.expectEqual(BlindSignRequest.encodedLen(3, 4), bytes.len);
    var back = try BlindSignRequest.fromBytes(allocator, bytes, 4);
    defer back.deinit(allocator);
    // The decoded request is signed like the original.
    const bs = try blindSign(allocator, &s.kk.sk_shares[0], s.p, s.eg.gamma, &back, &public);
    const bs2 = try BlindSignature.fromBytes(bs.toBytes());
    const pc = unblind(&s.eg, &bs2);
    const pc_direct = unblind(&s.eg, &bs);
    try testing.expect(pc.s.x.eql(pc_direct.s.x) and pc.index == bs.index);
    // Refusals: wrong length, p > q, a non-canonical scalar, a bad point.
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, bytes[0 .. bytes.len - 1], 4));
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, bytes, 2));
    const bad = try allocator.dupe(u8, bytes);
    defer allocator.free(bad);
    @memset(bad[bad.len - 32 ..], 0xff);
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, bad, 4));
    @memcpy(bad, bytes);
    bad[8] ^= 0x01; // cm's x coordinate
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, bad, 4));
    var sb = bs.toBytes();
    sb[8 + 48 + 5] ^= 0x40;
    try testing.expectError(error.InvalidEncoding, BlindSignature.fromBytes(sb));
}

// ── mutation 2026-11-28 (delta run over blind.zig) ───────────────────────────

fn sameG1(a: g1.Affine, b: g1.Affine) bool {
    return std.mem.eql(u8, &g1.toBytesCompressed(a), &g1.toBytesCompressed(b));
}

fn ptAt(v: u64) g1.Affine {
    return jac(g1.Affine.generator).scalarMul(frOf(v)).toAffine();
}

/// A point of order 3 on E(Fp) (`x = 0`, `y² = 4`): on the curve, not the
/// identity, outside the order-r subgroup.
fn orderThree() !g1.Affine {
    var bytes: [g1.compressed_bytes]u8 = @splat(0);
    bytes[0] = 0x80;
    const t = try g1.fromBytesCompressedUnchecked(bytes);
    try testing.expect(!jac(t).isIdentity() and !inG1(t));
    return t;
}

fn putBytes(buf: []u8, off: *usize, bytes: []const u8) void {
    @memcpy(buf[off.*..][0..bytes.len], bytes);
    off.* += bytes.len;
}

test "mutation 2026-11-28: blindChallenge hashes the whole transcript in order (independent re-hash)" {
    // Prover and verifier call the same function, so an item dropped from the
    // hash is invisible to every round trip; only a hash computed apart from
    // `blindChallenge` sees it.
    const allocator = testing.allocator;
    const p = try Parameters.generate(allocator, 3);
    defer p.deinit(allocator);
    const cts = [_]ElGamalCiphertext{ .{ .a = ptAt(5), .b = ptAt(6) }, .{ .a = ptAt(7), .b = ptAt(8) } };
    const public = [_]Fr{frOf(41)};
    const aw = [_]g1.Affine{ ptAt(11), ptAt(12) };
    const bw = [_]g1.Affine{ ptAt(13), ptAt(14) };
    const got = blindChallenge(p, ptAt(2), ptAt(3), ptAt(4), &cts, &public, ptAt(9), &aw, &bw);

    var msg: [4096]u8 = undefined;
    var n: usize = 0;
    putBytes(&msg, &n, "COCONUT-BLS12381_XMD:SHA-512_BLINDSIGN-V01_CHALLENGE_");
    var be: [8]u8 = undefined;
    std.mem.writeInt(u64, &be, 3, .big); // q
    putBytes(&msg, &n, &be);
    std.mem.writeInt(u64, &be, 2, .big); // number of ciphertexts
    putBytes(&msg, &n, &be);
    putBytes(&msg, &n, &g1.toBytesCompressed(g1.Affine.generator));
    putBytes(&msg, &n, &bls.g2.toBytesCompressed(bls.g2.Affine.generator));
    for (p.hs) |hi| putBytes(&msg, &n, &g1.toBytesCompressed(hi));
    putBytes(&msg, &n, &g1.toBytesCompressed(ptAt(2))); // gamma
    putBytes(&msg, &n, &g1.toBytesCompressed(ptAt(3))); // cm
    putBytes(&msg, &n, &g1.toBytesCompressed(ptAt(4))); // h
    for (cts) |c| {
        putBytes(&msg, &n, &g1.toBytesCompressed(c.a));
        putBytes(&msg, &n, &g1.toBytesCompressed(c.b));
    }
    for (public) |m| putBytes(&msg, &n, &m.toBytes());
    putBytes(&msg, &n, &g1.toBytesCompressed(ptAt(9))); // cw
    for (aw) |x| putBytes(&msg, &n, &g1.toBytesCompressed(x));
    for (bw) |x| putBytes(&msg, &n, &g1.toBytesCompressed(x));
    var digest: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(msg[0..n], &digest, .{});
    try testing.expect(got.eql(Fr.reduceWide(&digest)));
}

test "mutation 2026-11-28: BlindSignRequest.fromBytes: header, p > q at the exact length, p == q, trailing byte" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB21D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(21);

    // p == q (every attribute private) decodes.
    const private4 = [_]Fr{ frOf(1), frOf(2), frOf(3), frOf(4) };
    var req4 = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private4, &.{});
    defer req4.deinit(allocator);
    const bytes4 = try req4.toBytes(allocator);
    defer allocator.free(bytes4);
    var back4 = try BlindSignRequest.fromBytes(allocator, bytes4, 4);
    defer back4.deinit(allocator);
    try testing.expectEqual(@as(usize, 4), back4.ciphertexts.len);

    // A trailing byte is refused (the length is exact).
    const longer = try allocator.alloc(u8, bytes4.len + 1);
    defer allocator.free(longer);
    @memcpy(longer[0..bytes4.len], bytes4);
    longer[bytes4.len] = 0;
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, longer, 4));

    // Shorter than the 8-byte header.
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, bytes4[0..7], 4));

    // p = 3 private of q = 4 encoded, then cut to the length `encodedLen(3, 2)`
    // and read as q = 2: every field decodes, only `p > q` refuses it.
    const private3 = [_]Fr{ frOf(5), frOf(6), frOf(7) };
    var req3 = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private3, &.{frOf(8)});
    defer req3.deinit(allocator);
    const bytes3 = try req3.toBytes(allocator);
    defer allocator.free(bytes3);
    const cut = bytes3[0 .. bytes3.len - 2 * Fr.encoded_bytes];
    try testing.expectEqual(BlindSignRequest.encodedLen(3, 2), cut.len);
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, cut, 2));
}

test "mutation 2026-11-28: prepareBlindSign draws o, wr, k_i, wk_i, wm_j in that order and uses each" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB22D);
    defer s.deinit(allocator);
    const private = [_]Fr{ frOf(21), frOf(22) };
    const public = [_]Fr{ frOf(23), frOf(24) };
    var prng = std.Random.DefaultPrng.init(0x5EEDB1);
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);

    // Replay the generator: the draws are o, wr, k[0..p], wk[0..p], wm[0..q].
    var rp = std.Random.DefaultPrng.init(0x5EEDB1);
    const ent = keys.Entropy{ .seeded_for_test = rp.random() };
    var o: Fr = undefined;
    var wr: Fr = undefined;
    var k: [2]Fr = undefined;
    var wk: [2]Fr = undefined;
    var wm: [2]Fr = undefined;
    ent.scalar(&o);
    ent.scalar(&wr);
    for (&k) |*x| ent.scalar(x);
    for (&wk) |*x| ent.scalar(x);
    for (&wm) |*x| ent.scalar(x);
    const attrs = private ++ public;
    const c = req.proof.challenge;

    // cm = [o] g1 + Σ [m_i] h_i, the responses z = w − c·secret, a_i = [k_i] g1.
    var cm = jac(g1.Affine.generator).scalarMul(o);
    for (s.p.hs, attrs) |hi, m| cm = cm.add(jac(hi).scalarMul(m));
    try testing.expect(sameG1(cm.toAffine(), req.cm));
    try testing.expect(req.proof.rr.eql(wr.sub(c.mul(o))));
    for (0..2) |i| {
        try testing.expect(req.proof.rk[i].eql(wk[i].sub(c.mul(k[i]))));
        try testing.expect(sameG1(req.ciphertexts[i].a, jac(g1.Affine.generator).scalarMul(k[i]).toAffine()));
    }
    for (0..2) |i| try testing.expect(req.proof.rm[i].eql(wm[i].sub(c.mul(attrs[i]))));
    for (2..4) |i| try testing.expect(req.proof.rm[i].eql(c.mul(attrs[i]).neg()));
}

/// A generator that answers its first `zero_draws` calls with zero bytes.
const ZeroFirst = struct {
    prng: std.Random.DefaultPrng,
    zero_draws: usize,

    fn fill(ptr: *anyopaque, buf: []u8) void {
        const self: *ZeroFirst = @ptrCast(@alignCast(ptr));
        if (self.zero_draws > 0) {
            self.zero_draws -= 1;
            @memset(buf, 0);
        } else self.prng.random().bytes(buf);
    }

    fn random(self: *ZeroFirst) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

test "mutation 2026-11-28: elgamalKeyGen redraws a zero secret" {
    var zf: ZeroFirst = .{ .prng = .init(0xE16A), .zero_draws = 1 };
    var kp: ElGamalKeyPair = undefined;
    elgamalKeyGenSeededForTest(zf.random(), &kp);
    try testing.expectEqual(@as(usize, 0), zf.zero_draws); // the zero draw happened
    try testing.expect(!kp.d.isZero());
    try testing.expect(!jac(kp.gamma).isIdentity());
    kp.deinit();
    try testing.expect(kp.d.isZero()); // deinit wipes d
}

fn prepareOnce(allocator: std.mem.Allocator, parameters: Parameters, gamma: g1.Affine, private: []const Fr, public: []const Fr) !void {
    var prng = std.Random.DefaultPrng.init(0xA110C);
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), parameters, gamma, private, public);
    req.deinit(allocator);
}

fn decodeOnce(allocator: std.mem.Allocator, bytes: []const u8) !void {
    var req = try BlindSignRequest.fromBytes(allocator, bytes, 4);
    req.deinit(allocator);
}

test "mutation 2026-11-28: prepareBlindSign and fromBytes free everything on every allocation failure" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB23D);
    defer s.deinit(allocator);
    const private = [_]Fr{ frOf(31), frOf(32) };
    const public = [_]Fr{ frOf(33), frOf(34) };
    try testing.checkAllAllocationFailures(allocator, prepareOnce, .{ s.p, s.eg.gamma, @as([]const Fr, &private), @as([]const Fr, &public) });
    var prng = std.Random.DefaultPrng.init(33);
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    const bytes = try req.toBytes(allocator);
    defer allocator.free(bytes);
    try testing.checkAllAllocationFailures(allocator, decodeOnce, .{@as([]const u8, bytes)});
}

const Variant = enum { none, cm, a, b };

/// The sum of the bytes mod 3 is the big-endian value mod 3 (256 ≡ 1).
fn mod3(x: Fr) u32 {
    var sum: u32 = 0;
    for (x.toBytes()) |byte| sum += byte;
    return sum % 3;
}

/// A request for one private attribute, proven honestly except that `cm`, `a`
/// or `b` carries an order-3 point `T`; the seed is searched until the
/// challenge is ≡ 0 (mod 3), where `[c] T = 0` and every equation of π_s
/// holds. Only the subgroup check can refuse it.
fn forge(allocator: std.mem.Allocator, parameters: Parameters, gamma: g1.Affine, variant: Variant, private: []const Fr, public: []const Fr) !BlindSignRequest {
    try testing.expectEqual(@as(usize, 1), private.len);
    const t3 = try orderThree();
    const q = parameters.q;
    const g1gen = jac(g1.Affine.generator);
    const gj = jac(gamma);
    var seed: u64 = 0;
    while (true) : (seed += 1) {
        var prng = std.Random.DefaultPrng.init(0xF026E0 + seed);
        const ent = keys.Entropy{ .seeded_for_test = prng.random() };
        var o: Fr = undefined;
        var wr: Fr = undefined;
        var k: Fr = undefined;
        var wk: Fr = undefined;
        var wm: [8]Fr = undefined;
        ent.scalar(&o);
        ent.scalar(&wr);
        ent.scalar(&k);
        ent.scalar(&wk);
        wm = @splat(Fr.zero); // a public attribute has no witness
        ent.scalar(&wm[0]);
        var cm_acc = g1gen.scalarMul(o);
        var cw_acc = g1gen.scalarMul(wr);
        for (parameters.hs, 0..) |hi, i| {
            const m = if (i < 1) private[0] else public[i - 1];
            cm_acc = cm_acc.add(jac(hi).scalarMul(m));
            cw_acc = cw_acc.add(jac(hi).scalarMul(wm[i]));
        }
        const cm = (if (variant == .cm) cm_acc.add(jac(t3)) else cm_acc).toAffine();
        const h = bls.hash_to_curve.hashToCurveG1(&g1.toBytesCompressed(cm), params_mod.base_dst);
        const hj = jac(h);
        var a = g1gen.scalarMul(k);
        var b = gj.scalarMul(k).add(hj.scalarMul(private[0]));
        if (variant == .a) a = a.add(jac(t3));
        if (variant == .b) b = b.add(jac(t3));
        const cts = [_]ElGamalCiphertext{.{ .a = a.toAffine(), .b = b.toAffine() }};
        const aw = [_]g1.Affine{g1gen.scalarMul(wk).toAffine()};
        const bw = [_]g1.Affine{gj.scalarMul(wk).add(hj.scalarMul(wm[0])).toAffine()};
        const c = blindChallenge(parameters, gamma, cm, h, &cts, public, cw_acc.toAffine(), &aw, &bw);
        if (variant != .none and mod3(c) != 0) continue;

        const ciphertexts = try allocator.dupe(ElGamalCiphertext, &cts);
        errdefer allocator.free(ciphertexts);
        const rk = try allocator.alloc(Fr, 1);
        errdefer allocator.free(rk);
        const rm = try allocator.alloc(Fr, q);
        errdefer allocator.free(rm);
        rk[0] = wk.sub(c.mul(k));
        for (rm, 0..) |*r, i| r.* = wm[i].sub(c.mul(if (i < 1) private[0] else public[i - 1]));
        return .{ .cm = cm, .ciphertexts = ciphertexts, .proof = .{ .challenge = c, .rr = wr.sub(c.mul(o)), .rk = rk, .rm = rm } };
    }
}

test "mutation 2026-11-28: verifyBlindSignRequest: proof lengths, identity or off-subgroup gamma, off-subgroup cm, a, b under a valid proof" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB24D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(24);
    const private = [_]Fr{frOf(5)};
    const public = [_]Fr{ frOf(6), frOf(7), frOf(8) };
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    try testing.expect(try verifyBlindSignRequest(allocator, s.p, s.eg.gamma, &req, &public));

    // Proof vectors of the wrong length are refused before any index.
    const rk = req.proof.rk;
    req.proof.rk = rk[0..0];
    try testing.expectError(error.MismatchedAttributes, verifyBlindSignRequest(allocator, s.p, s.eg.gamma, &req, &public));
    req.proof.rk = rk;
    const rm = req.proof.rm;
    req.proof.rm = rm[0..3];
    try testing.expectError(error.MismatchedAttributes, verifyBlindSignRequest(allocator, s.p, s.eg.gamma, &req, &public));
    req.proof.rm = rm;

    // prepare refuses an off-subgroup key up front.
    const t3 = try orderThree();
    const gamma_bad = jac(s.eg.gamma).add(jac(t3)).toAffine();
    try testing.expectError(error.InvalidEncoding, prepareBlindSignSeededForTest(allocator, prng.random(), s.p, gamma_bad, &private, &public));

    // An honest proof for an identity or an off-subgroup key is still refused.
    for ([_]g1.Affine{ g1.Affine.identity, gamma_bad }) |g| {
        var r2 = try prepareBody(allocator, .{ .seeded_for_test = prng.random() }, s.p, g, &private, &public);
        defer r2.deinit(allocator);
        try testing.expect(!try verifyBlindSignRequest(allocator, s.p, g, &r2, &public));
    }

    // Without private attributes there is no ciphertext whose own subgroup check
    // would shadow the key's: the key check alone must refuse.
    const public4 = [_]Fr{ frOf(1), frOf(2), frOf(3), frOf(4) };
    for ([_]g1.Affine{ g1.Affine.identity, gamma_bad }) |g| {
        var r0 = try prepareBody(allocator, .{ .seeded_for_test = prng.random() }, s.p, g, &.{}, &public4);
        defer r0.deinit(allocator);
        try testing.expect(!try verifyBlindSignRequest(allocator, s.p, g, &r0, &public4));
    }
    // And the same request under the real key verifies (control).
    {
        var r0 = try prepareBody(allocator, .{ .seeded_for_test = prng.random() }, s.p, s.eg.gamma, &.{}, &public4);
        defer r0.deinit(allocator);
        try testing.expect(try verifyBlindSignRequest(allocator, s.p, s.eg.gamma, &r0, &public4));
    }

    // cm, a, b off the subgroup under an otherwise valid proof; `.none` is the
    // control that the forged proofs are valid.
    for ([_]Variant{ .none, .cm, .a, .b }) |v| {
        var f = try forge(allocator, s.p, s.eg.gamma, v, &private, &public);
        defer f.deinit(allocator);
        try testing.expectEqual(v == .none, try verifyBlindSignRequest(allocator, s.p, s.eg.gamma, &f, &public));
    }
}

test "mutation 2026-11-28: blindSign refuses a share with the wrong number of exponents" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0xB25D);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(25);
    const private = [_]Fr{frOf(5)};
    const public = [_]Fr{ frOf(6), frOf(7), frOf(8) };
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    var short = s.kk.sk_shares[0];
    short.ys = short.ys[0..2];
    try testing.expectError(error.MismatchedAttributes, blindSign(allocator, &short, s.p, s.eg.gamma, &req, &public));
}

// ── no-panic sweep 2026-12-22 ────────────────────────────────────────────────

/// A request with no private attribute whose `cm` holds `committed` while the
/// proof hashes `claimed`: every equation of π_s holds, for the same `cm`
/// whatever is claimed (`seed` fixes `o`).
fn claimOtherPublic(allocator: std.mem.Allocator, parameters: Parameters, gamma: g1.Affine, seed: u64, committed: []const Fr, claimed: []const Fr) !BlindSignRequest {
    var prng = std.Random.DefaultPrng.init(seed);
    const ent = keys.Entropy{ .seeded_for_test = prng.random() };
    var o: Fr = undefined;
    var wr: Fr = undefined;
    ent.scalar(&o);
    ent.scalar(&wr);
    const rm = try allocator.alloc(Fr, parameters.q);
    for (rm) |*w| ent.scalar(w);
    var cm = jac(g1.Affine.generator).scalarMul(o);
    var cw = jac(g1.Affine.generator).scalarMul(wr);
    for (parameters.hs, committed, rm) |hi, m, w| {
        cm = cm.add(jac(hi).scalarMul(m));
        cw = cw.add(jac(hi).scalarMul(w));
    }
    const cma = cm.toAffine();
    const h = bls.hash_to_curve.hashToCurveG1(&g1.toBytesCompressed(cma), params_mod.base_dst);
    const c = blindChallenge(parameters, gamma, cma, h, &.{}, claimed, cw.toAffine(), &.{}, &.{});
    for (rm, committed) |*r, m| r.* = r.sub(c.mul(m));
    return .{ .cm = cma, .ciphertexts = &.{}, .proof = .{ .challenge = c, .rr = wr.sub(c.mul(o)), .rk = &.{}, .rm = rm } };
}

test "sweep: blindSign refuses public attributes that cm does not hold (two on one base forge a third)" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0x5EE1);
    defer s.deinit(allocator);
    const a = [_]Fr{ frOf(1), frOf(18), frOf(3), frOf(4) };
    const b = [_]Fr{ frOf(1), frOf(17), frOf(3), frOf(4) };
    var on_a: ?g1.Affine = null;
    var on_b: ?g1.Affine = null;
    var h: g1.Affine = undefined;
    for ([_]*const [4]Fr{ &a, &b }, [_]*?g1.Affine{ &on_a, &on_b }) |claimed, slot| {
        const committed = [_]Fr{ frOf(9), frOf(9), frOf(9), frOf(9) };
        var req = try claimOtherPublic(allocator, s.p, s.eg.gamma, 77, &committed, claimed);
        defer req.deinit(allocator);
        h = req.base();
        var partials: [2]PartialCredential = undefined;
        for (&partials, s.kk.sk_shares[0..2]) |*pc, *share| {
            const bs = blindSign(allocator, share, s.p, s.eg.gamma, &req, claimed) catch |err| {
                try testing.expectEqual(error.InvalidProof, err);
                break;
            };
            pc.* = unblind(&s.eg, &bs);
        } else slot.* = (try credential.aggregateCredential(allocator, &partials, 2)).s;
    }
    if (on_a != null and on_b != null) {
        // 2·σ_a − σ_b is a credential on (1, 19, 3, 4), which nobody asked for.
        const third = [_]Fr{ frOf(1), frOf(19), frOf(3), frOf(4) };
        const forged = jac(on_a.?).add(jac(on_a.?)).add(jac(on_b.?).negate()).toAffine();
        if (credential.psVerifyPlain(s.kk.master_vk, .{ .h = h, .s = forged }, &third)) return error.BlindCredentialForged;
    }
    try testing.expect(on_a == null and on_b == null);
}

test "sweep: a blind request of inconsistent lengths is refused, not encoded or indexed" {
    const allocator = testing.allocator;
    var s = try Setup.init(allocator, 0x5EE2);
    defer s.deinit(allocator);
    var prng = std.Random.DefaultPrng.init(5);
    const private = [_]Fr{ frOf(1), frOf(2) };
    const public = [_]Fr{ frOf(3), frOf(4) };
    var req = try prepareBlindSignSeededForTest(allocator, prng.random(), s.p, s.eg.gamma, &private, &public);
    defer req.deinit(allocator);
    var bad = req;
    bad.proof.rk = req.proof.rk[0..1];
    try testing.expectError(error.MismatchedAttributes, bad.toBytes(allocator));
    bad.proof.rk = req.proof.rk;
    bad.proof.rm = req.proof.rm[0..1];
    try testing.expectError(error.MismatchedAttributes, bad.toBytes(allocator));
    // Parameters whose `hs` is not `q` long.
    var params = s.p;
    params.hs = s.p.hs[0..3];
    try testing.expectError(error.MismatchedAttributes, prepareBlindSignSeededForTest(allocator, prng.random(), params, s.eg.gamma, &private, &public));
    try testing.expectError(error.MismatchedAttributes, verifyBlindSignRequest(allocator, params, s.eg.gamma, &req, &public));
    // An attribute count no request can have.
    try testing.expectEqual(std.math.maxInt(usize), BlindSignRequest.encodedLen(1, std.math.maxInt(usize)));
    const zeros: [8]u8 = @splat(0);
    try testing.expectError(error.InvalidEncoding, BlindSignRequest.fromBytes(allocator, &zeros, std.math.maxInt(usize)));
}
