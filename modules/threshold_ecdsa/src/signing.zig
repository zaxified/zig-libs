// SPDX-License-Identifier: MIT

//! Presigning and signing, as cggmp24 0.7.0 runs them (`cggmp24/src/signing.rs`):
//! t-out-of-n mapped onto t-out-of-t with Lagrange-weighted shares
//! (`signing_t_out_of_n`, `signing.rs:659-789`), then the CGGMP24 rounds
//! (`signing_n_out_of_n`, `signing.rs:795-1514`), reliable broadcast enforced, with the
//! `hd-wallet` additive shift when `SignOptions.derivation_path` is set:
//!
//! ```text
//! round 1   broadcast  K_i, G_i, Y_i, A_i1, A_i2, B_i1, B_i2
//!           p2p        ψ⁰_ji, ψ¹_ji (Πenc-elg under the receiver's N̂)
//! echo      broadcast  hash_iter(Echo{sid, round1a_j})
//! round 2   p2p        Γ_i, D_ji, F_ji, D̂_ji, F̂_ji, ψ̃_i (Πelog), ψ_ji, ψ̂_ji (Πaff-g)
//! round 3   broadcast  δ_i, S_i, Δ_i, ψ′_i (Πelog with h = Γ)
//! output               presignature (Γ, k̃_i, χ̃_i) + public data (Γ, Δ̃_j, S̃_j)
//! round 4   broadcast  σ_i (full signing only), then combine
//! ```
//!
//! Signer indices are positions in `signers` (0..t−1), as in the crate; `signers[k]` is the
//! keygen index of signer k.
//!
//! HD wallets (`signing.rs:746-758`): with a derivation path the signers sign for the child
//! key `pk + δ·G`, δ the path's additive shift (`hd.zig`): signer 0's weighted public share
//! becomes `X_0 + δ·G` and, at signer 0 only, `x_0 + δ`. A presignature is only usable for
//! the child key of the path it was generated with; nothing in it records that path, so the
//! caller keeps the binding (as with the crate). A signer that uses another path than the
//! rest is detected only through the proofs: blamed when it is signer 0, otherwise the run
//! fails (`InvalidPsi` blaming signer 0, or `MismatchedDelta`) without naming it. All
//! signers must agree on the path out of band (it is not in the sid or the echo).

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const num = @import("num.zig");
const params = @import("params.zig");
const hashrng = @import("hashrng.zig");
const protocol = @import("protocol.zig");
const pi_enc_elg = @import("pi_enc_elg.zig");
const pi_elog = @import("pi_elog.zig");
const pi_aff_g = @import("pi_aff_g.zig");
const hd = @import("hd.zig");
const burn = @import("burn.zig");
const Int = num.Int;
const Elem = num.Elem;
const Encoder = encode.Encoder;
const Blame = protocol.Blame;
const Secp256k1 = protocol.Secp256k1;
const Fq = protocol.Fq;
const PaillierKey = num.PaillierKey;
const Allocator = std.mem.Allocator;

const prefix = "dfns.cggmp24.signing.";

pub const Error = error{
    /// Bad arguments (`InvalidArgs` of the crate: `i ≥ t`, `|S| ≠ t`, `S` not distinct or
    /// out of range, `S[i]` not the key share's index), inconsistent key/aux data, an
    /// execution id too long to encode.
    InvalidInput,
    WrongStage,
    OutOfMemory,
    /// `SigningAborted::Round1aNotReliable`.
    Round1aNotReliable,
    /// `SigningAborted::EncProofOfK`: ψ⁰ or ψ¹ does not verify.
    EncProofOfK,
    /// `SigningAborted::InvalidPsi`: ψ̃, ψ or ψ̂ does not verify.
    InvalidPsi,
    /// `SigningAborted::InvalidPsiPrimePrime`: ψ′ does not verify.
    InvalidPsiPrimePrime,
    /// `SigningAborted::MismatchedDelta`: δ·G ≠ Δ or δ·pk ≠ S (identifiable abort is not
    /// implemented by the crate either).
    MismatchedDelta,
    /// `SigningAborted::SignatureInvalid`: a partial signature does not match its
    /// commitment, or σ = 0.
    SignatureInvalid,
    /// A zero Γ or δ, a failed decryption of a verified ciphertext (the crate's `Bug`).
    InternalError,
    /// The key share fails `CoreKeyShare.validate` (the crate's `InvalidKeyShare`).
    InvalidKeyShare,
    /// The aux info fails `AuxInfo.validate`, or `N_i ≠ p·q` (the crate's `PrimesMul`).
    InvalidAuxInfo,
    /// A derivation path for a key without chain code (`HdError::DisabledHd`).
    HdDisabled,
    /// A hardened index (≥ 2^31) in the derivation path (`HdError::InvalidPath`).
    InvalidDerivationPath,
};

/// Run-time options of a signing or presigning session (all signers must agree).
pub const SignOptions = struct {
    /// Non-hardened BIP-32 path (every index < 2^31) to sign for the child key at
    /// (`SigningBuilder::set_derivation_path`); null: the key itself. Needs a key share
    /// with a chain code (`keygen.KeygenOptions.hd_wallet = .on`). The signature verifies
    /// under `CoreKeyShare.deriveChildPublicKey(path)` (= `Signer.pk`). Borrowed during
    /// `Signer.initWith` only. Cost: one HMAC-SHA512 and one point multiplication per index,
    /// with no length limit — bound it before taking a path from an untrusted request.
    derivation_path: ?[]const u32 = null,
};

// ── data to sign ─────────────────────────────────────────────────────────────────────

/// The message scalar of a signature whose preimage is known: the only input
/// `issuePartialSignature` and `combine` take (the crate's `DataToSign`,
/// `cggmp24/src/signing.rs:30-79`). Build it with `digest` (the message bytes) or
/// `fromDigest` / `fromDifferentDigest` (a hash state the caller fed with the message);
/// it is `SHA-256(message)` read big-endian and reduced mod q.
///
/// Why a type: signing a raw hash with a PRESIGNATURE lets an attacker who picks that hash
/// after the presignature exists forge a signature on a message of their choice
/// (eprint 2021/1330 §1.1.2; cggmp24 0.7.0 forbids it on API level). Full signing is not
/// exposed to it and also takes a `PrehashedDataToSign` (`AnyDataToSign`).
///
/// `scalar` is public only because Zig has no private fields: writing it by hand is the
/// crate's `insecure_assume_preimage_known` and voids the guarantee above.
pub const DataToSign = struct {
    scalar: [32]u8,

    /// `DataToSign::digest(data)`: `SHA-256(message) mod q`.
    pub fn digest(message: []const u8) DataToSign {
        return .{ .scalar = hashrng.dataToSign(message) };
    }

    /// `DataToSign::from_digest(hash)`: finalizes a SHA-256 state the caller fed with the
    /// message (streaming), then reduces mod q. Same value as `digest` of the whole message.
    pub fn fromDigest(state: *std.crypto.hash.sha2.Sha256) DataToSign {
        return fromDifferentDigest(std.crypto.hash.sha2.Sha256, state);
    }

    /// `DataToSign::from_different_digest::<D>(hash)`: another hash function with a
    /// 32-byte output (`H.digest_length == 32`, checked at compile time). The crate
    /// advises the suite's own SHA-256 unless a protocol requires otherwise.
    pub fn fromDifferentDigest(comptime H: type, state: *H) DataToSign {
        comptime std.debug.assert(H.digest_length == 32);
        var wide: [64]u8 = @splat(0);
        state.final(wide[32..64]);
        return .{ .scalar = Secp256k1.scalar.reduce64(wide, .big) };
    }

    pub fn toScalar(self: DataToSign) [32]u8 {
        return self.scalar;
    }
};

/// A message scalar computed outside (the preimage may be unknown): the crate's
/// `PrehashedDataToSign` (`signing.rs:81-170`). Accepted only where that is safe: as the
/// message of full signing (`Signer.init`, via `AnyDataToSign`) and by `verify`; never by
/// `issuePartialSignature` / `combine` (see `DataToSign`).
pub const PrehashedDataToSign = struct {
    scalar: [32]u8,

    /// `PrehashedDataToSign::from_scalar`: a canonical big-endian scalar (`< q`), which
    /// must be the output of a cryptographic hash of the message to be signed.
    pub fn fromScalar(s: *const [32]u8) error{InvalidScalar}!PrehashedDataToSign {
        _ = try protocol.scalar(s);
        return .{ .scalar = s.* };
    }

    pub fn toScalar(self: PrehashedDataToSign) [32]u8 {
        return self.scalar;
    }
};

/// Either kind of data to sign: the crate's `&dyn AnyDataToSign`, taken where it does not
/// matter for security whether the preimage is known (full signing, `verify`).
pub const AnyDataToSign = union(enum) {
    data: DataToSign,
    prehashed: PrehashedDataToSign,

    pub fn toScalar(self: AnyDataToSign) [32]u8 {
        return switch (self) {
            .data => |d| d.scalar,
            .prehashed => |p| p.scalar,
        };
    }
};

// ── messages ─────────────────────────────────────────────────────────────────────────

/// `MsgRound1a` (tag `…signing.round1`).
pub const Round1a = struct {
    k: Int,
    g: Int,
    y: [33]u8,
    a1: [33]u8,
    a2: [33]u8,
    b1: [33]u8,
    b2: [33]u8,

    fn encode(self: *const Round1a, e: Encoder) void {
        e.leaf("K");
        e.int(&self.k);
        e.leaf("G");
        e.int(&self.g);
        e.leaf("Y");
        e.point(&self.y);
        e.leaf("A1");
        e.point(&self.a1);
        e.leaf("A2");
        e.point(&self.a2);
        e.leaf("B1");
        e.point(&self.b1);
        e.leaf("B2");
        e.point(&self.b2);
        e.structEnd(7, prefix ++ "round1");
    }
};

/// `MsgRound1b` — p2p.
pub const Round1b = struct {
    psi0: pi_enc_elg.Proof,
    psi1: pi_enc_elg.Proof,
};

pub const Echo = struct {
    hash: [32]u8,
};

/// `MsgRound2` — p2p. About 32 KB: heap.
pub const Round2 = struct {
    gamma: [33]u8,
    d: Int,
    f: Int,
    hat_d: Int,
    hat_f: Int,
    tilde_psi: pi_elog.Proof,
    psi: pi_aff_g.Proof,
    hat_psi: pi_aff_g.Proof,
};

/// `MsgRound3` — broadcast (`delta` δ_i, `s` S_i, `big_delta` Δ_i).
pub const Round3 = struct {
    delta: [32]u8,
    s: [33]u8,
    big_delta: [33]u8,
    psi_prime: pi_elog.Proof,
};

/// `MsgRound4` — the partial signature σ_i.
pub const Round4 = struct {
    sigma: [32]u8,
};

pub const PresignatureCommitment = struct {
    tilde_delta: [33]u8,
    tilde_s: [33]u8,
};

/// `PresignaturePublicData`: Γ and every signer's `(Δ̃_j, S̃_j)`.
pub const PresignaturePublicData = struct {
    allocator: Allocator,
    gamma: [33]u8,
    commitments: []PresignatureCommitment,

    pub fn deinit(self: *PresignaturePublicData) void {
        self.allocator.free(self.commitments);
        self.* = undefined;
    }
};

/// `Presignature` — secret, single use: signing two messages with it leaks the key.
/// `issuePartialSignature` consumes it (the crate takes `self`, `signing.rs:1527`): it is
/// wiped and marked used on every return, and a second call is refused.
///
/// The mark lives in this object, so a second use through another object is NOT
/// noticed: a struct copy, `dangerousFromBytes` twice on one record, a store
/// restored from a backup. Each of them signs again with the same nonce, and two
/// different messages then give away the key share. README § "Never use a nonce or
/// a presignature twice" lists what the caller has to do.
pub const Presignature = struct {
    gamma: [33]u8,
    tilde_k: [32]u8,
    tilde_chi: [32]u8,
    used: bool = false,

    /// Zeroes the secrets and marks the presignature used.
    pub fn wipe(self: *Presignature) void {
        std.crypto.secureZero(u8, &self.tilde_k);
        std.crypto.secureZero(u8, &self.tilde_chi);
        self.used = true;
    }
};

pub const Signature = struct {
    r: [32]u8,
    s: [32]u8,
};

/// `hash_iter(Echo{sid, ciphertexts: round1a_j})` (`signing.rs:978-990`).
pub fn echoHash(sid: []const u8, r1a: []const *const Round1a) [32]u8 {
    const F = struct {
        fn f(c: []const *const Round1a, j: usize, e: Encoder) void {
            c[j].encode(e);
        }
    };
    return protocol.echoHash(sid, prefix ++ "echo_round", "ciphertexts", r1a, r1a.len, F.f);
}

const PresigSeed = struct {
    gamma: *const [33]u8,
    msg: *const [32]u8,
    pub fn encode(self: *const PresigSeed, e: Encoder) void {
        e.leaf("Gamma");
        e.nonZeroPoint(self.gamma);
        e.leaf("message_to_sign");
        e.scalar(self.msg);
        e.structEnd(2, prefix ++ "presig-rerandomization");
    }
};

/// μ = `NonZero::<Scalar>::from_hash(PresignatureRerandomization{Γ, m})`
/// (`signing.rs:1532-1537`).
pub fn rerandomizer(gamma: *const [33]u8, msg: *const [32]u8) [32]u8 {
    const seed: PresigSeed = .{ .gamma = gamma, .msg = msg };
    return hashrng.hashToScalar(.of(PresigSeed, &seed));
}

/// `Presignature::issue_partial_signature` (`signing.rs:1527-1546`):
/// σ_i = μ⁻¹·(k̃_i·m + r·χ̃_i), r = x(μ·Γ), m = `data.scalar`. Takes `DataToSign` only:
/// a raw or prehashed scalar is refused by type, as in cggmp24 0.7.0 (see `DataToSign`).
/// Consumes `presig`: it is wiped and marked used on success and on error alike;
/// `error.PresignatureUsed` if it already was, `error.InvalidInput` for a presignature no
/// `presign` wrote (Γ invalid or the identity, a non-canonical scalar) or such a `data`.
pub fn issuePartialSignature(presig: *Presignature, data: DataToSign, out: *[32]u8) error{ InvalidInput, PresignatureUsed }!void {
    if (presig.used) return error.PresignatureUsed;
    defer presig.wipe();
    const r = issueBody(presig, &data.scalar, out);
    // The frames reach 8.3 KB with the probe's target (`stackprobe_protocol_test.zig`).
    burn.stack(16 * 1024);
    return r;
}

noinline fn issueBody(presig: *const Presignature, msg: *const [32]u8, out: *[32]u8) error{InvalidInput}!void {
    const mu_b = rerandomizer(&presig.gamma, msg);
    const mu = protocol.scalar(&mu_b) catch unreachable;
    const g = protocol.point(&presig.gamma) catch return error.InvalidInput;
    if (common.isIdentity(g)) return error.InvalidInput; // r would be 0: σ = μ⁻¹·k̃·m gives k̃ away
    const r = protocol.xScalar(common.mulPublic(g, &mu_b));
    const m = protocol.scalar(msg) catch return error.InvalidInput;
    var tk = protocol.scalar(&presig.tilde_k) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&tk));
    var tc = protocol.scalar(&presig.tilde_chi) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&tc));
    out.* = mu.invert().mul(tk.mul(m).add((protocol.scalar(&r) catch unreachable).mul(tc))).toBytes(.big);
}

/// `PartialSignature::combine` (`signing.rs:1609-1640`): checks every σ_j against its
/// commitment (σ_j·μΓ = m·Δ̃_j + r·S̃_j), sums, normalizes s. Takes `DataToSign` only, as
/// the crate does. Null on any mismatch, a non-canonical `data` (only a hand-written one
/// can be) or σ_j, or a bad commitment point. When `blame` is given, bit j is set for
/// every σ_j that fails its commitment (the crate reports no blame here).
pub fn combine(partials: []const [32]u8, public: *const PresignaturePublicData, data: DataToSign, blame: ?*Blame) ?Signature {
    if (blame) |b| b.* = 0;
    if (partials.len == 0 or partials.len != public.commitments.len or partials.len > protocol.max_parties) return null;
    const msg = &data.scalar;
    _ = protocol.scalar(msg) catch return null;
    const mu = rerandomizer(&public.gamma, msg);
    const g = protocol.point(&public.gamma) catch return null;
    const gamma2 = common.mulPublic(g, &mu);
    const r = protocol.xScalar(gamma2);
    if (std.mem.allEqual(u8, &r, 0)) return null;
    var sum = Fq.zero;
    var bad: Blame = 0;
    for (partials, public.commitments, 0..) |*s, *c, j| {
        const sf = protocol.scalar(s) catch {
            bad |= protocol.bit(j);
            continue;
        };
        const lhs = common.mulPublic(gamma2, s);
        const td = protocol.point(&c.tilde_delta) catch return null;
        const ts = protocol.point(&c.tilde_s) catch return null;
        const rhs = common.mulPublic(td, msg).add(common.mulPublic(ts, &r));
        if (!common.pointEql(lhs, rhs)) bad |= protocol.bit(j);
        sum = sum.add(sf);
    }
    if (blame) |b| b.* = bad;
    if (bad != 0 or sum.isZero()) return null;
    return .{ .r = r, .s = normalizeS(sum.toBytes(.big)) catch return null };
}

/// `Signature::normalize_s`: the smaller of `s` and `−s` (`signing.rs:1671-1678`).
/// `error.InvalidInput` for an `s` that is not canonical (≥ q).
pub fn normalizeS(s: [32]u8) error{InvalidInput}![32]u8 {
    const neg = (protocol.scalar(&s) catch return error.InvalidInput).neg().toBytes(.big);
    return if (std.mem.order(u8, &neg, &s) == .lt) neg else s;
}

/// `Signature::verify` (`signing.rs:1645-1658`): x((m·G + r·pk)·s⁻¹) = r, m the scalar of
/// either kind of data to sign. The crate's types make `pk` and `r`, `s` non-zero and every
/// scalar canonical; so does this.
pub fn verify(pk: *const [33]u8, message: AnyDataToSign, sig: *const Signature) bool {
    const p = protocol.point(pk) catch return false;
    if (common.isIdentity(p)) return false;
    const m = message.toScalar();
    const msg = &m;
    _ = protocol.scalar(msg) catch return false;
    const s = protocol.scalar(&sig.s) catch return false;
    if (s.isZero()) return false;
    const r = protocol.scalar(&sig.r) catch return false;
    if (r.isZero()) return false;
    const sinv = s.invert().toBytes(.big);
    const pt = common.mulPublic(Secp256k1.basePoint, msg).add(common.mulPublic(p, &sig.r));
    const rr = common.mulPublic(pt, &sinv);
    if (common.isIdentity(rr)) return false;
    return std.mem.eql(u8, &protocol.xScalar(rr), &sig.r);
}

// ── the signer ───────────────────────────────────────────────────────────────────────

/// `failed`: a check on a peer's message failed. An abort is final, as in the crate: the
/// secrets are wiped and every further call is `error.WrongStage`. `InvalidInput`,
/// `WrongStage` and `OutOfMemory` are not aborts and leave the stage as it was.
pub const Stage = enum { round1, echoed, round2, round3, presigned, signed, failed };

const PublicRound3 = struct {
    delta: [32]u8,
    s: [33]u8,
    big_delta: [33]u8,
};

/// Stack burn of the secret entry points (one Πaff-g prove frame plus the signer's locals).
const stack_burn = common.prove_stack_burn;

/// One party's run of the signing protocol. Pass it by pointer and never copy it: a
/// copy keeps the secrets and the stage it was made at, so running both, or running a
/// `random` that repeats its output, uses one nonce twice and gives away the key share.
/// Neither is noticed (README § "Never use a nonce or a presignature twice").
pub const Signer = struct {
    allocator: Allocator,
    /// Index among the signers.
    i: u16,
    t: u16,
    /// Borrowed: must outlive the signer.
    sid: []const u8,
    stage: Stage,
    /// The message scalar for full signing (`AnyDataToSign`); null for presigning only.
    message: ?[32]u8,
    /// Own Paillier secret key (from the aux info's p, q).
    dec: protocol.PaillierSecret,
    /// Every signer's Paillier key and ring-Pedersen parameters.
    keys: []PaillierKey,
    auxes: []common.Aux,
    /// Lagrange-weighted share x_i (secret) and every signer's X_j = λ_j·X_{S_j}; with a
    /// derivation path, x_0 and X_0 carry the additive shift.
    x_i: [32]u8,
    big_x: [][33]u8,
    /// The key the signature verifies under: the shared public key, or the child key of
    /// the derivation path.
    pk: [33]u8,
    // round-1 secrets
    gamma: [32]u8,
    k: [32]u8,
    a: [32]u8,
    b: [32]u8,
    v: Int,
    rho: Int,
    /// Every signer's round-1a message (own included).
    r1a: []Round1a,
    echo_hash: [32]u8,
    gamma_i: [33]u8,
    beta_sum: [32]u8,
    hat_beta_sum: [32]u8,
    big_gamma: [33]u8,
    delta_i: [32]u8,
    chi_i: [32]u8,
    r3: []PublicRound3,
    presig: Presignature,
    sigma_i: [32]u8,
    blame: Blame,

    /// Round 1 with the default options (no derivation path): see `initWith`.
    pub fn init(
        allocator: Allocator,
        i: u16,
        signers: []const u16,
        key: *const protocol.CoreKeyShare,
        aux: *const protocol.AuxInfo,
        sid: []const u8,
        message: ?AnyDataToSign,
        random: std.Random,
        out: *Signer,
        out1a: *Round1a,
        out1b: []const *Round1b,
    ) Error!void {
        return initWith(allocator, i, signers, key, aux, sid, message, .{}, random, out, out1a, out1b);
    }

    /// Round 1 (`signing.rs:659-958`). `signers[k]` is the keygen index of signer k, `i`
    /// this party's position in it; `message` is the data to sign for full signing, either
    /// kind (`AnyDataToSign`: a prehashed scalar is safe here, the message is fixed before
    /// the presignature exists — `signing.rs:1474-1479`; null: presigning); `options.derivation_path` signs for a child key. Validates
    /// `key` and `aux` (`CoreKeyShare.validate`, `AuxInfo.validate`, `N_{S_i} = p·q`) as
    /// the crate's `KeyShare` does. Writes the broadcast into `out1a` and ψ⁰, ψ¹ for each
    /// peer j into `out1b[j]`. On error `out` is invalid — its buffers are freed and its
    /// secrets wiped; do not `deinit` it.
    pub fn initWith(
        allocator: Allocator,
        i: u16,
        signers: []const u16,
        key: *const protocol.CoreKeyShare,
        aux: *const protocol.AuxInfo,
        sid: []const u8,
        message: ?AnyDataToSign,
        options: SignOptions,
        random: std.Random,
        out: *Signer,
        out1a: *Round1a,
        out1b: []const *Round1b,
    ) Error!void {
        const r = initBody(allocator, i, signers, key, aux, sid, message, options, random, out, out1a, out1b);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn initBody(
        allocator: Allocator,
        i: u16,
        signers: []const u16,
        key: *const protocol.CoreKeyShare,
        aux: *const protocol.AuxInfo,
        sid: []const u8,
        message: ?AnyDataToSign,
        options: SignOptions,
        random: std.Random,
        out: *Signer,
        out1a: *Round1a,
        out1b: []const *Round1b,
    ) Error!void {
        const n = aux.pedersen.len;
        const t = key.t;
        // signing.rs:680-717
        if (n != aux.n.len or n != key.public_shares.len or n > protocol.max_parties) return error.InvalidInput;
        if (i >= t or signers.len != t or out1b.len != t) return error.InvalidInput;
        for (signers, 0..) |s, j| {
            if (s >= n) return error.InvalidInput;
            for (signers[j + 1 ..]) |s2| if (s == s2) return error.InvalidInput;
        }
        if (signers[i] != key.i) return error.InvalidInput;
        _ = encode.proofEnc(sid, 0, 0) catch return error.InvalidInput;
        if (message) |m| _ = protocol.scalar(&m.toScalar()) catch return error.InvalidInput;
        key.validate() catch return error.InvalidKeyShare;
        aux.validate() catch return error.InvalidAuxInfo;
        // SigningBuilder::set_derivation_path (signing.rs:518-540)
        var shift: ?[32]u8 = null;
        if (options.derivation_path) |path| {
            const epub = key.extendedPublicKey() orelse return error.HdDisabled;
            const d = hd.deriveShift(&epub, path) catch |e| return switch (e) {
                error.InvalidDerivationPath => error.InvalidDerivationPath,
                error.InvalidPublicKey => error.InvalidKeyShare,
            };
            shift = d.shift;
        }

        const keys = try allocator.alloc(PaillierKey, t);
        errdefer allocator.free(keys);
        const auxes = try allocator.alloc(common.Aux, t);
        errdefer allocator.free(auxes);
        const big_x = try allocator.alloc([33]u8, t);
        errdefer allocator.free(big_x);
        const r1a = try allocator.alloc(Round1a, t);
        errdefer allocator.free(r1a);
        const r3 = try allocator.alloc(PublicRound3, t);
        errdefer allocator.free(r3);

        // Lagrange weights over I = {S_j + 1}
        var xs: [protocol.max_parties]Fq = undefined;
        for (signers, 0..) |s, j| xs[j] = protocol.scalarFromU64(@as(u64, s) + 1);
        for (signers, 0..) |s, j| {
            const lambda = protocol.lagrangeAtZero(j, xs[0..t]) orelse return error.InvalidInput;
            const xj = protocol.point(&key.public_shares[s]) catch return error.InvalidInput;
            big_x[j] = common.toSec1(common.mulPublic(xj, &lambda.toBytes(.big)));
            keys[j] = PaillierKey.fromInt(&aux.n[s]) catch return error.InvalidInput;
            auxes[j] = aux.pedersen[s].aux() catch return error.InvalidInput;
        }
        const lambda_i = protocol.lagrangeAtZero(i, xs[0..t]).?;
        var x = protocol.scalar(&key.x) catch return error.InvalidInput;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        var x_i = x.mul(lambda_i);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x_i));
        var pk = key.shared_public_key;
        // signing.rs:746-758: X_0 += δ·G, x_0 += δ (signer 0 only), pk += δ·G
        if (shift) |*delta| {
            const shift_g = common.mulPublic(Secp256k1.basePoint, delta);
            const x0 = (protocol.point(&big_x[0]) catch return error.InvalidInput).add(shift_g);
            if (common.isIdentity(x0)) return error.InternalError; // Bug::DerivedChildKeyZero
            big_x[0] = common.toSec1(x0);
            if (i == 0) {
                x_i = x_i.add(protocol.scalar(delta) catch unreachable);
                if (x_i.isZero()) return error.InternalError; // Bug::DerivedChildShareZero
            }
            const child = (protocol.point(&key.shared_public_key) catch return error.InvalidKeyShare).add(shift_g);
            if (common.isIdentity(child)) return error.InternalError;
            pk = common.toSec1(child);
        }

        out.* = .{
            .allocator = allocator,
            .i = i,
            .t = t,
            .sid = sid,
            .stage = .round1,
            .message = if (message) |m| m.toScalar() else null,
            .dec = undefined,
            .keys = keys,
            .auxes = auxes,
            .x_i = x_i.toBytes(.big),
            .big_x = big_x,
            .pk = pk,
            .gamma = undefined,
            .k = undefined,
            .a = undefined,
            .b = undefined,
            .v = Int.fromU64(0),
            .rho = Int.fromU64(0),
            .r1a = r1a,
            .echo_hash = undefined,
            .gamma_i = undefined,
            .beta_sum = undefined,
            .hat_beta_sum = undefined,
            .big_gamma = undefined,
            .delta_i = undefined,
            .chi_i = undefined,
            .r3 = r3,
            .presig = .{ .gamma = undefined, .tilde_k = @splat(0), .tilde_chi = @splat(0), .used = true },
            .sigma_i = undefined,
            .blame = 0,
        };
        // runs before the slices' errdefers: nothing secret is left behind in `out`
        errdefer out.wipeSecrets();
        protocol.PaillierSecret.init(&aux.p, &aux.q, &out.dec) catch return error.InvalidAuxInfo;
        // KeyShare::is_valid: N_i = p·q (cggmp24/src/key_share.rs:291-294)
        if (!out.dec.key.n_int.eql(&aux.n[signers[i]])) return error.InvalidAuxInfo;

        // signing.rs:845-874
        out.gamma = common.sampleScalar(random);
        out.k = common.sampleScalar(random);
        out.v = common.sampleUnit(random, &out.dec.key.n);
        out.rho = common.sampleUnit(random, &out.dec.key.n);
        var gamma_pm = protocol.scalarToPm(&out.gamma);
        defer gamma_pm.wipe();
        var k_pm = protocol.scalarToPm(&out.k);
        defer k_pm.wipe();
        const ve = out.v.toElem() catch unreachable;
        const re = out.rho.toElem() catch unreachable;
        var m1: Round1a = blk: {
            var y = common.sampleScalar(random);
            defer std.crypto.secureZero(u8, &y);
            const big_y = protocol.gTimes(&y);
            out.a = common.sampleScalar(random);
            out.b = common.sampleScalar(random);
            break :blk .{
                .g = Int.fromElem(&out.dec.key.encrypt(&gamma_pm, &ve)),
                .k = Int.fromElem(&out.dec.key.encrypt(&k_pm, &re)),
                .y = common.toSec1(big_y),
                .a1 = common.toSec1(protocol.gTimes(&out.a)),
                .a2 = common.toSec1(common.mulSecret(big_y, &out.a).add(protocol.gTimes(&out.k))),
                .b1 = common.toSec1(protocol.gTimes(&out.b)),
                .b2 = common.toSec1(common.mulSecret(big_y, &out.b).add(protocol.gTimes(&out.gamma))),
            };
        };
        common.declassify(&m1);
        out.r1a[i] = m1;
        out1a.* = m1;

        // ψ⁰_ji, ψ¹_ji for each peer (signing.rs:891-955)
        const sec: pi_enc_elg.Security = .{};
        for (out1b, 0..) |o, j| {
            if (j == i) continue;
            const ss0 = encode.proofEnc(sid, i, 0) catch unreachable;
            const ss1 = encode.proofEnc(sid, i, 1) catch unreachable;
            var s0: pi_enc_elg.Secret = .{ .plaintext = k_pm, .nonce = out.rho, .b = out.a };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s0));
            pi_enc_elg.prove(ss0.slice(), &auxes[j], &.{ .key = &out.dec.key, .ciphertext = m1.k, .a = m1.y, .b = m1.a1, .x = m1.a2 }, &sec, &s0, random, &o.psi0) catch return error.InternalError;
            var s1: pi_enc_elg.Secret = .{ .plaintext = gamma_pm, .nonce = out.v, .b = out.b };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s1));
            pi_enc_elg.prove(ss1.slice(), &auxes[j], &.{ .key = &out.dec.key, .ciphertext = m1.g, .a = m1.y, .b = m1.b1, .x = m1.b2 }, &sec, &s1, random, &o.psi1) catch return error.InternalError;
        }
        // ν, ρ only open K and G inside ψ⁰/ψ¹: not needed after round 1
        out.v.wipe();
        out.rho.wipe();
    }

    pub fn deinit(self: *Signer) void {
        self.wipeSecrets();
        self.allocator.free(self.keys);
        self.allocator.free(self.auxes);
        self.allocator.free(self.big_x);
        self.allocator.free(self.r1a);
        self.allocator.free(self.r3);
        self.* = undefined;
    }

    fn wipeSecrets(self: *Signer) void {
        self.dec.wipe();
        inline for (.{ "x_i", "gamma", "k", "a", "b", "beta_sum", "hat_beta_sum", "delta_i", "chi_i" }) |f| {
            std.crypto.secureZero(u8, &@field(self, f));
        }
        self.v.wipe();
        self.rho.wipe();
        self.presig.wipe();
    }

    /// Ends the party on an abort (see `Stage`): retrying a round with other messages would
    /// run the secrets of one session against several sets of them.
    fn settle(self: *Signer, r: anytype) @TypeOf(r) {
        if (r) |_| {} else |e| switch (e) {
            error.InvalidInput, error.WrongStage, error.OutOfMemory => {},
            else => {
                self.wipeSecrets();
                self.stage = .failed;
            },
        }
        return r;
    }

    /// Echo round: stores every signer's round-1a message and returns the hash.
    pub fn echo(self: *Signer, received: []const *const Round1a) Error!Echo {
        if (self.stage != .round1) return error.WrongStage;
        if (received.len != self.t) return error.InvalidInput;
        var ptrs: [protocol.max_parties]*const Round1a = undefined;
        for (received, 0..) |m, j| {
            if (j != self.i) self.r1a[j] = m.*;
            ptrs[j] = &self.r1a[j];
        }
        self.echo_hash = echoHash(self.sid, ptrs[0..self.t]);
        self.stage = .echoed;
        return .{ .hash = self.echo_hash };
    }

    /// Round 2 (`signing.rs:1004-1234`): checks the echoes and every ψ⁰, ψ¹ sent to this
    /// signer, proves ψ̃_i, and for each peer j samples β, β̂, builds D, F, D̂, F̂ and proves
    /// ψ_ji, ψ̂_ji into `out[j]`.
    pub fn round2(self: *Signer, r1b: []const *const Round1b, echoes: []const Echo, random: std.Random, out: []const *Round2) Error!void {
        const r = self.settle(self.round2Body(r1b, echoes, random, out));
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round2Body(self: *Signer, r1b: []const *const Round1b, echoes: []const Echo, random: std.Random, out: []const *Round2) Error!void {
        if (self.stage != .echoed) return error.WrongStage;
        const t = self.t;
        const i = self.i;
        if (r1b.len != t or echoes.len != t or out.len != t) return error.InvalidInput;
        var blame: Blame = 0;
        for (echoes, 0..) |h, j| {
            if (j != i and !std.mem.eql(u8, &h.hash, &self.echo_hash)) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.Round1aNotReliable;

        const enc_sec: pi_enc_elg.Security = .{};
        for (r1b, 0..) |m, j| {
            if (j == i) continue;
            const c = &self.r1a[j];
            const ss0 = encode.proofEnc(self.sid, @intCast(j), 0) catch unreachable;
            const ss1 = encode.proofEnc(self.sid, @intCast(j), 1) catch unreachable;
            const ok0 = pi_enc_elg.verify(ss0.slice(), &self.auxes[i], &.{ .key = &self.keys[j], .ciphertext = c.k, .a = c.y, .b = c.a1, .x = c.a2 }, &enc_sec, &m.psi0);
            const ok1 = pi_enc_elg.verify(ss1.slice(), &self.auxes[i], &.{ .key = &self.keys[j], .ciphertext = c.g, .a = c.y, .b = c.b1, .x = c.b2 }, &enc_sec, &m.psi1);
            if (!ok0 or !ok1) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.EncProofOfK;

        const own = &self.r1a[i];
        const g_sec1 = common.toSec1(Secp256k1.basePoint);
        self.gamma_i = common.toSec1(protocol.gTimes(&self.gamma));
        common.declassify(&self.gamma_i);
        var tilde: pi_elog.Proof = undefined;
        {
            const ss = encode.proofElog(self.sid, i, false) catch unreachable;
            var sec: pi_elog.Secret = .{ .y = self.gamma, .lambda = self.b };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&sec));
            pi_elog.prove(ss.slice(), &.{ .l = own.b1, .m = own.b2, .x = own.y, .y = self.gamma_i, .h = g_sec1 }, &sec, random, &tilde) catch return error.InternalError;
        }

        var gamma_pm = protocol.scalarToPm(&self.gamma);
        defer gamma_pm.wipe();
        var x_pm = protocol.scalarToPm(&self.x_i);
        defer x_pm.wipe();
        var big_xi = common.toSec1(protocol.gTimes(&self.x_i));
        common.declassify(&big_xi);
        const j_range = Int.pow2(params.ell_prime);
        var beta_sum = Fq.zero;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&beta_sum));
        var hat_beta_sum = Fq.zero;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&hat_beta_sum));
        const aff_sec: pi_aff_g.Security = .{};
        for (out, 0..) |o, j| {
            if (j == i) continue;
            const kj = &self.keys[j];
            const c = &self.r1a[j];
            // r, r̂ mod N_i and s, ŝ mod N_j: the crate's random_below, restricted to units
            // (its encrypt_with refuses a non-unit nonce with a Bug, so only units succeed)
            var r_ij = common.sampleUnit(random, &self.dec.key.n);
            defer r_ij.wipe();
            var hat_r = common.sampleUnit(random, &self.dec.key.n);
            defer hat_r.wipe();
            var s_ij = common.sampleUnit(random, &kj.n);
            defer s_ij.wipe();
            var hat_s = common.sampleUnit(random, &kj.n);
            defer hat_s.wipe();
            var beta = common.sampleHalfPm(random, &j_range);
            defer beta.wipe();
            var hat_beta = common.sampleHalfPm(random, &j_range);
            defer hat_beta.wipe();
            var b1 = protocol.scalar(&common.intToScalar(&beta)) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&b1));
            var b2 = protocol.scalar(&common.intToScalar(&hat_beta)) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&b2));
            beta_sum = beta_sum.add(b1);
            hat_beta_sum = hat_beta_sum.add(b2);
            var neg_beta = beta.negate();
            defer neg_beta.wipe();
            var neg_hat_beta = hat_beta.negate();
            defer neg_hat_beta.wipe();

            if (!num.inMultGroup(&kj.nn, &c.k)) return error.InternalError;
            const kje = c.k.toElem() catch unreachable;
            o.gamma = self.gamma_i;
            o.d = try affine(kj, &kje, &gamma_pm, &neg_beta, &s_ij);
            o.f = try encryptInt(&self.dec.key, &neg_beta, &r_ij);
            o.hat_d = try affine(kj, &kje, &x_pm, &neg_hat_beta, &hat_s);
            o.hat_f = try encryptInt(&self.dec.key, &neg_hat_beta, &hat_r);
            o.tilde_psi = tilde;
            inline for (.{ &o.d, &o.f, &o.hat_d, &o.hat_f }) |ct| common.declassify(ct);

            const ss = encode.proofPsi(self.sid, i, false) catch unreachable;
            var s1: pi_aff_g.Secret = .{ .x = gamma_pm, .y = neg_beta, .nonce = s_ij, .nonce_y = r_ij };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s1));
            pi_aff_g.prove(ss.slice(), &self.auxes[j], &.{ .key_j = kj, .key_i = &self.dec.key, .c = c.k, .d = o.d, .y = o.f, .x = self.gamma_i }, &aff_sec, &s1, random, &o.psi) catch return error.InternalError;
            const ssh = encode.proofPsi(self.sid, i, true) catch unreachable;
            var s2: pi_aff_g.Secret = .{ .x = x_pm, .y = neg_hat_beta, .nonce = hat_s, .nonce_y = hat_r };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s2));
            pi_aff_g.prove(ssh.slice(), &self.auxes[j], &.{ .key_j = kj, .key_i = &self.dec.key, .c = c.k, .d = o.hat_d, .y = o.hat_f, .x = big_xi }, &aff_sec, &s2, random, &o.hat_psi) catch return error.InternalError;
        }
        self.beta_sum = beta_sum.toBytes(.big);
        self.hat_beta_sum = hat_beta_sum.toBytes(.big);
        self.stage = .round2;
    }

    /// Round 3 (`signing.rs:1243-1392`): verifies ψ̃_j, ψ_ij, ψ̂_ij of every peer, then
    /// Γ = Σ Γ_j, Δ_i = k_i·Γ, δ_i = γ_i k_i + Σ α + Σ β, χ_i = x_i k_i + Σ α̂ + Σ β̂,
    /// S_i = χ_i·Γ and ψ′_i.
    pub fn round3(self: *Signer, r2: []const *const Round2, random: std.Random, out: *Round3) Error!void {
        const r = self.settle(self.round3Body(r2, random, out));
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round3Body(self: *Signer, r2: []const *const Round2, random: std.Random, out: *Round3) Error!void {
        if (self.stage != .round2) return error.WrongStage;
        const t = self.t;
        const i = self.i;
        if (r2.len != t) return error.InvalidInput;
        try self.verifyRound2(r2);
        try self.computeRound3(r2);

        const own = &self.r1a[i];
        out.delta = self.delta_i;
        out.s = self.r3[i].s;
        out.big_delta = self.r3[i].big_delta;
        const ss = encode.proofElog(self.sid, i, true) catch unreachable;
        var sec: pi_elog.Secret = .{ .y = self.k, .lambda = self.a };
        defer std.crypto.secureZero(u8, std.mem.asBytes(&sec));
        pi_elog.prove(ss.slice(), &.{ .l = own.a1, .m = own.a2, .x = own.y, .y = out.big_delta, .h = self.big_gamma }, &sec, random, &out.psi_prime) catch return error.InternalError;
        self.stage = .round3;
    }

    /// The checks of round 3, step 1 (`signing.rs:1250-1321`). Public values only. `round3`
    /// runs them; called alone (after `round2`, `t` messages) they only name the culprits and
    /// leave the stage as it is.
    pub fn verifyRound2(self: *Signer, r2: []const *const Round2) Error!void {
        if (self.stage != .round2) return error.WrongStage;
        if (r2.len != self.t) return error.InvalidInput;
        const i = self.i;
        const g_sec1 = common.toSec1(Secp256k1.basePoint);
        const aff_sec: pi_aff_g.Security = .{};
        const own_k = self.r1a[i].k;
        var blame: Blame = 0;
        for (r2, 0..) |m, j| {
            if (j == i) continue;
            const c = &self.r1a[j];
            const sse = encode.proofElog(self.sid, @intCast(j), false) catch unreachable;
            const ok1 = pi_elog.verify(sse.slice(), &.{ .l = c.b1, .m = c.b2, .x = c.y, .y = m.gamma, .h = g_sec1 }, &m.tilde_psi);
            const ssp = encode.proofPsi(self.sid, @intCast(j), false) catch unreachable;
            const ok2 = pi_aff_g.verify(ssp.slice(), &self.auxes[i], &.{ .key_j = &self.dec.key, .key_i = &self.keys[j], .c = own_k, .d = m.d, .y = m.f, .x = m.gamma }, &aff_sec, &m.psi);
            const ssh = encode.proofPsi(self.sid, @intCast(j), true) catch unreachable;
            const ok3 = pi_aff_g.verify(ssh.slice(), &self.auxes[i], &.{ .key_j = &self.dec.key, .key_i = &self.keys[j], .c = own_k, .d = m.hat_d, .y = m.hat_f, .x = self.big_x[j] }, &aff_sec, &m.hat_psi);
            if (!ok1 or !ok2 or !ok3) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.InvalidPsi;
    }

    /// Round 3, step 2 (`signing.rs:1325-1357`): Γ, Δ_i, δ_i, χ_i, S_i into the signer.
    fn computeRound3(self: *Signer, r2: []const *const Round2) Error!void {
        const i = self.i;
        var gamma = protocol.point(&self.gamma_i) catch return error.InternalError;
        for (r2, 0..) |m, j| {
            if (j != i) gamma = gamma.add(protocol.point(&m.gamma) catch return error.InvalidPsi);
        }
        if (common.isIdentity(gamma)) return error.InternalError;
        self.big_gamma = common.toSec1(gamma);
        // Σ α and Σ α̂ over the integers (|α| ≤ N/2, at most `max_parties` of them: far inside
        // `Int`), reduced once. A running sum mod q would go through std's scalar addition,
        // whose final select LLVM compiles to a branch on the secret carry here.
        var alpha_sum = Int.zero;
        defer alpha_sum.wipe();
        var hat_alpha_sum = Int.zero;
        defer hat_alpha_sum.wipe();
        var plain: Int = undefined;
        defer plain.wipe();
        for (r2, 0..) |m, j| {
            if (j == i) continue;
            self.dec.decrypt(&m.d, &plain) catch return error.InternalError;
            alpha_sum = alpha_sum.add(&plain);
            self.dec.decrypt(&m.hat_d, &plain) catch return error.InternalError;
            hat_alpha_sum = hat_alpha_sum.add(&plain);
        }
        var alpha = protocol.scalar(&common.intToScalar(&alpha_sum)) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&alpha));
        var hat_alpha = protocol.scalar(&common.intToScalar(&hat_alpha_sum)) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&hat_alpha));
        var gs = protocol.scalar(&self.gamma) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&gs));
        var ks = protocol.scalar(&self.k) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ks));
        var xs = protocol.scalar(&self.x_i) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&xs));
        var delta = gs.mul(ks).add(alpha).add(protocol.scalar(&self.beta_sum) catch unreachable);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&delta));
        var chi = xs.mul(ks).add(hat_alpha).add(protocol.scalar(&self.hat_beta_sum) catch unreachable);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&chi));
        self.delta_i = delta.toBytes(.big);
        self.chi_i = chi.toBytes(.big);
        self.r3[i] = .{
            .delta = self.delta_i,
            .s = common.toSec1(common.mulSecret(gamma, &self.chi_i)),
            .big_delta = common.toSec1(common.mulSecret(gamma, &self.k)),
        };
        common.declassify(&self.r3[i]);
    }

    /// Presignature output (`signing.rs:1397-1467`): verifies every ψ′_j, checks
    /// δ·G = Δ and δ·pk = S, writes the public data and, when presigning (`message`
    /// null at `init`), the presignature (secret, single use) into `out_presig`; the
    /// signer keeps no copy. For full signing `out_presig` must be null — the signer keeps
    /// the presignature and `round4` consumes it — else `error.InvalidInput`.
    pub fn presign(self: *Signer, r3: []const *const Round3, out_presig: ?*Presignature, out_public: *PresignaturePublicData) Error!void {
        const r = self.settle(self.presignBody(r3, out_presig, out_public));
        burn.stack(stack_burn);
        return r;
    }

    noinline fn presignBody(self: *Signer, r3: []const *const Round3, out_presig: ?*Presignature, out_public: *PresignaturePublicData) Error!void {
        if (self.stage != .round3) return error.WrongStage;
        if ((out_presig == null) != (self.message != null)) return error.InvalidInput;
        const t = self.t;
        const i = self.i;
        if (r3.len != t) return error.InvalidInput;
        var blame: Blame = 0;
        for (r3, 0..) |m, j| {
            if (j == i) continue;
            const c = &self.r1a[j];
            const ss = encode.proofElog(self.sid, @intCast(j), true) catch unreachable;
            if (!pi_elog.verify(ss.slice(), &.{ .l = c.a1, .m = c.a2, .x = c.y, .y = m.big_delta, .h = self.big_gamma }, &m.psi_prime)) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.InvalidPsiPrimePrime;
        for (r3, 0..) |m, j| {
            if (j != i) self.r3[j] = .{ .delta = m.delta, .s = m.s, .big_delta = m.big_delta };
        }
        // δ, Δ, S are sums of public values
        var delta = Fq.zero;
        var big_delta = Secp256k1.identityElement;
        var big_s = Secp256k1.identityElement;
        for (self.r3) |*m| {
            delta = delta.add(protocol.scalar(&m.delta) catch return error.MismatchedDelta);
            big_delta = big_delta.add(protocol.point(&m.big_delta) catch return error.MismatchedDelta);
            big_s = big_s.add(protocol.point(&m.s) catch return error.MismatchedDelta);
        }
        const db = delta.toBytes(.big);
        const pk = protocol.point(&self.pk) catch return error.InvalidInput;
        if (!common.pointEql(common.mulPublic(Secp256k1.basePoint, &db), big_delta) or
            !common.pointEql(common.mulPublic(pk, &db), big_s)) return error.MismatchedDelta;
        if (delta.isZero()) return error.InternalError;
        const dinv = delta.invert();
        const dinv_b = dinv.toBytes(.big);

        const commitments = try self.allocator.alloc(PresignatureCommitment, t);
        for (self.r3, commitments) |*m, *c| {
            c.* = .{
                .tilde_delta = common.toSec1(common.mulPublic(protocol.point(&m.big_delta) catch unreachable, &dinv_b)),
                .tilde_s = common.toSec1(common.mulPublic(protocol.point(&m.s) catch unreachable, &dinv_b)),
            };
        }
        var ks = protocol.scalar(&self.k) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ks));
        var cs = protocol.scalar(&self.chi_i) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&cs));
        self.presig = .{ .gamma = self.big_gamma, .tilde_k = ks.mul(dinv).toBytes(.big), .tilde_chi = cs.mul(dinv).toBytes(.big) };
        if (out_presig) |o| {
            o.* = self.presig;
            self.presig.wipe();
        }
        out_public.* = .{ .allocator = self.allocator, .gamma = self.big_gamma, .commitments = commitments };
        self.stage = .presigned;
    }

    /// Round 4 of full signing (`signing.rs:1479-1488`): the partial signature over the
    /// message given to `init`, from the presignature `presign` wrote.
    pub fn round4(self: *Signer, out: *Round4) Error!void {
        if (self.stage != .presigned) return error.WrongStage;
        const m = self.message orelse return error.WrongStage;
        // A prehashed scalar is safe here: the message was fixed before the presignature
        // existed (`signing.rs:1474-1479`, the crate's `DataToSign(message_to_sign)`).
        // Consumes (wipes) self.presig on every path.
        issuePartialSignature(&self.presig, .{ .scalar = m }, &self.sigma_i) catch return self.settle(@as(Error!void, error.InternalError));
        out.sigma = self.sigma_i;
        self.stage = .signed;
    }

    /// Full signing output (`signing.rs:1493-1513`): combines every signer's σ. On
    /// `error.SignatureInvalid`, `blame` names every signer whose σ fails its commitment. It
    /// uses no secret (round 4 consumed the presignature), so it may be called again.
    pub fn finishSign(self: *Signer, received: []const Round4, public: *const PresignaturePublicData) Error!Signature {
        if (self.stage != .signed) return error.WrongStage;
        if (received.len != self.t) return error.InvalidInput;
        var sigmas: [protocol.max_parties][32]u8 = undefined;
        for (received, 0..) |m, j| sigmas[j] = if (j == self.i) self.sigma_i else m.sigma;
        return combine(sigmas[0..self.t], public, .{ .scalar = self.message.? }, &self.blame) orelse error.SignatureInvalid;
    }
};

/// `c^x · Enc_key(y; r) mod N²` — `omul(x, c) ⊕ encrypt_with(y, r)` for SECRET `x`
/// (|x| ≤ q/2), `y`, `r`; `c` a public unit of `Z*_{N²}`.
fn affine(key: *const PaillierKey, c: *const Elem, x: *const Int, y: *const Int, r: *const Int) Error!Int {
    var a = num.powSecret(&key.nn, c, x, 256) catch return error.InternalError;
    defer std.crypto.secureZero(u64, &a);
    var re = r.toElem() catch return error.InternalError;
    defer std.crypto.secureZero(u64, &re);
    var b = key.encrypt(y, &re);
    defer std.crypto.secureZero(u64, &b);
    return Int.fromElem(&key.nn.mul(&a, &b));
}

fn encryptInt(key: *const PaillierKey, x: *const Int, r: *const Int) Error!Int {
    var re = r.toElem() catch return error.InternalError;
    defer std.crypto.secureZero(u64, &re);
    return Int.fromElem(&key.encrypt(x, &re));
}
