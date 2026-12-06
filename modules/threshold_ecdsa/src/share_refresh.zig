// SPDX-License-Identifier: MIT

//! `threshold_ecdsa.refresh.shares`: threshold share refresh, as the upstream crate `cggmp24-key-refresh` 0.7.0-alpha.4
//! runs it (`threshold.rs`, `run_threshold_key_refresh`, reliable broadcast enforced) at
//! the pinned commit `upstream_rev` of LFDT-Lockness/cggmp21; spec `spec/main.tex`
//! § "Threshold (t-out-of-n) Key Refresh". Byte-exact against that crate in both
//! directions (`tools/cggmp24` oracle, `refresh-fixtures` / `refresh-reverse`).
//!
//! **UPSTREAM WIP.** The crate is unpublished, and its README says: "Key refresh crate is
//! Work In Progress! Its security was not yet properly validated. Do not use it in
//! production." This file follows that crate and inherits its status. It may change
//! when upstream changes the protocol.
//!
//! Every party of the key takes part (all `n`), each with the index it had at keygen. The
//! key-share points `I(j) = j + 1`, `t`, `n`, the shared public key, the chain code and
//! the aux info (Paillier, ring-Pedersen) stay as they are. Only the Shamir shares move:
//!
//! ```text
//! round 1   broadcast  V_i = H(HashRefreshCom{sid, i, decommitment_i})
//!           draws, in order: y_ij for every j ≠ i, s_i1 … s_i,t−1, τ_i1 … τ_i,t−1, rid_i, u_i
//! echo      broadcast  hash_iter(Echo{sid, V_j} for j in 0..n)
//! round 2   broadcast  decommitment_i = {rid_i, S_ik = s_ik·G, Y_ij = y_ij·G (j ≠ i),
//!                      A_ik = τ_ik·G, u_i}                              k = 1 … t−1
//! round 3   broadcast  ψ̂_ik = τ_ik + e_ik·s_ik, e_ik = H(SchnorrPok{sid, i, rid, S_ik, A_ik})
//!           p2p        c_ji = φ_i(I(j)) + ρ_ij to each j ≠ i,
//!                      ρ_ij = H(RefreshMask{sid, rid, i, j, y_ij·Y_ji}),  φ_i(x) = Σ_k s_ik·x^k
//! output    z_ji = c_ij − ρ_ji, z_ji·G =? Φ_j(I(i)); every ψ̂_jk verified;
//!           x*_i = x_i + Σ_j z_ji,  X*_k = X_k + Σ_j Φ_j(I(k)),  rid = ⊕ rid_j
//! ```
//!
//! φ_i(0) = 0, so `Σ_j φ_j` adds zero to the shared secret: the public key stays the
//! same, every share changes, and `t` of the new shares interpolate to the old key. Old
//! and new shares do not mix. A signer set must use shares of one generation only.
//!
//! The masks ρ come from a Diffie–Hellman secret between i and j, so a `c` reveals nothing
//! to a third party while i and j are honest. A `Round3Unicast` needs an authenticated
//! channel, not a private one. (A dishonest j can pick a `Y_ji` of known discrete log and so
//! expose its own pair's masks; the crate does not check it either, and it reveals nothing j
//! does not already know.)
//!
//! **The caller's duty** (spec Remark, `main.tex:2306`, after CGGMP24 Remark 4.1): while
//! a refresh of a key runs, no other operation on that key may run: no presigning, no
//! signing, and no second refresh. Presignatures made before the refresh belong to the
//! old shares. Once every party holds its new share, erase the old share and those
//! presignatures. If the refresh aborts, everyone keeps the old shares. With
//! `presignature_store`, bind new presignatures to
//! `keyEpoch(refreshed)`: the epoch hashes the public shares, so it changes with the
//! refresh and the store refuses a presignature bound to the old epoch. A presignature
//! kept outside the store carries no epoch, and only the caller can discard it.
//!
//! This is a share refresh only. The Paillier / ring-Pedersen aux info is not renewed, so a
//! leaked aux secret survives it: a full proactive refresh also runs `aux_info` with new
//! primes, which `refresh.Party` does.

const std = @import("std");
const burn = @import("burn.zig");
const common = @import("common.zig");
const encode = @import("encode.zig");
const hashrng = @import("hashrng.zig");
const hd = @import("hd.zig");
const protocol = @import("protocol.zig");
const Encoder = encode.Encoder;
const Secp256k1 = protocol.Secp256k1;
const Fq = protocol.Fq;
const Allocator = std.mem.Allocator;

pub const CoreKeyShare = protocol.CoreKeyShare;
pub const Blame = protocol.Blame;

/// The upstream commit this file is byte-exact against (branch `cggmp24/m`).
pub const upstream_rev = "04e1dd42afe3aad5d72348db730b0937411f7f66";

const prefix = "dfns.cggmp24.key_refresh.threshold.";

/// Stack burn of the secret entry points (scalar and point work only, as keygen).
const stack_burn = 64 * 1024;

pub const Error = error{
    /// An execution id longer than 256 bytes, or a received slice whose length is not `n`.
    InvalidInput,
    /// The key share fails `CoreKeyShare.validate` (the crate takes a validated
    /// `IncompleteKeyShare`).
    InvalidKeyShare,
    WrongStage,
    OutOfMemory,
    /// `ProtocolAborted::Round1NotReliable`: a peer echoed other round-1 commitments.
    Round1NotReliable,
    /// `ProtocolAborted::InvalidDecommitment`: a decommitment does not open the peer's
    /// commitment, or `S`/`A` do not have `t − 1` entries or `Y` does not have `n − 1`. A
    /// point that does not decode is blamed here too (the crate refuses it while it
    /// deserialises the message).
    InvalidDecommitment,
    /// `ProtocolAborted::InvalidMaskedShare`: `z_ji·G ≠ Φ_j(I(i))` after unmasking, or a
    /// non-canonical `c`.
    InvalidMaskedShare,
    /// `ProtocolAborted::InvalidSchnorrProof`: a peer sent other than `t − 1` proofs, or one
    /// does not verify, or is not canonical.
    InvalidSchnorrProof,
    /// The new share or a new public share is zero (the crate's `Bug::ZeroSecret` /
    /// `Bug::ZeroPublic`; probability ~1/q).
    ZeroShare,
    /// The new key share fails its own validation (the crate's `Bug::Invalid`): cannot
    /// happen after the checks above.
    InternalError,
};

/// `MsgRound1` (tag `…round1`): the hash commitment V_i.
pub const Round1 = struct {
    commitment: [32]u8,

    fn encode(self: *const Round1, e: Encoder) void {
        e.leaf("commitment");
        e.leaf(&self.commitment);
        e.structEnd(1, prefix ++ "round1");
    }
};

/// `MsgReliabilityCheck`: the echo of every round-1 commitment.
pub const Echo = struct {
    hash: [32]u8,
};

/// `MsgRound2` (tag `…round2`), the decommitment. Its slices borrow the sender's party
/// (own message) or the caller's buffers (received ones), as compressed SEC1 points (33
/// zero bytes = the identity, as generic-ec encodes it).
pub const Round2 = struct {
    rid: [32]u8,
    /// S_i1 … S_i,t−1 (S_i0 is the identity and not sent).
    s_points: []const [33]u8,
    /// Y_ij for every j ≠ i, in increasing j.
    y_points: []const [33]u8,
    /// A_i1 … A_i,t−1, the Schnorr commitments.
    sch_commits: []const [33]u8,
    decommit: [32]u8,

    fn encode(self: *const Round2, e: Encoder) void {
        e.leaf("rid");
        e.leaf(&self.rid);
        e.leaf("s_points");
        for (self.s_points) |*p| e.point(p);
        e.listEnd(self.s_points.len);
        e.leaf("y_points");
        for (self.y_points) |*p| e.point(p);
        e.listEnd(self.y_points.len);
        // Vec<schnorr_pok::Commit>: each a tuple struct {"0": point}
        e.leaf("sch_commits");
        for (self.sch_commits) |*p| {
            e.leaf("0");
            e.point(p);
            e.structEnd(1, null);
        }
        e.listEnd(self.sch_commits.len);
        e.leaf("decommit");
        e.leaf(&self.decommit);
        e.structEnd(5, prefix ++ "round2");
    }
};

/// `MsgRound3Broadcast`: ψ̂_i1 … ψ̂_i,t−1 (Schnorr responses, big-endian scalars).
pub const Round3Broadcast = struct {
    sch_proofs: []const [32]u8,
};

/// `MsgRound3Unicast`: c_ji = φ_i(I(j)) + ρ_ij for party j. Masked by ρ_ij, which only
/// i and j can compute: send it over an authenticated channel; it need not be private.
pub const Round3Unicast = struct {
    c: [32]u8,
};

const HashCom = struct {
    sid: []const u8,
    prover: u16,
    decommitment: *const Round2,

    pub fn encode(self: *const HashCom, e: Encoder) void {
        e.leaf("sid");
        e.executionId(self.sid);
        e.leaf("prover");
        e.uint(self.prover);
        e.leaf("decommitment");
        self.decommitment.encode(e);
        e.structEnd(3, prefix ++ "hash_refresh_com");
    }
};

/// `HashRefreshCom{sid, prover, decommitment}` (`threshold.rs:40-47, 259-263`).
pub fn hashCommitment(sid: []const u8, prover: u16, d: *const Round2) [32]u8 {
    const hc: HashCom = .{ .sid = sid, .prover = prover, .decommitment = d };
    return encode.hash(&hc, HashCom.encode);
}

/// `hash_iter(Echo{sid, commitment: V_j} for j in 0..n)` (`threshold.rs:282-288`).
pub fn echoHash(sid: []const u8, commitments: []const Round1) [32]u8 {
    const F = struct {
        fn f(c: []const Round1, j: usize, e: Encoder) void {
            c[j].encode(e);
        }
    };
    return protocol.echoHash(sid, prefix ++ "echo_round", "commitment", commitments, commitments.len, F.f);
}

const MaskSeed = struct {
    sid: []const u8,
    rid: *const [32]u8,
    sender: u16,
    recipient: u16,
    dh: *const [33]u8,

    pub fn encode(self: *const MaskSeed, e: Encoder) void {
        e.leaf("sid");
        e.executionId(self.sid);
        e.leaf("rid");
        e.leaf(self.rid);
        e.leaf("sender");
        e.uint(self.sender);
        e.leaf("recipient");
        e.uint(self.recipient);
        e.leaf("dh_shared");
        e.point(self.dh);
        e.structEnd(5, prefix ++ "refresh_mask");
    }
};

/// ρ = `Scalar::from_hash(RefreshMask{sid, rid, sender, recipient, dh_shared})`
/// (`threshold.rs:57-67, 378-384`). `dh` is the SECRET Diffie–Hellman point.
pub fn mask(sid: []const u8, rid: *const [32]u8, sender: u16, recipient: u16, dh: *const [33]u8) [32]u8 {
    const seed: MaskSeed = .{ .sid = sid, .rid = rid, .sender = sender, .recipient = recipient, .dh = dh };
    return hashrng.hashToScalar(.of(MaskSeed, &seed));
}

const SchSeed = struct {
    sid: []const u8,
    prover: u16,
    rid: *const [32]u8,
    x: *const [33]u8,
    a: *const [33]u8,

    pub fn encode(self: *const SchSeed, e: Encoder) void {
        e.leaf("sid");
        e.executionId(self.sid);
        e.leaf("prover");
        e.uint(self.prover);
        e.leaf("rid");
        e.leaf(self.rid);
        e.leaf("X");
        e.point(self.x);
        e.leaf("sch_commit");
        e.leaf("0");
        e.point(self.a);
        e.structEnd(1, null);
        e.structEnd(5, prefix ++ "schnorr_pok");
    }
};

/// The Schnorr challenge e = `Scalar::from_hash(SchnorrPok{sid, prover, rid, X: S_k,
/// sch_commit: A_k})` (`threshold.rs:69-79, 398-404`). `X` is a plain point: the
/// identity is allowed, as in the crate.
pub fn schnorrChallenge(sid: []const u8, prover: u16, rid: *const [32]u8, s_point: *const [33]u8, a: *const [33]u8) [32]u8 {
    const seed: SchSeed = .{ .sid = sid, .prover = prover, .rid = rid, .x = s_point, .a = a };
    return hashrng.hashToScalar(.of(SchSeed, &seed));
}

/// `schnorr_pok::Proof::verify`: z·G = A + e·S (z canonical; S may be the identity).
fn schnorrVerify(sid: []const u8, prover: u16, rid: *const [32]u8, s_point: *const [33]u8, a_point: *const [33]u8, z: *const [32]u8) bool {
    const s = protocol.point(s_point) catch return false;
    const a = protocol.point(a_point) catch return false;
    _ = protocol.scalar(z) catch return false;
    const e = schnorrChallenge(sid, prover, rid, s_point, a_point);
    const lhs = common.mulPublic(Secp256k1.basePoint, z);
    const rhs = a.add(common.mulPublic(s, &e));
    return common.pointEql(lhs, rhs);
}

/// Index of Y_{sender, recipient} in the sender's `y_points` (`utils::y_point_index`).
fn yIndex(recipient: usize, sender: usize) usize {
    return if (recipient < sender) recipient else recipient - 1;
}

/// `Σ_{k=1}^{t−1} S_k · x^k` for public points (zero constant term) and a public `x`.
fn evalZeroConst(s: []const [33]u8, x: Fq) error{InvalidPoint}!Secp256k1 {
    var acc = Secp256k1.identityElement;
    const xb = x.toBytes(.big);
    var k = s.len;
    while (k > 0) {
        k -= 1;
        acc = common.mulPublic(acc, &xb).add(try protocol.point(&s[k]));
    }
    return common.mulPublic(acc, &xb);
}

/// `failed`: a round aborted (any error but `InvalidInput`, `WrongStage` and
/// `OutOfMemory`); the secrets are wiped and every further call is `WrongStage`.
pub const Stage = enum { round1, echoed, decommitted, sent, done, failed };

/// One party of a share refresh. Drive it with `round1`, `echo`, `round2`, `round3`,
/// `finish` in that order; received messages come as slices indexed by party (the own
/// slot is ignored).
pub const Party = struct {
    allocator: Allocator,
    i: u16,
    t: u16,
    n: u16,
    /// Borrowed: must outlive the party.
    sid: []const u8,
    stage: Stage,
    /// The old share x_i (secret), the old public shares, the key and its chain code.
    x: [32]u8,
    public_shares: [][33]u8,
    shared_public_key: [33]u8,
    chain_code: ?hd.ChainCode,
    /// y_ij for every j (own slot unused; secret).
    y: [][32]u8,
    /// s_i0 = 0, s_i1 … s_i,t−1 (secret).
    coefs: [][32]u8,
    /// τ_i1 … τ_i,t−1 (secret until round 3, then wiped).
    tau: [][32]u8,
    own: Round2,
    own_s: [][33]u8,
    own_y: [][33]u8,
    own_a: [][33]u8,
    commitments: []Round1,
    echo_hash: [32]u8,
    /// Every party's S_j (n·(t−1) points; party j at `[j·(t−1) ..]`) and A_j.
    s_all: [][33]u8,
    a_all: [][33]u8,
    /// Y_ji for every j (own slot unused): what j sent for us.
    y_to_me: [][33]u8,
    rid: [32]u8,
    /// Parties the last failed check blamed (bit j = party j). A local accusation: a bad
    /// masked share (`InvalidMaskedShare`) can only be checked by its recipient, so other
    /// parties cannot verify it (as in the crate).
    blame: Blame,

    /// Round 1 (`threshold.rs:219-271`): validates `share`, samples, in the crate's order,
    /// y_ij for every j ≠ i, the coefficients s_i1 … s_i,t−1, the Schnorr nonces, rid_i and
    /// u_i from `random` (a CSPRNG), and commits. Party index, `t` and `n` come from
    /// `share`. `share` is copied; the caller still owns it. On error `out` is untouched;
    /// do not `deinit` it.
    pub fn init(allocator: Allocator, share: *const CoreKeyShare, sid: []const u8, random: std.Random, out: *Party) Error!void {
        const r = initBody(allocator, share, sid, random, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn initBody(allocator: Allocator, share: *const CoreKeyShare, sid: []const u8, random: std.Random, out: *Party) Error!void {
        share.validate() catch return error.InvalidKeyShare;
        if (sid.len > 256) return error.InvalidInput;
        const n: u16 = @intCast(share.public_shares.len);
        const t = share.t;
        const i = share.i;
        const a = allocator;
        const nu: usize = n;
        const tm1: usize = t - 1;
        const public_shares = try a.dupe([33]u8, share.public_shares);
        errdefer a.free(public_shares);
        const y = try a.alloc([32]u8, nu);
        errdefer a.free(y);
        const coefs = try a.alloc([32]u8, t);
        errdefer a.free(coefs);
        const tau = try a.alloc([32]u8, tm1);
        errdefer a.free(tau);
        const own_s = try a.alloc([33]u8, tm1);
        errdefer a.free(own_s);
        const own_y = try a.alloc([33]u8, nu - 1);
        errdefer a.free(own_y);
        const own_a = try a.alloc([33]u8, tm1);
        errdefer a.free(own_a);
        const commitments = try a.alloc(Round1, nu);
        errdefer a.free(commitments);
        const s_all = try a.alloc([33]u8, nu * tm1);
        errdefer a.free(s_all);
        const a_all = try a.alloc([33]u8, nu * tm1);
        errdefer a.free(a_all);
        const y_to_me = try a.alloc([33]u8, nu);
        errdefer a.free(y_to_me);

        out.* = .{
            .allocator = a,
            .i = i,
            .t = t,
            .n = n,
            .sid = sid,
            .stage = .round1,
            .x = share.x,
            .public_shares = public_shares,
            .shared_public_key = share.shared_public_key,
            .chain_code = share.chain_code,
            .y = y,
            .coefs = coefs,
            .tau = tau,
            .own = undefined,
            .own_s = own_s,
            .own_y = own_y,
            .own_a = own_a,
            .commitments = commitments,
            .echo_hash = undefined,
            .s_all = s_all,
            .a_all = a_all,
            .y_to_me = y_to_me,
            .rid = undefined,
            .blame = 0,
        };
        // the crate's draw order (threshold.rs:222-249)
        y[i] = @splat(0);
        for (0..nu) |j| {
            if (j == i) continue;
            y[j] = common.sampleScalar(random); // SecretScalar::random
            own_y[yIndex(j, i)] = common.toSec1(protocol.gTimes(&y[j]));
        }
        coefs[0] = @splat(0);
        for (coefs[1..], own_s) |*c, *p| {
            c.* = common.sampleScalar(random); // Scalar::random
            p.* = common.toSec1(protocol.gTimes(c));
        }
        for (tau, own_a) |*c, *p| {
            c.* = common.sampleScalar(random); // prover_commits_ephemeral_secret
            p.* = common.toSec1(protocol.gTimes(c));
        }
        var rid: [32]u8 = undefined;
        random.bytes(&rid);
        var u: [32]u8 = undefined;
        random.bytes(&u);
        out.own = .{ .rid = rid, .s_points = own_s, .y_points = own_y, .sch_commits = own_a, .decommit = u };
        @memcpy(s_all[@as(usize, i) * tm1 ..][0..tm1], own_s);
        @memcpy(a_all[@as(usize, i) * tm1 ..][0..tm1], own_a);
        commitments[i] = .{ .commitment = hashCommitment(sid, i, &out.own) };
    }

    pub fn deinit(self: *Party) void {
        self.wipeSecrets();
        const a = self.allocator;
        a.free(self.public_shares);
        a.free(self.y);
        a.free(self.coefs);
        a.free(self.tau);
        a.free(self.own_s);
        a.free(self.own_y);
        a.free(self.own_a);
        a.free(self.commitments);
        a.free(self.s_all);
        a.free(self.a_all);
        a.free(self.y_to_me);
        self.* = undefined;
    }

    /// An abort is final, as in the crate: the committee stops, so retrying a step with
    /// other input would only desynchronise this party from peers that already aborted.
    fn abort(self: *Party, e: Error) Error {
        self.wipeSecrets();
        self.stage = .failed;
        return e;
    }

    /// Ends the party as an abort does (secrets wiped, `Stage.failed`), for a composition
    /// that stops for a reason outside this protocol (`refresh.Party`: its aux info failed).
    pub fn abandon(self: *Party) void {
        self.wipeSecrets();
        self.stage = .failed;
    }

    fn wipeSecrets(self: *Party) void {
        std.crypto.secureZero(u8, &self.x);
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.y));
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.coefs));
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.tau));
    }

    pub fn round1(self: *const Party) Round1 {
        return self.commitments[self.i];
    }

    /// The echo of every party's round-1 commitment (`received.len == n`).
    pub fn echo(self: *Party, received: []const Round1) Error!Echo {
        if (self.stage != .round1) return error.WrongStage;
        if (received.len != self.n) return error.InvalidInput;
        for (received, 0..) |c, j| {
            if (j != self.i) self.commitments[j] = c;
        }
        self.echo_hash = echoHash(self.sid, self.commitments);
        self.stage = .echoed;
        return .{ .hash = self.echo_hash };
    }

    /// Round 2: checks every echo (`threshold.rs:301-315`) and returns the own
    /// decommitment to broadcast (its slices borrow this party).
    pub fn round2(self: *Party, echoes: []const Echo) Error!Round2 {
        if (self.stage != .echoed) return error.WrongStage;
        if (echoes.len != self.n) return error.InvalidInput;
        var blame: Blame = 0;
        for (echoes, 0..) |h, j| {
            if (j != self.i and !std.mem.eql(u8, &h.hash, &self.echo_hash)) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return self.abort(error.Round1NotReliable);
        self.stage = .decommitted;
        return self.own;
    }

    /// Round 3 (`threshold.rs:326-425`): validates every decommitment, derives rid, writes
    /// the Schnorr proofs ψ̂_i1 … ψ̂_i,t−1 to broadcast into `out_proofs` (`t − 1` of
    /// them) and the masked share c_ji for each j ≠ i into `out_uni[j]` (`n` slots, the own
    /// one untouched).
    pub fn round3(self: *Party, decommitments: []const Round2, out_proofs: [][32]u8, out_uni: []Round3Unicast) Error!void {
        const r = self.round3Body(decommitments, out_proofs, out_uni);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round3Body(self: *Party, decommitments: []const Round2, out_proofs: [][32]u8, out_uni: []Round3Unicast) Error!void {
        if (self.stage != .decommitted) return error.WrongStage;
        const n: usize = self.n;
        const tm1: usize = self.t - 1;
        if (decommitments.len != n or out_uni.len != n or out_proofs.len != tm1) return error.InvalidInput;
        const i: usize = self.i;
        var blame: Blame = 0;
        for (decommitments, 0..) |*d, j| {
            if (j == i) continue;
            const bad_len = d.s_points.len != tm1 or d.y_points.len != n - 1 or d.sch_commits.len != tm1;
            if (bad_len or !pointsDecode(d) or
                !std.mem.eql(u8, &hashCommitment(self.sid, @intCast(j), d), &self.commitments[j].commitment))
                blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return self.abort(error.InvalidDecommitment);

        self.rid = @splat(0);
        for (decommitments, 0..) |*d, j| protocol.xorInto(&self.rid, if (j == i) &self.own.rid else &d.rid);
        for (decommitments, 0..) |*d, j| {
            if (j == i) continue;
            @memcpy(self.s_all[j * tm1 ..][0..tm1], d.s_points);
            @memcpy(self.a_all[j * tm1 ..][0..tm1], d.sch_commits);
            self.y_to_me[j] = d.y_points[yIndex(i, j)];
        }

        // c_ji = φ_i(I(j)) + ρ_ij for every j ≠ i
        for (out_uni, 0..) |*u, j| {
            if (j == i) continue;
            var rho = self.dhMask(j, @intCast(i), @intCast(j));
            defer std.crypto.secureZero(u8, &rho);
            var z = self.phiAt(j);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&z));
            const rf = Fq.fromBytes(rho, .big) catch unreachable;
            u.c = z.add(rf).toBytes(.big);
        }
        // ψ̂_ik = τ_ik + e_ik·s_ik
        const own_s = self.s_all[i * tm1 ..][0..tm1];
        const own_a = self.a_all[i * tm1 ..][0..tm1];
        for (out_proofs, 0..) |*p, k| {
            const e = Fq.fromBytes(schnorrChallenge(self.sid, self.i, &self.rid, &own_s[k], &own_a[k]), .big) catch unreachable;
            var tau = Fq.fromBytes(self.tau[k], .big) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&tau));
            var s = Fq.fromBytes(self.coefs[k + 1], .big) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s));
            p.* = tau.add(e.mul(s)).toBytes(.big);
        }
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.tau));
        self.stage = .sent;
    }

    /// ρ for the pair (i, j) in the direction sender → recipient, from the DH point
    /// y_ij·Y_ji (secret; wiped).
    fn dhMask(self: *const Party, j: usize, sender: u16, recipient: u16) [32]u8 {
        const yj = protocol.point(&self.y_to_me[j]) catch unreachable; // decoded in round 3
        var dh = common.toSec1(common.mulSecret(yj, &self.y[j]));
        defer std.crypto.secureZero(u8, &dh);
        return mask(self.sid, &self.rid, sender, recipient, &dh);
    }

    /// φ_i(I(j)) = Σ_k s_ik·(j + 1)^k (secret).
    fn phiAt(self: *const Party, j: usize) Fq {
        const xj = protocol.scalarFromU64(@as(u64, j) + 1);
        var acc = Fq.zero;
        var k: usize = self.t;
        while (k > 0) {
            k -= 1;
            var c = Fq.fromBytes(self.coefs[k], .big) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&c));
            acc = acc.mul(xj).add(c);
        }
        return acc;
    }

    /// Output (`threshold.rs:428-552`): unmasks and checks every z_ji against Φ_j(I(i)),
    /// verifies every peer's Schnorr proofs, and writes the refreshed key share to `out`
    /// (the caller `deinit`s it). Returns rid (= ⊕ rid_j, the same at every party).
    /// `broadcasts[j]` and `unis[j]` are what party j sent (own slots ignored). On error
    /// `out` is untouched.
    pub fn finish(self: *Party, broadcasts: []const Round3Broadcast, unis: []const Round3Unicast, out: *CoreKeyShare) Error![32]u8 {
        const r = self.finishBody(broadcasts, unis, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn finishBody(self: *Party, broadcasts: []const Round3Broadcast, unis: []const Round3Unicast, out: *CoreKeyShare) Error![32]u8 {
        if (self.stage != .sent) return error.WrongStage;
        const n: usize = self.n;
        const tm1: usize = self.t - 1;
        if (broadcasts.len != n or unis.len != n) return error.InvalidInput;
        const i: usize = self.i;
        const xi = protocol.scalarFromU64(@as(u64, i) + 1);

        // z_ji = c_ij − ρ_ji, checked against Φ_j(I(i)); Σ z_ji accumulated (secret)
        var delta = self.phiAt(i);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&delta));
        var blame: Blame = 0;
        for (unis, 0..) |*u, j| {
            if (j == i) continue;
            const c = protocol.scalar(&u.c) catch {
                blame |= protocol.bit(j);
                continue;
            };
            var rho = self.dhMask(j, @intCast(j), self.i);
            defer std.crypto.secureZero(u8, &rho);
            var z = c.sub(Fq.fromBytes(rho, .big) catch unreachable);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&z));
            var zb = z.toBytes(.big);
            defer std.crypto.secureZero(u8, &zb);
            const want = evalZeroConst(self.s_all[j * tm1 ..][0..tm1], xi) catch unreachable;
            if (!common.pointEql(protocol.gTimes(&zb), want)) blame |= protocol.bit(j);
            delta = delta.add(z);
        }
        self.blame = blame;
        if (blame != 0) return self.abort(error.InvalidMaskedShare);

        for (broadcasts, 0..) |*b, j| {
            if (j == i) continue;
            if (b.sch_proofs.len != tm1) {
                blame |= protocol.bit(j);
                continue;
            }
            for (b.sch_proofs, 0..) |*z, k| {
                const at = j * tm1 + k;
                if (!schnorrVerify(self.sid, @intCast(j), &self.rid, &self.s_all[at], &self.a_all[at], z)) {
                    blame |= protocol.bit(j);
                    break;
                }
            }
        }
        self.blame = blame;
        if (blame != 0) return self.abort(error.InvalidSchnorrProof);

        // x*_i = x_i + Σ_j z_ji
        var x = protocol.scalar(&self.x) catch unreachable; // validated at init
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        x = x.add(delta);
        if (x.isZero()) return self.abort(error.ZeroShare);

        // X*_k = X_k + Φ(I(k)), Φ = Σ_j Φ_j (coefficients summed first, as the crate)
        var summed: [protocol.max_parties][33]u8 = undefined;
        for (summed[0..tm1], 0..) |*acc, k| {
            var p = Secp256k1.identityElement;
            for (0..n) |j| p = p.add(protocol.point(&self.s_all[j * tm1 + k]) catch unreachable);
            acc.* = common.toSec1(p);
        }
        const shares = try self.allocator.alloc([33]u8, n);
        errdefer self.allocator.free(shares);
        for (shares, self.public_shares, 0..) |*s, *old, k| {
            const d = evalZeroConst(summed[0..tm1], protocol.scalarFromU64(@as(u64, k) + 1)) catch unreachable;
            const p = (protocol.point(old) catch unreachable).add(d);
            if (common.isIdentity(p)) return self.abort(error.ZeroShare);
            s.* = common.toSec1(p);
        }
        var refreshed: CoreKeyShare = .{
            .allocator = self.allocator,
            .i = self.i,
            .t = self.t,
            .shared_public_key = self.shared_public_key,
            .public_shares = shares,
            .x = x.toBytes(.big),
            .chain_code = self.chain_code,
        };
        refreshed.validate() catch {
            std.crypto.secureZero(u8, &refreshed.x);
            return self.abort(error.InternalError);
        };
        out.* = refreshed;
        self.wipeSecrets();
        self.stage = .done;
        return self.rid;
    }
};

/// Every point of a received decommitment decodes (on the curve, or the identity).
fn pointsDecode(d: *const Round2) bool {
    for (d.s_points) |*p| _ = protocol.point(p) catch return false;
    for (d.y_points) |*p| _ = protocol.point(p) catch return false;
    for (d.sch_commits) |*p| _ = protocol.point(p) catch return false;
    return true;
}
