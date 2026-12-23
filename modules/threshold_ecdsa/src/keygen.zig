// SPDX-License-Identifier: MIT

//! Threshold key generation, as cggmp24-keygen 0.7.0's `run_threshold_keygen` runs it
//! (`cggmp24-keygen/src/threshold.rs:134-468`), reliable broadcast enforced (the crate's
//! default):
//!
//! ```text
//! round 1   broadcast  V_i = H(HashCom{sid, i, decommitment_i})
//! echo      broadcast  hash_iter(Echo{sid, V_j} for j in 0..n)
//! round 2   broadcast  decommitment_i = {rid_i, F_i = f_i·G, A_i = r·G, [c_i,] u_i}
//!           p2p        σ_ij = f_i(j + 1)                                 to each j ≠ i
//! round 3   broadcast  Πsch z_i (challenge over sid, i, rid = ⊕ rid_j, X_i, A_i)
//! output               CoreKeyShare{x_i = Σ σ_ji, X_j = Σ F_k(j + 1), pk = Σ F_k(0)[,
//!                      chain_code = ⊕ c_j]}
//! ```
//!
//! The crate's `hd-wallet` feature adds the chain-code contribution c_i to the
//! decommitment; `KeygenOptions.hd_wallet` chooses at run time which of the crate's three
//! shapes a run has (see `HdWallet`).

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const protocol = @import("protocol.zig");
const pi_sch = @import("pi_sch.zig");
const burn = @import("burn.zig");
const Encoder = encode.Encoder;
const Blame = protocol.Blame;
const Secp256k1 = protocol.Secp256k1;
const Fq = protocol.Fq;
const Allocator = std.mem.Allocator;

const prefix = "dfns.cggmp24.keygen.threshold.";

const stack_burn = common.point_stack_burn;

pub const Error = error{
    /// `n < 2`, `n > 64`, `i ≥ n`, `t ∉ 2..n`, an execution id too long to encode.
    InvalidInput,
    WrongStage,
    OutOfMemory,
    /// `KeygenAborted::Round1NotReliable`.
    Round1NotReliable,
    /// `KeygenAborted::InvalidDecommitment`.
    InvalidDecommitment,
    /// `KeygenAborted::InvalidDataSize`: `F` does not have `t` coefficients.
    InvalidDataSize,
    /// `KeygenAborted::FeldmanVerificationFailed`: `F_j(i + 1) ≠ σ_ji·G` (or σ not a
    /// canonical scalar).
    FeldmanVerificationFailed,
    /// `KeygenAborted::InvalidSchnorrProof`.
    InvalidSchnorrProof,
    /// A zero public share or secret share (the crate's `Bug::ZeroShare`/`ZeroPk`).
    ZeroShare,
    /// `KeygenAborted::MissingChainCode`: with `hd_wallet = .on`, a peer's decommitment
    /// has no chain code.
    MissingChainCode,
    /// The own key share is inconsistent (x·G ≠ X_i) or the Schnorr prover refused it:
    /// cannot happen after the checks above (the crate's `Bug`).
    InternalError,
};

/// `MsgRound1` (tag `…keygen.threshold.round1`).
pub const Round1 = struct {
    commitment: [32]u8,

    fn encode(self: *const Round1, e: Encoder) void {
        e.leaf("commitment");
        e.leaf(&self.commitment);
        e.structEnd(1, prefix ++ "round1");
    }
};

pub const Echo = struct {
    hash: [32]u8,
};

/// Which of the crate's three keygen shapes a run has — every party of a run must use the
/// same one (otherwise the hash commitments disagree and keygen aborts with
/// `InvalidDecommitment`).
pub const HdWallet = enum {
    /// No chain code; the decommitment has no `chain_code` field: the crate built without
    /// its `hd-wallet` feature. The default, and this layer's only shape before 2026-12-06.
    off,
    /// Every party contributes 32 random bytes c_i; the key's chain code is ⊕ c_j and the
    /// key share can sign with a derivation path (`signing.SignOptions`). The crate with
    /// `hd-wallet` and `hd_wallet(true)` — the builder's default once the feature is on.
    on,
    /// No chain code, but the decommitment carries `chain_code: None`: the crate with
    /// `hd-wallet` and `hd_wallet(false)`. Peers' chain codes are hashed but not used.
    off_with_field,
};

/// Run-time options of a keygen (all parties must agree).
pub const KeygenOptions = struct {
    /// `.on` gives the key a chain code (`CoreKeyShare.chain_code`; see the BIP-32 caveat
    /// there). Every party must pass the same value.
    hd_wallet: HdWallet = .off,
};

/// `MsgRound2Broad` (tag `…round2_broad`). `f` borrows the coefficient points
/// `F_0 … F_{t-1}` (compressed SEC1). `chain_code` is the `hd-wallet` field: the party's
/// contribution c_i (`HdWallet.on`), null otherwise; how it is encoded depends on the
/// receiving party's `HdWallet` (`.off`: not at all, as a crate without the feature
/// ignores the unknown field).
pub const Round2Broad = struct {
    rid: [32]u8,
    f: []const [33]u8,
    sch_commit: [33]u8,
    chain_code: ?[32]u8 = null,
    decommit: [32]u8,

    fn encode(self: *const Round2Broad, e: Encoder, hd: HdWallet) void {
        e.leaf("rid");
        e.leaf(&self.rid);
        e.leaf("F");
        e.leaf("coefs");
        for (self.f) |*p| e.point(p);
        e.listEnd(self.f.len);
        e.structEnd(1, null);
        e.leaf("sch_commit");
        e.leaf("0");
        e.point(&self.sch_commit);
        e.structEnd(1, null);
        if (hd != .off) {
            // `Option<udigest::Bytes>`: an enum, `["variant", "None"]` or
            // `["variant", "Some", "0", <bytes>]` (threshold.rs:71-74)
            e.leaf("chain_code");
            e.leaf("variant");
            if (self.chain_code) |*c| {
                e.leaf("Some");
                e.leaf("0");
                e.leaf(c);
                e.structEnd(2, null);
            } else {
                e.leaf("None");
                e.structEnd(1, null);
            }
        }
        e.leaf("decommit");
        e.leaf(&self.decommit);
        e.structEnd(if (hd != .off) 5 else 4, prefix ++ "round2_broad");
    }
};

/// `MsgRound2Uni` — σ_ij, a SECRET share of party j's key: the caller sends it only over a
/// private, authenticated channel to party j and wipes every buffer that held it
/// (`std.crypto.secureZero`) once sent or consumed.
pub const Round2Uni = struct {
    sigma: [32]u8,
};

/// `MsgRound3` — the Schnorr response `z`.
pub const Round3 = struct {
    sch_proof: [32]u8,
};

const HashCom = struct {
    sid: []const u8,
    party_index: u16,
    decommitment: *const Round2Broad,
    hd: HdWallet,

    pub fn encode(self: *const HashCom, e: Encoder) void {
        e.leaf("sid");
        e.executionId(self.sid);
        e.leaf("party_index");
        e.uint(self.party_index);
        e.leaf("decommitment");
        self.decommitment.encode(e, self.hd);
        e.structEnd(3, prefix ++ "hash_commitment");
    }
};

/// `HashCom{sid, party_index, decommitment}` (`threshold.rs:104-111, 216-220`), without
/// the `hd-wallet` field (`HdWallet.off`). Linear in the lists of `d`, whose lengths are
/// checked only after the hash is compared: `codec` bounds them, a caller with a
/// transport of its own bounds the size of a message.
pub fn hashCommitment(sid: []const u8, j: u16, d: *const Round2Broad) [32]u8 {
    return hashCommitmentHd(sid, j, d, .off);
}

/// `HashCom` in the given keygen shape.
pub fn hashCommitmentHd(sid: []const u8, j: u16, d: *const Round2Broad, hd: HdWallet) [32]u8 {
    const hc: HashCom = .{ .sid = sid, .party_index = j, .decommitment = d, .hd = hd };
    return encode.hash(&hc, HashCom.encode);
}

pub fn echoHash(sid: []const u8, commitments: []const Round1) [32]u8 {
    const F = struct {
        fn f(c: []const Round1, j: usize, e: Encoder) void {
            c[j].encode(e);
        }
    };
    return protocol.echoHash(sid, prefix ++ "echo_round", "commitment", commitments, commitments.len, F.f);
}

/// `Σ_k F_k · x^k` for public points and a public `x` (Horner).
pub fn evalPublic(f: []const [33]u8, x: Fq) error{InvalidPoint}!Secp256k1 {
    var acc = Secp256k1.identityElement;
    var k = f.len;
    const xb = x.toBytes(.big);
    while (k > 0) {
        k -= 1;
        acc = common.mulPublic(acc, &xb).add(try protocol.point(&f[k]));
    }
    return acc;
}

/// `failed`: a check on a peer's message failed. An abort is final, as in the crate: the
/// secrets are wiped and every further call is `error.WrongStage`. `InvalidInput`,
/// `WrongStage` and `OutOfMemory` are not aborts and leave the stage as it was.
pub const Stage = enum { round1, echoed, sent, proved, done, failed };

pub const Party = struct {
    allocator: Allocator,
    i: u16,
    t: u16,
    n: u16,
    /// Borrowed: must outlive the party.
    sid: []const u8,
    stage: Stage,
    hd: HdWallet,
    /// σ_ij = f_i(j + 1) for every j (secret).
    sigmas: [][32]u8,
    /// The Schnorr nonce r (`A_i = r·G`, secret).
    r: [32]u8,
    own: Round2Broad,
    /// Every party's `F` (n·t points; party j at `[j·t ..][0..t]`).
    fs: [][33]u8,
    /// Every party's Schnorr commitment `A_j`.
    sch_commits: [][33]u8,
    commitments: []Round1,
    echo_hash: [32]u8,
    rid: [32]u8,
    /// Public shares `X_j`, after round 3.
    ys: [][33]u8,
    shared_public_key: [33]u8,
    /// ⊕ c_j, after round 3 (`HdWallet.on`).
    chain_code: [32]u8,
    /// x_i, after round 3 (secret).
    x: [32]u8,
    blame: Blame,

    /// Round 1 (`threshold.rs:175-230`) with the default options (`HdWallet.off`):
    /// see `initWith`.
    pub fn init(allocator: Allocator, i: u16, t: u16, n: u16, sid: []const u8, random: std.Random, out: *Party) Error!void {
        return initWith(allocator, i, t, n, sid, .{}, random, out);
    }

    /// Round 1 (`threshold.rs:175-230`): samples rid_i, the Schnorr nonce, the degree
    /// t−1 polynomial f_i, derives F_i = f_i·G and the shares σ_ij, with
    /// `options.hd_wallet = .on` the chain-code contribution c_i, and commits.
    /// On error `out` is untouched; do not `deinit` it.
    pub fn initWith(allocator: Allocator, i: u16, t: u16, n: u16, sid: []const u8, options: KeygenOptions, random: std.Random, out: *Party) Error!void {
        const r = initBody(allocator, i, t, n, sid, options, random, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn initBody(allocator: Allocator, i: u16, t: u16, n: u16, sid: []const u8, options: KeygenOptions, random: std.Random, out: *Party) Error!void {
        if (n < 2 or n > protocol.max_parties or i >= n or t < 2 or t > n) return error.InvalidInput;
        if (sid.len > 256) return error.InvalidInput;
        const sigmas = try allocator.alloc([32]u8, n);
        errdefer allocator.free(sigmas);
        const fs = try allocator.alloc([33]u8, @as(usize, n) * t);
        errdefer allocator.free(fs);
        const sch = try allocator.alloc([33]u8, n);
        errdefer allocator.free(sch);
        const commitments = try allocator.alloc(Round1, n);
        errdefer allocator.free(commitments);
        const ys = try allocator.alloc([33]u8, n);
        errdefer allocator.free(ys);

        out.* = .{
            .allocator = allocator,
            .i = i,
            .t = t,
            .n = n,
            .sid = sid,
            .stage = .round1,
            .hd = options.hd_wallet,
            .sigmas = sigmas,
            .r = undefined,
            .own = undefined,
            .fs = fs,
            .sch_commits = sch,
            .commitments = commitments,
            .echo_hash = undefined,
            .rid = undefined,
            .ys = ys,
            .shared_public_key = undefined,
            .chain_code = @splat(0),
            .x = @splat(0),
            .blame = 0,
        };
        var rid: [32]u8 = undefined;
        random.bytes(&rid);
        out.r = common.sampleScalar(random);
        const own_f = fs[@as(usize, i) * t ..][0..t];
        var coefs: [protocol.max_parties]Fq = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&coefs));
        for (coefs[0..t], own_f) |*c, *pt| {
            var b = common.sampleScalar(random);
            defer std.crypto.secureZero(u8, &b);
            c.* = Fq.fromBytes(b, .big) catch unreachable;
            pt.* = common.toSec1(protocol.gTimes(&b));
        }
        for (sigmas, 0..) |*s, j| {
            const xj = protocol.scalarFromU64(j + 1);
            var acc = Fq.zero;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&acc));
            var k: usize = t;
            while (k > 0) {
                k -= 1;
                acc = acc.mul(xj).add(coefs[k]);
            }
            s.* = acc.toBytes(.big);
        }
        // threshold.rs:194-201: the chain code after the polynomial, before the nonce.
        // Not secret: this contribution is revealed in round 2, so it is not wiped.
        var chain_code: ?[32]u8 = null;
        if (options.hd_wallet == .on) {
            chain_code = @as([32]u8, undefined);
            random.bytes(&chain_code.?);
        }
        var decommit: [32]u8 = undefined;
        random.bytes(&decommit);
        out.own = .{
            .rid = rid,
            .f = own_f,
            .sch_commit = common.toSec1(protocol.gTimes(&out.r)),
            .chain_code = chain_code,
            .decommit = decommit,
        };
        out.sch_commits[i] = out.own.sch_commit;
        out.commitments[i] = .{ .commitment = hashCommitmentHd(sid, i, &out.own, options.hd_wallet) };
    }

    fn wipeSecrets(self: *Party) void {
        for (self.sigmas) |*s| std.crypto.secureZero(u8, s);
        std.crypto.secureZero(u8, &self.r);
        std.crypto.secureZero(u8, &self.x);
    }

    /// Ends the party on an abort (see `Stage`): retrying a round with other messages would
    /// run the secrets of one session against several sets of them.
    fn settle(self: *Party, r: anytype) @TypeOf(r) {
        if (r) |_| {} else |e| switch (e) {
            error.InvalidInput, error.WrongStage, error.OutOfMemory => {},
            else => {
                self.wipeSecrets();
                self.stage = .failed;
            },
        }
        return r;
    }

    pub fn deinit(self: *Party) void {
        self.wipeSecrets();
        self.allocator.free(self.sigmas);
        self.allocator.free(self.fs);
        self.allocator.free(self.sch_commits);
        self.allocator.free(self.commitments);
        self.allocator.free(self.ys);
        self.* = undefined;
    }

    pub fn round1(self: *const Party) Round1 {
        return self.commitments[self.i];
    }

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

    /// Round 2: checks the echoes (`threshold.rs:269-277`), returns the own
    /// decommitment to broadcast and writes σ_ij into `out_uni[j]` for each j ≠ i —
    /// secrets: see `Round2Uni` (private channel, wipe after use).
    pub fn round2(self: *Party, echoes: []const Echo, out_uni: []Round2Uni) Error!Round2Broad {
        if (self.stage != .echoed) return error.WrongStage;
        if (echoes.len != self.n or out_uni.len != self.n) return error.InvalidInput;
        var blame: Blame = 0;
        for (echoes, 0..) |h, j| {
            if (j != self.i and !std.mem.eql(u8, &h.hash, &self.echo_hash)) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return self.settle(@as(Error!Round2Broad, error.Round1NotReliable));
        for (out_uni, 0..) |*u, j| {
            if (j != self.i) u.sigma = self.sigmas[j];
        }
        self.stage = .sent;
        return self.own;
    }

    /// Round 3 (`threshold.rs:300-408`): validates the decommitments, `F`'s size, the
    /// Feldman shares, then derives rid, the public shares, x_i and the Schnorr proof.
    pub fn round3(self: *Party, decommitments: []const Round2Broad, unis: []const Round2Uni, out: *Round3) Error!void {
        const r = self.settle(self.round3Body(decommitments, unis, out));
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round3Body(self: *Party, decommitments: []const Round2Broad, unis: []const Round2Uni, out: *Round3) Error!void {
        if (self.stage != .sent) return error.WrongStage;
        if (decommitments.len != self.n or unis.len != self.n) return error.InvalidInput;
        const i = self.i;
        const t = self.t;
        var blame: Blame = 0;
        for (decommitments, 0..) |*d, j| {
            if (j == i) continue;
            const c = hashCommitmentHd(self.sid, @intCast(j), d, self.hd);
            if (!std.mem.eql(u8, &c, &self.commitments[j].commitment)) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.InvalidDecommitment;
        for (decommitments, 0..) |*d, j| {
            if (j != i and d.f.len != t) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.InvalidDataSize;
        const xi = protocol.scalarFromU64(@as(u64, i) + 1);
        for (decommitments, unis, 0..) |*d, *u, j| {
            if (j == i) continue;
            const lhs = evalPublic(d.f, xi) catch {
                blame |= protocol.bit(j);
                continue;
            };
            _ = protocol.scalar(&u.sigma) catch {
                blame |= protocol.bit(j);
                continue;
            };
            // σ·G with σ secret (constant time), compared as public points
            if (!common.pointEql(lhs, protocol.gTimes(&u.sigma))) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.FeldmanVerificationFailed;

        for (decommitments, 0..) |*d, j| {
            if (j == i) continue;
            @memcpy(self.fs[j * t ..][0..t], d.f);
            self.sch_commits[j] = d.sch_commit;
        }
        self.rid = @splat(0);
        for (decommitments, 0..) |*d, j| protocol.xorInto(&self.rid, if (j == i) &self.own.rid else &d.rid);
        // threshold.rs:355-374
        if (self.hd == .on) {
            for (decommitments, 0..) |*d, j| {
                if (j != i and d.chain_code == null) blame |= protocol.bit(j);
            }
            self.blame = blame;
            if (blame != 0) return error.MissingChainCode;
            self.chain_code = @splat(0);
            for (decommitments, 0..) |*d, j| protocol.xorInto(&self.chain_code, &(if (j == i) self.own.chain_code else d.chain_code).?);
        }

        // X_l = Σ_j F_j(l + 1), pk = Σ_j F_j(0)
        for (self.ys, 0..) |*y, l| {
            const xl = protocol.scalarFromU64(l + 1);
            var acc = Secp256k1.identityElement;
            for (0..self.n) |j| acc = acc.add(evalPublic(self.fs[j * t ..][0..t], xl) catch return error.InvalidDecommitment);
            if (common.isIdentity(acc)) return error.ZeroShare;
            y.* = common.toSec1(acc);
        }
        var pk = Secp256k1.identityElement;
        for (0..self.n) |j| pk = pk.add(protocol.point(&self.fs[j * t]) catch return error.InvalidDecommitment);
        if (common.isIdentity(pk)) return error.ZeroShare;
        self.shared_public_key = common.toSec1(pk);

        var x = protocol.scalar(&self.sigmas[i]) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        for (unis, 0..) |*u, j| {
            if (j == i) continue;
            x = x.add(protocol.scalar(&u.sigma) catch unreachable);
        }
        if (x.isZero()) return error.ZeroShare;
        self.x = x.toBytes(.big);

        const st: pi_sch.Statement = .{ .sid = self.sid, .prover = i, .rid = &self.rid, .x = self.ys[i] };
        var proof: pi_sch.Proof = undefined;
        pi_sch.proveWithNonce(&st, &.{ .x = self.x }, &.{ .r = self.r }, &proof) catch return error.InternalError;
        std.crypto.secureZero(u8, &self.r);
        out.sch_proof = proof.z;
        self.stage = .proved;
    }

    /// Output (`threshold.rs:413-467`): verifies every peer's Schnorr proof and writes the
    /// key share.
    pub fn finish(self: *Party, received: []const Round3, out: *protocol.CoreKeyShare) Error!void {
        const r = self.settle(self.finishBody(received, out));
        burn.stack(stack_burn);
        return r;
    }

    noinline fn finishBody(self: *Party, received: []const Round3, out: *protocol.CoreKeyShare) Error!void {
        if (self.stage != .proved) return error.WrongStage;
        if (received.len != self.n) return error.InvalidInput;
        var blame: Blame = 0;
        for (received, 0..) |*m, j| {
            if (j == self.i) continue;
            const st: pi_sch.Statement = .{ .sid = self.sid, .prover = @intCast(j), .rid = &self.rid, .x = self.ys[j] };
            if (!pi_sch.verify(&st, &.{ .a = self.sch_commits[j], .z = m.sch_proof })) blame |= protocol.bit(j);
        }
        self.blame = blame;
        if (blame != 0) return error.InvalidSchnorrProof;
        // DirtyCoreKeyShare::validate (key-share/src/lib.rs:261-273): x·G = X_i
        if (!common.pointEql(protocol.gTimes(&self.x), protocol.point(&self.ys[self.i]) catch unreachable)) return error.InternalError;
        const shares = try self.allocator.dupe([33]u8, self.ys);
        out.* = .{
            .allocator = self.allocator,
            .i = self.i,
            .t = self.t,
            .shared_public_key = self.shared_public_key,
            .public_shares = shares,
            .x = self.x,
            .chain_code = if (self.hd == .on) self.chain_code else null,
        };
        self.stage = .done;
    }
};
