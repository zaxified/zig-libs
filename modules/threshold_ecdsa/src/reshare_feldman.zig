// SPDX-License-Identifier: MIT

//! `threshold_ecdsa.reshare.feldman`: redistribution of a key's shares to a new committee (`n'` parties,
//! threshold `t'`) without changing the shared public key and without assembling the
//! secret. **OWN COMPOSITION:** CGGMP24 and the cggmp24 crate have no resharing protocol;
//! this is the verifiable redistribution of Desmedt & Jajodia ("Redistributing Secret
//! Shares to New Access Structures and Its Applications", 1997) with Feldman commitments
//! as in Wong, Wang & Wing ("Verifiable Secret Redistribution for Archive Systems",
//! 2002), the structure tss-lib's resharing uses. It is not byte-exact against anything.
//!
//! The old committee holds a `t`-of-`n` sharing `x_i = F(I(i))` of `x = F(0)` (share
//! points `I(i) = i + 1`, as every `CoreKeyShare`), with public `X_i = x_i·G`:
//!
//! ```text
//! dealer i ∈ D (|D| ≥ t, old indices)
//!   init     g_i(z) = x_i + Σ_{k=1}^{t'−1} c_ik·z^k, c_ik fresh
//!   deal     broadcast  B_ik = c_ik·G (k = 0 … t'−1, B_i0 = X_i)
//!            p2p        s_ij = g_i(I'(j)) to every new party j    (confidential)
//! receiver j (new index)
//!   finish   B_i0 = X_i and s_ij·G = Σ_k B_ik·I'(j)^k for every i ∈ D
//!            λ_i = Lagrange coefficient of I(i) at 0 over D
//!            x'_j = Σ_i λ_i·s_ij,  F'_k = Σ_i λ_i·B_ik,  X'_m = Σ_k F'_k·I'(m)^k
//!            F'_0 = the shared public key
//! ```
//!
//! `Σ_i λ_i·g_i(0) = Σ_i λ_i·x_i = x`, so any `t'` new shares interpolate to the same key
//! and old and new shares do not mix (the new polynomial is independent of the old one).
//! Plain Feldman VSS suffices: the dealt secrets are fixed (pinned by `B_i0 = X_i`), so
//! there is no key to bias.
//!
//! Received slices are indexed by OLD party index (`old_n` slots); slots of parties that
//! are not dealers are ignored. A failed check aborts the receiver for good, as in the
//! other protocols of this module: `Receiver.blame` names the dealers (bit i = old index i), the
//! secrets are wiped, the stage is `failed` and every further call is `WrongStage`. There
//! is no complaint round (as in tss-lib's resharing, which aborts with culprits): rerun
//! without the blamed dealer. Blame for a bad share is a local accusation — only the
//! recipient can check it.
//!
//! **Session.** Every `Dealing` and `DealtShare` carries `sessionId(sid, params)`, and the
//! receiver compares it before it looks at anything else. Without it the COMPLETE set of an
//! earlier run with the same old table, dealers and `t'` would pass every check and put the
//! new committee on that run's shares. `sid` must be unique per run. The tag stops replays,
//! not forgeries: it is a hash of public values and authenticates nobody — the transport still
//! has to. So `WrongSession` is no abort and no accusation: `Receiver.blame` names the SLOTS
//! that held a foreign message, which anybody able to write to the network can fill with an
//! honest dealer's old dealing. Drop those messages, wait for the right ones and call `finish`
//! again; never exclude a dealer on this error alone.
//!
//! This layer alone does not renew the Paillier / ring-Pedersen aux info and does not make
//! the new committee confirm what it got: `reshare.Party` (`reshare.zig`) composes it
//! with `aux_info` and a confirmation round.
//!
//! **What "old shares become useless" means.** `t` old shares still interpolate to `x`
//! among themselves; nothing revokes bytes an adversary already holds. The guarantee is
//! proactive: an adversary needs `t'` shares of one generation, provided old holders erase
//! theirs once the new committee confirmed.

const std = @import("std");
const burn = @import("burn.zig");
const common = @import("common.zig");
const protocol = @import("protocol.zig");
const hd = @import("hd.zig");
const keygen = @import("keygen.zig");
const spof = @import("spof.zig");
const Secp256k1 = protocol.Secp256k1;
const Fq = protocol.Fq;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

pub const CoreKeyShare = protocol.CoreKeyShare;
pub const Blame = protocol.Blame;
pub const ChainCode = hd.ChainCode;
const max_parties = protocol.max_parties;

/// Stack burn of the secret entry points (scalar and point work only).
const stack_burn = 64 * 1024;

pub const Error = error{
    /// `Params` that fail `Params.validate`, an index out of range, a slice of the wrong
    /// length. Leaves the stage as it was.
    InvalidInput,
    /// The dealer's share fails `CoreKeyShare.validate` or does not belong to `Params`
    /// (another `t`, key, public-share table or chain code; not a dealer).
    InvalidKeyShare,
    WrongStage,
    OutOfMemory,
    /// A dealing or dealt share of another session: another `sid`, or other `Params`. Not an
    /// abort: the stage stays as it was. `blame` names the slots that held one, NOT a culprit
    /// (anybody can replay an honest dealer's old message).
    WrongSession,
    /// A dealing with other than `t'` commitments, a commitment that does not decode, or
    /// `B_i0 ≠ X_i` (blames the dealer).
    InvalidDealing,
    /// A dealt share that is not a canonical scalar or does not match the dealer's
    /// commitments (blames the dealer; a local accusation).
    InvalidShare,
    /// The new share or a new public share is zero (probability ~1/q).
    ZeroShare,
    /// The new key share fails its own validation: cannot happen after the checks above.
    InternalError,
};

/// What every party of one resharing is configured with: public, the same everywhere.
/// The slices are borrowed for the call that takes them.
pub const Params = struct {
    /// The old committee's threshold.
    old_t: u16,
    /// The old committee's public shares `X_0 … X_{n−1}` (`CoreKeyShare.public_shares`);
    /// its length is the old `n`.
    old_public_shares: []const [33]u8,
    /// The key, which resharing keeps.
    shared_public_key: [33]u8,
    /// The key's chain code, carried to the new shares unchanged.
    chain_code: ?ChainCode = null,
    /// Old indices that deal: strictly increasing, below the old `n`, at least `old_t`.
    dealers: []const u16,
    /// The new committee's threshold and size.
    new_t: u16,
    new_n: u16,

    /// The old `n`. Precondition: `validate` passed (≤ `max_parties`).
    pub fn oldN(self: *const Params) u16 {
        return @intCast(self.old_public_shares.len);
    }

    pub fn isDealer(self: *const Params, i: u16) bool {
        return std.mem.findScalar(u16, self.dealers, i) != null;
    }

    /// `2 ≤ t ≤ n ≤ max_parties` for both committees, the dealer list, and the old table:
    /// every public share and the key a non-identity point, the key equal to the first
    /// `old_t` shares interpolated at 0 and the others equal to them interpolated at their
    /// points (the public half of `CoreKeyShare.validate`).
    pub fn validate(self: *const Params) error{InvalidInput}!void {
        const old_n = self.old_public_shares.len;
        const t: usize = self.old_t;
        if (old_n < 2 or old_n > max_parties or t < 2 or t > old_n) return error.InvalidInput;
        if (self.new_n < 2 or self.new_n > max_parties or self.new_t < 2 or self.new_t > self.new_n) return error.InvalidInput;
        if (self.dealers.len < t) return error.InvalidInput;
        for (self.dealers, 0..) |d, k| {
            if (d >= old_n) return error.InvalidInput;
            if (k > 0 and d <= self.dealers[k - 1]) return error.InvalidInput;
        }
        var ys: [max_parties]Secp256k1 = undefined;
        for (self.old_public_shares, ys[0..old_n]) |*b, *y| {
            y.* = protocol.point(b) catch return error.InvalidInput;
            if (common.isIdentity(y.*)) return error.InvalidInput;
        }
        const pk = protocol.point(&self.shared_public_key) catch return error.InvalidInput;
        if (common.isIdentity(pk)) return error.InvalidInput;
        var xs: [max_parties]Fq = undefined;
        for (xs[0..t], 0..) |*xk, k| xk.* = protocol.scalarFromU64(k + 1);
        const at0 = protocol.interpolate(ys[0..t], xs[0..t], Fq.zero) orelse return error.InvalidInput;
        if (!common.pointEql(at0, pk)) return error.InvalidInput;
        for (t..old_n) |m| {
            const ym = protocol.interpolate(ys[0..t], xs[0..t], protocol.scalarFromU64(m + 1)) orelse return error.InvalidInput;
            if (!common.pointEql(ym, ys[m])) return error.InvalidInput;
        }
    }

    /// The public part of `share` is the old key of these params.
    fn holds(self: *const Params, share: *const CoreKeyShare) bool {
        if (share.t != self.old_t or share.public_shares.len != self.old_public_shares.len) return false;
        if (!std.mem.eql(u8, &share.shared_public_key, &self.shared_public_key)) return false;
        for (share.public_shares, self.old_public_shares) |*a, *b| if (!std.mem.eql(u8, a, b)) return false;
        if ((share.chain_code == null) != (self.chain_code == null)) return false;
        if (share.chain_code) |*c| if (!std.mem.eql(u8, c, &self.chain_code.?)) return false;
        return true;
    }
};

/// SHA-256 over the parameters of a resharing. Total over any `Params` (lengths are hashed as
/// u64; nothing is indexed), so it is safe on unvalidated input.
pub fn paramsDigest(p: *const Params) [32]u8 {
    var h = Sha256.init(.{});
    h.update("zig-libs dkg ecdsa_reshare params v2");
    putU16(&h, p.old_t);
    putU64(&h, p.old_public_shares.len);
    for (p.old_public_shares) |*x| h.update(x);
    h.update(&p.shared_public_key);
    if (p.chain_code) |*c| {
        h.update(&.{1});
        h.update(c);
    } else h.update(&.{0});
    putU64(&h, p.dealers.len);
    for (p.dealers) |d| putU16(&h, d);
    putU16(&h, p.new_t);
    putU16(&h, p.new_n);
    return h.finalResult();
}

/// What every `Dealing` and `DealtShare` of one run carries: SHA-256 over a label, `sid` (with
/// its length) and `paramsDigest`. `sid` must be unique per run.
pub fn sessionId(sid: []const u8, params: *const Params) [32]u8 {
    var h = Sha256.init(.{});
    h.update("zig-libs threshold_ecdsa reshare session v1");
    putU64(&h, sid.len);
    h.update(sid);
    h.update(&paramsDigest(params));
    return h.finalResult();
}

fn putU64(h: *Sha256, x: u64) void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, x, .big);
    h.update(&b);
}

fn putU16(h: *Sha256, x: u16) void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, x, .big);
    h.update(&b);
}

/// A dealer's broadcast: the session and `B_i0 … B_i,t'−1` (compressed SEC1, 33 zero bytes =
/// the identity), `B_i0 = X_i`. `commitments` borrows the dealer (own) or the caller's buffers
/// (received). The transport authenticates the sender; `session` (`sessionId`) keeps another
/// run's dealing out, it does not say who sent this one.
pub const Dealing = struct {
    session: [32]u8,
    commitments: []const [33]u8,
};

/// A dealt share `s_ij = g_i(I'(j))` (big-endian scalar) and the session it belongs to.
/// SECRET: it needs a confidential, authenticated channel; wipe it once delivered.
pub const DealtShare = struct {
    session: [32]u8,
    s: [32]u8,
};

/// Dealers whose message is of another session. `shares`: the same slots, or empty.
fn foreign(session: *const [32]u8, dealers: []const u16, dealings: []const Dealing, shares: []const DealtShare) Blame {
    var b: Blame = 0;
    for (dealers) |d| {
        if (!std.mem.eql(u8, &dealings[d].session, session)) b |= protocol.bit(d);
        if (shares.len != 0 and !std.mem.eql(u8, &shares[d].session, session)) b |= protocol.bit(d);
    }
    return b;
}

/// `failed`: an abort; the secrets are wiped and every further call is `WrongStage`.
pub const DealerStage = enum { ready, dealt, failed };

/// One old party dealing its share. `init`, then `deal`.
pub const Dealer = struct {
    allocator: Allocator,
    /// The old index.
    i: u16,
    new_t: u16,
    new_n: u16,
    /// `sessionId`: in every message of this dealer.
    session: [32]u8,
    stage: DealerStage,
    /// g_i's coefficients, `coefs[0] = x_i` (secret; wiped by `deal`).
    coefs: [][32]u8,
    /// B_i0 … B_i,t'−1.
    commitments: [][33]u8,

    /// Validates `params` and `share` (which must belong to `params` and be a dealer's),
    /// and draws the `t' − 1` fresh coefficients from `random` (a CSPRNG). `sid`: this run's
    /// id, the same at every party and unique per run. `share` is
    /// copied; the caller still owns it. On error `out` is untouched; do not `deinit` it.
    pub fn init(allocator: Allocator, share: *const CoreKeyShare, params: *const Params, sid: []const u8, random: std.Random, out: *Dealer) Error!void {
        const r = initBody(allocator, share, params, sid, random, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn initBody(allocator: Allocator, share: *const CoreKeyShare, params: *const Params, sid: []const u8, random: std.Random, out: *Dealer) Error!void {
        try params.validate();
        share.validate() catch return error.InvalidKeyShare;
        if (!params.holds(share) or !params.isDealer(share.i)) return error.InvalidKeyShare;
        const tn: usize = params.new_t;
        const coefs = try allocator.alloc([32]u8, tn);
        errdefer allocator.free(coefs);
        const commitments = try allocator.alloc([33]u8, tn);
        coefs[0] = share.x;
        for (coefs[1..]) |*c| c.* = common.sampleScalar(random);
        for (coefs, commitments) |*c, *b| b.* = common.toSec1(protocol.gTimes(c));
        out.* = .{
            .allocator = allocator,
            .i = share.i,
            .new_t = params.new_t,
            .new_n = params.new_n,
            .session = sessionId(sid, params),
            .stage = .ready,
            .coefs = coefs,
            .commitments = commitments,
        };
    }

    pub fn deinit(self: *Dealer) void {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.coefs));
        self.allocator.free(self.coefs);
        self.allocator.free(self.commitments);
        self.* = undefined;
    }

    /// The broadcast (its slice borrows the dealer); valid from `init` on.
    pub fn dealing(self: *const Dealer) Dealing {
        return .{ .session = self.session, .commitments = self.commitments };
    }

    /// Writes `s_ij` for every new party j into `out[j]` (`new_n` slots; secret: send each
    /// over a confidential channel, then wipe) and wipes the coefficients. Returns the
    /// broadcast.
    pub fn deal(self: *Dealer, out: []DealtShare) Error!Dealing {
        const r = self.dealBody(out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn dealBody(self: *Dealer, out: []DealtShare) Error!Dealing {
        if (self.stage != .ready) return error.WrongStage;
        if (out.len != self.new_n) return error.InvalidInput;
        for (out, 0..) |*o, j| {
            var v = evalSecret(self.coefs, protocol.scalarFromU64(@as(u64, j) + 1));
            defer std.crypto.secureZero(u8, std.mem.asBytes(&v));
            o.* = .{ .session = self.session, .s = v.toBytes(.big) };
        }
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.coefs));
        self.stage = .dealt;
        return self.dealing();
    }
};

/// `Σ_k c_k·x^k` for secret coefficients and a public `x` (Horner; constant time in the
/// coefficients).
fn evalSecret(coefs: []const [32]u8, x: Fq) Fq {
    var acc = Fq.zero;
    var k = coefs.len;
    while (k > 0) {
        k -= 1;
        var c = Fq.fromBytes(coefs[k], .big) catch unreachable; // sampled or validated
        defer std.crypto.secureZero(u8, std.mem.asBytes(&c));
        acc = acc.mul(x).add(c);
    }
    return acc;
}

/// The new public-share table `X'_0 … X'_{n'−1}` (`out.len == new_n`) from every dealer's
/// broadcast (`dealings` indexed by old index, `old_n` slots, non-dealer slots ignored).
/// Checks every dealing (this session's, `WrongSession`; then `t'` commitments that decode
/// and `B_i0 = X_i`, `InvalidDealing`), with `blame` naming the slots. Public values: a dealer
/// runs it to know the table the new committee must confirm. `params` is validated here
/// (`InvalidInput`).
pub fn newPublicShares(params: *const Params, sid: []const u8, dealings: []const Dealing, blame: *Blame, out: [][33]u8) Error!void {
    try params.validate();
    if (dealings.len != params.old_public_shares.len) return error.InvalidInput;
    const b = foreign(&sessionId(sid, params), params.dealers, dealings, &.{});
    blame.* = b; // cleared too: a retry after `WrongSession` leaves no accusation behind
    if (b != 0) return error.WrongSession;
    return publicShares(params, dealings, blame, out);
}

/// `newPublicShares` for `params` already validated (the receiver's, checked at `init`).
fn publicShares(params: *const Params, dealings: []const Dealing, blame: *Blame, out: [][33]u8) Error!void {
    if (dealings.len != params.old_public_shares.len or out.len != params.new_n) return error.InvalidInput;
    var f: [max_parties][33]u8 = undefined;
    try jointCommitments(params, dealings, blame, f[0..params.new_t]);
    for (out, 0..) |*x, m| {
        const p = keygen.evalPublic(f[0..params.new_t], protocol.scalarFromU64(@as(u64, m) + 1)) catch unreachable;
        if (common.isIdentity(p)) return error.ZeroShare;
        x.* = common.toSec1(p);
    }
}

/// `F'_k = Σ_i λ_i·B_ik`, after checking every dealing. `F'_0` is checked against the key.
fn jointCommitments(params: *const Params, dealings: []const Dealing, blame: *Blame, out: [][33]u8) Error!void {
    const tn: usize = params.new_t;
    var b: Blame = 0;
    for (params.dealers) |d| {
        const c = dealings[d].commitments;
        if (c.len != tn or !allDecode(c) or !std.mem.eql(u8, &c[0], &params.old_public_shares[d])) b |= protocol.bit(d);
    }
    blame.* = b;
    if (b != 0) return error.InvalidDealing;
    var acc: [max_parties]Secp256k1 = @splat(Secp256k1.identityElement);
    for (params.dealers, 0..) |d, k| {
        const l = (try lambda(params, k)).toBytes(.big);
        for (dealings[d].commitments, acc[0..tn]) |*bk, *a| a.* = a.add(common.mulPublic(protocol.point(bk) catch unreachable, &l));
    }
    const pk = protocol.point(&params.shared_public_key) catch unreachable;
    if (!common.pointEql(acc[0], pk)) return error.InternalError; // B_i0 = X_i and a valid table
    for (acc[0..tn], out) |a, *o| o.* = common.toSec1(a);
}

/// λ of the `k`-th dealer: the Lagrange coefficient of `I(dealers[k])` at 0 over the
/// dealers' points. Public.
fn lambda(params: *const Params, k: usize) Error!Fq {
    var xs: [max_parties]Fq = undefined;
    for (params.dealers, xs[0..params.dealers.len]) |d, *x| x.* = protocol.scalarFromU64(@as(u64, d) + 1);
    return protocol.lagrangeAtZero(k, xs[0..params.dealers.len]) orelse error.InternalError;
}

fn allDecode(points: []const [33]u8) bool {
    for (points) |*p| _ = protocol.point(p) catch return false;
    return true;
}

pub const ReceiverStage = enum { ready, done, failed };

/// One new party receiving. `init`, then `finish` with every dealer's broadcast and share.
pub const Receiver = struct {
    allocator: Allocator,
    /// The new index.
    j: u16,
    /// `sessionId`: what every dealing and dealt share must carry.
    session: [32]u8,
    stage: ReceiverStage,
    old_t: u16,
    new_t: u16,
    new_n: u16,
    shared_public_key: [33]u8,
    chain_code: ?ChainCode,
    old_public_shares: [][33]u8,
    dealers: []u16,
    /// Dealers (bit i = old index i) the last failed check blamed.
    blame: Blame,

    /// Validates `params` and copies what the receiver needs. `sid`: this run's id, as the
    /// dealers were given it. `j < params.new_n`. On error `out` is untouched; do not `deinit`
    /// it.
    pub fn init(allocator: Allocator, params: *const Params, sid: []const u8, j: u16, out: *Receiver) Error!void {
        try params.validate();
        if (j >= params.new_n) return error.InvalidInput;
        const shares = try allocator.dupe([33]u8, params.old_public_shares);
        errdefer allocator.free(shares);
        const dealers = try allocator.dupe(u16, params.dealers);
        out.* = .{
            .allocator = allocator,
            .j = j,
            .session = sessionId(sid, params),
            .stage = .ready,
            .old_t = params.old_t,
            .new_t = params.new_t,
            .new_n = params.new_n,
            .shared_public_key = params.shared_public_key,
            .chain_code = params.chain_code,
            .old_public_shares = shares,
            .dealers = dealers,
            .blame = 0,
        };
    }

    pub fn deinit(self: *Receiver) void {
        self.allocator.free(self.old_public_shares);
        self.allocator.free(self.dealers);
        self.* = undefined;
    }

    pub fn toParams(self: *const Receiver) Params {
        return .{
            .old_t = self.old_t,
            .old_public_shares = self.old_public_shares,
            .shared_public_key = self.shared_public_key,
            .chain_code = self.chain_code,
            .dealers = self.dealers,
            .new_t = self.new_t,
            .new_n = self.new_n,
        };
    }

    fn abort(self: *Receiver, e: Error) Error {
        self.stage = .failed;
        return e;
    }

    /// Checks every dealer's broadcast and share (`dealings`, `shares` indexed by old index,
    /// `old_n` slots, non-dealer slots ignored), and writes the new key share (new index
    /// `j`, threshold `t'`, the same key and chain code) to `out`; the caller `deinit`s it.
    /// `shares` is secret: the caller wipes it. On error `out` is untouched. `WrongSession`
    /// (checked first, nothing else is looked at) keeps the stage: call again with this run's
    /// messages in the slots `blame` names. Any other error about a message is final.
    pub fn finish(self: *Receiver, dealings: []const Dealing, shares: []const DealtShare, out: *CoreKeyShare) Error!void {
        const r = self.finishBody(dealings, shares, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn finishBody(self: *Receiver, dealings: []const Dealing, shares: []const DealtShare, out: *CoreKeyShare) Error!void {
        if (self.stage != .ready) return error.WrongStage;
        const old_n = self.old_public_shares.len;
        if (dealings.len != old_n or shares.len != old_n) return error.InvalidInput;
        const wrong = foreign(&self.session, self.dealers, dealings, shares);
        self.blame = wrong; // cleared too: a retry leaves no accusation behind
        if (wrong != 0) return error.WrongSession;
        const p = self.toParams();
        const public_shares = try self.allocator.alloc([33]u8, self.new_n);
        errdefer self.allocator.free(public_shares);
        publicShares(&p, dealings, &self.blame, public_shares) catch |e| return self.abort(e);

        // s_ij·G = Σ_k B_ik·I'(j)^k for every dealer; x'_j = Σ λ_i·s_ij (secret)
        const xj = protocol.scalarFromU64(@as(u64, self.j) + 1);
        var blame: Blame = 0;
        var x = Fq.zero;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        for (self.dealers, 0..) |d, k| {
            var s = protocol.scalar(&shares[d].s) catch {
                blame |= protocol.bit(d);
                continue;
            };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s));
            const want = keygen.evalPublic(dealings[d].commitments, xj) catch unreachable; // decoded above
            if (!common.pointEql(protocol.gTimes(&shares[d].s), want)) blame |= protocol.bit(d);
            const l = lambda(&p, k) catch |e| return self.abort(e);
            x = x.add(l.mul(s));
        }
        self.blame = blame;
        if (blame != 0) return self.abort(error.InvalidShare);
        if (x.isZero()) return self.abort(error.ZeroShare);

        var share: CoreKeyShare = .{
            .allocator = self.allocator,
            .i = self.j,
            .t = self.new_t,
            .shared_public_key = self.shared_public_key,
            .public_shares = public_shares,
            .x = x.toBytes(.big),
            .chain_code = self.chain_code,
        };
        share.validate() catch {
            std.crypto.secureZero(u8, &share.x);
            return self.abort(error.InternalError);
        };
        out.* = share;
        self.stage = .done;
    }
};

// ── tests (no aux info: scalar and point work only) ─────────────────────────────────────

const testing = std.testing;

fn dealCore(alloc: Allocator, n: u16, t: u16, seed: u64, out: []CoreKeyShare) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const dealer: spof.TrustedDealer = .{ .n = n, .t = t, .hd_wallet = true };
    try dealer.generateCoreShares(alloc, prng.random(), out);
}

fn secretOf(shares: []const CoreKeyShare) ![32]u8 {
    var ptrs: [max_parties]*const CoreKeyShare = undefined;
    for (shares, 0..) |*s, k| ptrs[k] = s;
    var sk: [32]u8 = undefined;
    try spof.reconstructSecretKey(ptrs[0..shares.len], &sk);
    return sk;
}

/// The whole Feldman redistribution in lockstep: every dealer deals, every receiver
/// finishes. `tamper` changes what the dealer of old index `bad` sends to receiver 0.
const Tamper = enum { none, share, b0, short };
const test_sid = "reshare_feldman test";
/// A slot nothing arrived in, or a non-dealer's.
const no_dealing: Dealing = .{ .session = @splat(0), .commitments = &.{} };

fn runReshare(alloc: Allocator, old: []const CoreKeyShare, params: *const Params, seed: u64, tamper: Tamper, bad: u16, out: []CoreKeyShare) !void {
    const old_n = old.len;
    var prng = std.Random.DefaultPrng.init(seed);
    var dealers: [max_parties]Dealer = undefined;
    var dealt: usize = 0;
    defer for (dealers[0..dealt]) |*d| d.deinit();
    var dealings: [max_parties]Dealing = @splat(no_dealing);
    // shares[from][to]
    var shares: [max_parties][max_parties]DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shares));
    for (params.dealers) |d| {
        try Dealer.init(alloc, &old[d], params, test_sid, prng.random(), &dealers[dealt]);
        dealt += 1;
        dealings[d] = try dealers[dealt - 1].deal(shares[d][0..params.new_n]);
    }
    var bent: [max_parties][33]u8 = undefined;
    var done: usize = 0;
    errdefer for (out[0..done]) |*s| s.deinit();
    for (0..params.new_n) |j| {
        var rx: Receiver = undefined;
        try Receiver.init(alloc, params, test_sid, @intCast(j), &rx);
        defer rx.deinit();
        var mine: [max_parties]DealtShare = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
        for (0..old_n) |i| mine[i] = shares[i][j];
        var view = dealings;
        if (j == 0) switch (tamper) {
            .none => {},
            .share => mine[bad].s[31] ^= 1,
            .b0 => {
                @memcpy(bent[0..params.new_t], view[bad].commitments);
                bent[0] = params.old_public_shares[(bad + 1) % old_n];
                view[bad].commitments = bent[0..params.new_t];
            },
            .short => view[bad].commitments.len -= 1,
        };
        rx.finish(view[0..old_n], mine[0..old_n], &out[j]) catch |e| {
            try testing.expectEqual(protocol.bit(bad), rx.blame);
            try testing.expectEqual(ReceiverStage.failed, rx.stage);
            try testing.expectError(error.WrongStage, rx.finish(view[0..old_n], mine[0..old_n], &out[j]));
            return e;
        };
        done += 1;
    }
}

fn paramsOf(old: []const CoreKeyShare, dealers: []const u16, new_t: u16, new_n: u16) Params {
    return .{
        .old_t = old[0].t,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .chain_code = old[0].chain_code,
        .dealers = dealers,
        .new_t = new_t,
        .new_n = new_n,
    };
}

fn expectReshared(alloc: Allocator, old: []const CoreKeyShare, dealers: []const u16, new_t: u16, comptime new_n: u16, seed: u64) !void {
    const p = paramsOf(old, dealers, new_t, new_n);
    var new: [new_n]CoreKeyShare = undefined;
    try runReshare(alloc, old, &p, seed, .none, 0, &new);
    defer for (&new) |*s| s.deinit();
    const sk = try secretOf(old);
    for (&new, 0..) |*s, j| {
        try s.validate();
        try testing.expectEqual(@as(u16, @intCast(j)), s.i);
        try testing.expectEqual(new_t, s.t);
        try testing.expectEqualSlices(u8, &old[0].shared_public_key, &s.shared_public_key);
        try testing.expectEqualSlices(u8, &old[0].chain_code.?, &s.chain_code.?);
        for (s.public_shares, new[0].public_shares) |a, b| try testing.expectEqualSlices(u8, &a, &b);
    }
    // any t' new shares give the old key; t' − 1 do not form a share set
    try testing.expectEqualSlices(u8, &sk, &(try secretOf(new[0..new_t])));
    try testing.expectEqualSlices(u8, &sk, &(try secretOf(new[new_n - new_t .. new_n])));
    // an old share among new ones: refused (different public-share tables)
    var mix: [new_n]CoreKeyShare = new;
    mix[0] = old[0];
    try testing.expectError(error.DifferentKeyShares, secretOf(mix[0..new_t]));
}

test "reshare: (3,5) → (2,3), (2,2) → (4,6), (4,6) → (3,4), (2,3) → (2,3) with every dealer set" {
    const alloc = testing.allocator;
    {
        var old: [5]CoreKeyShare = undefined;
        try dealCore(alloc, 5, 3, 0x5e5_0001, &old);
        defer for (&old) |*s| s.deinit();
        try expectReshared(alloc, &old, &.{ 0, 2, 4 }, 2, 3, 1);
        try expectReshared(alloc, &old, &.{ 1, 2, 3, 4 }, 2, 3, 2);
    }
    {
        var old: [2]CoreKeyShare = undefined;
        try dealCore(alloc, 2, 2, 0x5e5_0002, &old);
        defer for (&old) |*s| s.deinit();
        try expectReshared(alloc, &old, &.{ 0, 1 }, 4, 6, 3);
    }
    {
        var old: [6]CoreKeyShare = undefined;
        try dealCore(alloc, 6, 4, 0x5e5_0003, &old);
        defer for (&old) |*s| s.deinit();
        try expectReshared(alloc, &old, &.{ 1, 2, 4, 5 }, 3, 4, 4);
        try expectReshared(alloc, &old, &.{ 0, 1, 2, 3, 4, 5 }, 3, 4, 5);
    }
    {
        var old: [3]CoreKeyShare = undefined;
        try dealCore(alloc, 3, 2, 0x5e5_0004, &old);
        defer for (&old) |*s| s.deinit();
        try expectReshared(alloc, &old, &.{ 0, 1 }, 2, 3, 6);
        try expectReshared(alloc, &old, &.{ 0, 2 }, 2, 3, 7);
        try expectReshared(alloc, &old, &.{ 0, 1, 2 }, 2, 3, 8);
    }
}

test "reshare: a bad share, a wrong B_0 or a short dealing aborts the receiver blaming the dealer" {
    const alloc = testing.allocator;
    var old: [5]CoreKeyShare = undefined;
    try dealCore(alloc, 5, 3, 0x5e5_0010, &old);
    defer for (&old) |*s| s.deinit();
    const dealers = [_]u16{ 0, 2, 4 };
    const p = paramsOf(&old, &dealers, 2, 3);
    var new: [3]CoreKeyShare = undefined;
    try testing.expectError(error.InvalidShare, runReshare(alloc, &old, &p, 11, .share, 2, &new));
    try testing.expectError(error.InvalidDealing, runReshare(alloc, &old, &p, 12, .b0, 4, &new));
    try testing.expectError(error.InvalidDealing, runReshare(alloc, &old, &p, 13, .short, 0, &new));
}

test "reshare: refusals before any work" {
    const alloc = testing.allocator;
    var old: [3]CoreKeyShare = undefined;
    try dealCore(alloc, 3, 2, 0x5e5_0020, &old);
    defer for (&old) |*s| s.deinit();
    var other: [3]CoreKeyShare = undefined;
    try dealCore(alloc, 3, 2, 0x5e5_0021, &other);
    defer for (&other) |*s| s.deinit();
    var prng = std.Random.DefaultPrng.init(0);
    var d: Dealer = undefined;
    var r: Receiver = undefined;
    const ok = paramsOf(&old, &.{ 0, 1 }, 2, 3);
    // params
    for ([_]Params{
        paramsOf(&old, &.{0}, 2, 3), // too few dealers
        paramsOf(&old, &.{ 1, 0 }, 2, 3), // not increasing
        paramsOf(&old, &.{ 0, 0 }, 2, 3), // repeated
        paramsOf(&old, &.{ 0, 3 }, 2, 3), // out of range
        paramsOf(&old, &.{ 0, 1 }, 1, 3), // t' < 2
        paramsOf(&old, &.{ 0, 1 }, 4, 3), // t' > n'
        paramsOf(&old, &.{ 0, 1 }, 2, 65), // n' > max_parties
    }) |bad| {
        try testing.expectError(error.InvalidInput, Dealer.init(alloc, &old[0], &bad, test_sid, prng.random(), &d));
        try testing.expectError(error.InvalidInput, Receiver.init(alloc, &bad, test_sid, 0, &r));
    }
    var bad_table = ok;
    var table: [3][33]u8 = old[0].public_shares[0..3].*;
    table[2] = old[0].public_shares[1];
    bad_table.old_public_shares = &table;
    try testing.expectError(error.InvalidInput, Receiver.init(alloc, &bad_table, test_sid, 0, &r));
    var bad_key = ok;
    bad_key.shared_public_key = old[0].public_shares[0];
    try testing.expectError(error.InvalidInput, Receiver.init(alloc, &bad_key, test_sid, 0, &r));
    try testing.expectError(error.InvalidInput, Receiver.init(alloc, &ok, test_sid, 3, &r));
    // the dealer's share: not a dealer, another key, no chain code, a broken share
    try testing.expectError(error.InvalidKeyShare, Dealer.init(alloc, &old[2], &ok, test_sid, prng.random(), &d));
    try testing.expectError(error.InvalidKeyShare, Dealer.init(alloc, &other[0], &ok, test_sid, prng.random(), &d));
    var no_cc = ok;
    no_cc.chain_code = null;
    try testing.expectError(error.InvalidKeyShare, Dealer.init(alloc, &old[0], &no_cc, test_sid, prng.random(), &d));
    var broken = old[0];
    broken.x[31] ^= 1;
    try testing.expectError(error.InvalidKeyShare, Dealer.init(alloc, &broken, &ok, test_sid, prng.random(), &d));
    // stages and lengths
    try Dealer.init(alloc, &old[0], &ok, test_sid, prng.random(), &d);
    defer d.deinit();
    var out: [3]DealtShare = undefined;
    try testing.expectError(error.InvalidInput, d.deal(out[0..2]));
    _ = try d.deal(&out);
    try testing.expect(std.mem.allEqual(u8, std.mem.sliceAsBytes(d.coefs), 0));
    try testing.expectError(error.WrongStage, d.deal(&out));
    try Receiver.init(alloc, &ok, test_sid, 0, &r);
    defer r.deinit();
    var ks: CoreKeyShare = undefined;
    try testing.expectError(error.InvalidInput, r.finish(&.{}, &.{}, &ks));
    try testing.expectEqual(ReceiverStage.ready, r.stage);
}

test "reshare: a complete replayed set is WrongSession, keeps the stage, and the right set still lands" {
    const alloc = testing.allocator;
    var old: [3]CoreKeyShare = undefined;
    try dealCore(alloc, 3, 2, 0x5e5_0030, &old);
    defer for (&old) |*s| s.deinit();
    const p = paramsOf(&old, &.{ 0, 2 }, 2, 3);
    var prng = std.Random.DefaultPrng.init(0x5e5_0031);
    // two runs that differ in `sid` only; run[0] is the earlier one
    const sids = [2][]const u8{ "run A", "run B" };
    var dealers: [2][2]Dealer = undefined;
    var dealings: [2][3]Dealing = @splat(@splat(no_dealing));
    var shares: [2][3][3]DealtShare = undefined;
    var made: usize = 0;
    defer for (0..made) |k| dealers[k / 2][k % 2].deinit();
    for (sids, 0..) |sid, run| for (p.dealers, 0..) |d, k| {
        try Dealer.init(alloc, &old[d], &p, sid, prng.random(), &dealers[run][k]);
        made += 1;
        dealings[run][d] = try dealers[run][k].deal(&shares[run][d]);
    };
    const j = 1;
    var mine: [2][3]DealtShare = undefined;
    for (0..2) |run| for (0..3) |i| {
        mine[run][i] = if (i == 1) .{ .session = @splat(0), .s = @splat(0) } else shares[run][i][j];
    };
    // the earlier run's set is valid in itself: only the session tells it apart
    {
        var rx: Receiver = undefined;
        try Receiver.init(alloc, &p, sids[0], j, &rx);
        defer rx.deinit();
        var s: CoreKeyShare = undefined;
        try rx.finish(&dealings[0], &mine[0], &s);
        s.deinit();
    }
    var rx: Receiver = undefined;
    try Receiver.init(alloc, &p, sids[1], j, &rx);
    defer rx.deinit();
    var s: CoreKeyShare = undefined;
    try testing.expectError(error.WrongSession, rx.finish(&dealings[0], &mine[0], &s));
    try testing.expectEqual(protocol.bit(0) | protocol.bit(2), rx.blame);
    try testing.expectEqual(ReceiverStage.ready, rx.stage);
    // one stale message among fresh ones, a dealing or a share: its slot alone
    var mixed = dealings[1];
    mixed[2] = dealings[0][2];
    try testing.expectError(error.WrongSession, rx.finish(&mixed, &mine[1], &s));
    try testing.expectEqual(protocol.bit(2), rx.blame);
    var mixed_shares = mine[1];
    mixed_shares[0] = mine[0][0];
    try testing.expectError(error.WrongSession, rx.finish(&dealings[1], &mixed_shares, &s));
    try testing.expectEqual(protocol.bit(0), rx.blame);
    // a dealer that only follows the broadcasts
    var blame: Blame = 0;
    var table: [3][33]u8 = undefined;
    try testing.expectError(error.WrongSession, newPublicShares(&p, sids[1], &dealings[0], &blame, &table));
    try testing.expectEqual(protocol.bit(0) | protocol.bit(2), blame);
    try newPublicShares(&p, sids[1], &dealings[1], &blame, &table);
    try testing.expectEqual(@as(Blame, 0), blame);

    try rx.finish(&dealings[1], &mine[1], &s);
    try testing.expectEqual(@as(Blame, 0), rx.blame);
    defer s.deinit();
    for (&table, s.public_shares) |*a, *b| try testing.expectEqualSlices(u8, a, b);
}

test "reshare: the session binds the sid, its length and every parameter" {
    const alloc = testing.allocator;
    var old: [3]CoreKeyShare = undefined;
    try dealCore(alloc, 3, 2, 0x5e5_0040, &old);
    defer for (&old) |*s| s.deinit();
    const p = paramsOf(&old, &.{ 0, 1 }, 2, 3);
    const base = sessionId("sid", &p);
    // the documented preimage
    var h = Sha256.init(.{});
    h.update("zig-libs threshold_ecdsa reshare session v1");
    h.update(&.{ 0, 0, 0, 0, 0, 0, 0, 3 });
    h.update("sid");
    h.update(&paramsDigest(&p));
    try testing.expectEqualSlices(u8, &h.finalResult(), &base);
    try testing.expect(!std.mem.eql(u8, &base, &sessionId("sie", &p)));
    var q = p;
    q.new_t = 3;
    try testing.expect(!std.mem.eql(u8, &base, &sessionId("sid", &q)));
    q = paramsOf(&old, &.{ 0, 2 }, 2, 3);
    try testing.expect(!std.mem.eql(u8, &base, &sessionId("sid", &q)));
    q = p;
    q.chain_code = null;
    try testing.expect(!std.mem.eql(u8, &base, &sessionId("sid", &q)));
}
