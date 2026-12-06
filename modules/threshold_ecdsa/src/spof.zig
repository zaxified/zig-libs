// SPDX-License-Identifier: MIT

//! SINGLE POINT OF FAILURE: key import into, and key export out of, the threshold scheme
//! — the crate's `spof` feature (`cggmp24/src/trusted_dealer.rs`,
//! `key-share/src/trusted_dealer.rs`, `key_share::reconstruct_secret_key`).
//!
//! CGGMP24 is built so that an attacker must compromise `t` parties to get the secret key.
//! Everything here puts the whole key in ONE place for a moment: the trusted dealer sees
//! the secret key and every share it deals (and, with `generateKeyShares`, every party's
//! Paillier factors); `reconstructSecretKey` rebuilds the key from `t` shares. Whoever runs
//! them, or reads that process's memory, holds the key. Use them for tests, to import a key
//! that already exists into a threshold set, or to export one out of it — never as the way
//! to create a fresh key (that is `keygen` + `aux_info`, which have no such point).
//! The crate keeps them behind a compile-time feature; this module keeps them in this
//! namespace, so a call site names what it does (`threshold_ecdsa.spof.…`).
//!
//! Byte-exact against the crate built with `--features spof` (tools/cggmp24 README
//! § "Trusted dealer"): given the same random stream, the dealer draws the same values in
//! the same order (secret key when not given, polynomial, chain code, then per party the
//! ring-Pedersen `r` and `λ`) and outputs the same shares and aux info.

const std = @import("std");
const common = @import("common.zig");
const num = @import("num.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const hd = @import("hd.zig");
const burn = @import("burn.zig");
const Int = num.Int;
const Fq = protocol.Fq;
const CoreKeyShare = protocol.CoreKeyShare;
const AuxInfo = protocol.AuxInfo;
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// `n` outside 2..max_parties, `t` outside 2..n, `primes.len` or an output slice not
    /// `n`, primes that are not odd 1536-bit or with p = q / p̂ = q̂, a modulus out of range.
    InvalidInput,
    /// `shared_secret_key` is zero or not canonical (`NonZero<SecretScalar>`).
    InvalidSecretKey,
    /// A share came out zero (`Reason::ZeroShare`, probability ~n/q) or a dealt share failed
    /// its own validation (`Reason::InvalidKeyShare`).
    InternalError,
    OutOfMemory,
};

/// The crate's `TrustedDealerBuilder`: `trusted_dealer::builder(n).set_threshold(Some(t))`
/// `.set_shared_secret_key(sk).hd_wallet(b)`. Only threshold (VSS) key shares at the points
/// `1..n`: the additive n-out-of-n form (`set_threshold(None)`), random share points
/// (`generate_shares_at_random`) and the multiexp tables (`enable_multiexp`, speed only) are
/// not offered — `CoreKeyShare` has neither form.
pub const TrustedDealer = struct {
    /// Number of key shares.
    n: u16,
    /// Threshold `t` (`min_signers`), `2 ≤ t ≤ n`.
    t: u16,
    /// The secret key to share (key import): non-zero, canonical, big-endian. Borrowed for
    /// the call. Null: the dealer samples one (`NonZero::<SecretScalar>::random`).
    shared_secret_key: ?*const [32]u8 = null,
    /// Give the key a chain code (32 random bytes after the polynomial), as the crate's
    /// `hd_wallet(true)`. The crate's default with its `hd-wallet` feature on is true; here
    /// the default is the crate without that feature (no chain code), like
    /// `keygen.KeygenOptions.hd_wallet = .off`.
    hd_wallet: bool = false,

    /// `generate_shares` (`cggmp24/src/trusted_dealer.rs:140-166`): `n` key shares and the
    /// aux info of every party from the caller's pregenerated primes (`primes[i]` for party
    /// i, exactly `n`; `aux_info.Primes.generate` makes them, slowly). Party i's output is
    /// `out_shares[i]` + `out_aux[i]` — what `signing.Signer.init` takes. Random draws, in
    /// the crate's order: the core shares (`generateCoreShares`), then for each party the
    /// ring-Pedersen parameters from `p̂_i, q̂_i` (`aux_info.RingPedersen`). Every share and
    /// aux info is validated (`CoreKeyShare.validate`, `AuxInfo.validate`), as the crate's
    /// `KeyShare::from_parts`. On error nothing is left in the outputs (freed and wiped).
    /// The caller owns the outputs: `deinit` each.
    pub fn generateKeyShares(
        self: TrustedDealer,
        allocator: Allocator,
        primes: []const aux_info.Primes,
        random: std.Random,
        out_shares: []CoreKeyShare,
        out_aux: []AuxInfo,
    ) Error!void {
        const r = generateKeySharesBody(self, allocator, primes, random, out_shares, out_aux);
        burn.stack(common.prove_stack_burn);
        return r;
    }

    /// `generate_core_shares` / key-share's `generate_shares`
    /// (`key-share/src/trusted_dealer.rs:95-205`): `f(x) = sk + a_1·x + … + a_{t−1}·x^{t−1}`
    /// with fresh `a_k`, `x_i = f(i + 1)`, `X_i = x_i·G`, `pk = sk·G`, the chain code if
    /// `hd_wallet`. No aux info: complete the shares with `aux_info` (or use
    /// `generateKeyShares`). Constant time in the secrets. On error nothing is left in
    /// `out_shares`. The caller owns the outputs: `deinit` each.
    pub fn generateCoreShares(self: TrustedDealer, allocator: Allocator, random: std.Random, out_shares: []CoreKeyShare) Error!void {
        const r = generateCoreSharesBody(self, allocator, random, out_shares);
        burn.stack(stack_burn);
        return r;
    }
};

/// Stack burn of the core dealer (scalars, a few point multiplications).
const stack_burn = 64 * 1024;

noinline fn generateCoreSharesBody(self: TrustedDealer, allocator: Allocator, random: std.Random, out_shares: []CoreKeyShare) Error!void {
    const n = self.n;
    const t = self.t;
    if (n < 2 or n > protocol.max_parties or t < 2 or t > n or out_shares.len != n) return error.InvalidInput;

    // the polynomial: coefs[0] = sk, then t − 1 fresh scalars (sample_with_const_term)
    var coefs: [protocol.max_parties]Fq = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&coefs));
    if (self.shared_secret_key) |sk| {
        coefs[0] = protocol.scalar(sk) catch return error.InvalidSecretKey;
        if (coefs[0].isZero()) return error.InvalidSecretKey;
    } else {
        var b = common.sampleScalar(random); // NonZero<SecretScalar>::random
        defer std.crypto.secureZero(u8, &b);
        coefs[0] = Fq.fromBytes(b, .big) catch unreachable;
    }
    for (coefs[1..t]) |*c| {
        var b = common.sampleScalar(random);
        defer std.crypto.secureZero(u8, &b);
        c.* = Fq.fromBytes(b, .big) catch unreachable;
    }
    // the chain code after the polynomial (key-share/src/trusted_dealer.rs:182-189)
    var chain_code: ?hd.ChainCode = null;
    if (self.hd_wallet) {
        chain_code = @as(hd.ChainCode, undefined);
        random.bytes(&chain_code.?);
    }

    var sk_b = coefs[0].toBytes(.big);
    defer std.crypto.secureZero(u8, &sk_b);
    const pk = common.toSec1(protocol.gTimes(&sk_b));

    // x_i = f(i + 1) by Horner; a zero share is the crate's ZeroShare (the verdict only)
    var xs: [protocol.max_parties][32]u8 = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&xs));
    var zero_share = false;
    for (xs[0..n], 0..) |*x, i| {
        const at = protocol.scalarFromU64(i + 1);
        var acc = Fq.zero;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&acc));
        var k: usize = t;
        while (k > 0) {
            k -= 1;
            acc = acc.mul(at).add(coefs[k]);
        }
        zero_share = zero_share or acc.isZero();
        x.* = acc.toBytes(.big);
    }
    if (zero_share) return error.InternalError;

    var done: usize = 0;
    errdefer for (out_shares[0..done]) |*s| s.deinit();
    const public_shares = try allocator.alloc([33]u8, n);
    defer allocator.free(public_shares);
    for (public_shares, xs[0..n]) |*y, *x| y.* = common.toSec1(protocol.gTimes(x));
    for (out_shares, 0..) |*s, i| {
        const ps = try allocator.dupe([33]u8, public_shares);
        s.* = .{
            .allocator = allocator,
            .i = @intCast(i),
            .t = t,
            .shared_public_key = pk,
            .public_shares = ps,
            .x = xs[i],
            .chain_code = chain_code,
        };
        done += 1;
        s.validate() catch return error.InternalError;
    }
}

noinline fn generateKeySharesBody(
    self: TrustedDealer,
    allocator: Allocator,
    primes: []const aux_info.Primes,
    random: std.Random,
    out_shares: []CoreKeyShare,
    out_aux: []AuxInfo,
) Error!void {
    const n = self.n;
    if (primes.len != n or out_aux.len != n or out_shares.len != n) return error.InvalidInput;
    if (n < 2 or n > protocol.max_parties) return error.InvalidInput;
    // PregeneratedPrimes::try_from (sizes) + aux_info's p ≠ q, p̂ ≠ q̂ — before any draw
    for (primes) |*pr| {
        const sizes_ok = num.isSecretPrimeSize(&pr.p) and num.isSecretPrimeSize(&pr.q) and
            num.isSecretPrimeSize(&pr.hat_p) and num.isSecretPrimeSize(&pr.hat_q);
        const distinct = !pr.p.eql(&pr.q) and !pr.hat_p.eql(&pr.hat_q);
        if (!(sizes_ok and distinct)) return error.InvalidInput;
    }

    try generateCoreSharesBody(self, allocator, random, out_shares);
    errdefer for (out_shares) |*s| s.deinit();

    // generate_aux_data_with_primes (cggmp24/src/trusted_dealer.rs:192-246): N_i = p_i·q_i
    // and the ring-Pedersen parameters of every party, in party order
    const n_list = try allocator.alloc(Int, n);
    defer allocator.free(n_list);
    const ped = try allocator.alloc(protocol.PedersenParams, n);
    defer allocator.free(ped);
    for (primes, n_list, ped) |*pr, *nn, *pp| {
        nn.* = pr.p.mul(&pr.q);
        if (!num.inModulusRange(nn)) return error.InvalidInput;
        var rp: aux_info.RingPedersen = undefined;
        aux_info.RingPedersen.generate(&pr.hat_p, &pr.hat_q, random, &rp) catch return error.InvalidInput;
        defer rp.wipe();
        pp.* = rp.params;
    }

    var done: usize = 0;
    errdefer for (out_aux[0..done]) |*a| a.deinit();
    for (out_aux, primes) |*a, *pr| {
        // From the assignment on, `a.deinit()` (the errdefer above) owns both buffers: no
        // loop-level errdefer may free them too (a failing `validate` was a double free).
        const nd = try allocator.dupe(Int, n_list);
        const pd = allocator.dupe(protocol.PedersenParams, ped) catch |e| {
            allocator.free(nd);
            return e;
        };
        a.* = .{ .allocator = allocator, .p = pr.p, .q = pr.q, .n = nd, .pedersen = pd };
        done += 1;
        // DirtyAuxInfo::validate, as KeyShare::from_parts runs it
        a.validate() catch return error.InternalError;
    }
}

pub const ReconstructError = error{
    /// No key shares given (`NoKeyShares`).
    NoKeyShares,
    /// The shares disagree on `t`, the shared key or the public shares
    /// (`DifferentKeyShares`: not the same key or not the same generation).
    DifferentKeyShares,
    /// Fewer than `t` shares (`TooFewKeyShares`).
    TooFewKeyShares,
    /// A share index out of range or given twice (the crate's `Subset` / `Interpolation`).
    InvalidShareIndex,
    /// The interpolated key does not match the shared public key (`SkDoesntMatchPk`): some
    /// share's secret is inconsistent with its public part.
    SkDoesntMatchPk,
};

/// `reconstruct_secret_key` (`key-share/src/lib.rs:579-628`): the secret key, interpolated
/// at 0 from ALL the given shares (at least `t`, any order, distinct indices, all of one
/// key: same `t`, shared key and public shares — the chain code is not compared, as in the
/// crate), checked against the shared public key. KEY EXPORT: the result is the whole
/// signing key in one place (see the file doc). Constant time in the secrets (the share
/// indices and the verdicts are public). `out` is written only on success; the stack is
/// burned on return.
pub fn reconstructSecretKey(shares: []const *const CoreKeyShare, out: *[32]u8) ReconstructError!void {
    const r = reconstructBody(shares, out);
    burn.stack(stack_burn);
    return r;
}

noinline fn reconstructBody(shares: []const *const CoreKeyShare, out: *[32]u8) ReconstructError!void {
    if (shares.len == 0) return error.NoKeyShares;
    const first = shares[0];
    const t = first.t;
    for (shares[1..]) |s| {
        if (s.t != t or !std.mem.eql(u8, &s.shared_public_key, &first.shared_public_key) or
            s.public_shares.len != first.public_shares.len) return error.DifferentKeyShares;
        for (s.public_shares, first.public_shares) |*a, *b| {
            if (!std.mem.eql(u8, a, b)) return error.DifferentKeyShares;
        }
    }
    if (shares.len < t) return error.TooFewKeyShares;
    if (shares.len > protocol.max_parties) return error.InvalidShareIndex;
    var xs: [protocol.max_parties]Fq = undefined;
    for (shares, xs[0..shares.len]) |s, *x| {
        if (s.i >= first.public_shares.len) return error.InvalidShareIndex;
        x.* = protocol.scalarFromU64(@as(u64, s.i) + 1);
    }
    var sk = Fq.zero;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&sk));
    for (shares, 0..) |s, j| {
        const lambda = protocol.lagrangeAtZero(j, xs[0..shares.len]) orelse return error.InvalidShareIndex;
        var x = protocol.scalar(&s.x) catch return error.SkDoesntMatchPk;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        sk = sk.add(lambda.mul(x));
    }
    var b = sk.toBytes(.big);
    defer std.crypto.secureZero(u8, &b);
    const pk = protocol.point(&first.shared_public_key) catch return error.DifferentKeyShares;
    if (!common.pointEql(protocol.gTimes(&b), pk)) return error.SkDoesntMatchPk;
    out.* = b;
}
