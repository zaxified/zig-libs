// SPDX-License-Identifier: MIT

//! What the cggmp24 protocols (aux info, threshold keygen, signing) share: party
//! indices and blame, the reliable-broadcast echo hash, Lagrange coefficients, the
//! scalar ↔ signed-integer maps, Paillier decryption, the ring-Pedersen parameters
//! and the key share / aux info outputs.
//!
//! The protocols are caller-driven state machines: a party object with one function per
//! round that takes the round's received messages (a slice indexed by party, the own
//! slot ignored) and writes the messages to send. No I/O, no threads; allocation through
//! the caller's allocator.

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const num = @import("num.zig");
const params = @import("params.zig");
const hd = @import("hd.zig");
const Int = num.Int;
const Elem = num.Elem;
const Dm = num.Dm;
const Encoder = encode.Encoder;
const Sha256 = std.crypto.hash.sha2.Sha256;
pub const Secp256k1 = common.Secp256k1;
pub const Fq = common.Fq;

/// Party count bound of this layer: blame is a `u64` bitmask.
pub const max_parties: u16 = 64;

/// Parties a failed check blames (bit `j` = party `j`), as the crate's `collect_blame`
/// lists every failing party, not only the first.
pub const Blame = u64;

/// Party `j`'s bit; 0 (no party) for `j >= max_parties`.
pub fn bit(j: usize) Blame {
    return if (j < max_parties) @as(Blame, 1) << @intCast(j) else 0;
}

pub fn xorInto(acc: *[32]u8, b: *const [32]u8) void {
    for (acc, b) |*a, x| a.* ^= x;
}

/// `udigest::hash_iter::<Sha256>(items.map(|m| Echo { sid, <field>: m }))` — the reliable
/// broadcast check of every protocol (`echo_round` structs). `encodeItem` writes one
/// message's udigest encoding.
pub fn echoHash(
    sid: []const u8,
    comptime echo_tag: []const u8,
    comptime field: []const u8,
    ctx: anytype,
    n: usize,
    comptime encodeItem: fn (@TypeOf(ctx), usize, Encoder) void,
) [32]u8 {
    var h = Sha256.init(.{});
    const e = Encoder.hashing(&h);
    for (0..n) |j| {
        e.leaf("sid");
        e.executionId(sid);
        e.leaf(field);
        encodeItem(ctx, j, e);
        e.structEnd(2, echo_tag);
    }
    e.listEndTagged(n, "udigest.list");
    return h.finalResult();
}

// ── scalars ──────────────────────────────────────────────────────────────────────────

pub fn scalar(b: *const [32]u8) error{InvalidScalar}!Fq {
    return Fq.fromBytes(b.*, .big) catch error.InvalidScalar;
}

pub fn scalarFromU64(x: u64) Fq {
    var b: [32]u8 = @splat(0);
    std.mem.writeInt(u64, b[24..32], x, .big);
    return Fq.fromBytes(b, .big) catch unreachable;
}

/// `lagrange_coefficient_at_zero(j, xs)` (`generic-ec-zkp/src/polynomial.rs:369-385`):
/// `Π_{m≠j} x_m / Π_{m≠j} (x_m − x_j)`; null when two `xs` coincide or `j` is not an index
/// of `xs`. Public values.
pub fn lagrangeAtZero(j: usize, xs: []const Fq) ?Fq {
    if (j >= xs.len) return null;
    var nom = Fq.one;
    var den = Fq.one;
    for (xs, 0..) |x, m| {
        if (m == j) continue;
        nom = nom.mul(x);
        den = den.mul(x.sub(xs[j]));
    }
    if (den.isZero()) return null;
    const r = nom.mul(den.invert());
    if (r.isZero()) return null;
    return r;
}

/// `Π_{m≠j} (at − x_m) / (x_j − x_m)`: the Lagrange coefficient of `x_j` evaluated at
/// `at`; null when two `xs` coincide or `j` is not an index of `xs`. Public values.
pub fn lagrangeAt(at: Fq, j: usize, xs: []const Fq) ?Fq {
    if (j >= xs.len) return null;
    var nom = Fq.one;
    var den = Fq.one;
    for (xs, 0..) |x, m| {
        if (m == j) continue;
        nom = nom.mul(at.sub(x));
        den = den.mul(xs[j].sub(x));
    }
    if (den.isZero()) return null;
    return nom.mul(den.invert());
}

/// `Σ_j λ_j(at)·ys[j]` over the share points `xs`. Public values.
pub fn interpolate(ys: []const Secp256k1, xs: []const Fq, at: Fq) ?Secp256k1 {
    var acc = Secp256k1.identityElement;
    for (ys, 0..) |y, j| {
        const l = lagrangeAt(at, j, xs) orelse return null;
        acc = acc.add(common.mulPublic(y, &l.toBytes(.big)));
    }
    return acc;
}

/// The crate's `scalar_to_pm_bignumber` (`cggmp24/src/utils.rs:15-24`): the scalar as an
/// integer in `[−(q−1)/2, (q−1)/2]`. Constant time.
pub fn scalarToPm(s: *const [32]u8) Int {
    const x = Int.fromMagnitudeBE(false, s) catch unreachable;
    const q = Int.fromMagnitudeBE(false, &params.q_be) catch unreachable;
    const half = q.shr1(); // (q − 1)/2, q odd
    var neg = x.sub(&q);
    defer neg.wipe();
    return Int.select(half.lessThan(&x), &neg, &x);
}

/// The x coordinate of a non-identity point reduced mod q (`Point::x().to_scalar()`).
pub fn xScalar(p: Secp256k1) [32]u8 {
    const x = p.affineCoordinates().x.toBytes(.big);
    var wide: [64]u8 = @splat(0);
    wide[32..].* = x;
    return Secp256k1.scalar.reduce64(wide, .big);
}

pub fn point(b: *const [33]u8) error{InvalidPoint}!Secp256k1 {
    return common.pointFromSec1(b);
}

pub fn gTimes(s: *const [32]u8) Secp256k1 {
    return common.mulSecret(Secp256k1.basePoint, s);
}

// ── Paillier decryption ──────────────────────────────────────────────────────────────

/// A Paillier secret key from the primes `p`, `q` (the party's own aux info).
/// Decryption is `m = L(c^φ mod N²) · φ⁻¹ mod N`, the exact division `L(a) = (a−1)/N`
/// done as a multiplication by `N⁻¹ mod 2^3072` (exact because `a ≡ 1 mod N`), and the
/// result centred like fast-paillier's `decrypt` (`2m ≥ N → m − N`,
/// `fast-paillier/src/decryption_key.rs:75-97`). Constant time in `c`'s plaintext.
pub const PaillierSecret = struct {
    key: num.PaillierKey,
    phi: Int,
    mu: Elem,
    n_inv: Int,

    pub const Error = error{InvalidInput};

    pub fn init(p: *const Int, q: *const Int, out: *PaillierSecret) Error!void {
        var n = p.mul(q);
        common.declassify(&n);
        out.key = num.PaillierKey.fromInt(&n) catch return error.InvalidInput;
        const one = Int.fromU64(1);
        out.phi = p.sub(&one).mul(&q.sub(&one));
        const pe = num.reduce(&out.key.n, &out.phi);
        if (!out.key.n.inverse(&pe, &out.mu)) {
            out.wipe();
            return error.InvalidInput;
        }
        // N⁻¹ mod 2^8192 by Newton (public): x ← x·(2 − N·x), 3 → 6 → … ≥ 3072 bits.
        var x = n;
        const two = Int.fromU64(2);
        for (0..11) |_| x = x.mul(&two.sub(&n.mul(&x)));
        out.n_inv = x;
    }

    pub fn wipe(self: *PaillierSecret) void {
        self.phi.wipe();
        std.crypto.secureZero(u64, &self.mu);
    }

    /// Decrypts a PUBLIC ciphertext into `out` (a secret, `|out| ≤ N/2`).
    /// `error.InvalidInput` if `c ∉ Z*_{N²}` (fast-paillier's check).
    pub fn decrypt(self: *const PaillierSecret, c: *const Int, out: *Int) Error!void {
        if (!num.inMultGroup(&self.key.nn, c)) return error.InvalidInput;
        const ce = c.toElem() catch unreachable;
        var a = num.powSecret(&self.key.nn, &ce, &self.phi, params.modulus_bits_max) catch return error.InvalidInput;
        defer std.crypto.secureZero(u64, &a);
        var a1 = Int.fromElem(&a).sub(&Int.fromU64(1));
        defer a1.wipe();
        var l = a1.mul(&self.n_inv);
        defer l.wipe();
        for (l.v[params.modulus_bits_max / 64 ..]) |*w| w.* = 0;
        var le = l.toElem() catch unreachable;
        defer std.crypto.secureZero(u64, &le);
        var m = self.key.n.mul(&le, &self.mu);
        defer std.crypto.secureZero(u64, &m);
        var mi = Int.fromElem(&m);
        defer mi.wipe();
        var neg = mi.sub(&self.key.n_int);
        defer neg.wipe();
        const twice = mi.add(&mi);
        out.* = Int.select(!twice.lessThan(&self.key.n_int), &neg, &mi);
    }
};

// ── outputs ──────────────────────────────────────────────────────────────────────────

/// A party's ring-Pedersen parameters `(N̂, s, t)` (crate `PedersenParams`).
pub const PedersenParams = struct {
    hat_n: Int,
    s: Int,
    t: Int,

    pub fn aux(self: *const PedersenParams) common.ProveError!common.Aux {
        return common.Aux.init(&self.hat_n, &self.s, &self.t);
    }
};

/// The aux-info output (crate `AuxInfo`): the party's own Paillier primes `p`, `q`
/// (secret) and every party's `N_j` and ring-Pedersen parameters.
pub const AuxInfo = struct {
    allocator: std.mem.Allocator,
    p: Int,
    q: Int,
    n: []Int,
    pedersen: []PedersenParams,

    /// `DirtyAuxInfo::is_valid` (`cggmp24/src/key_share.rs:91-141`), plus `p ≠ q`: every
    /// `s_j`, `t_j` a unit of `Z*_{N̂_j}` and `≠ ±1`, `p` and `q` odd 1536-bit (constant
    /// time), every `N_j` and `N̂_j` odd 3071–3072-bit, `n.len == pedersen.len` in
    /// `2..max_parties`. Run by `signing.Signer.init`; callers loading an `AuxInfo` from
    /// storage can run it at load time. Cost: one gcd-class check per `s_j`, `t_j`.
    /// `N_i = p·q` needs the party index and is checked by `Signer.init`.
    pub fn validate(self: *const AuxInfo) error{InvalidAuxInfo}!void {
        const n = self.n.len;
        if (n != self.pedersen.len or n < 2 or n > max_parties) return error.InvalidAuxInfo;
        const pq_ok = num.isSecretPrimeSize(&self.p) and num.isSecretPrimeSize(&self.q) and !self.p.eql(&self.q);
        if (!pq_ok) return error.InvalidAuxInfo;
        const one = Int.fromU64(1);
        for (self.n, self.pedersen) |*nj, *pp| {
            if (!num.inModulusRange(nj)) return error.InvalidAuxInfo;
            const m = common.modulusDm(&pp.hat_n) orelse return error.InvalidAuxInfo;
            if (!num.inMultGroup(&m, &pp.s) or !num.inMultGroup(&m, &pp.t)) return error.InvalidAuxInfo;
            const minus_one = pp.hat_n.sub(&one);
            if (pp.s.eql(&one) or pp.t.eql(&one) or pp.s.eql(&minus_one) or pp.t.eql(&minus_one)) return error.InvalidAuxInfo;
        }
    }

    pub fn deinit(self: *AuxInfo) void {
        self.p.wipe();
        self.q.wipe();
        self.allocator.free(self.n);
        self.allocator.free(self.pedersen);
        self.* = undefined;
    }
};

/// The keygen output (crate `CoreKeyShare` with `vss_setup = {min_signers: t, I: 1..n}`).
pub const CoreKeyShare = struct {
    allocator: std.mem.Allocator,
    i: u16,
    t: u16,
    shared_public_key: [33]u8,
    public_shares: [][33]u8,
    /// The secret share `x_i` (`x_i·G = public_shares[i]`).
    x: [32]u8,
    /// The key's chain code (`DirtyKeyInfo::chain_code`), set when keygen ran with
    /// `KeygenOptions.hd_wallet = .on`; null: the key is not HD-capable. Public — with the
    /// shared public key it is the wallet's extended public key — but it is what links the
    /// derived keys to one wallet, so keep it as private as the addresses. Every keygen party
    /// knows it. BIP-32 caveat: chain code + public key give every child's additive shift, so
    /// anyone who also learns ONE full child private key (a leaked or reconstructed child key)
    /// recovers the parent private key (`parent = child − shift`).
    chain_code: ?hd.ChainCode = null,

    /// `extended_public_key()`: `(shared_public_key, chain_code)`, null without a chain code.
    pub fn extendedPublicKey(self: *const CoreKeyShare) ?hd.ExtendedPublicKey {
        const c = self.chain_code orelse return null;
        return .{ .public_key = self.shared_public_key, .chain_code = c };
    }

    /// `derive_child_public_key::<Slip10>(path)`: the extended public key at `path` (all
    /// indices non-hardened) — the key a signature with `SignOptions.derivation_path =
    /// path` verifies under. `error.HdDisabled` without a chain code (`HdError::DisabledHd`).
    pub fn deriveChildPublicKey(self: *const CoreKeyShare, path: []const u32) (hd.Error || error{HdDisabled})!hd.ExtendedPublicKey {
        const epub = self.extendedPublicKey() orelse return error.HdDisabled;
        return (try hd.deriveShift(&epub, path)).child;
    }

    /// `DirtyCoreKeyShare::is_valid` with `validate_vss_key_info`
    /// (`key-share/src/lib.rs:261-273, 313-370`, share points `x = 1..n`): `2 ≤ t ≤ n ≤
    /// max_parties`, `i < n`, every public share and the key a non-identity point, `x ≠ 0`
    /// with `x·G = X_i`, the key equal to the first `t` shares interpolated at 0 and the
    /// other `n − t` shares equal to the first `t` interpolated at their points. Run by
    /// `signing.Signer.init`. Cost: one secret scalar multiplication and `t·(n − t + 1)`
    /// public ones (n = 3, t = 2: 5) — small next to round 1's Paillier work.
    pub fn validate(self: *const CoreKeyShare) error{InvalidKeyShare}!void {
        const n = self.public_shares.len;
        const t: usize = self.t;
        if (n < 2 or n > max_parties or t < 2 or t > n or self.i >= n) return error.InvalidKeyShare;
        var ys: [max_parties]Secp256k1 = undefined;
        for (self.public_shares, ys[0..n]) |*b, *y| {
            y.* = point(b) catch return error.InvalidKeyShare;
            if (common.isIdentity(y.*)) return error.InvalidKeyShare;
        }
        const pk = point(&self.shared_public_key) catch return error.InvalidKeyShare;
        if (common.isIdentity(pk)) return error.InvalidKeyShare;
        var x = scalar(&self.x) catch return error.InvalidKeyShare;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
        // NonZero<SecretScalar>: the verdict, not the value, is public
        if (x.isZero()) return error.InvalidKeyShare;
        if (!common.pointEql(gTimes(&self.x), ys[self.i])) return error.InvalidKeyShare;
        var xs: [max_parties]Fq = undefined;
        for (xs[0..t], 0..) |*xk, k| xk.* = scalarFromU64(k + 1);
        const at0 = interpolate(ys[0..t], xs[0..t], Fq.zero) orelse return error.InvalidKeyShare;
        if (!common.pointEql(at0, pk)) return error.InvalidKeyShare;
        for (t..n) |m| {
            const ym = interpolate(ys[0..t], xs[0..t], scalarFromU64(m + 1)) orelse return error.InvalidKeyShare;
            if (!common.pointEql(ym, ys[m])) return error.InvalidKeyShare;
        }
    }

    pub fn deinit(self: *CoreKeyShare) void {
        std.crypto.secureZero(u8, &self.x);
        self.allocator.free(self.public_shares);
        self.* = undefined;
    }
};

const testing = std.testing;

test "Lagrange at zero interpolates a line" {
    // f(x) = 5 + 3x at x = 1, 3 → f(0) = 5
    const xs = [_]Fq{ scalarFromU64(1), scalarFromU64(3) };
    const ys = [_]Fq{ scalarFromU64(8), scalarFromU64(14) };
    const l0 = lagrangeAtZero(0, &xs).?;
    const l1 = lagrangeAtZero(1, &xs).?;
    try testing.expect(l0.mul(ys[0]).add(l1.mul(ys[1])).equivalent(scalarFromU64(5)));
    try testing.expect(lagrangeAtZero(0, &.{ xs[0], xs[0] }) == null);
}

test "scalarToPm centres around zero" {
    var minus_one = params.q_be;
    minus_one[31] -= 1;
    try testing.expect(scalarToPm(&minus_one).eql(&(try Int.fromHex("-1"))));
    var five: [32]u8 = @splat(0);
    five[31] = 5;
    try testing.expect(scalarToPm(&five).eql(&Int.fromU64(5)));
}
