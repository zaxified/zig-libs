// SPDX-License-Identifier: MIT

//! HD wallets as cggmp24 0.7.0 with its `hd-wallet` feature derives them on secp256k1.
//!
//! The crate's `suite::Secp256k1` picks `hd_wallet::Slip10` (hd-wallet 0.7.1,
//! `src/slip10.rs`) as its derivation scheme. On secp256k1 its non-hardened step is BIP-32
//! CKDpub:
//!
//! ```text
//! I   = HMAC-SHA512(key = c_par, data = ser_P(K_par) ‖ ser32(i))       i < 2^31
//! I_L = I[0..32] as a scalar (must be < q), K_child = K_par + I_L·G, c_child = I[32..64]
//! ```
//!
//! The two cases BIP-32 resolves by skipping to index i + 1 (I_L ≥ q, or K_child the
//! identity; probability below 2^-127) are retried SLIP-10 style instead, as the crate does:
//! `I = HMAC-SHA512(c_par, 0x01 ‖ I_R ‖ ser32(i))`.
//!
//! A threshold key has no single secret key, so only non-hardened (public) derivation
//! exists. Signing with a path adds the additive shift `Σ I_L` of the path's steps to the
//! key (`signing.rs:746-758`). The shift is public; so is everything in this file.

const std = @import("std");
const common = @import("common.zig");
const Secp256k1 = common.Secp256k1;
const Fq = common.Fq;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;

/// `hd_wallet::ChainCode`.
pub const ChainCode = [32]u8;

/// The first hardened index (`hd_wallet::H`); a path may only hold indices below it.
pub const hardened: u32 = 1 << 31;

/// `hd_wallet::ExtendedPublicKey`: a public key (compressed SEC1) and its chain code.
pub const ExtendedPublicKey = struct {
    public_key: [33]u8,
    chain_code: ChainCode,
};

/// `hd_wallet::DerivedShift` over a whole path: the additive shift (a scalar, big
/// endian) and the child's extended public key, `child.public_key = parent + shift·G`.
pub const DerivedShift = struct {
    shift: [32]u8,
    child: ExtendedPublicKey,
};

pub const Error = error{
    /// An index ≥ 2^31 (hardened) in the path: the crate's `HdError::InvalidPath`.
    InvalidDerivationPath,
    /// The parent public key is not a valid non-identity point.
    InvalidPublicKey,
};

/// One non-hardened step (`Slip10::derive_public_shift`,
/// `slip10.rs` `derive_public_shift_for_any_curve` + `calculate_shift_for_any_curve`).
pub fn derivePublicShift(parent: *const ExtendedPublicKey, index: u32) Error!DerivedShift {
    if (index >= hardened) return error.InvalidDerivationPath;
    const p = common.pointFromSec1(&parent.public_key) catch return error.InvalidPublicKey;
    if (common.isIdentity(p)) return error.InvalidPublicKey;
    var ib: [4]u8 = undefined;
    std.mem.writeInt(u32, &ib, index, .big);
    var i: [HmacSha512.mac_length]u8 = undefined;
    var h = HmacSha512.init(&parent.chain_code);
    h.update(&parent.public_key);
    h.update(&ib);
    h.final(&i);
    return fromHmac(p, &parent.chain_code, &ib, i);
}

/// The step from the first `I` on: accept `I_L` if it is canonical and the child is not
/// the identity, else retry SLIP-10 style. Split out so a test can hand it an `I` that
/// takes the retry branch (probability below 2^-127 from a real HMAC).
fn fromHmac(p: Secp256k1, chain_code: *const ChainCode, ib: *const [4]u8, first: [HmacSha512.mac_length]u8) DerivedShift {
    var i = first;
    while (true) {
        const il = i[0..32].*;
        const ir = i[32..64].*;
        // `Scalar::from_be_bytes`: canonical only (I_L < q); zero is a valid shift
        if (Fq.fromBytes(il, .big)) |_| {
            const child = p.add(common.mulPublic(Secp256k1.basePoint, &il));
            if (!common.isIdentity(child)) {
                return .{ .shift = il, .child = .{ .public_key = common.toSec1(child), .chain_code = ir } };
            }
        } else |_| {}
        var h2 = HmacSha512.init(chain_code);
        h2.update(&.{0x01});
        h2.update(&ir);
        h2.update(ib);
        h2.final(&i);
    }
}

/// Derives along `path` from `parent` (the crate's `derive_additive_shift`,
/// `signing.rs:1580-1599`, and `derive_child_public_key`): the sum of the step shifts and
/// the last child. An empty path gives shift 0 and `parent` itself. Cost: one HMAC-SHA512
/// and one point multiplication per index; the length of `path` has no limit here, so a
/// caller that takes it from somebody else sets one (BIP-32 itself stops at depth 255).
pub fn deriveShift(parent: *const ExtendedPublicKey, path: []const u32) Error!DerivedShift {
    const p = common.pointFromSec1(&parent.public_key) catch return error.InvalidPublicKey;
    if (common.isIdentity(p)) return error.InvalidPublicKey;
    var cur = parent.*;
    var total = Fq.zero;
    for (path) |index| {
        const d = try derivePublicShift(&cur, index);
        total = total.add(Fq.fromBytes(d.shift, .big) catch unreachable);
        cur = d.child;
    }
    return .{ .shift = total.toBytes(.big), .child = cur };
}

// ── tests: SLIP-10 test vector 1 for secp256k1 (= BIP-32 test vector 1) ───────────────
// The values are those of `hd-wallet/tests/slip10_test_vector.rs` (SLIP-0010 § Test
// vectors). Only the non-hardened steps can be checked from public data.

const testing = std.testing;

fn hexTo(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn xpub(pk: []const u8, cc: []const u8) ExtendedPublicKey {
    return .{ .public_key = hexTo(33, pk), .chain_code = hexTo(32, cc) };
}

test "hd: SLIP-10 / BIP-32 test vector 1, non-hardened steps" {
    // m/0H → m/0H/1
    const m0h = xpub("035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56", "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141");
    const m0h1 = xpub("03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c", "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19");
    const d1 = try deriveShift(&m0h, &.{1});
    try testing.expectEqualSlices(u8, &m0h1.public_key, &d1.child.public_key);
    try testing.expectEqualSlices(u8, &m0h1.chain_code, &d1.child.chain_code);
    // shift = sk(m/0H/1) − sk(m/0H)
    const sk0 = try Fq.fromBytes(hexTo(32, "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"), .big);
    const sk1 = try Fq.fromBytes(hexTo(32, "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"), .big);
    try testing.expectEqualSlices(u8, &sk1.sub(sk0).toBytes(.big), &d1.shift);

    // m/0H/1/2H → m/0H/1/2H/2 → m/0H/1/2H/2/1000000000 (depth 2 from one parent)
    const m0h12h = xpub("0357bfe1e341d01c69fe5654309956cbea516822fba8a601743a012a7896ee8dc2", "04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f");
    const mid = xpub("02e8445082a72f29b75ca48748a914df60622a609cacfce8ed0e35804560741d29", "cfb71883f01676f587d023cc53a35bc7f88f724b1f8c2892ac1275ac822a3edd");
    const leaf = xpub("022a471424da5e657499d1ff51cb43c47481a03b1e77f951fe64cec9f5a48f7011", "c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e");
    const s1 = try derivePublicShift(&m0h12h, 2);
    try testing.expectEqualSlices(u8, &mid.public_key, &s1.child.public_key);
    try testing.expectEqualSlices(u8, &mid.chain_code, &s1.child.chain_code);
    const d2 = try deriveShift(&m0h12h, &.{ 2, 1000000000 });
    try testing.expectEqualSlices(u8, &leaf.public_key, &d2.child.public_key);
    try testing.expectEqualSlices(u8, &leaf.chain_code, &d2.child.chain_code);
    const skp = try Fq.fromBytes(hexTo(32, "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca"), .big);
    const skl = try Fq.fromBytes(hexTo(32, "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8"), .big);
    try testing.expectEqualSlices(u8, &skl.sub(skp).toBytes(.big), &d2.shift);
    // child = parent + shift·G
    const want = (try common.pointFromSec1(&m0h12h.public_key)).add(common.mulPublic(Secp256k1.basePoint, &d2.shift));
    try testing.expectEqualSlices(u8, &leaf.public_key, &common.toSec1(want));
}

test "hd: hardened indices and bad parents are refused; the empty path is the parent" {
    const m0h = xpub("035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56", "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141");
    try testing.expectError(error.InvalidDerivationPath, deriveShift(&m0h, &.{hardened}));
    try testing.expectError(error.InvalidDerivationPath, deriveShift(&m0h, &.{ 1, std.math.maxInt(u32) }));
    _ = try deriveShift(&m0h, &.{hardened - 1});
    const e = try deriveShift(&m0h, &.{});
    try testing.expectEqualSlices(u8, &m0h.public_key, &e.child.public_key);
    try testing.expect(std.mem.allEqual(u8, &e.shift, 0));
    var bad = m0h;
    bad.public_key = @splat(0);
    try testing.expectError(error.InvalidPublicKey, deriveShift(&bad, &.{1}));
    try testing.expectError(error.InvalidPublicKey, deriveShift(&bad, &.{}));
    bad.public_key[0] = 5;
    try testing.expectError(error.InvalidPublicKey, deriveShift(&bad, &.{1}));
}

// The retry branch, reached through `fromHmac` with a chosen first `I` (a real HMAC
// lands there with probability below 2^-127). Expected values are computed here from
// the SLIP-10 rule itself: I' = HMAC-SHA512(c_par, 0x01 ‖ I_R ‖ ser32(i)),
// child = K_par + I'_L·G, chain = I'_R — with K_par = G (secret key 1), so the child
// is (1 + I'_L)·G by std's own base-point multiplication.
fn expectRetry(first: [64]u8) !void {
    const c_par: ChainCode = @splat(0x5a);
    var ib: [4]u8 = undefined;
    std.mem.writeInt(u32, &ib, 7, .big);
    const got = fromHmac(Secp256k1.basePoint, &c_par, &ib, first);

    var want_i: [64]u8 = undefined;
    var h = HmacSha512.init(&c_par);
    h.update(&.{0x01});
    h.update(first[32..64]);
    h.update(&ib);
    h.final(&want_i);
    const il = try Fq.fromBytes(want_i[0..32].*, .big); // canonical for these inputs
    var one_be: [32]u8 = @splat(0);
    one_be[31] = 1;
    const sk = (try Fq.fromBytes(one_be, .big)).add(il);
    const child = try Secp256k1.basePoint.mul(sk.toBytes(.big), .big);
    try testing.expectEqualSlices(u8, want_i[0..32], &got.shift);
    try testing.expectEqualSlices(u8, want_i[32..64], &got.child.chain_code);
    try testing.expectEqualSlices(u8, &child.toCompressedSec1(), &got.child.public_key);
}

test "hd: I_L >= q and an identity child take the SLIP-10 retry" {
    const q_be = hexTo(32, "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    var first: [64]u8 = undefined;
    // I_L = q: not canonical.
    first[0..32].* = q_be;
    first[32..64].* = @splat(0x11);
    try expectRetry(first);
    // I_L = 2^256 - 1: not canonical either.
    first[0..32].* = @splat(0xff);
    first[32..64].* = @splat(0x22);
    try expectRetry(first);
    // I_L = q - 1 on K_par = G: the child G + (q-1)·G is the identity.
    var qm1 = q_be;
    qm1[31] -= 1;
    first[0..32].* = qm1;
    first[32..64].* = @splat(0x33);
    try expectRetry(first);
}

test "hd: I_L = 0 is a valid shift (no retry): the child is the parent" {
    const c_par: ChainCode = @splat(0x5a);
    var ib: [4]u8 = undefined;
    std.mem.writeInt(u32, &ib, 7, .big);
    var first: [64]u8 = @splat(0);
    first[32..64].* = @splat(0x44);
    const got = fromHmac(Secp256k1.basePoint, &c_par, &ib, first);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &got.shift);
    try testing.expectEqualSlices(u8, first[32..64], &got.child.chain_code);
    try testing.expectEqualSlices(u8, &Secp256k1.basePoint.toCompressedSec1(), &got.child.public_key);
}
