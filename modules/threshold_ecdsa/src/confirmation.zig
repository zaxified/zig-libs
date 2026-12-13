// SPDX-License-Identifier: MIT

//! The confirmation that ends a `refresh.Party` or `reshare.Party` run, and the one check of
//! a set of them. **OUR OWN ADDITION**: neither cggmp24 crate has such a round; no message of
//! the crates' own rounds changes.
//!
//! ```text
//! digest = H(what the run agreed on: session, old key, new public shares, …)  (the caller's)
//! R = r·G                                                    r fresh, uniform, non-zero
//! e = SHA-512(tag ‖ digest ‖ n ‖ j ‖ X*_j ‖ R) mod q         n, j as u16 big-endian
//! z = r + e·x*_j
//! confirmation = digest ‖ R ‖ z;   verify: z·G = R + e·X*_j and the digest is the own one
//! ```
//!
//! **Why a proof and not the digest alone.** The digest is a hash of public values, so anyone
//! who followed the run can write down "party j confirms". The proof of knowledge of x*_j
//! (a Schnorr proof bound to the digest, `n` and `j`) makes the statement party j's own:
//!
//! * it can be FORWARDED: a party that reached `.done` hands the set on, and the one that got a
//!   bent or no confirmation from party j checks it itself, without trusting the forwarder;
//! * party j cannot confirm a share it does not hold.
//!
//! It is not a signature on a channel: everything in it is public, anyone may replay it, and
//! the replay says only what is true (party j held its new share of THIS run). A confirmation
//! of another run has another digest.
//!
//! **Domain separation.** The tag belongs to this proof alone and the challenge is SHA-512 over
//! a fixed layout. Keygen's and the refresh's Schnorr proofs (`pi_sch.zig`,
//! `share_refresh.zig`) take theirs from SHA-256 over the crate's tagged encoding, so neither
//! verifies as the other.

const std = @import("std");
const burn = @import("burn.zig");
const common = @import("common.zig");
const protocol = @import("protocol.zig");
const Secp256k1 = common.Secp256k1;
const Fq = common.Fq;

pub const tag = "zig-libs threshold_ecdsa confirmation v1";

/// Party j's statement, broadcast to every party of the run: "I hold my new share of the run
/// with this digest". Public.
pub const Confirmation = struct {
    digest: [32]u8,
    /// `R = r·G`, compressed SEC1.
    r: [33]u8,
    /// `z = r + e·x*_j`, big-endian.
    z: [32]u8,
};

pub const CheckError = error{
    /// A confirmation that is present is not party j's for this run: another digest, or a
    /// proof that does not verify.
    ConfirmationMismatch,
    /// Some party's confirmation has not arrived (and none that did is wrong).
    ConfirmationMissing,
    /// Lists of different lengths, `own` out of range, a committee outside 2..max_parties.
    InvalidInput,
};

fn challenge(digest: *const [32]u8, n: u16, j: u16, x: *const [33]u8, r: *const [33]u8) [32]u8 {
    var h = std.crypto.hash.sha2.Sha512.init(.{});
    h.update(tag);
    h.update(digest);
    var b: [4]u8 = undefined;
    std.mem.writeInt(u16, b[0..2], n, .big);
    std.mem.writeInt(u16, b[2..4], j, .big);
    h.update(&b);
    h.update(x);
    h.update(r);
    return Fq.fromBytes64(h.finalResult(), .big).toBytes(.big);
}

/// Party j's confirmation of `digest` with its new share `x` (canonical, non-zero; `big_x` =
/// `x·G`, party j's entry of the new public-share table of `n` entries). The nonce is drawn
/// from `random` (a CSPRNG) for this call and wiped. Resend the returned value; a second call
/// is another proof of the same statement, with another nonce.
pub fn make(digest: *const [32]u8, n: u16, j: u16, x: *const [32]u8, big_x: *const [33]u8, random: std.Random, out: *Confirmation) error{InvalidInput}!void {
    const r = makeBody(digest, n, j, x, big_x, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn makeBody(digest: *const [32]u8, n: u16, j: u16, x: *const [32]u8, big_x: *const [33]u8, random: std.Random, out: *Confirmation) error{InvalidInput}!void {
    var xs = common.scalarFromBytes(x) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&xs));
    var nonce = common.sampleScalar(random);
    defer std.crypto.secureZero(u8, &nonce);
    var k = common.scalarFromBytes(&nonce) catch unreachable; // sampled below q
    defer std.crypto.secureZero(u8, std.mem.asBytes(&k));
    out.digest = digest.*;
    out.r = common.toSec1(common.mulSecret(Secp256k1.basePoint, &nonce));
    common.declassify(&out.r);
    const e = common.scalarFromBytes(&challenge(digest, n, j, big_x, &out.r)) catch unreachable; // reduced
    out.z = k.add(e.mul(xs)).toBytes(.big);
}

/// Whether `c` is party j's confirmation of `digest` (`big_x`: entry j of the new table of `n`
/// public shares). Public values.
pub fn verify(digest: *const [32]u8, n: u16, j: u16, big_x: *const [33]u8, c: *const Confirmation) bool {
    if (!std.mem.eql(u8, &c.digest, digest)) return false;
    const x = common.pointFromSec1(big_x) catch return false;
    if (common.isIdentity(x)) return false;
    const r = common.pointFromSec1(&c.r) catch return false;
    _ = common.scalarFromBytes(&c.z) catch return false;
    const e = challenge(digest, n, j, big_x, &c.r);
    const want = r.add(common.mulPublic(x, &e));
    return common.pointEql(common.mulPublic(Secp256k1.basePoint, &c.z), want);
}

/// The verdict on a run: every party's confirmation of `digest` against the new public-share
/// table. `refresh.Party.confirm` and `reshare.Party.confirm` are this call plus the stage, so
/// a process that restarted reaches the same verdict from what it persisted (its own
/// confirmation holds the digest, its new key share the table).
///
/// `confirmations[j]` is party j's (`public_shares.len` slots, null: not arrived); slot `own`
/// is ignored (null for a process that has no seat). On `ConfirmationMismatch` and
/// `ConfirmationMissing` `blame` names the slots at fault (bit j = party j); it is 0 on
/// success, and untouched on `InvalidInput`. Nothing here is final and nothing is secret.
pub fn check(digest: *const [32]u8, public_shares: []const [33]u8, own: ?u16, confirmations: []const ?Confirmation, blame: *protocol.Blame) CheckError!void {
    const n = public_shares.len;
    if (n < 2 or n > protocol.max_parties or confirmations.len != n) return error.InvalidInput;
    if (own) |i| if (i >= n) return error.InvalidInput;
    var bent: protocol.Blame = 0;
    var missing: protocol.Blame = 0;
    for (confirmations, public_shares, 0..) |*c, *x, j| {
        if (own != null and j == own.?) continue;
        if (c.*) |*present| {
            if (!verify(digest, @intCast(n), @intCast(j), x, present)) bent |= protocol.bit(j);
        } else missing |= protocol.bit(j);
    }
    blame.* = if (bent != 0) bent else missing;
    if (bent != 0) return error.ConfirmationMismatch;
    if (missing != 0) return error.ConfirmationMissing;
}

// ── tests ────────────────────────────────────────────────────────────────────────────

const testing = std.testing;

const Fixture = struct {
    x: [3][32]u8,
    table: [3][33]u8,
    digest: [32]u8 = @splat(0x5c),
    all: [3]?Confirmation,

    fn init() !Fixture {
        var f: Fixture = .{ .x = undefined, .table = undefined, .all = undefined };
        var prng = std.Random.DefaultPrng.init(0xc0_4f);
        for (&f.x, &f.table, &f.all, 0..) |*x, *p, *c, j| {
            x.* = common.sampleScalar(prng.random());
            p.* = common.toSec1(common.mulSecret(Secp256k1.basePoint, x));
            var out: Confirmation = undefined;
            try make(&f.digest, 3, @intCast(j), x, p, prng.random(), &out);
            c.* = out;
        }
        return f;
    }
};

test "confirmation: an independent computation of the challenge and of the equation" {
    var f = try Fixture.init();
    const c = f.all[2].?;
    // the documented preimage, written out
    var msg: [tag.len + 32 + 4 + 33 + 33]u8 = undefined;
    @memcpy(msg[0..tag.len], "zig-libs threshold_ecdsa confirmation v1");
    @memset(msg[tag.len..][0..32], 0x5c);
    msg[tag.len + 32 ..][0..4].* = .{ 0, 3, 0, 2 };
    msg[tag.len + 36 ..][0..33].* = f.table[2];
    msg[tag.len + 69 ..][0..33].* = c.r;
    var h: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&msg, &h, .{});
    const q: u512 = std.mem.readInt(u256, &@import("params.zig").q_be, .big);
    const e: u512 = std.mem.readInt(u512, &h, .big) % q;
    const x: u512 = std.mem.readInt(u256, &f.x[2], .big);
    const z: u512 = std.mem.readInt(u256, &c.z, .big);
    // z = r + e·x mod q: the nonce recovered from it is the discrete logarithm of R
    const nonce: u256 = @intCast((z + q - (e * x) % q) % q);
    var nb: [32]u8 = undefined;
    std.mem.writeInt(u256, &nb, nonce, .big);
    try testing.expectEqualSlices(u8, &c.r, &common.toSec1(common.mulPublic(Secp256k1.basePoint, &nb)));
    try testing.expect(verify(&f.digest, 3, 2, &f.table[2], &c));
}

test "confirmation: every bound value counts; the proof is another kind than keygen's" {
    var f = try Fixture.init();
    const c = f.all[1].?;
    try testing.expect(verify(&f.digest, 3, 1, &f.table[1], &c));
    try testing.expect(!verify(&f.digest, 4, 1, &f.table[1], &c)); // another n
    try testing.expect(!verify(&f.digest, 3, 2, &f.table[1], &c)); // another sender
    try testing.expect(!verify(&f.digest, 3, 1, &f.table[2], &c)); // another share
    const other: [32]u8 = @splat(0x5d);
    try testing.expect(!verify(&other, 3, 1, &f.table[1], &c)); // another run
    var relabelled = c; // the same proof under the other run's digest
    relabelled.digest = other;
    try testing.expect(!verify(&other, 3, 1, &f.table[1], &relabelled));
    var bent = c; // a good proof beside another run's digest
    bent.digest = other;
    try testing.expect(!verify(&f.digest, 3, 1, &f.table[1], &bent));
    bent = c;
    bent.z[31] ^= 1;
    try testing.expect(!verify(&f.digest, 3, 1, &f.table[1], &bent));
    bent = c;
    bent.z = @splat(0xff); // not canonical
    try testing.expect(!verify(&f.digest, 3, 1, &f.table[1], &bent));
    bent = c;
    bent.r = @splat(0xff); // not a point
    try testing.expect(!verify(&f.digest, 3, 1, &f.table[1], &bent));
    // an identity share with z = r would verify for everyone
    var trivial: Confirmation = .{ .digest = f.digest, .r = undefined, .z = f.x[0] };
    trivial.r = f.table[0];
    try testing.expect(!verify(&f.digest, 3, 1, &common.identity_sec1, &trivial));

    // neither proof passes for the other, whatever the session id holds
    const pi_sch = @import("pi_sch.zig");
    const st: pi_sch.Statement = .{ .sid = tag, .prover = 1, .rid = &f.digest, .x = f.table[1] };
    try testing.expect(!pi_sch.verify(&st, &.{ .a = c.r, .z = c.z }));
    var prng = std.Random.DefaultPrng.init(1);
    var p: pi_sch.Proof = undefined;
    try pi_sch.prove(&st, &.{ .x = f.x[1] }, prng.random(), &p);
    try testing.expect(pi_sch.verify(&st, &p));
    try testing.expect(!verify(&f.digest, 3, 1, &f.table[1], &.{ .digest = f.digest, .r = p.a, .z = p.z }));
}

test "confirmation: each call draws a fresh nonce; a non-canonical share is refused" {
    var f = try Fixture.init();
    var prng = std.Random.DefaultPrng.init(2);
    var a: Confirmation = undefined;
    var b: Confirmation = undefined;
    try make(&f.digest, 3, 0, &f.x[0], &f.table[0], prng.random(), &a);
    try make(&f.digest, 3, 0, &f.x[0], &f.table[0], prng.random(), &b);
    try testing.expect(!std.mem.eql(u8, &a.r, &b.r));
    try testing.expect(verify(&f.digest, 3, 0, &f.table[0], &a) and verify(&f.digest, 3, 0, &f.table[0], &b));
    const big: [32]u8 = @splat(0xff);
    try testing.expectError(error.InvalidInput, make(&f.digest, 3, 0, &big, &f.table[0], prng.random(), &a));
}

test "confirmation: check names the bent before the missing, skips the own slot, refuses wrong lengths" {
    var f = try Fixture.init();
    var blame: protocol.Blame = 0xff;
    try check(&f.digest, &f.table, 0, &f.all, &blame);
    try testing.expectEqual(@as(protocol.Blame, 0), blame);
    try check(&f.digest, &f.table, null, &f.all, &blame);
    var c = f.all;
    c[0] = null;
    try check(&f.digest, &f.table, 0, &c, &blame); // the own slot
    try testing.expectError(error.ConfirmationMissing, check(&f.digest, &f.table, null, &c, &blame));
    try testing.expectEqual(protocol.bit(0), blame);
    c[2] = f.all[1]; // party 1's confirmation in party 2's slot
    try testing.expectError(error.ConfirmationMismatch, check(&f.digest, &f.table, null, &c, &blame));
    try testing.expectEqual(protocol.bit(2), blame);
    blame = 0xff;
    try testing.expectError(error.InvalidInput, check(&f.digest, &f.table, 0, f.all[0..2], &blame));
    try testing.expectError(error.InvalidInput, check(&f.digest, &f.table, 3, &f.all, &blame));
    try testing.expectError(error.InvalidInput, check(&f.digest, f.table[0..1], null, f.all[0..1], &blame));
    try testing.expectEqual(@as(protocol.Blame, 0xff), blame);
}
