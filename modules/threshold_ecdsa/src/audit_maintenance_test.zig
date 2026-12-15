// SPDX-License-Identifier: MIT

//! Tests that the delta mutation audit of 2026-12-15 asked for (the confirmation round, the
//! resharing session binding): each names the mutant ids it kills. Expected values come from
//! the documented layouts written out here, from the spec's committee bounds, or from
//! corrupting ONE field of a value; never from what the code returns under a mutant.
//!
//! Ids without a test (see the verdict table in the SPEC): `confirmation.verify` 16 (the
//! canonical-`z` check: a non-canonical twin `z + q` of a valid proof exists only for
//! `z < 2^256 - q` ~ 2^129, a grind of 2^-127 per proof, so no input reaches it).

const std = @import("std");
const protocol = @import("protocol.zig");
const confirmation = @import("confirmation.zig");
const feldman = @import("reshare_feldman.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const testing = std.testing;

fn be16(h: *Sha256, x: u16) void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, x, .big);
    h.update(&b);
}

fn be64(h: *Sha256, x: u64) void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, x, .big);
    h.update(&b);
}

/// The layout of `feldman.paramsDigest` (label `... params v2`, lengths as u64 as the SPEC
/// says), written out field by field: `t`, the old table (length first), the key, the
/// chain code behind a presence octet, the dealers (length first), `t'`, `n'`.
fn preimageDigest(p: *const feldman.Params) [32]u8 {
    var h = Sha256.init(.{});
    h.update("zig-libs dkg ecdsa_reshare params v2");
    be16(&h, p.old_t);
    be64(&h, p.old_public_shares.len);
    for (p.old_public_shares) |*x| h.update(x);
    h.update(&p.shared_public_key);
    if (p.chain_code) |*c| {
        h.update(&[_]u8{1});
        h.update(c);
    } else h.update(&[_]u8{0});
    be64(&h, p.dealers.len);
    for (p.dealers) |d| be16(&h, d);
    be16(&h, p.new_t);
    be16(&h, p.new_n);
    return h.finalResult();
}

test "reshare feldman paramsDigest: the documented layout, and every parameter counts (delta ids 76-87)" {
    // `paramsDigest` is total: the values need not be points
    var table: [3][33]u8 = undefined;
    for (&table, 0..) |*x, i| for (x, 0..) |*b, k| {
        b.* = @truncate(i * 40 + k);
    };
    var key: [33]u8 = undefined;
    for (&key, 0..) |*b, k| b.* = @truncate(0x90 + k);
    const dealers = [_]u16{ 0, 2 };
    var p: feldman.Params = .{
        .old_t = 2,
        .old_public_shares = &table,
        .shared_public_key = key,
        .chain_code = @as([32]u8, @splat(0x5a)),
        .dealers = &dealers,
        .new_t = 3,
        .new_n = 4,
    };
    const base = feldman.paramsDigest(&p);
    try testing.expectEqualSlices(u8, &preimageDigest(&p), &base);
    var no_cc = p;
    no_cc.chain_code = null;
    try testing.expectEqualSlices(u8, &preimageDigest(&no_cc), &feldman.paramsDigest(&no_cc));

    // one parameter at a time
    var q = p;
    q.old_t = 3;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    var t2 = table;
    t2[1][7] ^= 1;
    q = p;
    q.old_public_shares = &t2;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    q = p;
    q.old_public_shares = table[0..2];
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    q = p;
    q.shared_public_key[32] ^= 1;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    q = p;
    q.chain_code.?[31] ^= 1;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&no_cc)));
    const d2 = [_]u16{ 0, 1 };
    q = p;
    q.dealers = &d2;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    q = p;
    q.dealers = dealers[0..1];
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    q = p;
    q.new_t = 2;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
    q = p;
    q.new_n = 5;
    try testing.expect(!std.mem.eql(u8, &base, &feldman.paramsDigest(&q)));
}

test "confirmation.check: the committee is 2..max_parties; a full committee with nothing in is all-missing (delta id 21)" {
    var table: [protocol.max_parties + 1][33]u8 = undefined;
    for (&table) |*x| x.* = @splat(2);
    var none: [protocol.max_parties + 1]?confirmation.Confirmation = @splat(null);
    const digest: [32]u8 = @splat(1);
    var blame: protocol.Blame = 0x1234;
    // one party more than the protocols allow
    try testing.expectError(error.InvalidInput, confirmation.check(&digest, &table, null, &none, &blame));
    try testing.expectEqual(@as(protocol.Blame, 0x1234), blame); // untouched on InvalidInput
    // the largest committee is fine: nobody confirmed, so every slot is named
    var all: protocol.Blame = 0;
    for (0..protocol.max_parties) |j| all |= protocol.bit(j);
    try testing.expectError(error.ConfirmationMissing, confirmation.check(&digest, table[0..protocol.max_parties], null, none[0..protocol.max_parties], &blame));
    try testing.expectEqual(all, blame);
}
