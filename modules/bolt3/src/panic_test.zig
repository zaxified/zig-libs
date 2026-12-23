// SPDX-License-Identifier: MIT
//! No-panic sweep 2026-12-22: peer-supplied amounts and a `CommitmentParams` that does not belong to the
//! `Commitment` must not reach an integer overflow or an out-of-range index. Each test fails (a crash) on the
//! code as it was before the fix.

const std = @import("std");
const testing = std.testing;
const c = @import("commitment.zig");

const key: [33]u8 = @splat(2);
const keys: c.Keys = .{
    .revocation_pubkey = key,
    .local_delayed_pubkey = key,
    .local_htlc_pubkey = key,
    .remote_htlc_pubkey = key,
    .remote_pubkey = key,
    .local_funding_pubkey = key,
    .remote_funding_pubkey = key,
};

fn params(htlcs: []const c.Htlc, format: c.Format) c.CommitmentParams {
    return .{
        .funding_txid = @splat(1),
        .funding_output_index = 0,
        .funding_amount_sat = 10_000_000,
        .commitment_number = 1,
        .opener_payment_basepoint = key,
        .accepter_payment_basepoint = key,
        .to_local_msat = 1_000_000_000,
        .to_remote_msat = 1_000_000_000,
        .local_is_funder = true,
        .dust_limit_satoshis = 546,
        .feerate_per_kw = 1000,
        .to_self_delay = 144,
        .keys = keys,
        .format = format,
        .htlcs = htlcs,
    };
}

fn htlc(amount_msat: u64) c.Htlc {
    return .{ .offered = true, .amount_msat = amount_msat, .cltv_expiry = 500, .payment_hash = @splat(3) };
}

test "panic sweep: a dust limit near 2^64 trims the HTLC instead of overflowing the fee sum" {
    var p = params(&.{}, .{});
    p.dust_limit_satoshis = std.math.maxInt(u64);
    try testing.expect(!c.htlcUntrimmed(p, htlc(std.math.maxInt(u64))));
    // At the limit itself, fee included, the output stays; one satoshi more of dust limit trims it.
    const fee = c.htlcTxFee(p.feerate_per_kw, true, p.format);
    const top: u64 = std.math.maxInt(u64) / 1000;
    p.dust_limit_satoshis = top - fee;
    try testing.expect(c.htlcUntrimmed(p, htlc(std.math.maxInt(u64))));
    p.dust_limit_satoshis = top - fee + 1;
    try testing.expect(!c.htlcUntrimmed(p, htlc(std.math.maxInt(u64))));
}

test "panic sweep: an HTLC count no transaction can hold gives a huge fee, not an overflow" {
    const max = std.math.maxInt(usize);
    // `max / 2 + 1` is 2^63 on a 64-bit target: 172 times it wraps to exactly 0.
    for ([_]usize{ max, max / 2 + 1 }) |n| {
        if (@bitSizeOf(usize) < 64) break;
        for ([_]c.Format{ .{}, .{ .anchors = true } }) |f| {
            try testing.expectEqual(@as(u64, std.math.maxInt(u64) / 1000), c.commitmentFee(std.math.maxInt(u32), n, f));
        }
    }
}

test "panic sweep: zero-fee HTLC amounts summing past i64 leave a shared anchor of 0" {
    const htlcs: [600]c.Htlc = @splat(htlc(std.math.maxInt(u64)));
    var com = try c.buildCommitment(testing.allocator, params(&htlcs, .{ .zero_fee_commitments = true }));
    defer com.deinit();
    var anchors: usize = 0;
    for (com.kinds, com.tx.vout) |kind, out| {
        if (kind == .shared_anchor) {
            anchors += 1;
            try testing.expectEqual(@as(i64, 0), out.value);
        }
    }
    try testing.expectEqual(@as(usize, 1), anchors);
}

test "buildHtlcTx refuses a feerate the HTLC output cannot pay" {
    const one = [_]c.Htlc{htlc(100_000_000)};
    var p = params(&one, .{});
    var com = try c.buildCommitment(testing.allocator, p);
    defer com.deinit();
    const at = for (com.kinds, 0..) |kind, i| {
        if (kind == .htlc) break i;
    } else return error.TestUnexpectedResult;
    p.feerate_per_kw = 1_000_000;
    try testing.expectError(error.AmountOutOfRange, c.buildHtlcTx(testing.allocator, p, com, at));
}

test "panic sweep: buildHtlcTx refuses params and a commitment that do not go together" {
    const one = [_]c.Htlc{htlc(100_000_000)};
    const p = params(&one, .{});
    var com = try c.buildCommitment(testing.allocator, p);
    defer com.deinit();
    const at = for (com.kinds, 0..) |kind, i| {
        if (kind == .htlc) break i;
    } else return error.TestUnexpectedResult;

    // Params with fewer HTLCs than the commitment was built from.
    try testing.expectError(error.NotAnHtlcOutput, c.buildHtlcTx(testing.allocator, params(&.{}, .{}), com, at));

    // `kinds` is a public slice: longer than the outputs.
    var kinds: [8]c.OutputKind = @splat(.{ .htlc = 0 });
    var odd = com;
    odd.kinds = &kinds;
    try testing.expectError(error.NotAnHtlcOutput, c.buildHtlcTx(testing.allocator, p, odd, com.tx.vout.len));
}
