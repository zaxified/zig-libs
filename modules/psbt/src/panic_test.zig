// SPDX-License-Identifier: MIT
//! No-panic sweep 2026-12-22: a `Psbt` or a `Map` built by hand (both are plain public structs) must not reach
//! `unreachable` or an out-of-range read. Each test fails (a crash) on the code as it was before the fix.

const std = @import("std");
const testing = std.testing;
const bitcointx = @import("bitcointx");
const psbt = @import("root.zig");

fn oneInputTx() bitcointx.Transaction {
    return .{
        .version = 2,
        .vin = @constCast(&[_]bitcointx.TxIn{.{ .prevout = .{ .txid = @splat(1), .vout = 0 }, .script_sig = &.{}, .sequence = 0xffffffff }}),
        .vout = @constCast(&[_]bitcointx.TxOut{.{ .value = 1000, .script_pubkey = &.{} }}),
        .witness = &.{},
        .locktime = 0,
        .has_witness = false,
    };
}

test "panic sweep: combine of a hand-built version 0 Psbt without PSBT_GLOBAL_UNSIGNED_TX is an error" {
    const empty: psbt.Psbt = .{ .global = .{ .records = &.{} }, .inputs = &.{}, .outputs = &.{} };
    try testing.expectError(error.MissingRequiredField, psbt.combine(testing.allocator, empty, empty));
    // A declared version other than 2 is read as version 0 as well.
    var recs = [_]psbt.Record{.{ .keytype = psbt.global_key.VERSION, .keydata = &.{}, .value = &.{ 7, 0, 0, 0 } }};
    const odd: psbt.Psbt = .{ .global = .{ .records = &recs }, .inputs = &.{}, .outputs = &.{} };
    try testing.expectError(error.MissingRequiredField, psbt.combine(testing.allocator, odd, odd));
}

test "panic sweep: accessors on hand-built records of the wrong length answer null, not an out-of-range read" {
    var short_version = [_]psbt.Record{.{ .keytype = psbt.global_key.VERSION, .keydata = &.{}, .value = "ab" }};
    const ps: psbt.Psbt = .{ .global = .{ .records = &short_version }, .inputs = &.{}, .outputs = &.{} };
    try testing.expectEqual(@as(?u32, null), ps.version());
    try testing.expectEqual(@as(u32, 0), ps.psbtVersion());

    var sighash = [_]psbt.Record{.{ .keytype = psbt.input_key.SIGHASH_TYPE, .keydata = &.{}, .value = "abc" }};
    try testing.expectEqual(@as(?u32, null), psbt.inputSighashType(.{ .records = &sighash }));

    // Too long is as wrong as too short: the first four bytes are not the value.
    var long_version = [_]psbt.Record{.{ .keytype = psbt.global_key.VERSION, .keydata = &.{}, .value = "\x02\x00\x00\x00\x00" }};
    const pl: psbt.Psbt = .{ .global = .{ .records = &long_version }, .inputs = &.{}, .outputs = &.{} };
    try testing.expectEqual(@as(?u32, null), pl.version());
    try testing.expectEqual(@as(u32, 0), pl.psbtVersion());
    var long_sighash = [_]psbt.Record{.{ .keytype = psbt.input_key.SIGHASH_TYPE, .keydata = &.{}, .value = "\x01\x00\x00\x00\x00" }};
    try testing.expectEqual(@as(?u32, null), psbt.inputSighashType(.{ .records = &long_sighash }));

    const pk: [33]u8 = @splat(2);
    for ([_][]const u8{ "", "abc", "abcdef", "abcdefg" }) |value| {
        var bip32 = [_]psbt.Record{.{ .keytype = psbt.input_key.BIP32_DERIVATION, .keydata = &pk, .value = value }};
        const m: psbt.Map = .{ .records = &bip32 };
        try testing.expect(psbt.inputBip32Derivation(m, &pk) == null);
    }
    // The right shape still reads.
    var ok = [_]psbt.Record{.{ .keytype = psbt.input_key.BIP32_DERIVATION, .keydata = &pk, .value = "abcd\x01\x00\x00\x00" }};
    const d = psbt.inputBip32Derivation(.{ .records = &ok }, &pk).?;
    try testing.expectEqual(@as(usize, 1), d.len());
    try testing.expectEqual(@as(u32, 1), d.at(0));
}

test "panic sweep: extract refuses a hand-built Psbt with more input maps than the transaction has inputs" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const made = try psbt.fromUnsignedTx(a, oneInputTx());
    var fin = [_]psbt.Record{.{ .keytype = psbt.input_key.FINAL_SCRIPTSIG, .keydata = &.{}, .value = &.{} }};
    var maps = [_]psbt.Map{ .{ .records = &fin }, .{ .records = &fin } };
    const ps: psbt.Psbt = .{ .global = made.global, .inputs = &maps, .outputs = made.outputs };
    try testing.expectError(error.MissingRequiredField, psbt.extract(a, ps));

    // Fewer input maps than inputs: not a transaction with the last input left out.
    var tx = oneInputTx();
    tx.vin = @constCast(&[_]bitcointx.TxIn{ tx.vin[0], .{ .prevout = .{ .txid = @splat(1), .vout = 1 }, .script_sig = &.{}, .sequence = 0xffffffff } });
    const two = try psbt.fromUnsignedTx(a, tx);
    const short: psbt.Psbt = .{ .global = two.global, .inputs = maps[0..1], .outputs = two.outputs };
    try testing.expectError(error.MissingRequiredField, psbt.extract(a, short));
}
