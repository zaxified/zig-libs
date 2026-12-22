// SPDX-License-Identifier: MIT
//! No-panic sweep 2026-12-22: caller-contract violations on public entry
//! points surface as errors (or `false`), never as `assert`/`unreachable`
//! (undefined behaviour in ReleaseFast) or an out-of-range index.
//!
//! Errors are compared by name so this file compiles against the code from
//! before the sweep too; each test then fails there by crashing.

const std = @import("std");
const testing = std.testing;
const bitcointx = @import("bitcointx");
const interpreter = @import("interpreter.zig");
const sigcheck = @import("sigcheck.zig");
const tapscript = @import("tapscript.zig");
const number = @import("number.zig");
const txctx = @import("txctx.zig");
const flags_mod = @import("flags.zig");

const ScriptFlags = flags_mod.ScriptFlags;

fn oneInputTx(version: i32, locktime: u32, sequence: u32) bitcointx.Transaction {
    const vin = [_]bitcointx.TxIn{.{ .prevout = .{ .txid = @splat(0), .vout = 0 }, .script_sig = &.{}, .sequence = sequence }};
    return .{ .version = version, .vin = @constCast(&vin), .vout = &.{}, .witness = &.{}, .locktime = locktime, .has_witness = false };
}

fn errName(r: anytype) []const u8 {
    if (r) |_| return "ok" else |e| return @errorName(e);
}

test "panic sweep: eval refuses SigVersion.tapscript instead of asserting" {
    // Stack elements are owned by the allocator `eval` was given: an arena frees them.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var stack: std.ArrayList([]const u8) = .empty;
    const ctx: txctx.TxContext = .{ .tx = oneInputTx(1, 0, 0), .input_index = 0, .spent_outputs = &.{} };
    const r = interpreter.eval(arena.allocator(), &stack, &.{0x51}, ctx, .tapscript, ScriptFlags.none);
    try testing.expectEqualStrings("WrongSigVersion", errName(r));
}

test "panic sweep: checkEcdsaSig refuses tapscript and a missing spent output" {
    const sig = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01 };
    var pk: [33]u8 = @splat(0);
    pk[0] = 0x02;
    const ctx: txctx.TxContext = .{ .tx = oneInputTx(1, 0, 0), .input_index = 0, .spent_outputs = &.{} };
    const r1 = sigcheck.checkEcdsaSig(testing.allocator, &sig, &pk, &.{}, ctx, .tapscript, ScriptFlags.none);
    try testing.expectEqualStrings("WrongSigVersion", errName(r1));
    // An empty signature verifies false under an ECDSA version; under tapscript it is still the wrong call.
    const r3 = sigcheck.checkEcdsaSig(testing.allocator, &.{}, &pk, &.{}, ctx, .tapscript, ScriptFlags.none);
    try testing.expectEqualStrings("WrongSigVersion", errName(r3));
    const r2 = sigcheck.checkEcdsaSig(testing.allocator, &sig, &pk, &.{}, ctx, .witness_v0, ScriptFlags.none);
    try testing.expectEqualStrings("InputIndexOutOfRange", errName(r2));
}

test "panic sweep: CLTV and CSV with input_index past vin are errors" {
    var f = ScriptFlags.none;
    f.checklocktimeverify = true;
    f.checksequenceverify = true;
    // One past the last input, and far past it.
    for ([_]u32{ 1, 5 }) |index| {
        const ctx: txctx.TxContext = .{ .tx = oneInputTx(2, 10, 0), .input_index = index, .spent_outputs = &.{} };
        inline for (.{ 0xb1, 0xb2 }) |op| {
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            var stack: std.ArrayList([]const u8) = .empty;
            const r = interpreter.eval(arena.allocator(), &stack, &.{ 0x51, op }, ctx, .base, f);
            try testing.expectEqualStrings("InputIndexOutOfRange", errName(r));
        }
    }
}

test "panic sweep: number.decode of 9 bytes is Overflow whatever the cap" {
    const nine: [9]u8 = @splat(0x01);
    try testing.expectEqualStrings("Overflow", errName(number.decode(&nine, false, 9)));
    try testing.expectEqualStrings("Overflow", errName(number.decode(&nine, false, 64)));
}

test "panic sweep: verifyCommitment is false for a bad program or control block" {
    const q: [32]u8 = @splat(0x11);
    var cb: [33]u8 = @splat(0x22);
    cb[0] = 0xc0;
    try testing.expect(!tapscript.verifyCommitment(q[0..31], &cb, &.{0x51}));
    try testing.expect(!tapscript.verifyCommitment(&q, cb[0..32], &.{0x51}));
    try testing.expect(!tapscript.verifyCommitment(&q, cb[0..0], &.{0x51}));
    // 33 + 31 bytes: not a whole number of path nodes.
    var ragged: [64]u8 = @splat(0x22);
    ragged[0] = 0xc0;
    try testing.expect(!tapscript.verifyCommitment(&q, &ragged, &.{0x51}));
}

test "panic sweep: checkSchnorrSig refuses a bad pubkey length and an empty sig" {
    const ctx: txctx.TxContext = .{ .tx = oneInputTx(1, 0, 0), .input_index = 0, .spent_outputs = &.{} };
    const exec: tapscript.ExecData = .{ .tapleaf_hash = @splat(0) };
    const sig64: [64]u8 = @splat(1);
    const pk31: [31]u8 = @splat(2);
    const pk32: [32]u8 = @splat(2);
    try testing.expectEqualStrings("SchnorrSig", errName(tapscript.checkSchnorrSig(testing.allocator, &sig64, &pk31, ctx, &exec)));
    try testing.expectEqualStrings("SchnorrSigSize", errName(tapscript.checkSchnorrSig(testing.allocator, &.{}, &pk32, ctx, &exec)));
}
