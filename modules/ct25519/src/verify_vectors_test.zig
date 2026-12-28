// SPDX-License-Identifier: MIT
//! The acceptance set of each Ed25519 verifier on published vectors made to
//! tell verifiers apart (`verify_vectors.zig`). The differential tests in
//! `root.zig` hold `verifyEd25519Strict` to std; these hold all three, and
//! std's two, to a table.
const std = @import("std");
const root = @import("root.zig");
const vectors = @import("verify_vectors.zig");
const Ed25519 = std.crypto.sign.Ed25519;
const testing = std.testing;

/// Whether each verifier takes the case, in this order: std's `verify`
/// (cofactored) and `verifyStrict`, both behind std's check that the key is
/// canonically encoded; `verifyEd25519Strict`; `verifyEd25519Dalek`;
/// `verifyEd25519Zip215`. `A` takes it, `-` refuses it.
fn verdicts(c: vectors.Case) ![5]u8 {
    var pk: [32]u8 = undefined;
    var sig: [64]u8 = undefined;
    var buf: [2048]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pk, c.pk);
    _ = try std.fmt.hexToBytes(&sig, c.sig);
    const msg = try std.fmt.hexToBytes(&buf, c.msg);
    var v: [5]u8 = @splat('-');
    if (Ed25519.PublicKey.fromBytes(pk)) |key| {
        const s = Ed25519.Signature.fromBytes(sig);
        if (s.verify(msg, key)) |_| v[0] = 'A' else |_| {}
        if (s.verifyStrict(msg, key)) |_| v[1] = 'A' else |_| {}
    } else |_| {}
    if (root.verifyEd25519Strict(sig, msg, pk)) |_| v[2] = 'A' else |_| {}
    if (root.verifyEd25519Dalek(sig, msg, pk)) |_| v[3] = 'A' else |_| {}
    if (root.verifyEd25519Zip215(sig, msg, pk)) |_| v[4] = 'A' else |_| {}
    return v;
}

test "Ed25519 verify: the 12 cases of \"Taming the many EdDSAs\", one verdict per verifier" {
    const expected = [_]*const [5]u8{
        "----A", // 0: A and R of small order, S = 0
        "----A", // 1: A of small order
        "AAA-A", // 2: R of small order under an A of mixed order
        "AAAAA", // 3: A and R of mixed order, both equations hold
        "A---A", // 4: the cofactored equation alone
        "A---A", // 5: the cofactored equation alone, R of order L
        "-----", // 6: S >= L
        "-----", // 7: S >= L, far
        "-----", // 8: R not canonical, reduced before hashing
        "----A", // 9: R not canonical, hashed as it is
        "----A", // 10: A not canonical, reduced before hashing
        "----A", // 11: A not canonical, hashed as it is
    };
    try testing.expectEqual(expected.len, vectors.speccheck.len);
    for (vectors.speccheck, expected) |c, want| {
        errdefer std.debug.print("speccheck case {d}\n", .{c.id});
        try testing.expectEqualStrings(want, &try verdicts(c));
    }
}

test "Ed25519 verify: Wycheproof ed25519_test.json, one verdict per verifier" {
    var counts: [3]usize = @splat(0);
    for (vectors.wycheproof) |w| {
        errdefer std.debug.print("wycheproof tcId {d} ({s})\n", .{ w.case.id, w.flag });
        const want: *const [5]u8 = switch (w.result) {
            .valid => "AAAAA",
            // 151: R is y = 1 with the sign bit of x = 0 set, which RFC 8032
            // refuses and ZIP-215 decodes.
            .invalid => if (w.case.id == 151) "----A" else "-----",
            // A key of small order signs for nobody; one of mixed order is a
            // key with a torsion part, and the signature allows for it.
            .acceptable => if (std.mem.eql(u8, w.flag, "SmallOrderPublicKey")) "----A" else "AAAAA",
        };
        try testing.expectEqualStrings(want, &try verdicts(w.case));
        counts[@backingInt(w.result)] += 1;
    }
    try testing.expectEqualSlices(usize, &.{ 117, 52, 29 }, &counts);
}
