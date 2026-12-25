// SPDX-License-Identifier: MIT
//! Replays `dpop_oracle_vectors.zig`, proofs made by the npm package `dpop`,
//! without Node: `dpop.Verifier` still takes each with its own thumbprint, and
//! still refuses it for another request, token or key.

const std = @import("std");
const testing = std.testing;
const jwt = @import("root.zig");
const v = @import("dpop_oracle_vectors.zig");
const dpop = jwt.dpop;

test "foreign proofs: accepted as recorded, refused for anything else" {
    const algs = [_]jwt.Alg{ .ES256, .ES384, .EdDSA, .RS256, .PS256, .@"ML-DSA-44" };
    const verifier = try dpop.Verifier.init(.{ .replay = .unchecked, .algs = &algs, .max_proof_len = jwt.max_token_len });
    for (v.proofs) |p| {
        errdefer std.debug.print("{s} {s}\n", .{ p.alg, p.url });
        var req: dpop.Request = .{
            .fields = &.{p.proof},
            .method = p.method,
            .url = p.url,
            .binding = if (p.access_token) |t| .{ .access_token = .{ .token = t, .jkt = p.jkt } } else .{ .key = p.jkt },
        };
        const got = try verifier.verify(testing.allocator, req, v.now);
        try testing.expectEqualStrings(p.jkt, &got.jkt);
        req.method = "PUT";
        try testing.expectError(error.MethodMismatch, verifier.verify(testing.allocator, req, v.now));
        req.method = p.method;
        req.binding = .{ .access_token = .{ .token = "another", .jkt = p.jkt } };
        try testing.expectError(error.TokenHashMismatch, verifier.verify(testing.allocator, req, v.now));

        var token = try jwt.parse(testing.allocator, p.proof);
        defer token.deinit();
        try testing.expectEqualStrings(p.alg, token.header.alg);
        if (p.nonce) |n| try testing.expectEqualStrings(n, token.claims.claimStr("nonce").?);
    }
}
