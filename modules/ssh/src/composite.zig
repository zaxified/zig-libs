// SPDX-License-Identifier: MIT

//! What the two composite signature algorithms (`mldsa_ed25519.zig`,
//! `mldsa_p384.zig`) share: the message representative `M'` of RFC 10073
//! ("Composite ML-DSA"), which both halves of a composite sign.

const std = @import("std");
const Sha512 = std.crypto.hash.sha2.Sha512;

pub const prefix = "CompositeAlgorithmSignatures2025";

/// Longest context `M'` can carry (one length byte).
pub const max_context_len = 255;

/// `M' = prefix || label || u8 len(ctx) || ctx || SHA-512(M)` for one
/// algorithm's `label`.
pub fn MPrime(comptime label: []const u8) type {
    return struct {
        pub const max_len = prefix.len + label.len + 1 + max_context_len + Sha512.digest_length;

        /// `ctx.len <= max_context_len`.
        pub fn build(buf: *[max_len]u8, msg: []const u8, ctx: []const u8) []const u8 {
            std.debug.assert(ctx.len <= max_context_len);
            var i: usize = 0;
            @memcpy(buf[i..][0..prefix.len], prefix);
            i += prefix.len;
            @memcpy(buf[i..][0..label.len], label);
            i += label.len;
            buf[i] = @intCast(ctx.len);
            i += 1;
            @memcpy(buf[i..][0..ctx.len], ctx);
            i += ctx.len;
            Sha512.hash(msg, buf[i..][0..Sha512.digest_length], .{});
            i += Sha512.digest_length;
            return buf[0..i];
        }
    };
}
