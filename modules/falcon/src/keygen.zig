// SPDX-License-Identifier: MIT
//! keygen — Falcon/FN-DSA key generation glue. Draws the NTRU secret
//! basis via `ntru.Ntru(Ring).generate` (NTRUGen + NTRUSolve — see
//! ntru.zig), derives the public key h = g*f^-1 mod q by REUSING
//! `poly.Ring.computePublic` (NIST-KAT-verified on the verify side),
//! and captures the secret basis via `ffsampling.buildTree` for
//! `sign.zig` to use at signing time.
//!
//! Everything in this file is mechanical wiring; the hard math lives in
//! ntru.zig (keygen) and ffsampling.zig/gaussian.zig (signing).

const std = @import("std");
const codec = @import("codec.zig");
const ntru = @import("ntru.zig");
const ffsampling = @import("ffsampling.zig");
const burn = @import("burn.zig");

/// Key generation, specialized to one `poly.Ring(logn)` degree.
pub fn Keygen(comptime Ring: type) type {
    const Codec = codec.Codec(Ring);
    const N = ntru.Ntru(Ring);
    const fg_bits: u4 = if (Ring.logn <= 9) 6 else 5;
    const big_f_bits: u4 = 8;
    const fg_len = Ring.n * fg_bits / 8;
    const big_f_len = Ring.n * big_f_bits / 8;

    return struct {
        const Self = @This();

        /// Byte length of the standard secret-key encoding (header + f +
        /// g + F) — matches `root.zig`'s `SecretKey.encoded_length` at
        /// the same degree exactly (both are computed from the same
        /// spec-fixed `fg_bits`/`big_f_bits` widths).
        pub const secret_key_encoded_length = 1 + 2 * fg_len + big_f_len;

        pub const KeygenError = error{
            /// The generated `f` is not invertible mod q (`ntru` already
            /// refuses such a candidate; a second check).
            NotInvertible,
            /// `rng` repeats itself: the acceptance loop ran out of
            /// candidates (`ntru.Ntru(Ring).generate`).
            EntropyFailure,
        };

        /// A freshly generated Falcon signing key: the full NTRU basis
        /// (f, g, F, G) plus its precomputed ffSampling tree. `G` and the
        /// tree are never part of the wire secret-key encoding (see
        /// `toSecretKeyBytes`) — they are only held here, for signing.
        /// Filled by `generate`, or from a decoded key by `SecretKey.signingKey`
        /// (`root.zig`); the fields are not checked again, so a key
        /// written by hand must satisfy `ffsampling.Tree`'s precondition.
        pub const SigningKey = struct {
            f: [Ring.n]i8,
            g: [Ring.n]i8,
            big_f: [Ring.n]i8,
            big_g: [Ring.n]i8,
            tree: ffsampling.Tree(Ring),

            /// The wire-encodable secret key (0x50+logn header + trimmed
            /// f/g/F) — the SAME encoding `root.zig`'s
            /// `SecretKey.fromBytes` decodes (already NIST-KAT-verified),
            /// so a generated key round-trips through the existing
            /// decode path unchanged.
            ///
            /// The encoding is written into the caller's `out` (the encoded
            /// secret key is a secret, so it is not returned by value); the
            /// encoder runs one frame down and the stack it dirtied is
            /// zeroed (`burn.zig`).
            pub fn toSecretKeyBytes(sk: *const SigningKey, out: *[Self.secret_key_encoded_length]u8) void {
                burn.run(burn.by(Ring.logn, burn.codec_burn), void, encodeBody, .{ sk, out });
            }

            fn encodeBody(sk: *const SigningKey, out: *[Self.secret_key_encoded_length]u8) void {
                out[0] = 0x50 + @as(u8, Ring.logn);
                Codec.trimI8Encode(fg_bits, out[1 .. 1 + fg_len], &sk.f);
                Codec.trimI8Encode(fg_bits, out[1 + fg_len .. 1 + 2 * fg_len], &sk.g);
                Codec.trimI8Encode(big_f_bits, out[1 + 2 * fg_len ..], &sk.big_f);
            }

            /// Zero the secret NTRU basis (f, g, F, G — both the direct
            /// fields and the duplicate copy `ffsampling.buildTree` stashed
            /// in `tree`) in place at end-of-life. Call once the signing
            /// key is no longer needed (e.g. after persisting
            /// `toSecretKeyBytes()` to a dedicated secret store) —
            /// idempotent, safe to call more than once. This struct is the
            /// caller-owned, long-lived signing key (every `signRandomized`
            /// call reuses it), so unlike the
            /// per-signature scratch in `ffsampling.sampleSignature` it is
            /// never wiped automatically — the caller decides when signing
            /// is done.
            ///
            /// ⚠ A wiped key stays STRUCTURALLY CALLABLE: nothing marks it
            /// spent, so `signWithRng` will accept it and draw against an
            /// all-zero basis, whose candidates never satisfy the norm bound.
            /// Before the loop gained a ceiling that meant an unkillable spin;
            /// it now surfaces as `error.TooManyRetries`, which is the wall
            /// this hits and not a diagnosis. Treat signing after `secureZero`
            /// as a caller bug — the recorded hazard used to be double-call
            /// alone, and double-call is the harmless one.
            pub fn secureZero(sk: *SigningKey) void {
                std.crypto.secureZero(i8, &sk.f);
                std.crypto.secureZero(i8, &sk.g);
                std.crypto.secureZero(i8, &sk.big_f);
                std.crypto.secureZero(i8, &sk.big_g);
                std.crypto.secureZero(i8, &sk.tree.f);
                std.crypto.secureZero(i8, &sk.tree.g);
                std.crypto.secureZero(i8, &sk.tree.big_f);
                std.crypto.secureZero(i8, &sk.tree.big_g);
            }
        };

        /// Generate a fresh Falcon key pair. `rng` is the entropy
        /// source: for production keygen an OS-entropy-backed
        /// `std.Random` (Zig 0.16 removed the global `std.crypto.random`;
        /// on Linux wrap `std.os.linux.getrandom` in a `std.Random` —
        /// the repo-wide idiom, see e.g. `modules/ssh`'s `fillRandom`),
        /// or `sign.ShakePrng` seeded from a KAT `seed` for
        /// deterministic/reproducible generation (see `sign.zig`).
        /// Errors: see `KeygenError`.
        ///
        /// The key goes into the caller's `sk` (zeroed on error), the public
        /// polynomial into `h`. The generation runs one frame down and the
        /// stack it dirtied is zeroed (`burn.zig`).
        pub fn generate(rng: std.Random, sk: *SigningKey, h: *Ring.Poly) KeygenError!void {
            return burn.run(burn.by(Ring.logn, burn.keygen_burn), KeygenError!void, generateBody, .{ rng, sk, h });
        }

        /// The signing key of a decoded secret key (f, g, F): recovers G and
        /// checks the basis as key generation does (`ntru.Ntru.complete`).
        /// `sk` is zeroed on error; the stack the work dirtied is zeroed.
        pub fn fromParts(
            sk: *SigningKey,
            f: *const [Ring.n]i8,
            g: *const [Ring.n]i8,
            big_f: *const [Ring.n]i8,
        ) error{InvalidBasis}!void {
            return burn.run(burn.by(Ring.logn, burn.keygen_burn), error{InvalidBasis}!void, fromPartsBody, .{ sk, f, g, big_f });
        }

        fn fromPartsBody(sk: *SigningKey, f: *const [Ring.n]i8, g: *const [Ring.n]i8, big_f: *const [Ring.n]i8) error{InvalidBasis}!void {
            errdefer sk.secureZero();
            var basis: N.Basis = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&basis));
            try N.complete(f, g, big_f, &basis);
            fill(sk, &basis);
        }

        inline fn fill(sk: *SigningKey, basis: *const N.Basis) void {
            sk.f = basis.f;
            sk.g = basis.g;
            sk.big_f = basis.big_f;
            sk.big_g = basis.big_g;
            ffsampling.buildTree(Ring, &sk.tree, &basis.f, &basis.g, &basis.big_f, &basis.big_g);
        }

        fn generateBody(rng: std.Random, sk: *SigningKey, h: *Ring.Poly) KeygenError!void {
            errdefer sk.secureZero();
            var basis: N.Basis = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&basis));
            try N.generate(rng, &basis); // NTRUGen + NTRUSolve (ntru.zig)
            h.* = try Ring.computePublic(&basis.f, &basis.g); // REUSED, already KAT-verified
            fill(sk, &basis);
        }
    };
}

test "Keygen(Ring): secret_key_encoded_length matches root.zig's existing SecretKey sizes" {
    const poly = @import("poly.zig");
    // These two numbers (1281 / 2305) are already pinned byte-exact by
    // root.zig's own "public API surface" tests against the real wire
    // format; re-deriving them here from Keygen's independent fg_bits/
    // big_f_bits computation is a cheap cross-check that keygen.zig's
    // notion of the encoding shape actually agrees with root.zig's.
    try std.testing.expectEqual(@as(usize, 1281), Keygen(poly.Ring512).secret_key_encoded_length);
    try std.testing.expectEqual(@as(usize, 2305), Keygen(poly.Ring1024).secret_key_encoded_length);
}

test "Keygen(Ring).SigningKey.toSecretKeyBytes round-trips through root.zig's SecretKey.fromBytes" {
    // Exercises the REAL (non-stub) half of this file end-to-end: fill a
    // SigningKey with arbitrary-but-valid f/g/F (no NTRU relation needed
    // — toSecretKeyBytes/fromBytes only touch the wire encoding, not the
    // math), encode, and decode via the module's actual, already
    // KAT-verified `SecretKey.fromBytes`.
    const poly = @import("poly.zig");
    const falcon = @import("root.zig");
    const KG = Keygen(poly.Ring512);

    var prng = std.Random.DefaultPrng.init(0xf41c04);
    const random = prng.random();
    var sk: KG.SigningKey = undefined;
    for (&sk.f) |*x| x.* = @intCast(random.intRangeAtMost(i16, -31, 31)); // 6-bit range
    for (&sk.g) |*x| x.* = @intCast(random.intRangeAtMost(i16, -31, 31));
    for (&sk.big_f) |*x| x.* = @intCast(random.intRangeAtMost(i16, -127, 127)); // 8-bit range
    sk.big_g = std.mem.zeroes([poly.Ring512.n]i8); // unused by toSecretKeyBytes

    var bytes: [1281]u8 = undefined;
    sk.toSecretKeyBytes(&bytes);
    var decoded: falcon.SecretKey = undefined;
    try falcon.SecretKey.fromBytes(&decoded, &bytes);
    try std.testing.expectEqualSlices(i8, &sk.f, &decoded.f);
    try std.testing.expectEqualSlices(i8, &sk.g, &decoded.g);
    try std.testing.expectEqualSlices(i8, &sk.big_f, &decoded.big_f);
}

test "Keygen(Ring).SigningKey.secureZero wipes every secret field, including the tree's duplicate copy" {
    const poly = @import("poly.zig");
    const KG = Keygen(poly.Ring512);

    var prng = std.Random.DefaultPrng.init(0x5ec0);
    const random = prng.random();
    var sk: KG.SigningKey = undefined;
    for (&sk.f) |*x| x.* = @intCast(random.intRangeAtMost(i16, -31, 31));
    for (&sk.g) |*x| x.* = @intCast(random.intRangeAtMost(i16, -31, 31));
    for (&sk.big_f) |*x| x.* = @intCast(random.intRangeAtMost(i16, -127, 127));
    for (&sk.big_g) |*x| x.* = @intCast(random.intRangeAtMost(i16, -127, 127));
    sk.tree = .{ .f = sk.f, .g = sk.g, .big_f = sk.big_f, .big_g = sk.big_g };

    // Sanity: not already all-zero (the random draw would have to be the
    // all-zero vector, astronomically unlikely with this seed/range).
    try std.testing.expect(!std.mem.allEqual(i8, &sk.f, 0));
    try std.testing.expect(!std.mem.allEqual(i8, &sk.tree.big_g, 0));

    sk.secureZero();

    try std.testing.expect(std.mem.allEqual(i8, &sk.f, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.g, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.big_f, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.big_g, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.tree.f, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.tree.g, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.tree.big_f, 0));
    try std.testing.expect(std.mem.allEqual(i8, &sk.tree.big_g, 0));

    // Idempotent — calling again on already-zeroed fields must not error
    // or panic.
    sk.secureZero();
}
