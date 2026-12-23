// SPDX-License-Identifier: MIT
//! sign — Falcon/FN-DSA signing glue: hashes (nonce, message) to a point
//! via REUSED `codec.hashToPoint`, draws a candidate short vector via
//! `ffsampling.sampleSignature`, rejects candidates over the
//! degree's norm bound and retries (mirroring the spec's own outer
//! accept/reject loop — real code, not stubbed), and compresses the
//! accepted s2 via REUSED `codec.compEncode`. The one public entry
//! point, `root.zig`'s `signRandomized` (a real CSPRNG — production
//! use), funnels through the `signWithRng` core; tests that need
//! reproducible signatures seed `ShakePrng` and call `signWithRng`
//! directly, owning the PRNG substitution explicitly. `root.zig`
//! deliberately exposes NO seeded signing mode — a tape derived from a
//! seed alone reuses the 40-byte salt across messages; see the decision
//! comment in `root.zig` (below `signRandomized`).
//!
//! NOT constant-time, and cannot be made so by anything in this file:
//! the actual side-channel-sensitive step is `gaussian.samplerZ`
//! (reached transitively through `ffsampling.sampleSignature`) — that
//! audit has to happen there, not here. See `gaussian.zig`'s module doc
//! comment.

const std = @import("std");
const codec = @import("codec.zig");
const ffsampling = @import("ffsampling.zig");
const burn = @import("burn.zig");

pub const nonce_length = 40;

/// A SHAKE256-seeded deterministic byte stream, exposed as `std.Random`
/// via `random()`. This is the "signer-internal PRNG" layer the Falcon
/// reference implementation re-seeds per-signature from its
/// `randombytes()` output (`Zf(prng_init)`, itself SHAKE256-based) —
/// it is NOT the outer NIST-KAT AES-256-CTR-DRBG
/// (`KAT/generator/katrng.c`) that produces the .rsp `seed` field in the
/// first place; that harness-level DRBG is test tooling and has no
/// business in this module's public signing API. SIGNING CAVEAT: a
/// ShakePrng handed to `signWithRng` yields a salt (and sampling tape)
/// that is a function of the seed alone — sign two messages off one
/// instance, or two instances with one seed, and they share the salt.
/// That is why `root.zig` exposes no seeded signing mode (see the
/// decision comment there); this type is a test/KAT seam, and the KAT
/// tests replay the reference's two separate DRBG draws explicitly
/// instead (`kat_sign_test.zig`). This PRNG
/// IS, however, exactly the reference's SHAKE256 keygen RNG: seed it
/// with the DRBG's 48-byte keypair draw and `generateKeyPair`
/// reproduces the KAT pk/sk byte-for-byte (`keygen_sign_test.zig`).
///
/// The seed is a key-generation secret, so `init` seeds in place (`self` is
/// the caller's) instead of returning the state by value, and both the
/// absorb and every squeeze run one frame down with the stack they dirtied
/// zeroed (`burn.zig`). `deinit` wipes the state.
pub const ShakePrng = struct {
    state: std.crypto.hash.sha3.Shake256,

    pub fn init(self: *ShakePrng, seed: []const u8) void {
        burn.run(burn.shake_burn, void, initBody, .{ self, seed });
    }

    fn initBody(self: *ShakePrng, seed: []const u8) void {
        self.state = std.crypto.hash.sha3.Shake256.init(.{});
        self.state.update(seed);
    }

    /// Wipe the state; the PRNG is unusable until `init` is called again.
    pub fn deinit(self: *ShakePrng) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    fn fill(self: *ShakePrng, buf: []u8) void {
        burn.run(burn.shake_burn, void, fillBody, .{ self, buf });
    }

    fn fillBody(self: *ShakePrng, buf: []u8) void {
        self.state.squeeze(buf);
    }

    pub fn random(self: *ShakePrng) std.Random {
        return std.Random.init(self, ShakePrng.fill);
    }
};

/// Signing, specialized to one `poly.Ring(logn)` degree.
pub fn Signer(comptime Ring: type) type {
    const Codec = codec.Codec(Ring);

    return struct {
        pub const sig_header: u8 = 0x20 + @as(u8, Ring.logn);

        pub const SignError = error{
            /// `sig_out` cannot hold a signature. Returned up front, with
            /// nothing written, when it is shorter than the shortest one
            /// (`min_sig_len`), and after `max_attempts`
            /// draws every one of which `compEncode` refused for want of
            /// room — i.e. the buffer is too small for this key's typical
            /// compressed length, not merely unlucky.
            NoSpaceLeft,
            /// `max_attempts` draws were rejected by the norm bound. An
            /// honest sampler essentially never iterates more than once or
            /// twice, so this means the tree or `sig_bound` is wrong (a
            /// zeroed `SigningKey` reaches here), not that signing is hard.
            TooManyRetries,
        };

        /// Length of the shortest compressed signature field: the header byte
        /// and, for each coefficient, a sign bit, seven low bits and the
        /// one-bit terminator of an empty unary part. Real ones are longer.
        pub const min_sig_len: usize = 1 + (Ring.n * 9 + 7) / 8;

        /// Retry ceiling for the rejection-sampling loop.
        ///
        /// ⚠ This loop used to be `while (true)` with no ceiling at all, and
        /// the only length check was `sig_out.len == 0`. Every other
        /// undersized buffer made `compEncode` fail, `catch continue` swallow
        /// it, and the next draw fail identically — **an unkillable
        /// non-allocating spin**, not an error. The first audit recorded
        /// "`sig_out` too small → `error.NoSpaceLeft`" as a PASS in the same
        /// sentence that named the `catch continue` two lines above it; the
        /// two halves contradict each other and neither half was executed.
        ///
        /// Falcon's own analysis puts the per-draw rejection probability at
        /// well under 1/2, so 64 draws is astronomically slack for an honest
        /// signer and still terminates.
        pub const max_attempts: usize = 64;

        /// Sign `msg` under `key`: the secret basis (`*const
        /// ffsampling.Tree(Ring)`, the tree rebuilt per signature) or an
        /// expanded key (`*const ffsampling.Expanded(Ring)`); both give the
        /// same bytes for the same `rng`. Writes a fresh
        /// nonce into `nonce_out` and the compressed signature field
        /// (header byte + compressed s2 — the same layout
        /// `root.zig`'s `PublicKey.verify` expects as `sig_field`) into
        /// `sig_out`, returning the number of bytes written.
        ///
        /// Retries internally — fresh nonce, fresh `ffsampling` draw —
        /// until the candidate's squared norm is within `sig_bound`
        /// (mirrors `root.zig`'s verify-side check exactly, just
        /// computed directly from (s1, s2) instead of recovered from
        /// (s2, h, c)) AND `compEncode` accepts every s2 coefficient
        /// (|coefficient| <= 2047); the spec's own analysis says this
        /// essentially never iterates more than once or twice for an
        /// honest sampler.
        ///
        /// `rng` must be a CSPRNG. Nothing here notices a stuck one: the same
        /// bytes again mean the same nonce and sampling tape for every message,
        /// and such signatures break the scheme's security argument.
        ///
        /// The signing runs one frame down and the stack it dirtied (the
        /// Gram matrix, the FFT scratch, the ChaCha state, the candidate
        /// short vector) is zeroed (`burn.zig`).
        pub fn signWithRng(
            key: anytype,
            msg: []const u8,
            rng: std.Random,
            nonce_out: *[nonce_length]u8,
            sig_out: []u8,
            sig_bound: u64,
        ) SignError!usize {
            return burn.run(burn.by(Ring.logn, burn.sign_burn), SignError!usize, signBody, .{ key, msg, rng, nonce_out, sig_out, sig_bound });
        }

        fn signBody(
            key: anytype,
            msg: []const u8,
            rng: std.Random,
            nonce_out: *[nonce_length]u8,
            sig_out: []u8,
            sig_bound: u64,
        ) SignError!usize {
            if (sig_out.len < min_sig_len) return error.NoSpaceLeft;
            // Which failure caused the last rejection, so an exhausted loop
            // can name the cause instead of reporting a generic timeout.
            var out_of_room = false;
            var attempts: usize = 0;
            while (attempts < max_attempts) : (attempts += 1) {
                rng.bytes(nonce_out);
                var c: Ring.Poly = undefined;
                Codec.hashToPoint(nonce_out, msg, &c); // REUSED

                var samp: ffsampling.SignatureCandidate(Ring) = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&samp));
                ffsampling.sample(Ring, key, &c, rng, &samp);

                var norm: u64 = 0;
                for (samp.s1, samp.s2) |a, b| {
                    norm += @as(u64, @intCast(@as(i32, a) * @as(i32, a)));
                    norm += @as(u64, @intCast(@as(i32, b) * @as(i32, b)));
                }
                if (norm > sig_bound) {
                    out_of_room = false;
                    continue;
                }

                sig_out[0] = sig_header;
                const len = Codec.compEncode(sig_out[1..], &samp.s2) catch { // REUSED
                    out_of_room = true;
                    continue;
                };
                return 1 + len;
            }
            // The loop is bounded now; say which wall it hit. A buffer that
            // is simply too short fails at `compEncode` every single time,
            // which is a caller error and not a sampling accident.
            return if (out_of_room) error.NoSpaceLeft else error.TooManyRetries;
        }
    };
}

test "Signer(Ring).sig_header matches root.zig's existing sig_header constants" {
    const poly = @import("poly.zig");
    const falcon = @import("root.zig");
    // Cross-check against root.zig's independently-defined, KAT-pinned
    // header bytes (0x29 / 0x2a) — same cheap "does this file's notion
    // of the wire format agree with the real one" check as keygen.zig's
    // encoded-length test.
    try std.testing.expectEqual(falcon.sig_header, Signer(poly.Ring512).sig_header);
    try std.testing.expectEqual(falcon.sig_header_1024, Signer(poly.Ring1024).sig_header);
}

test "ShakePrng: deterministic given the same seed, different given a different one" {
    var a: ShakePrng = undefined;
    var b: ShakePrng = undefined;
    var c: ShakePrng = undefined;
    a.init("seed-a");
    b.init("seed-a");
    c.init("seed-b");
    defer a.deinit();
    defer b.deinit();
    defer c.deinit();
    var buf_a: [32]u8 = undefined;
    var buf_b: [32]u8 = undefined;
    var buf_c: [32]u8 = undefined;
    a.random().bytes(&buf_a);
    b.random().bytes(&buf_b);
    c.random().bytes(&buf_c);
    try std.testing.expectEqualSlices(u8, &buf_a, &buf_b);
    try std.testing.expect(!std.mem.eql(u8, &buf_a, &buf_c));
}
