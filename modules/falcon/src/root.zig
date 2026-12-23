// SPDX-License-Identifier: MIT
//! falcon — Falcon-512 and Falcon-1024 (FN-DSA, the NIST PQ lattice
//! signature; NTRU + fast-Fourier trapdoor sampling), pure Zig over
//! std.crypto's SHAKE256.
//!
//! **Implemented (and NIST-Round-3-KAT-verified byte-exactly), for both
//! parameter sets: signature VERIFICATION and all key/signature codecs.**
//! That is: public-key decode (14-bit packed h), secret-key decode
//! (trimmed f/g/F) plus the h = g*f^-1 mod q consistency recomputation,
//! compressed-signature decode/re-encode (canonical Golomb-Rice), SHAKE256
//! hash-to-point, negacyclic NTT over Z_q[x]/(x^n+1) with q = 12289
//! (n = 512 or 1024), and the s1 = c - s2*h short-vector norm check
//! (floor(beta^2) = 34034726 for n = 512, 70265242 for n = 1024 — see
//! `sig_bound` / `sig_bound_1024`). The KAT oracle is the official NIST
//! Round-3 submission package (FIPS 206 / FN-DSA is still a draft; Round-3
//! Falcon is the stable interop target) — `falcon512-KAT.rsp` and
//! `falcon1024-KAT.rsp` — see src/kat_vectors.zig.
//!
//! **Signing is implemented and NIST-KAT-verified byte-exactly** (both
//! parameter sets): the strict-float `fpr` layer, the FFT, the ChaCha20
//! signer PRNG + SamplerZ discrete Gaussian, and the dynamic-tree
//! ffSampling nearest-plane recursion reproduce the reference
//! implementation's KAT signatures bit-for-bit (`kat_sign_test.zig`).
//! CONSTANT-TIME CAVEAT: `gaussian.samplerZ` mirrors the reference's
//! constant-time *structure* but has had no machine-checked side-channel
//! verification — see gaussian.zig's module doc before any production
//! signing use.
//!
//! **Key generation is implemented and NIST-KAT-verified byte-exactly**
//! (both parameter sets): NTRUGen (the keygen Gaussian for (f, g) plus
//! the full acceptance loop) and NTRUSolve (tower-of-number-fields
//! recursion with 31-bit-limb/RNS big integers and the FP-FFT-guided
//! Babai reduction) in `ntru.zig`, ported from the reference `keygen.c`;
//! seed -> pk/sk reproduces the KAT vectors (`keygen_sign_test.zig`).
//!
//! Out of scope: the padded/CT signature format (the compressed format,
//! which the KATs use, is implemented) and side-channel hardening beyond
//! the reference's own structure (verification remains public-data-only
//! and needs none).
//!
//! Zig std GAP: yes — std.crypto ships ML-DSA and ML-KEM but no
//! Falcon/FN-DSA. Verification and codecs are clean-room from the Falcon
//! Round-3 specification with the reference implementation as
//! wire-format/behavior design reference and KAT oracle; the signer
//! (`fpr`/`fft`/`gaussian`/`ffsampling`) and keygen (`ntru`) are ports
//! of the corresponding MIT-licensed reference-implementation routines
//! (falcon-sign.info, (c) 2017-2019 Falcon Project / Thomas Pornin) —
//! the required attribution ships beside this source as ./NOTICE.

const std = @import("std");
const burn = @import("burn.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "FN-DSA — Falcon-512 and Falcon-1024 NIST post-quantum lattice signatures: keygen, sign, verify, and key/signature codecs.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation — no I/O, no wire framing of its own
    .concurrency = .reentrant, // no globals; keys are plain value types
    .model_after = "Falcon Round-3 spec (falcon-sign.info); NIST Round-3 KATs as oracle",
    .deps = .{}, // std only (SHAKE256)
};

/// Ring/modulus parameters and the NTT (q = 12289; n = 512 or 1024).
pub const poly = @import("poly.zig");

/// Wire encodings (modq / trimmed-i8 / compressed) + hash-to-point.
pub const codec = @import("codec.zig");

/// Floating-point FFT over the ring (signer + keygen), byte-exact vs the
/// reference.
pub const fft = @import("fft.zig");
/// Discrete Gaussian sampler (SamplerZ, signer-only); the side-channel-
/// critical primitive — see its module doc for the constant-time caveat.
pub const gaussian = @import("gaussian.zig");
/// NTRU basis generation (NTRUGen/NTRUSolve, keygen-only), byte-exact vs
/// the NIST KATs.
pub const ntru = @import("ntru.zig");
/// Fast-Fourier nearest-plane sampling (ffSampling, signer-only),
/// byte-exact vs the NIST KATs.
pub const ffsampling = @import("ffsampling.zig");
/// Key generation glue (delegates the hard math to `ntru`).
pub const keygen = @import("keygen.zig");
/// Signing glue (delegates the hard math to `ffsampling`).
pub const sign = @import("sign.zig");

/// Nonce ("salt") length in every Falcon signature (both parameter sets).
pub const nonce_length = 40;

pub const VerifyError = error{
    /// Malformed signature: bad header, non-canonical compression,
    /// wrong length, or an sm envelope that does not parse.
    InvalidSignature,
    /// Well-formed signature that fails the lattice norm check.
    SignatureVerificationFailed,
};

/// One Falcon parameter set (n = 2^logn, q = 12289 always): the codecs,
/// `PublicKey`/`SecretKey` types, `verify`, and the NIST-envelope opener.
/// Instantiated below for logn = 9 (Falcon-512) and logn = 10
/// (Falcon-1024); `sig_bound_` is the spec's floor(beta^2) short-vector
/// acceptance bound for this degree.
fn Params(comptime logn_: u5, comptime sig_bound_: u64) type {
    return struct {
        const Self = @This();

        pub const Ring = poly.Ring(logn_);
        pub const Codec = codec.Codec(Ring);
        const n = Ring.n;

        /// Header byte of a compressed Falcon signature at this degree:
        /// 0x20 + logn.
        pub const sig_header: u8 = 0x20 + @as(u8, logn_);

        /// Header byte of a padded signature (`0x30 + logn`, the reference's
        /// `FALCON_SIG_PADDED` and liboqs/PQClean's `Falcon-padded-*`).
        pub const padded_sig_header: u8 = 0x30 + @as(u8, logn_);

        /// Length of a padded signature: header, nonce and the compressed
        /// s2 zero-padded to a fixed size (666 at n = 512, 1280 at
        /// n = 1024; the reference's `FALCON_SIG_PADDED_SIZE`).
        pub const padded_sig_length: usize = if (logn_ == 9) 666 else 1280;

        /// floor(beta^2) — inclusive bound on |(s1, s2)|^2 at this degree.
        pub const sig_bound: u64 = sig_bound_;

        /// A decoded Falcon public key (h and its cached NTT form).
        pub const PublicKey = struct {
            /// h in plain coefficient representation, coefficients in
            /// [0, q).
            h: Ring.Poly,
            /// NTT(h), cached for verification.
            h_ntt: Ring.Poly,

            pub const encoded_length = 1 + Codec.modq_encoded_len;

            /// Decode from the standard encoding: 0x00+logn header +
            /// 14-bit packed coefficients.
            pub fn fromBytes(bytes: *const [encoded_length]u8) error{InvalidPublicKey}!@This() {
                if (bytes[0] != 0x00 + @as(u8, logn_)) return error.InvalidPublicKey;
                var pk: @This() = undefined;
                Codec.modqDecode(&pk.h, bytes[1..]) catch return error.InvalidPublicKey;
                pk.h_ntt = pk.h;
                Ring.ntt(&pk.h_ntt);
                return pk;
            }

            /// Re-encode to the standard form.
            pub fn toBytes(pk: *const @This()) [encoded_length]u8 {
                var out: [encoded_length]u8 = undefined;
                out[0] = 0x00 + @as(u8, logn_);
                Codec.modqEncode(out[1..], &pk.h);
                return out;
            }

            /// Verify a compressed-format signature over `msg`.
            /// `sig_field` is the signature field as found on the wire:
            /// the `sig_header` byte followed by the compressed s2
            /// (exactly — no trailing bytes). The 40-byte nonce travels
            /// separately.
            pub fn verify(
                pk: *const @This(),
                msg: []const u8,
                nonce: *const [nonce_length]u8,
                sig_field: []const u8,
            ) VerifyError!void {
                if (sig_field.len < 2 or sig_field[0] != Self.sig_header) return error.InvalidSignature;
                var s2: [n]i16 = undefined;
                Codec.compDecode(&s2, sig_field[1..]) catch return error.InvalidSignature;
                return verifyS2(pk, msg, nonce, &s2);
            }

            /// Verify a padded signature (`padded_sig_header || nonce ||
            /// compressed s2 || zero bytes`, exactly `padded_sig_length`
            /// bytes) over `msg`: the reference's `FALCON_SIG_PADDED`,
            /// liboqs/PQClean `Falcon-padded-512/-1024`'s detached
            /// signature. As PQClean's `do_verify`, the compressed value
            /// must be canonical and every byte after it zero.
            pub fn verifyPadded(pk: *const @This(), msg: []const u8, sig: *const [Self.padded_sig_length]u8) VerifyError!void {
                if (sig[0] != Self.padded_sig_header) return error.InvalidSignature;
                const body = sig[1 + nonce_length ..];
                var s2: [n]i16 = undefined;
                const used = Codec.compDecodePrefix(&s2, body) catch return error.InvalidSignature;
                for (body[used..]) |b| if (b != 0) return error.InvalidSignature;
                return verifyS2(pk, msg, sig[1..][0..nonce_length], &s2);
            }

            fn verifyS2(pk: *const @This(), msg: []const u8, nonce: *const [nonce_length]u8, s2: *const [n]i16) VerifyError!void {
                var c: Ring.Poly = undefined;
                Codec.hashToPoint(nonce, msg, &c);

                // -s1 = s2*h - c mod q, normalized to [-q/2, q/2].
                var tt: Ring.Poly = undefined;
                for (&tt, s2) |*x, v| {
                    const w: i32 = v;
                    x.* = @intCast(if (w < 0) w + @as(i32, poly.q) else w);
                }
                Ring.ntt(&tt);
                Ring.pointwiseMul(&tt, &pk.h_ntt);
                Ring.intt(&tt);

                var norm: u64 = 0;
                for (tt, c, s2) |hs2, cc, v| {
                    var w: i64 = @as(i32, hs2) - @as(i32, cc);
                    w = @mod(w, poly.q);
                    if (w > poly.q / 2) w -= poly.q; // normalize -s1 coefficient
                    norm += @intCast(w * w);
                    norm += @intCast(@as(i64, v) * @as(i64, v));
                }
                if (norm > Self.sig_bound) return error.SignatureVerificationFailed;
            }
        };

        /// A decoded Falcon secret key basis (f, g, F; G is not stored in
        /// the encoding, `signingKey` recovers it for signing). f/g are trimmed to `fg_bits` bits (6 at n = 512,
        /// 5 at n = 1024 — the spec's per-degree secret-key encoding
        /// width); F is always 8 bits.
        pub const SecretKey = struct {
            f: [n]i8,
            g: [n]i8,
            big_f: [n]i8,

            const fg_bits: u4 = if (logn_ <= 9) 6 else 5;
            const big_f_bits: u4 = 8;
            const fg_len = n * fg_bits / 8;
            const big_f_len = n * big_f_bits / 8;

            pub const encoded_length = 1 + 2 * fg_len + big_f_len;

            /// Decode from the standard encoding: 0x50+logn header +
            /// trimmed f + trimmed g + trimmed F, into the caller's `out`
            /// (zeroed on error). The decode runs one frame down and the
            /// stack it dirtied is zeroed (`burn.zig`).
            pub fn fromBytes(out: *@This(), bytes: *const [encoded_length]u8) error{InvalidSecretKey}!void {
                return burn.run(burn.by(logn_, burn.codec_burn), error{InvalidSecretKey}!void, fromBytesBody, .{ out, bytes });
            }

            fn fromBytesBody(out: *@This(), bytes: *const [encoded_length]u8) error{InvalidSecretKey}!void {
                errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
                if (bytes[0] != 0x50 + @as(u8, logn_)) return error.InvalidSecretKey;
                Codec.trimI8Decode(&out.f, fg_bits, bytes[1 .. 1 + fg_len]) catch return error.InvalidSecretKey;
                Codec.trimI8Decode(&out.g, fg_bits, bytes[1 + fg_len .. 1 + 2 * fg_len]) catch return error.InvalidSecretKey;
                Codec.trimI8Decode(&out.big_f, big_f_bits, bytes[1 + 2 * fg_len ..]) catch return error.InvalidSecretKey;
            }

            /// Recompute the public key h = g * f^-1 mod q. The secret-derived
            /// work is in `Ring.computePublic`, which burns its own frames.
            pub fn publicKey(sk: *const @This()) error{InvalidSecretKey}!Self.PublicKey {
                const h = Ring.computePublic(&sk.f, &sk.g) catch return error.InvalidSecretKey;
                var pk = Self.PublicKey{ .h = h, .h_ntt = h };
                Ring.ntt(&pk.h_ntt);
                return pk;
            }

            /// The signing key of this secret key, into the caller's `out`:
            /// the encoding leaves G out, so it is recovered as g*F/f mod q,
            /// and the basis is checked once as key generation checks it
            /// (f*G - g*F = q, both norm bounds). A basis that fails, which
            /// the signer could not use safely, is `error.InvalidSecretKey`
            /// with `out` zeroed. Costs about as much as one signature.
            pub fn signingKey(sk: *const @This(), out: *Self.SigningKey) error{InvalidSecretKey}!void {
                return Self.Keygen.fromParts(out, &sk.f, &sk.g, &sk.big_f) catch error.InvalidSecretKey;
            }
        };

        /// Verify and open a NIST-API signed message (the KAT `sm`
        /// layout: 2-byte big-endian signature-field length || 40-byte
        /// nonce || message || signature field). Returns the message
        /// sub-slice of `sm` on success.
        pub fn openNistSignedMessage(pk: *const Self.PublicKey, sm: []const u8) VerifyError![]const u8 {
            if (sm.len < 2 + nonce_length + 1) return error.InvalidSignature;
            const sig_len = (@as(usize, sm[0]) << 8) | sm[1];
            if (sig_len < 1 or sig_len > sm.len - 2 - nonce_length) return error.InvalidSignature;
            const nonce = sm[2 .. 2 + nonce_length];
            const msg = sm[2 + nonce_length .. sm.len - sig_len];
            const sig_field = sm[sm.len - sig_len ..];
            try pk.verify(msg, nonce[0..nonce_length], sig_field);
            return msg;
        }

        // ---- Keygen + sign: delegates the hard math to ntru/
        // ffsampling/gaussian — see module doc comment. ----

        const Keygen = keygen.Keygen(Ring);
        const Signer = sign.Signer(Ring);

        /// A generated Falcon signing key: the NTRU basis plus its
        /// precomputed ffSampling tree. See `keygen.zig`.
        pub const SigningKey = Self.Keygen.SigningKey;

        pub const KeygenError = Self.Keygen.KeygenError;

        /// Generate a fresh Falcon key pair into the caller's `sk_out` /
        /// `pk_out` (`sk_out` is zeroed on error). `rng` is the entropy
        /// source: a real CSPRNG for production, or `sign.ShakePrng`
        /// seeded with the 48 bytes the NIST-KAT DRBG hands
        /// `crypto_sign_keypair` for byte-exact KAT reproduction (see
        /// `keygen_sign_test.zig`). The signing key is never returned by
        /// value, and the stack the generation dirtied is zeroed
        /// (`burn.zig`). `error.EntropyFailure`: `rng` returned the same
        /// bytes again and again (a `std.Random` has no other way to fail).
        pub fn generateKeyPair(
            rng: std.Random,
            sk_out: *Self.SigningKey,
            pk_out: *Self.PublicKey,
        ) Self.KeygenError!void {
            try Self.Keygen.generate(rng, sk_out, &pk_out.h);
            pk_out.h_ntt = pk_out.h;
            Ring.ntt(&pk_out.h_ntt);
        }

        /// Randomized signing (production entry point): draws the nonce
        /// and every internal sampling decision from `rng`, which must be a
        /// CSPRNG. Signing cannot notice a stuck one: constant bytes give
        /// every message the same nonce and sampling tape, and such signatures
        /// leak the key. Writes the nonce to `nonce_out` and the compressed
        /// signature field to `sig_out` (see `sign.Signer.signWithRng`
        /// for the exact contract).
        pub fn signRandomized(
            sk: *const Self.SigningKey,
            msg: []const u8,
            rng: std.Random,
            nonce_out: *[nonce_length]u8,
            sig_out: []u8,
        ) Self.Signer.SignError!usize {
            return Self.Signer.signWithRng(&sk.tree, msg, rng, nonce_out, sig_out, Self.sig_bound);
        }

        /// `signRandomized` in the padded format (`verifyPadded`'s
        /// layout): the compressed s2 must fit `padded_sig_length - 41`
        /// bytes — a draw that does not is re-drawn, as the reference
        /// does — and the rest is zero. The signing itself is
        /// `signRandomized`'s (burned, retry-bounded, and `rng` must be a
        /// CSPRNG as there).
        pub fn signPadded(
            sk: *const Self.SigningKey,
            msg: []const u8,
            rng: std.Random,
            out: *[Self.padded_sig_length]u8,
        ) Self.Signer.SignError!void {
            // The compressed signer writes its own header byte first; it
            // lands in the last nonce byte's slot and the nonce copy below
            // overwrites it.
            var nonce: [nonce_length]u8 = undefined;
            const body = out[nonce_length..];
            const len = try Self.Signer.signWithRng(&sk.tree, msg, rng, &nonce, body, Self.sig_bound);
            @memset(body[len..], 0);
            out[1..][0..nonce_length].* = nonce;
            out[0] = Self.padded_sig_header;
        }

        /// `signPadded`'s body for `ExpandedSigningKey` (kept apart so the
        /// plain key's entry point calls the burned signer directly).
        fn signPaddedWith(key: anytype, msg: []const u8, rng: std.Random, out: *[Self.padded_sig_length]u8) Self.Signer.SignError!void {
            var nonce: [nonce_length]u8 = undefined;
            const body = out[nonce_length..];
            const len = try Self.Signer.signWithRng(key, msg, rng, &nonce, body, Self.sig_bound);
            @memset(body[len..], 0);
            out[1..][0..nonce_length].* = nonce;
            out[0] = Self.padded_sig_header;
        }

        /// A signing key expanded for repeated signing (the reference's
        /// `falcon_expand_privkey` / `falcon_sign_tree`): the basis in FFT
        /// form and the normalized ffLDL tree, computed once instead of in
        /// every signature. Signing from it gives the SAME bytes as
        /// `signRandomized` / `signPadded` under the `SigningKey` it came
        /// from, for the same `rng`.
        ///
        /// Large — 56 KiB at Falcon-512, 120 KiB at Falcon-1024 — so it is
        /// filled in place (`fromSigningKey`) in memory the caller owns. It
        /// is secret: wipe it with `secureZero` when signing is done. A
        /// wiped key, like a wiped `SigningKey`, signs nothing
        /// (`error.TooManyRetries`).
        pub const ExpandedSigningKey = struct {
            const Ek = @This();

            inner: ffsampling.Expanded(Ring),

            /// Expand `sk` into `out`. The scratch runs one frame down and
            /// the stack it dirtied is zeroed (`burn.zig`).
            pub fn fromSigningKey(out: *Ek, sk: *const Self.SigningKey) void {
                burn.run(burn.by(logn_, burn.sign_burn), void, expandBody, .{ out, sk });
            }

            fn expandBody(out: *Ek, sk: *const Self.SigningKey) void {
                ffsampling.expand(Ring, &sk.tree, &out.inner);
            }

            /// `signRandomized` from the expanded key.
            pub fn signRandomized(
                ek: *const Ek,
                msg: []const u8,
                rng: std.Random,
                nonce_out: *[nonce_length]u8,
                sig_out: []u8,
            ) Self.Signer.SignError!usize {
                return Self.Signer.signWithRng(&ek.inner, msg, rng, nonce_out, sig_out, Self.sig_bound);
            }

            /// `signPadded` from the expanded key.
            pub fn signPadded(
                ek: *const Ek,
                msg: []const u8,
                rng: std.Random,
                out: *[Self.padded_sig_length]u8,
            ) Self.Signer.SignError!void {
                return signPaddedWith(&ek.inner, msg, rng, out);
            }

            /// Zero the expanded key in place; idempotent.
            pub fn secureZero(ek: *Ek) void {
                std.crypto.secureZero(u8, std.mem.asBytes(&ek.inner));
            }
        };

        // Deliberately ABSENT: a seeded "deterministic" signing mode.
        //
        // This module used to expose `signDeterministic(sk, msg, seed)`,
        // which fed `signWithRng` a `sign.ShakePrng` seeded from `seed`
        // ALONE — so the 40-byte salt r AND the entire Gaussian sampling
        // tape were a function of the seed only, identical for every
        // message signed under one seed (the name invited exactly that:
        // "deterministic" in Ed25519/RFC 6979 means derived from key and
        // message). That voids Falcon's GPV security argument: each
        // signature on its own is a spherical Gaussian around
        // c = H(r || msg) and leaks nothing about the secret basis, but
        // two signatures drawn from a SHARED tape at different centres
        // are jointly basis-dependent — the correlation structure reopens
        // the Nguyen–Regev "learning a parallelepiped" key-recovery
        // class that per-signature independent Gaussian sampling exists
        // to close (the spec sizes r at 320 bits precisely so no two
        // signatures under one key ever sample around the same point).
        // The constant salt also trivially links every signature made
        // under one seed.
        //
        // It was removed rather than derandomized RFC-6979-style
        // (absorbing sk and msg) because (a) Falcon specifies no
        // deterministic mode and the reference implementation ships
        // none, so any absorption order / domain separation chosen here
        // would be a novel construction with no KAT or reference anchor
        // — in a module whose entire warrant is byte-exact anchoring;
        // and (b) even a correctly derandomized signer re-signs an
        // identical message identically, which is exactly what
        // fault-differential and trace-averaging attacks on
        // deterministic lattice signers need — on top of a `samplerZ`
        // that has had no machine-checked side-channel verification
        // (see gaussian.zig). Nor is the NIST-KAT DRBG a model for a
        // production API: it derives everything from a harness seed,
        // never from (sk, msg), so it has the same per-seed salt reuse.
        //
        // Tests that need reproducible signatures seed `sign.ShakePrng`
        // and call `sign.Signer.signWithRng` directly, owning the PRNG
        // substitution explicitly (the KAT tests replay the NIST DRBG
        // through that same seam).
    };
}

/// Falcon-512 (n = 512, logn = 9); floor(beta^2) = 34034726 per the
/// Falcon Round-3 spec's Table 3.3 (verified against the reference
/// implementation's `common.c` l2bound[9]).
const P512 = Params(9, 34034726);

/// Falcon-1024 (n = 1024, logn = 10); floor(beta^2) = 70265242 — sourced
/// from the Falcon Round-3 reference implementation's `common.c`
/// `l2bound` table (falcon-sign.info/impl/common.c.html), entry index 10
/// (index = logn, 0 unused): `{0, 101498, 208714, 428865, 892039,
/// 1852696, 3842630, 7959734, 16468416, 34034726, 70265242}` — index 9
/// (34034726) is Falcon-512's bound above, confirming the table and its
/// indexing.
const P1024 = Params(10, 70265242);

// ---- Falcon-512: flat names, kept byte-for-byte backward compatible. ----

/// Header byte of a compressed Falcon-512 signature: 0x20 + logn.
pub const sig_header: u8 = P512.sig_header;

/// floor(beta^2) for Falcon-512 — inclusive bound on |(s1, s2)|^2.
pub const sig_bound: u64 = P512.sig_bound;

/// Maximum encoded signature field length (header + compressed s2) in the
/// NIST envelope: CRYPTO_BYTES - 2 - nonce = 690 - 42.
pub const max_sig_field_length = 648;

pub const PublicKey = P512.PublicKey;
pub const SecretKey = P512.SecretKey;
pub const openNistSignedMessage = P512.openNistSignedMessage;

/// A generated Falcon-512 signing key (NTRU basis + signing state).
pub const SigningKey = P512.SigningKey;
/// A Falcon-512 signing key expanded for repeated signing (see `Params.ExpandedSigningKey`).
pub const ExpandedSigningKey = P512.ExpandedSigningKey;
pub const KeygenError = P512.KeygenError;
pub const generateKeyPair = P512.generateKeyPair;
pub const signRandomized = P512.signRandomized;
/// Padded signature format, Falcon-512 (666 bytes, header 0x39).
pub const padded_sig_header: u8 = P512.padded_sig_header;
pub const padded_sig_length: usize = P512.padded_sig_length;
pub const signPadded = P512.signPadded;

// ---- Falcon-1024: same shape, `_1024`-suffixed. ----

/// Header byte of a compressed Falcon-1024 signature: 0x20 + logn = 0x2a.
pub const sig_header_1024: u8 = P1024.sig_header;

/// floor(beta^2) for Falcon-1024 — inclusive bound on |(s1, s2)|^2.
pub const sig_bound_1024: u64 = P1024.sig_bound;

/// Maximum encoded signature field length (header + compressed s2) in the
/// NIST envelope: CRYPTO_BYTES - 2 - nonce = 1330 - 42 (the Falcon-1024
/// reference implementation's `api.h` CRYPTO_BYTES, from the same
/// official NIST Round-3 submission package as Falcon-512's 690).
pub const max_sig_field_length_1024 = 1288;

pub const PublicKey1024 = P1024.PublicKey;
pub const SecretKey1024 = P1024.SecretKey;
pub const openNistSignedMessage1024 = P1024.openNistSignedMessage;

/// A generated Falcon-1024 signing key (NTRU basis + signing state).
pub const SigningKey1024 = P1024.SigningKey;
pub const ExpandedSigningKey1024 = P1024.ExpandedSigningKey;
pub const KeygenError1024 = P1024.KeygenError;
pub const generateKeyPair1024 = P1024.generateKeyPair;
pub const signRandomized1024 = P1024.signRandomized;
/// Padded signature format, Falcon-1024 (1280 bytes, header 0x3a).
pub const padded_sig_header_1024: u8 = P1024.padded_sig_header;
pub const padded_sig_length_1024: usize = P1024.padded_sig_length;
pub const signPadded1024 = P1024.signPadded;

test "no seeded signing mode in the public surface (salt-reuse guard)" {
    // Guard for the decision documented at `signRandomized`: the removed
    // `signDeterministic(sk, msg, seed)` drew the 40-byte salt from a
    // ShakePrng seeded by `seed` ALONE, so every message signed under one
    // seed shared a salt (verified empirically before removal: two
    // different messages, one seed, byte-identical nonces). This test is
    // RED as long as any such entry point exists on the public surface.
    try std.testing.expect(!@hasDecl(@This(), "signDeterministic"));
    try std.testing.expect(!@hasDecl(@This(), "signDeterministic1024"));
}

test "public API surface: sizes, headers, bound" {
    try std.testing.expectEqual(@as(usize, 897), PublicKey.encoded_length);
    try std.testing.expectEqual(@as(usize, 1281), SecretKey.encoded_length);
    try std.testing.expectEqual(@as(u8, 0x29), sig_header);
    try std.testing.expectEqual(@as(usize, 40), nonce_length);
    try std.testing.expectEqual(@as(u64, 34034726), sig_bound);
    try std.testing.expectEqual(@as(u32, 12289), poly.q);
    try std.testing.expectEqual(@as(usize, 512), poly.n);
}

test "public API surface (Falcon-1024): sizes, headers, bound" {
    try std.testing.expectEqual(@as(usize, 1793), PublicKey1024.encoded_length);
    try std.testing.expectEqual(@as(usize, 2305), SecretKey1024.encoded_length);
    try std.testing.expectEqual(@as(u8, 0x2a), sig_header_1024);
    try std.testing.expectEqual(@as(u64, 70265242), sig_bound_1024);
    try std.testing.expectEqual(@as(u32, 12289), poly.q);
    try std.testing.expectEqual(@as(usize, 1024), poly.Ring1024.n);
}

test {
    _ = poly;
    _ = codec;
    _ = fft;
    _ = gaussian;
    _ = ntru;
    _ = ffsampling;
    _ = keygen;
    _ = sign;
    _ = @import("fpr.zig");
    _ = @import("kat_vectors.zig");
    _ = @import("kat_test.zig");
    _ = @import("padded_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("keygen_sign_test.zig");
    _ = @import("kat_sign_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("boundary_test.zig");
}
