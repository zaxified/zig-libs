// SPDX-License-Identifier: MIT

//! Security parameters of the cggmp24 layer: `SecurityLevel128` of the Dfns crate
//! `cggmp24` 0.7.0 with `suite::Secp256k1` and SHA-256 (`cggmp24/src/security_level.rs`,
//! `cggmp24/src/suite.rs:202-210`; recorded by the P0 oracle in
//! `tools/cggmp24/fixtures/params.json`). The spec (`spec/main.tex`, "Security
//! parameters") names the same letters: κ, ε, ℓ, ℓ′, m.

/// κ in bits: the size of `rid`, `ρ`, hash commitments' decommitments.
pub const kappa_bits: usize = 256;
pub const kappa_bytes: usize = kappa_bits / 8;
/// ε — the slack of every range proof.
pub const epsilon: usize = 512;
/// ℓ — the range of the plaintexts the range proofs bound (`k`, `γ` ∈ ±2^ℓ).
pub const ell: usize = 256;
/// ℓ′ — the range of `β`, `β̂` (Πaff-g `l_y`).
pub const ell_prime: usize = 1280;
/// m — the repetitions of Πmod and Πprm.
pub const m: usize = 128;
/// Bit length of each Paillier / ring-Pedersen prime.
pub const prime_bits: usize = 1536;
/// Accepted bit lengths of a Paillier modulus `N` and of `N̂` (`rsa_pubkey_bitlen_min` = 3071).
pub const modulus_bits_min: usize = 2 * prime_bits - 1;
pub const modulus_bits_max: usize = 2 * prime_bits;
pub const modulus_bytes: usize = modulus_bits_max / 8;

/// Whether a modulus of `bit_len` bits is acceptable. The crate's
/// `validate_public_paillier_in_range` (`cggmp24/src/suite.rs:249-257`, applied to `N` at
/// `key_share.rs:122` and to `N̂` at `key_share.rs:134`): `RSA_PUBKEY_BITLEN <= bits(N) <=
/// RSA_PUBKEY_BITLEN + 1`, i.e. 3071..3072 for `SecurityLevel128`. The oddness and sign
/// half of that predicate is `num.inModulusRange`.
pub fn modulusBitLenOk(bit_len: usize) bool {
    return bit_len >= modulus_bits_min and bit_len <= modulus_bits_max;
}
/// The crate's `multiexp` table bound on `s^x t^y` exponents (bits of x, y). An
/// optimisation in the crate, recorded for P3/P4; every value a verifier exponentiates by
/// is already bounded tighter by the proof's own range checks.
pub const max_exponents_size = .{ .x_bits = 2304, .y_bits = 3843 };

/// Order `q` of secp256k1, big-endian.
pub const q_be = [32]u8{
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
};

test "params match the oracle's params.json" {
    const std = @import("std");
    try std.testing.expectEqual(@as(usize, 3071), modulus_bits_min);
    try std.testing.expectEqual(@as(usize, 2304), max_exponents_size.x_bits);
    try std.testing.expectEqual(ell + epsilon + 1536, max_exponents_size.x_bits);
}
